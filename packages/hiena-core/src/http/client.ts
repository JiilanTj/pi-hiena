// Scope-checked HTTP client: per-hop scope checks, pinned DNS addresses, redirect handling, body caps.

import type { ClientRequest, IncomingMessage } from "node:http";
import { request as httpRequest } from "node:http";
import type { RequestOptions as HttpsRequestOptions } from "node:https";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import type { Readable, Transform } from "node:stream";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";
import { HienaError } from "../errors.ts";
import { LIMITS } from "../limits.ts";
import type { ScopeCheck } from "../scope/check.ts";
import { type NormalizedUrl, normalizeHttpUrl, normalizeMethod } from "../scope/policy.ts";
import type { ExchangeRequestInput, ExchangeResponseInput } from "../store/flow-recorder.ts";
import type { HeaderPair } from "../store/types.ts";

/** One completed hop (request plus response or error), before store persistence. */
export interface HttpHopResult {
	startedAt: number;
	durationMs: number;
	request: ExchangeRequestInput;
	response?: ExchangeResponseInput;
	error?: { code: string; message: string };
}

/** Result of a guarded send/replay. */
export type HttpSendOutcome =
	| { kind: "completed"; hops: HttpHopResult[] }
	| { kind: "denied"; hops: HttpHopResult[]; reason: string; message: string; url: string; ruleId?: string };

export type HopCheck = (rawUrl: string, method: string) => Promise<ScopeCheck>;

export interface HttpRequestSpec {
	method: string;
	url: string;
	headers: HeaderPair[];
	body: Buffer | null;
	redirects: "manual" | "follow";
	timeoutMs: number;
	verifyHop: HopCheck;
	captureCap?: number;
	signal?: AbortSignal;
}

const HOP_BY_HOP = new Set([
	"host",
	"content-length",
	"connection",
	"transfer-encoding",
	"keep-alive",
	"expect",
	"upgrade",
]);
const CREDENTIAL_HEADERS = new Set(["authorization", "cookie", "proxy-authorization"]);

/** Sends one request (and follow-up redirect hops) through the guarded client. */
export async function sendGuardedRequest(spec: HttpRequestSpec): Promise<HttpSendOutcome> {
	const captureCap = spec.captureCap ?? LIMITS.captureBodyHttpMax;
	const hops: HttpHopResult[] = [];
	let method = normalizeMethod(spec.method);
	let url = normalizeHttpUrl(spec.url);
	let headers = spec.headers.map(([name, value]) => [name, value] as HeaderPair);
	let body = spec.body;
	const maxHops = spec.redirects === "follow" ? LIMITS.redirectMaxHops : 1;
	let retryCount = 0;

	for (let hopIndex = 0; hopIndex < maxHops; hopIndex++) {
		if (spec.signal?.aborted && hopIndex > 0) return { kind: "completed", hops };
		const check = await spec.verifyHop(url.url, method);
		if (check.kind === "denied") {
			return {
				kind: "denied",
				hops,
				reason: hopIndex > 0 ? "redirect_blocked" : check.reason,
				message: check.message,
				url: check.url,
				...(check.ruleId === undefined ? {} : { ruleId: check.ruleId }),
			};
		}
		if (check.kind === "dns_failure") {
			const hop: HttpHopResult = {
				startedAt: Date.now(),
				durationMs: 0,
				request: buildRequestRecord(method, check.url, headers, body),
				error: { code: "dns_failure", message: check.message },
			};
			hops.push(hop);
			return { kind: "completed", hops };
		}
		const pin = check.addresses[0];
		if (pin === undefined) throw new HienaError("internal", "Scope check allowed a request without an address");
		const hop = await performHop({
			method,
			url,
			headers,
			body,
			address: pin,
			timeoutMs: spec.timeoutMs,
			captureCap,
			...(spec.signal === undefined ? {} : { signal: spec.signal }),
		});
		hops.push(hop);
		if (hop.error !== undefined || hop.response === undefined) return { kind: "completed", hops };
		const status = hop.response.status;
		if (spec.redirects === "follow" && (status === 429 || status === 503) && retryCount < 2) {
			const retryAfterMs = parseRetryAfterMs(headerValue(hop.response.headers, "retry-after"));
			if (retryAfterMs !== null) {
				retryCount += 1;
				if (retryAfterMs > 0) await sleep(retryAfterMs);
				continue;
			}
		}
		const location = headerValue(hop.response.headers, "location");
		const isRedirect = [301, 302, 303, 307, 308].includes(status) && location !== null;
		if (spec.redirects !== "follow" || !isRedirect || hopIndex === maxHops - 1) {
			return { kind: "completed", hops };
		}
		let nextUrlRaw: string;
		try {
			nextUrlRaw = new URL(location as string, url.url).toString();
		} catch {
			return { kind: "completed", hops };
		}
		let nextUrl: NormalizedUrl;
		try {
			nextUrl = normalizeHttpUrl(nextUrlRaw);
		} catch {
			return { kind: "completed", hops };
		}
		const sameOrigin = nextUrl.scheme === url.scheme && nextUrl.host === url.host && nextUrl.port === url.port;
		// A redirect changes the method on 303 and on 301/302 from POST, dropping the body.
		if (status === 303 || ((status === 301 || status === 302) && method === "POST")) {
			method = "GET";
			body = null;
			headers = headers.filter(([name]) => {
				const lower = name.toLowerCase();
				return !HOP_BY_HOP.has(lower) && lower !== "content-type";
			});
		}
		if (!sameOrigin) {
			headers = headers.filter(([name]) => !CREDENTIAL_HEADERS.has(name.toLowerCase()));
		}
		url = nextUrl;
		headers = headers.filter(([name]) => !HOP_BY_HOP.has(name.toLowerCase()));
	}
	return { kind: "completed", hops };
}

interface PerformHopOptions {
	method: string;
	url: NormalizedUrl;
	headers: HeaderPair[];
	body: Buffer | null;
	address: string;
	timeoutMs: number;
	captureCap: number;
	signal?: AbortSignal;
}

function buildRequestRecord(
	method: string,
	url: NormalizedUrl,
	headers: HeaderPair[],
	body: Buffer | null,
): ExchangeRequestInput {
	return {
		method,
		url: url.url,
		httpVersion: "HTTP/1.1",
		headers: headers.map(([name, value]) => [name, value]),
		body: body === null ? null : Buffer.from(body),
		bodySize: body === null ? undefined : body.length,
		bodyTruncated: false,
	};
}

async function performHop(options: PerformHopOptions): Promise<HttpHopResult> {
	const { method, url, body, address, timeoutMs, captureCap, signal } = options;
	const startedAt = Date.now();
	const requestHeaders = finalizeRequestHeaders(options.headers, url, body);
	const requestRecord = buildRequestRecord(method, url, requestHeaders, body);
	if (isIP(address) === 0) throw new HienaError("internal", `Invalid pinned address: ${address}`);
	if (signal?.aborted) {
		return {
			startedAt,
			durationMs: 0,
			request: requestRecord,
			error: { code: "cancelled", message: "Request cancelled" },
		};
	}

	const requestFn: (options: HttpsRequestOptions, callback: (res: IncomingMessage) => void) => ClientRequest =
		url.scheme === "https" ? httpsRequest : httpRequest;
	const requestOptions: HttpsRequestOptions = {
		host: address,
		port: url.port,
		path: url.path,
		method,
		headers: headerPairsToObject(requestHeaders),
		...(url.scheme === "https" && isIP(stripBrackets(url.host)) === 0 ? { servername: stripBrackets(url.host) } : {}),
	};

	return await new Promise<HttpHopResult>((resolve) => {
		let settled = false;
		let timedOut = false;
		let response: IncomingMessage | undefined;
		let request: ClientRequest | undefined;
		let timer: NodeJS.Timeout | undefined;
		const finish = (result: HttpHopResult) => {
			if (settled) return;
			settled = true;
			if (timer !== undefined) clearTimeout(timer);
			if (onAbort !== undefined) signal?.removeEventListener("abort", onAbort);
			resolve(result);
		};
		const onAbort =
			signal === undefined
				? undefined
				: () => {
						if (settled) return;
						finish({
							startedAt,
							durationMs: Date.now() - startedAt,
							request: requestRecord,
							error: { code: "cancelled", message: "Request cancelled" },
						});
						request?.destroy();
						response?.destroy();
					};
		if (signal !== undefined && onAbort !== undefined) signal.addEventListener("abort", onAbort, { once: true });
		const req = requestFn(requestOptions, (res) => {
			response = res;
			const status = res.statusCode ?? 0;
			const rawHeaders = toHeaderPairs(res.rawHeaders);
			const mime = parseMime(headerValue(rawHeaders, "content-type"));
			const encoding = (headerValue(rawHeaders, "content-encoding") ?? "").trim().toLowerCase();
			const decoder = createDecoder(encoding);
			const streamForBody: Readable = decoder === null ? res : res.pipe(decoder);
			if (decoder !== null) {
				decoder.on("error", () => {
					res.destroy();
					finish({
						startedAt,
						durationMs: Date.now() - startedAt,
						request: requestRecord,
						response: {
							status,
							httpVersion: `HTTP/${res.httpVersion}`,
							mime,
							headers: rawHeaders,
							bodyUnavailable: true,
						},
					});
				});
			}
			collectStream(streamForBody, captureCap)
				.then((collected) => {
					finish({
						startedAt,
						durationMs: Date.now() - startedAt,
						request: requestRecord,
						response: {
							status,
							httpVersion: `HTTP/${res.httpVersion}`,
							mime,
							headers: rawHeaders,
							body: collected.bytes,
							bodySize: collected.size,
							bodyTruncated: collected.truncated,
						},
					});
				})
				.catch((error: unknown) => {
					finish({
						startedAt,
						durationMs: Date.now() - startedAt,
						request: requestRecord,
						error: mapNetworkError(error, timedOut),
					});
				});
		});
		request = req;
		timer = setTimeout(() => {
			timedOut = true;
			req.destroy();
			response?.destroy();
		}, timeoutMs);
		if (signal?.aborted) onAbort?.();
		req.on("error", (error) => {
			finish({
				startedAt,
				durationMs: Date.now() - startedAt,
				request: requestRecord,
				error: mapNetworkError(error, timedOut),
			});
		});
		if (body !== null && method !== "GET" && method !== "HEAD") req.write(body);
		req.end();
	});
}

function finalizeRequestHeaders(input: HeaderPair[], url: NormalizedUrl, body: Buffer | null): HeaderPair[] {
	const filtered: HeaderPair[] = [];
	const seen = new Set<string>();
	for (const [name, value] of input) {
		const lower = name.toLowerCase();
		if (HOP_BY_HOP.has(lower)) continue;
		if (seen.has(lower)) {
			// Keep the last value for duplicated names (case-insensitive).
			for (let index = filtered.length - 1; index >= 0; index--) {
				if (filtered[index]![0].toLowerCase() === lower) {
					filtered.splice(index, 1);
					break;
				}
			}
		}
		seen.add(lower);
		filtered.push([name, value]);
	}
	const defaultPort = url.scheme === "https" ? 443 : 80;
	const hostValue = url.port === defaultPort ? stripBrackets(url.host) : `${stripBrackets(url.host)}:${url.port}`;
	filtered.unshift(["Host", hostValue]);
	if (body !== null) filtered.push(["Content-Length", String(body.length)]);
	if (!seen.has("accept-encoding")) filtered.push(["Accept-Encoding", "gzip, deflate, br"]);
	return filtered;
}

function headerPairsToObject(headers: HeaderPair[]): Record<string, string> {
	const result: Record<string, string> = {};
	for (const [name, value] of headers) result[name] = value;
	return result;
}

function toHeaderPairs(rawHeaders: string[]): HeaderPair[] {
	const pairs: HeaderPair[] = [];
	for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
		const name = rawHeaders[index];
		const value = rawHeaders[index + 1];
		if (name !== undefined && value !== undefined) pairs.push([name, value]);
	}
	return pairs;
}

function headerValue(headers: HeaderPair[], name: string): string | null {
	const wanted = name.toLowerCase();
	for (const [headerName, value] of headers) {
		if (headerName.toLowerCase() === wanted) return value;
	}
	return null;
}

function parseMime(contentType: string | null): string | null {
	if (contentType === null) return null;
	const mime = contentType.split(";")[0]?.trim().toLowerCase();
	return mime === undefined || mime === "" ? null : mime;
}

function createDecoder(encoding: string): Transform | null {
	if (encoding === "gzip" || encoding === "x-gzip") return createGunzip();
	if (encoding === "deflate") return createInflate();
	if (encoding === "br") return createBrotliDecompress();
	return null;
}

function collectStream(stream: Readable, cap: number): Promise<{ bytes: Buffer; size: number; truncated: boolean }> {
	return new Promise((resolve, reject) => {
		const chunks: Buffer[] = [];
		let size = 0;
		let kept = 0;
		let truncated = false;
		let done = false;
		const finish = () => {
			if (done) return;
			done = true;
			resolve({ bytes: Buffer.concat(chunks), size, truncated });
		};
		stream.on("data", (chunk: Buffer | string) => {
			const buffer = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
			size += buffer.length;
			if (kept < cap) {
				const room = cap - kept;
				const slice = buffer.length > room ? buffer.subarray(0, room) : buffer;
				chunks.push(slice);
				kept += slice.length;
				if (slice.length < buffer.length) truncated = true;
			} else {
				truncated = true;
			}
			if (truncated) {
				stream.destroy();
				finish();
			}
		});
		stream.on("end", finish);
		stream.on("close", finish);
		stream.on("error", (error) => {
			if (!done) {
				done = true;
				reject(error);
			}
		});
	});
}

function stripBrackets(host: string): string {
	return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function parseRetryAfterMs(value: string | null): number | null {
	if (value === null) return null;
	const trimmed = value.trim();
	if (trimmed === "") return null;
	if (/^\d+$/.test(trimmed)) {
		return Math.min(Number(trimmed) * 1000, 30_000);
	}
	const date = Date.parse(trimmed);
	if (Number.isNaN(date)) return null;
	return Math.min(Math.max(0, date - Date.now()), 30_000);
}

function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

function mapNetworkError(error: unknown, timedOut: boolean): { code: string; message: string } {
	if (timedOut) return { code: "timeout", message: "Request timed out" };
	const code =
		typeof error === "object" && error !== null && "code" in error ? String((error as { code?: unknown }).code) : "";
	const message = error instanceof Error ? error.message : String(error);
	if (code === "ENOTFOUND" || code === "EAI_AGAIN") return { code: "dns_failure", message };
	if (code === "ECONNREFUSED") return { code: "connection_refused", message };
	if (code === "ECONNRESET" || code === "EPIPE") return { code: "connection_reset", message };
	if (code === "ETIMEDOUT" || code === "ABORT_ERR") return { code: "timeout", message };
	if (code.startsWith("ERR_TLS") || code.startsWith("CERT_") || code.includes("SSL") || code.includes("TLS")) {
		return { code: "tls_failure", message };
	}
	return { code: "protocol_error", message };
}
