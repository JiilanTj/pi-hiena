// Records captured exchanges into the flow store, writing bodies to the artifact store.

import { HienaError } from "../errors.ts";
import { newId } from "../ids.ts";
import { normalizeHttpUrl } from "../scope/policy.ts";
import type { ArtifactStore } from "./artifacts.ts";
import type { HienaStore } from "./store.ts";
import type { FlowRecord, FlowSource, HeaderPair, StoredBody } from "./types.ts";

/** Raw exchange input before bodies become artifact references. */
export interface ExchangeRequestInput {
	method: string;
	url: string;
	httpVersion?: string | null;
	headers: HeaderPair[];
	body?: Buffer | null;
	bodySize?: number;
	bodyTruncated?: boolean;
}

export interface ExchangeResponseInput {
	status: number;
	httpVersion?: string | null;
	mime?: string | null;
	headers: HeaderPair[];
	body?: Buffer | null;
	bodySize?: number;
	bodyTruncated?: boolean;
	bodyUnavailable?: boolean;
}

export interface ExchangeInput {
	source: FlowSource;
	parentFlowId?: string | null;
	tabId?: string | null;
	startedAt: number;
	durationMs?: number | null;
	scopeRevision: number;
	request: ExchangeRequestInput;
	response?: ExchangeResponseInput | null;
	error?: { code: string; message: string } | null;
}

function urlParts(rawUrl: string): { url: string; host: string; port: number; path: string } {
	const parsed = normalizeHttpUrl(rawUrl);
	return { url: parsed.url, host: parsed.host, port: parsed.port, path: parsed.path };
}

async function storeBody(
	store: HienaStore,
	artifacts: ArtifactStore,
	bytes: Buffer | null | undefined,
	options: { size?: number; truncated?: boolean; unavailable?: boolean; mime?: string | null; cap: number },
): Promise<StoredBody | null> {
	if (bytes === undefined || bytes === null) {
		if (options.unavailable) {
			return { hash: null, size: options.size ?? null, truncated: false, unavailable: true };
		}
		return null;
	}
	const originalSize = options.size ?? bytes.length;
	const truncated = (options.truncated ?? false) || bytes.length > options.cap;
	const retained = truncated ? bytes.subarray(0, options.cap) : bytes;
	const stored = await artifacts.store(retained, options.mime ?? null);
	store.recordArtifact(stored.hash, stored.size, options.mime ?? null);
	return { hash: stored.hash, size: originalSize, truncated, unavailable: false };
}

/** Writes bodies as artifacts and inserts the flow into the engagement store. */
export async function recordExchange(
	store: HienaStore,
	artifacts: ArtifactStore,
	input: ExchangeInput,
	captureCap: number,
): Promise<FlowRecord> {
	let parts: { url: string; host: string; port: number; path: string };
	try {
		parts = urlParts(input.request.url);
	} catch (error) {
		throw new HienaError("invalid_arguments", `Cannot record flow for invalid URL: ${input.request.url}`, {
			cause: error instanceof Error ? error.message : String(error),
		});
	}
	const requestBody = await storeBody(store, artifacts, input.request.body, {
		size: input.request.bodySize,
		truncated: input.request.bodyTruncated,
		cap: captureCap,
	});
	const responseBody =
		input.response === undefined || input.response === null
			? null
			: await storeBody(store, artifacts, input.response.body, {
					size: input.response.bodySize,
					truncated: input.response.bodyTruncated,
					unavailable: input.response.bodyUnavailable,
					mime: input.response.mime ?? null,
					cap: captureCap,
				});
	const record: FlowRecord = {
		id: newId("flw"),
		source: input.source,
		parentFlowId: input.parentFlowId ?? null,
		tabId: input.tabId ?? null,
		startedAt: input.startedAt,
		durationMs: input.durationMs ?? null,
		request: {
			method: input.request.method.toUpperCase(),
			url: parts.url,
			host: parts.host,
			port: parts.port,
			path: parts.path,
			httpVersion: input.request.httpVersion ?? null,
			headers: input.request.headers.map(([name, value]) => [name, value]),
			body: requestBody,
		},
		response:
			input.response === undefined || input.response === null
				? null
				: {
						status: input.response.status,
						httpVersion: input.response.httpVersion ?? null,
						mime: input.response.mime ?? null,
						headers: input.response.headers.map(([name, value]) => [name, value]),
						body: responseBody,
					},
		error: input.error ?? null,
		scopeRevision: input.scopeRevision,
		createdAt: Date.now(),
	};
	return store.insertFlow(record);
}
