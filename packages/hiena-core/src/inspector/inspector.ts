// Loopback-only read-only web inspector for an engagement: flows, evidence, and findings behind a per-run token.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { Engagement } from "../engagement.ts";
import { HienaError, toHienaError } from "../errors.ts";
import { LIMITS } from "../limits.ts";
import { presentEvidence, presentFinding, presentFlowDetails } from "../presenter.ts";
import type { FindingSeverity, FindingStatus, FlowSearchFilter, FlowSource } from "../store/types.ts";

export interface InspectorOptions {
	getEngagement: () => Engagement;
	port?: number;
	/** Bind address; only loopback (`127.0.0.1`) is supported. */
	host?: string;
}

export interface InspectorHandle {
	port: number;
	url: string;
	token: string;
	close(): Promise<void>;
}

const DEFAULT_INSPECTOR_PORT = 8787;
const TOKEN_COOKIE = "hiena_inspector";
const MAX_REQUEST_URL = 8192;

/** Starts the local read-only inspector on 127.0.0.1 with a fresh per-run token. */
export async function startInspectorServer(options: InspectorOptions): Promise<InspectorHandle> {
	const host = options.host ?? "127.0.0.1";
	if (host !== "127.0.0.1" && host !== "::1") {
		throw new HienaError("invalid_arguments", "Inspector must bind to loopback (127.0.0.1)");
	}
	const token = randomBytes(32).toString("base64url");
	const tokenBuffer = Buffer.from(token, "utf8");
	const portInput = options.port ?? DEFAULT_INSPECTOR_PORT;
	if (!Number.isInteger(portInput) || portInput < 0 || portInput > 65535) {
		throw new HienaError("invalid_arguments", `Invalid inspector port: ${String(options.port)}`);
	}
	const server = createServer((req, res) => {
		void handleRequest(req, res, token, tokenBuffer, options.getEngagement).catch((error: unknown) => {
			const he = toHienaError(error);
			if (!res.headersSent) {
				sendJson(res, he.code === "engagement_missing" ? 503 : 500, { error: he.code, message: he.message });
			} else {
				res.end();
			}
		});
	});
	await new Promise<void>((resolve, reject) => {
		const onError = (error: Error) => {
			server.off("listening", onListening);
			reject(new HienaError("internal", `Inspector listen failed: ${error.message}`));
		};
		const onListening = () => {
			server.off("error", onError);
			resolve();
		};
		server.once("error", onError);
		server.once("listening", onListening);
		server.listen(portInput, host);
	});
	const address = server.address();
	if (address === null || typeof address === "string") {
		server.close();
		throw new HienaError("internal", "Inspector has no port");
	}
	const port = address.port;
	return {
		port,
		token,
		url: `http://${host === "::1" ? "[::1]" : host}:${port}/?token=${encodeURIComponent(token)}`,
		close: async () => {
			await closeServer(server);
		},
	};
}

async function closeServer(server: Server): Promise<void> {
	server.closeAllConnections();
	await new Promise<void>((resolve) => server.close(() => resolve()));
}

function tokensEqual(provided: string, expected: Buffer): boolean {
	const actual = Buffer.from(provided, "utf8");
	if (actual.length !== expected.length) return false;
	return timingSafeEqual(actual, expected);
}

function getCookie(req: IncomingMessage, name: string): string | null {
	const header = req.headers.cookie;
	if (typeof header !== "string") return null;
	for (const part of header.split(";")) {
		const [key, ...rest] = part.trim().split("=");
		if (key === name) return decodeURIComponent(rest.join("="));
	}
	return null;
}

function requestAuthorized(
	req: IncomingMessage,
	url: URL,
	token: string,
	tokenBuffer: Buffer,
	allowQuery: boolean,
): boolean {
	const auth = req.headers.authorization;
	if (typeof auth === "string" && auth.startsWith("Bearer ")) {
		if (tokensEqual(auth.slice("Bearer ".length), tokenBuffer)) return true;
	}
	const cookie = getCookie(req, TOKEN_COOKIE);
	if (cookie !== null && tokensEqual(cookie, tokenBuffer)) return true;
	if (allowQuery) {
		const query = url.searchParams.get("token");
		if (query !== null && tokensEqual(query, tokenBuffer)) return true;
	}
	void token;
	return false;
}

function baseHeaders(contentType: string): Record<string, string> {
	return {
		"content-type": contentType,
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
		"referrer-policy": "no-referrer",
	};
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
	res.writeHead(status, baseHeaders("application/json; charset=utf-8"));
	res.end(JSON.stringify(body));
}

function sendText(res: ServerResponse, status: number, body: string, contentType = "text/plain; charset=utf-8"): void {
	res.writeHead(status, baseHeaders(contentType));
	res.end(body);
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
	res.writeHead(status, {
		...baseHeaders("text/html; charset=utf-8"),
		"content-security-policy":
			"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
	});
	res.end(html);
}

async function handleRequest(
	req: IncomingMessage,
	res: ServerResponse,
	token: string,
	tokenBuffer: Buffer,
	getEngagement: () => Engagement,
): Promise<void> {
	if (req.url === undefined || req.url.length > MAX_REQUEST_URL) {
		sendText(res, 431, "Request URL too long");
		return;
	}
	const url = new URL(req.url, "http://127.0.0.1");
	const method = req.method ?? "GET";
	if (url.pathname === "/health") {
		if (method !== "GET") {
			sendJson(res, 405, { error: "method_not_allowed" });
			return;
		}
		sendJson(res, 200, { ok: true });
		return;
	}
	if (method !== "GET" && method !== "HEAD") {
		sendJson(res, 405, { error: "method_not_allowed" });
		return;
	}
	if (url.pathname === "/" || url.pathname === "/index.html") {
		const queryToken = url.searchParams.get("token");
		if (queryToken !== null && tokensEqual(queryToken, tokenBuffer)) {
			res.setHeader("set-cookie", `${TOKEN_COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/`);
			sendHtml(res, 200, INSPECTOR_HTML);
			return;
		}
		if (requestAuthorized(req, url, token, tokenBuffer, false)) {
			sendHtml(res, 200, INSPECTOR_HTML);
			return;
		}
		sendText(res, 401, "Unauthorized: open the inspector URL printed by `hiena inspector` (includes ?token=...).");
		return;
	}
	if (!url.pathname.startsWith("/api/")) {
		sendJson(res, 404, { error: "not_found" });
		return;
	}
	if (!requestAuthorized(req, url, token, tokenBuffer, true)) {
		sendJson(res, 401, { error: "unauthorized" });
		return;
	}
	const engagement = getEngagement();
	const path = url.pathname;
	if (path === "/api/engagement") {
		const scope = engagement.currentScope();
		sendJson(res, 200, {
			engagement: { id: engagement.id, name: engagement.name, createdAt: engagement.createdAt },
			scope: {
				revision: scope.revision,
				rules: scope.policy.rules,
				limits: scope.policy.limits,
				network: scope.policy.network,
				browser: scope.policy.browser,
			},
		});
		return;
	}
	if (path === "/api/flows") {
		const filter: FlowSearchFilter = {};
		const source = url.searchParams.get("source");
		if (source !== null) {
			if (source !== "browser" && source !== "proxy" && source !== "http" && source !== "replay") {
				sendJson(res, 400, { error: "invalid_arguments", message: "invalid source" });
				return;
			}
			filter.source = source as FlowSource;
		}
		const host = url.searchParams.get("host");
		if (host !== null && host !== "") filter.hosts = [host.toLowerCase()];
		const methodFilter = url.searchParams.get("method");
		if (methodFilter !== null && methodFilter !== "") filter.methods = [methodFilter.toUpperCase()];
		const statusFilter = url.searchParams.get("status");
		if (statusFilter !== null && statusFilter !== "") {
			const status = Number(statusFilter);
			if (!Number.isInteger(status)) {
				sendJson(res, 400, { error: "invalid_arguments", message: "invalid status" });
				return;
			}
			filter.statuses = [status];
		}
		const urlText = url.searchParams.get("urlText");
		if (urlText !== null && urlText !== "") filter.urlText = urlText;
		const limitRaw = url.searchParams.get("limit");
		const limit = limitRaw === null ? LIMITS.flowSearchRows : Number(limitRaw);
		if (!Number.isFinite(limit)) {
			sendJson(res, 400, { error: "invalid_arguments", message: "invalid limit" });
			return;
		}
		const cursor = url.searchParams.get("cursor") ?? undefined;
		sendJson(res, 200, engagement.store.searchFlows(filter, limit, cursor));
		return;
	}
	const flowMatch = /^\/api\/flows\/([^/]+)$/.exec(path);
	if (flowMatch !== null) {
		const flowId = decodeURIComponent(flowMatch[1] as string);
		const flow = engagement.store.getFlow(flowId);
		if (flow === undefined) {
			sendJson(res, 404, { error: "flow_not_found" });
			return;
		}
		const bodyLimitRaw = url.searchParams.get("bodyLimit");
		let bodyLimit: number | undefined;
		if (bodyLimitRaw !== null) {
			const parsed = Number(bodyLimitRaw);
			if (!Number.isFinite(parsed)) {
				sendJson(res, 400, { error: "invalid_arguments", message: "invalid bodyLimit" });
				return;
			}
			bodyLimit = parsed;
		}
		const extraHeaders = engagement.currentScope().policy.redaction.extraHeaders;
		const details = await presentFlowDetails(flow, engagement.artifacts, extraHeaders, bodyLimit);
		const wsMessageCount = engagement.store.countFlowMessages(flowId);
		if (wsMessageCount > 0) details.wsMessageCount = wsMessageCount;
		sendJson(res, 200, details);
		return;
	}
	if (path === "/api/evidence") {
		const flowId = url.searchParams.get("flowId") ?? undefined;
		const findingId = url.searchParams.get("findingId") ?? undefined;
		const limitRaw = url.searchParams.get("limit");
		const limit = limitRaw === null ? undefined : Number(limitRaw);
		if (limit !== undefined && !Number.isFinite(limit)) {
			sendJson(res, 400, { error: "invalid_arguments", message: "invalid limit" });
			return;
		}
		const items = engagement.store
			.listEvidence({
				...(flowId === undefined ? {} : { flowId }),
				...(findingId === undefined ? {} : { findingId }),
				...(limit === undefined ? {} : { limit }),
			})
			.map(presentEvidence);
		sendJson(res, 200, { items });
		return;
	}
	if (path === "/api/findings") {
		const status = url.searchParams.get("status") ?? undefined;
		const severity = url.searchParams.get("severity") ?? undefined;
		const text = url.searchParams.get("text") ?? undefined;
		const limitRaw = url.searchParams.get("limit");
		const limit = limitRaw === null ? LIMITS.flowSearchRows : Number(limitRaw);
		if (!Number.isFinite(limit)) {
			sendJson(res, 400, { error: "invalid_arguments", message: "invalid limit" });
			return;
		}
		const items = engagement.store
			.listFindings(
				{
					...(status === undefined ? {} : { status: status as FindingStatus }),
					...(severity === undefined ? {} : { severity: severity as FindingSeverity }),
					...(text === undefined ? {} : { text }),
				},
				limit,
			)
			.map(presentFinding);
		sendJson(res, 200, { items });
		return;
	}
	const findingMatch = /^\/api\/findings\/([^/]+)$/.exec(path);
	if (findingMatch !== null) {
		const findingId = decodeURIComponent(findingMatch[1] as string);
		const finding = engagement.store.getFinding(findingId);
		if (finding === undefined) {
			sendJson(res, 404, { error: "finding_not_found" });
			return;
		}
		sendJson(res, 200, presentFinding(finding));
		return;
	}
	sendJson(res, 404, { error: "not_found" });
}

const INSPECTOR_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hiena Inspector</title>
<style>
	:root { color-scheme: dark; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
	body { margin: 0; background: #14161a; color: #e6e8ec; font-size: 13px; }
	header { display: flex; gap: 16px; align-items: baseline; padding: 12px 18px; border-bottom: 1px solid #2a2f37; flex-wrap: wrap; }
	header h1 { font-size: 16px; margin: 0; }
	header .meta { color: #9aa4b2; }
	nav { display: flex; gap: 8px; padding: 10px 18px; border-bottom: 1px solid #2a2f37; }
	button { background: #232833; color: #e6e8ec; border: 1px solid #343b49; border-radius: 4px; padding: 5px 10px; cursor: pointer; font-size: 13px; }
	button.active { background: #2f6fed; border-color: #2f6fed; }
	main { display: grid; grid-template-columns: minmax(340px, 1fr) 1.4fr; gap: 0; height: calc(100vh - 104px); }
	#list { border-right: 1px solid #2a2f37; overflow: auto; padding: 8px; }
	#detail { overflow: auto; padding: 12px 16px; }
	.row { padding: 7px 8px; border-radius: 4px; cursor: pointer; border-bottom: 1px solid #1e2229; }
	.row:hover, .row.selected { background: #1f2530; }
	.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
	.muted { color: #9aa4b2; }
	.badge { display: inline-block; padding: 1px 6px; border-radius: 3px; background: #282e39; margin-right: 5px; }
	pre { white-space: pre-wrap; word-break: break-word; background: #0f1115; padding: 10px; border-radius: 4px; border: 1px solid #242933; }
	table { border-collapse: collapse; width: 100%; }
	td, th { text-align: left; padding: 4px 6px; border-bottom: 1px solid #222730; vertical-align: top; }
	th { color: #9aa4b2; font-weight: 500; }
	.error { color: #ff7b72; }
	@media (max-width: 800px) { main { grid-template-columns: 1fr; height: auto; } #list { border-right: 0; border-bottom: 1px solid #2a2f37; max-height: 40vh; } }
</style>
</head>
<body>
<header>
	<h1>Hiena Inspector</h1>
	<span class="meta" id="engagement">Loading…</span>
	<span class="meta" id="status"></span>
</header>
<nav>
	<button id="tab-flows" class="active">Flows</button>
	<button id="tab-findings">Findings</button>
	<button id="tab-evidence">Evidence</button>
</nav>
<main>
	<div id="list"></div>
	<div id="detail"><span class="muted">Select an item. This inspector is read-only and redacts sensitive headers.</span></div>
</main>
<script>
"use strict";
const state = { tab: "flows", selected: null };
const $ = (id) => document.getElementById(id);
function el(tag, attrs, ...children) {
	const node = document.createElement(tag);
	if (attrs) {
		for (const [key, value] of Object.entries(attrs)) {
			if (key === "class") node.className = value;
			else if (key === "text") node.textContent = value;
			else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
			else node.setAttribute(key, String(value));
		}
	}
	for (const child of children) {
		if (child === null || child === undefined) continue;
		node.append(typeof child === "string" ? document.createTextNode(child) : child);
	}
	return node;
}
async function api(path) {
	const res = await fetch(path, { credentials: "same-origin" });
	if (!res.ok) throw new Error("HTTP " + res.status + (res.status === 401 ? " (unauthorized)" : ""));
	return await res.json();
}
function setStatus(text, isError) {
	const node = $("status");
	node.textContent = text;
	node.className = isError ? "meta error" : "meta";
}
function clearDetail(message) {
	const detail = $("detail");
	detail.replaceChildren(el("span", { class: "muted", text: message || "" }));
}
function renderHeaders(target, headers) {
	const table = el("table");
	for (const [name, value] of headers || []) {
		table.append(el("tr", null, el("th", { text: name }), el("td", { class: "mono", text: value })));
	}
	target.append(table);
}
function renderFlowDetail(flow) {
	const detail = $("detail");
	detail.replaceChildren();
	detail.append(el("h2", { text: flow.request.method + " " + flow.request.url }));
	detail.append(el("div", { class: "muted", text: flow.id + " · source " + flow.source + (flow.tab ? " · tab " + flow.tab : "") + (flow.wsMessageCount ? " · " + flow.wsMessageCount + " WS messages" : "") }));
	detail.append(el("h3", { text: "Request" }));
	renderHeaders(detail, flow.request.headers);
	if (flow.request.body) detail.append(el("pre", { text: flow.request.body.kind === "text" ? flow.request.body.text : "[binary " + flow.request.body.size + " bytes]" }));
	detail.append(el("h3", { text: "Response" }));
	if (flow.response) {
		detail.append(el("div", { class: "mono", text: "status " + flow.response.status + " · " + (flow.response.mime || "unknown mime") }));
		renderHeaders(detail, flow.response.headers);
		if (flow.response.body) detail.append(el("pre", { text: flow.response.body.kind === "text" ? flow.response.body.text : "[binary " + flow.response.body.size + " bytes]" }));
	}
	if (flow.error) detail.append(el("pre", { class: "error", text: flow.error.code + ": " + flow.error.message }));
}
async function selectFlow(id, row) {
	document.querySelectorAll(".row.selected").forEach((node) => node.classList.remove("selected"));
	if (row) row.classList.add("selected");
	try {
		renderFlowDetail(await api("/api/flows/" + encodeURIComponent(id)));
	} catch (error) {
		clearDetail(String(error));
	}
}
async function renderFlows() {
	const list = $("list");
	list.replaceChildren(el("span", { class: "muted", text: "Loading flows…" }));
	const data = await api("/api/flows?limit=200");
	list.replaceChildren();
	if (data.items.length === 0) list.append(el("span", { class: "muted", text: "No flows captured." }));
	for (const item of data.items) {
		const row = el("div", { class: "row", onclick: () => void selectFlow(item.id, row) },
			el("div", null, el("span", { class: "badge mono", text: item.method }), el("span", { class: "mono", text: String(item.status === null ? "ERR" : item.status) })),
			el("div", { class: "mono", text: item.url }),
			el("div", { class: "muted", text: item.source + (item.errorCode ? " · " + item.errorCode : "") + " · " + new Date(item.startedAt).toLocaleTimeString() })
		);
		list.append(row);
	}
	clearDetail("Select a flow.");
}
function renderFindingDetail(finding) {
	const detail = $("detail");
	detail.replaceChildren();
	detail.append(el("h2", { text: finding.title }));
	detail.append(el("div", { class: "muted", text: finding.findingId + " · " + finding.status + " · " + finding.severity }));
	detail.append(el("p", { text: finding.summary }));
	detail.append(el("h3", { text: "Steps" }));
	const ol = el("ol");
	for (const step of finding.steps) ol.append(el("li", { text: step }));
	detail.append(ol);
	detail.append(el("div", { class: "muted", text: "Evidence: " + (finding.evidenceIds.length ? finding.evidenceIds.join(", ") : "none") + (finding.validationId ? " · validation " + finding.validationId : "") }));
}
async function renderFindings() {
	const list = $("list");
	list.replaceChildren(el("span", { class: "muted", text: "Loading findings…" }));
	const data = await api("/api/findings?limit=200");
	list.replaceChildren();
	if (data.items.length === 0) list.append(el("span", { class: "muted", text: "No findings yet." }));
	for (const item of data.items) {
		const row = el("div", { class: "row", onclick: () => { document.querySelectorAll(".row.selected").forEach((n) => n.classList.remove("selected")); row.classList.add("selected"); renderFindingDetail(item); } },
			el("div", null, el("span", { class: "badge", text: item.severity }), el("span", { class: "badge", text: item.status })),
			el("div", { text: item.title }),
			el("div", { class: "muted", text: item.findingId })
		);
		list.append(row);
	}
	clearDetail("Select a finding.");
}
function renderEvidenceDetail(evidence) {
	const detail = $("detail");
	detail.replaceChildren();
	detail.append(el("h2", { text: evidence.title }));
	detail.append(el("div", { class: "muted", text: evidence.evidenceId + " · " + new Date(evidence.createdAt).toLocaleString() }));
	detail.append(el("pre", { text: evidence.note }));
	detail.append(el("div", { class: "mono", text: "Flows: " + (evidence.flowIds.join(", ") || "none") }));
	detail.append(el("div", { class: "mono", text: "Artifacts: " + (evidence.artifactHashes.join(", ") || "none") }));
}
async function renderEvidence() {
	const list = $("list");
	list.replaceChildren(el("span", { class: "muted", text: "Loading evidence…" }));
	const data = await api("/api/evidence?limit=200");
	list.replaceChildren();
	if (data.items.length === 0) list.append(el("span", { class: "muted", text: "No evidence yet." }));
	for (const item of data.items) {
		const row = el("div", { class: "row", onclick: () => { document.querySelectorAll(".row.selected").forEach((n) => n.classList.remove("selected")); row.classList.add("selected"); renderEvidenceDetail(item); } },
			el("div", { text: item.title }),
			el("div", { class: "muted", text: item.evidenceId + " · " + item.flowIds.length + " flows, " + item.artifactHashes.length + " artifacts" })
		);
		list.append(row);
	}
	clearDetail("Select an evidence record.");
}
function switchTab(tab) {
	state.tab = tab;
	for (const name of ["flows", "findings", "evidence"]) $("tab-" + name).classList.toggle("active", name === tab);
	setStatus("", false);
	const run = tab === "flows" ? renderFlows : tab === "findings" ? renderFindings : renderEvidence;
	void run().catch((error) => setStatus(String(error), true));
}
$("tab-flows").addEventListener("click", () => switchTab("flows"));
$("tab-findings").addEventListener("click", () => switchTab("findings"));
$("tab-evidence").addEventListener("click", () => switchTab("evidence"));
api("/api/engagement").then((data) => {
	$("engagement").textContent = data.engagement.name + " · scope rev " + data.scope.revision;
	void renderFlows().catch((error) => setStatus(String(error), true));
}).catch((error) => setStatus(String(error), true));
</script>
</body>
</html>`;
