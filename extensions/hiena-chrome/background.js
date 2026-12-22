// Hiena Chrome Bridge service worker: pair with the loopback service, share explicitly chosen tabs via
// chrome.debugger, and relay CDP commands/events as JSON over WebSocket. Only shared tabs' URL/title/events
// are ever sent to the service; unshared tabs are never queried or reported here.

const DEFAULT_SERVICE_URL = "ws://127.0.0.1:7633/extension";
const STORAGE_SERVICE_URL = "hienaServiceUrl";
const STORAGE_TOKEN = "hienaToken";

let socket = null;
let token = null;
let serviceUrl = DEFAULT_SERVICE_URL;
let status = "disconnected";
let lastError = "";
let reconnectTimer = null;
let connectGeneration = 0;

/** shareId -> { shareId, tabId, url, title } */
const shares = new Map();
/** tabId -> shareId */
const tabToShare = new Map();

function setStatus(next, error) {
	status = next;
	lastError = error || "";
}

function sendJson(value) {
	if (socket === null || socket.readyState !== WebSocket.OPEN) return false;
	try {
		socket.send(JSON.stringify(value));
		return true;
	} catch (error) {
		lastError = String(error && error.message ? error.message : error);
		return false;
	}
}

function scheduleReconnect() {
	if (token === null) return;
	if (reconnectTimer !== null) return;
	reconnectTimer = setTimeout(() => {
		reconnectTimer = null;
		if (token !== null && (socket === null || socket.readyState === WebSocket.CLOSED)) {
			connect(serviceUrl, { type: "auth", token });
		}
	}, 1500);
}

function connect(url, onOpenMessage) {
	const generation = ++connectGeneration;
	if (reconnectTimer !== null) {
		clearTimeout(reconnectTimer);
		reconnectTimer = null;
	}
	if (socket !== null) {
		try {
			socket.onclose = null;
			socket.close();
		} catch (_error) {
			// ignore close errors
		}
		socket = null;
	}
	setStatus(onOpenMessage && onOpenMessage.type === "pair" ? "pairing" : "connecting", "");
	let next;
	try {
		next = new WebSocket(url);
	} catch (error) {
		setStatus("error", "Invalid WebSocket URL");
		return;
	}
	socket = next;
	let opened = false;
	next.onopen = () => {
		if (generation !== connectGeneration) return;
		opened = true;
		if (onOpenMessage) sendJson(onOpenMessage);
	};
	next.onmessage = (event) => {
		if (generation !== connectGeneration) return;
		let message;
		try {
			message = JSON.parse(String(event.data));
		} catch (_error) {
			return;
		}
		handleMessage(message).catch((error) => {
			lastError = String(error && error.message ? error.message : error);
		});
	};
	next.onerror = () => {
		if (generation !== connectGeneration) return;
		if (!opened) setStatus("error", "Cannot reach the Hiena service at " + url);
	};
	next.onclose = () => {
		if (generation !== connectGeneration) return;
		if (socket === next) socket = null;
		if (status !== "error") setStatus(token === null ? "disconnected" : "connecting", "");
		scheduleReconnect();
	};
}

async function handleMessage(message) {
	if (message.type === "paired") {
		token = message.token;
		await chrome.storage.local.set({ [STORAGE_SERVICE_URL]: serviceUrl, [STORAGE_TOKEN]: token });
		setStatus("connected", "");
		return;
	}
	if (message.type === "auth_ok") {
		setStatus("connected", "");
		return;
	}
	if (message.type === "error") {
		setStatus("error", message.message || message.code || "Bridge error");
		if (message.code === "unauthorized" || message.code === "invalid_code") {
			if (message.code === "unauthorized") {
				token = null;
				await chrome.storage.local.remove(STORAGE_TOKEN);
			}
			if (socket !== null) {
				try {
					socket.close();
				} catch (_error) {
					// ignore
				}
			}
		}
		return;
	}
	if (message.type === "cdp_command") {
		const id = message.id;
		const share = shares.get(message.shareId);
		if (share === undefined) {
			sendJson({ type: "cdp_result", id, error: { message: "Shared tab not found" } });
			return;
		}
		try {
			const result = await chrome.debugger.sendCommand(
				{ tabId: share.tabId },
				message.method,
				message.params || {},
			);
			sendJson({ type: "cdp_result", id, result: result || {} });
		} catch (error) {
			sendJson({
				type: "cdp_result",
				id,
				error: { message: String(error && error.message ? error.message : error) },
			});
		}
		return;
	}
	if (message.type === "detach") {
		const share = shares.get(message.shareId);
		if (share === undefined) return;
		await detachShare(share, true);
	}
}

function removeShare(shareId) {
	const share = shares.get(shareId);
	if (share === undefined) return null;
	shares.delete(shareId);
	if (tabToShare.get(share.tabId) === shareId) tabToShare.delete(share.tabId);
	return share;
}

async function detachShare(share, notifyService) {
	removeShare(share.shareId);
	try {
		await chrome.debugger.detach({ tabId: share.tabId });
	} catch (_error) {
		// already detached
	}
	if (notifyService) sendJson({ type: "tab_detached", shareId: share.shareId });
}

chrome.debugger.onEvent.addListener((source, method, params) => {
	if (source.tabId === undefined) return;
	const shareId = tabToShare.get(source.tabId);
	if (shareId === undefined) return;
	sendJson({ type: "cdp_event", shareId, method, params: params || {} });
});

chrome.debugger.onDetach.addListener((source, _reason) => {
	if (source.tabId === undefined) return;
	const shareId = tabToShare.get(source.tabId);
	if (shareId === undefined) return;
	const share = removeShare(shareId);
	if (share !== null) sendJson({ type: "tab_detached", shareId });
});

chrome.tabs.onRemoved.addListener((tabId) => {
	const shareId = tabToShare.get(tabId);
	if (shareId === undefined) return;
	const share = removeShare(shareId);
	if (share !== null) sendJson({ type: "tab_detached", shareId });
});

async function handlePair(message) {
	const url = typeof message.url === "string" && message.url.trim() !== "" ? message.url.trim() : DEFAULT_SERVICE_URL;
	let parsed;
	try {
		parsed = new URL(url);
	} catch (_error) {
		setStatus("error", "Invalid service URL");
		return { ok: false, error: "Invalid service URL" };
	}
	if (parsed.protocol !== "ws:") {
		setStatus("error", "Service URL must use ws:// on loopback");
		return { ok: false, error: "Service URL must use ws:// on loopback" };
	}
	if (parsed.hostname !== "127.0.0.1" && parsed.hostname !== "localhost") {
		setStatus("error", "Service URL must point to loopback (127.0.0.1)");
		return { ok: false, error: "Service URL must point to loopback (127.0.0.1)" };
	}
	const code = typeof message.code === "string" ? message.code.trim() : "";
	if (code === "") return { ok: false, error: "Pairing code is required" };
	serviceUrl = parsed.toString();
	token = null;
	const name = typeof message.name === "string" && message.name.trim() !== "" ? message.name.trim().slice(0, 80) : "hiena-chrome";
	connect(serviceUrl, { type: "pair", code, name });
	return { ok: true };
}

async function handleShare(message) {
	if (status !== "connected" || socket === null || socket.readyState !== WebSocket.OPEN) {
		return { ok: false, error: "Bridge is not connected/pair with the service first" };
	}
	const tabId = message.tabId;
	if (typeof tabId !== "number") return { ok: false, error: "Missing tab" };
	const existing = tabToShare.get(tabId);
	if (existing !== undefined) {
		const existingShare = shares.get(existing);
		return { ok: true, shareId: existing, existing: true, share: existingShare };
	}
	try {
		await chrome.debugger.attach({ tabId }, "1.3");
	} catch (error) {
		return { ok: false, error: "Cannot attach debugger: " + String(error && error.message ? error.message : error) };
	}
	const shareId = "share_" + crypto.randomUUID();
	const url = typeof message.url === "string" ? message.url.slice(0, 2048) : "";
	const title = typeof message.title === "string" ? message.title.slice(0, 200) : "";
	const share = { shareId, tabId, url, title };
	shares.set(shareId, share);
	tabToShare.set(tabId, shareId);
	if (!sendJson({ type: "tab_shared", shareId, tabId, url, title })) {
		await detachShare(share, false);
		return { ok: false, error: "Bridge connection closed" };
	}
	return { ok: true, shareId, share };
}

async function handleUnshare(message) {
	let share = null;
	if (typeof message.shareId === "string") share = shares.get(message.shareId) || null;
	else if (typeof message.tabId === "number") {
		const shareId = tabToShare.get(message.tabId);
		if (shareId !== undefined) share = shares.get(shareId) || null;
	}
	if (share === null) return { ok: true };
	await detachShare(share, true);
	return { ok: true };
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
	if (message === null || typeof message !== "object") return false;
	if (message.type === "getStatus") {
		sendResponse({
			status,
			lastError,
			serviceUrl,
			paired: token !== null,
			shares: [...shares.values()].map((share) => ({ ...share })),
		});
		return false;
	}
	if (message.type === "pair") {
		handlePair(message)
			.then(sendResponse)
			.catch((error) => sendResponse({ ok: false, error: String(error) }));
		return true;
	}
	if (message.type === "share") {
		handleShare(message)
			.then(sendResponse)
			.catch((error) => sendResponse({ ok: false, error: String(error) }));
		return true;
	}
	if (message.type === "unshare") {
		handleUnshare(message)
			.then(sendResponse)
			.catch((error) => sendResponse({ ok: false, error: String(error) }));
		return true;
	}
	return false;
});

async function init() {
	const stored = await chrome.storage.local.get([STORAGE_SERVICE_URL, STORAGE_TOKEN]);
	if (typeof stored[STORAGE_SERVICE_URL] === "string" && stored[STORAGE_SERVICE_URL] !== "") {
		serviceUrl = stored[STORAGE_SERVICE_URL];
	}
	if (typeof stored[STORAGE_TOKEN] === "string" && stored[STORAGE_TOKEN] !== "") {
		token = stored[STORAGE_TOKEN];
		connect(serviceUrl, { type: "auth", token });
	}
}

init().catch((error) => setStatus("error", String(error && error.message ? error.message : error)));
