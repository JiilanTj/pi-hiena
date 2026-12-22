"use strict";

const $ = (id) => document.getElementById(id);
let activeTab = null;

function sendMessage(message) {
	return new Promise((resolve) => {
		chrome.runtime.sendMessage(message, (response) => resolve(response));
	});
}

function renderStatus(state) {
	const statusEl = $("status");
	const label = state.status === "connected"
		? "Connected" + (state.paired ? " (paired)" : "")
		: state.status === "pairing"
			? "Pairing…"
			: state.status === "connecting"
				? "Connecting…"
				: state.status === "error"
					? "Error: " + (state.lastError || "unknown")
					: "Not connected";
	statusEl.textContent = label;
	statusEl.className = "status" + (state.status === "connected" ? " connected" : state.status === "error" ? " error" : "");
	if (document.activeElement !== $("serviceUrl") && state.serviceUrl) $("serviceUrl").value = state.serviceUrl;
	const connected = state.status === "connected";
	$("shareButton").disabled = !connected || activeTab === null;
	$("pairButton").disabled = state.status === "pairing" || state.status === "connecting";

	const sharesEl = $("shares");
	sharesEl.replaceChildren();
	for (const share of state.shares || []) {
		const wrapper = document.createElement("div");
		wrapper.className = "share";
		const title = document.createElement("div");
		title.className = "title";
		title.textContent = share.title || "(untitled)";
		const url = document.createElement("div");
		url.className = "url";
		url.textContent = share.url || "";
		const row = document.createElement("div");
		row.className = "row";
		const stop = document.createElement("button");
		stop.textContent = "Stop sharing";
		stop.addEventListener("click", async () => {
			await sendMessage({ type: "unshare", shareId: share.shareId });
			await refresh();
		});
		row.append(stop);
		wrapper.append(title, url, row);
		sharesEl.append(wrapper);
	}
}

async function refresh() {
	const state = await sendMessage({ type: "getStatus" });
	if (state) renderStatus(state);
}

async function loadActiveTab() {
	const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
	activeTab = tabs[0] || null;
	const info = $("currentTab");
	if (activeTab === null) {
		info.textContent = "No active tab";
	} else {
		info.textContent = (activeTab.title || "(untitled)") + " — " + (activeTab.url || "");
	}
}

$("pairButton").addEventListener("click", async () => {
	$("pairButton").disabled = true;
	const response = await sendMessage({
		type: "pair",
		url: $("serviceUrl").value.trim(),
		code: $("pairingCode").value.trim(),
	});
	if (response && response.ok === false) {
		$("status").textContent = "Error: " + (response.error || "pairing failed");
		$("status").className = "status error";
	}
	await refresh();
});

$("shareButton").addEventListener("click", async () => {
	if (activeTab === null || typeof activeTab.id !== "number") return;
	$("shareButton").disabled = true;
	const response = await sendMessage({
		type: "share",
		tabId: activeTab.id,
		url: activeTab.url || "",
		title: activeTab.title || "",
	});
	if (response && response.ok === false) {
		const statusEl = $("status");
		statusEl.textContent = "Error: " + (response.error || "share failed");
		statusEl.className = "status error";
	}
	await refresh();
});

void loadActiveTab().then(refresh);
setInterval(() => {
	void refresh();
}, 700);
