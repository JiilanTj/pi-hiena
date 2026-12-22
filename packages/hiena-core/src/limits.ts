// Output and capture limits shared by the service and the model-facing presenter.

export const LIMITS = {
	flowSearchRows: 50,
	flowSearchRowsMax: 200,
	bodyPreviewDefault: 16 * 1024,
	bodyPreviewMax: 64 * 1024,
	captureBodyCdpMax: 16 * 1024 * 1024,
	captureBodyHttpMax: 32 * 1024 * 1024,
	consoleEntries: 100,
	consoleEntriesMax: 500,
	consoleEntriesStored: 2000,
	wsPreviewDefault: 8 * 1024,
	wsPreviewMax: 32 * 1024,
	wsMessagesDefault: 50,
	wsMessagesMax: 200,
	snapshotCharsDefault: 16000,
	snapshotCharsMax: 64000,
	diffPreviewDefault: 16 * 1024,
	diffPreviewMax: 64 * 1024,
	waitTimeoutDefaultMs: 10_000,
	waitTimeoutMaxMs: 60_000,
	userWaitTimeoutMaxMs: 600_000,
	httpTimeoutDefaultMs: 30_000,
	httpTimeoutMaxMs: 120_000,
	redirectMaxHops: 5,
	auditArgsMaxChars: 8192,
	maxHeaderPairs: 512,
	reconBodyBytesMax: 256 * 1024,
	reconTotalBytesMax: 2 * 1024 * 1024,
	reconRecentFlowsMax: 50,
	reconFlowIdsMax: 100,
	reconCandidatesScanMax: 1000,
	reconCandidatesDefault: 50,
	reconCandidatesMax: 200,
	payloadSetItemsMax: 500,
	payloadSetItemCharsMax: 2048,
	payloadSetInputBytesMax: 256 * 1024,
	fuzzRequestsDefault: 20,
	fuzzRequestsMax: 100,
	fuzzConcurrencyDefault: 1,
	fuzzConcurrencyMax: 8,
	fuzzTemplateCharsMax: 4096,
	sandboxOutputBytesMax: 64 * 1024,
	sandboxTimeoutDefaultMs: 30_000,
	sandboxTimeoutMaxMs: 120_000,
	sandboxCommandCharsMax: 8192,
} as const;

/** Clamps a caller-supplied limit to an integer in [min, max], falling back to the default. */
export function clampLimit(value: unknown, fallback: number, min: number, max: number): number {
	if (value === undefined) return fallback;
	if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
	return Math.min(max, Math.max(min, Math.floor(value)));
}
