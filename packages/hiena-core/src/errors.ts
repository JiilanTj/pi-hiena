// Error codes and the single error type crossing Hiena's tool and storage boundaries.

/** Stable error codes returned to adapters and written to audit entries. */
export type HienaErrorCode =
	| "engagement_missing"
	| "scope_denied"
	| "rate_limited"
	| "invalid_arguments"
	| "not_supported"
	| "browser_unavailable"
	| "tab_not_found"
	| "ref_stale"
	| "flow_not_found"
	| "evidence_not_found"
	| "finding_not_found"
	| "credential_not_found"
	| "payload_not_found"
	| "knowledge_not_found"
	| "knowledge_unavailable"
	| "sandbox_unavailable"
	| "proxy_unavailable"
	| "service_unavailable"
	| "internal";

/** Machine-readable details attached to tool errors; never contains raw secrets. */
export type HienaErrorDetails = Record<string, unknown>;

/** Error thrown inside the service; adapters map it to `Error [code]: message` plus details. */
export class HienaError extends Error {
	readonly code: HienaErrorCode;
	readonly details: HienaErrorDetails | undefined;

	constructor(code: HienaErrorCode, message: string, details?: HienaErrorDetails) {
		super(message);
		this.name = "HienaError";
		this.code = code;
		this.details = details;
	}
}

/** Converts an unknown thrown value into a HienaError, preserving known errors. */
export function toHienaError(error: unknown): HienaError {
	if (error instanceof HienaError) return error;
	const message = error instanceof Error ? error.message : String(error);
	return new HienaError("internal", message);
}
