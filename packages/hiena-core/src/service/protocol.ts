// Wire protocol between adapters (Pi extension, CLI) and the Hiena service over a unix socket.

import type { HienaErrorCode } from "../errors.ts";
import type { JsonValue } from "../store/types.ts";

/** Text or image content returned to the model. */
export type ToolContent = { type: "text"; text: string } | { type: "image"; data: string; mimeType: string };

/** Successful tool result in the service protocol. */
export interface ToolResult {
	content: ToolContent[];
	details: JsonValue;
}

/** Error payload sent by the service. */
export interface ToolErrorPayload {
	code: HienaErrorCode;
	message: string;
	details?: Record<string, unknown>;
}

export type ClientFrame =
	| {
			kind: "tool";
			id: string;
			tool: string;
			args: unknown;
			sessionId?: string;
			toolCallId?: string;
	  }
	| { kind: "cancel"; targetId: string }
	| { kind: "control"; id: string; action: string; args?: unknown };

export type ServerFrame =
	| { kind: "result"; id: string; ok: true; content: ToolContent[]; details: JsonValue }
	| { kind: "result"; id: string; ok: false; error: ToolErrorPayload }
	| { kind: "control_result"; id: string; ok: true; result: JsonValue }
	| { kind: "control_result"; id: string; ok: false; error: ToolErrorPayload };

/** Formats the model-facing error text shared by adapters. */
export function formatToolError(code: string, message: string): string {
	return `Error [${code}]: ${message}`;
}

export const CONTROL_ACTIONS = [
	"resume_user_wait",
	"browser_start",
	"browser_status",
	"browser_stop",
	"proxy_start",
	"proxy_stop",
	"proxy_status",
	"proxy_ensure_ca",
	"proxy_trust_ca",
	"proxy_untrust_ca",
	"credential_add",
	"credential_list",
	"credential_remove",
	"payload_add",
	"payload_list",
	"payload_remove",
	"report_export",
	"strict_get",
	"strict_set",
	"scope_get",
	"scope_add_allow",
	"inspector_start",
	"inspector_stop",
	"inspector_status",
	"chrome_pair",
	"chrome_status",
	"chrome_stop",
	"approval_get",
	"approval_set",
	"gc",
] as const;
export type ControlAction = (typeof CONTROL_ACTIONS)[number];

/** Validates a client frame at the wire boundary. */
export function parseClientFrame(value: unknown): ClientFrame | null {
	if (!isRecord(value)) return null;
	if (value.kind === "tool") {
		if (typeof value.id !== "string" || typeof value.tool !== "string") return null;
		return {
			kind: "tool",
			id: value.id,
			tool: value.tool,
			args: value.args,
			...(typeof value.sessionId === "string" ? { sessionId: value.sessionId } : {}),
			...(typeof value.toolCallId === "string" ? { toolCallId: value.toolCallId } : {}),
		};
	}
	if (value.kind === "cancel") {
		if (typeof value.targetId !== "string") return null;
		return { kind: "cancel", targetId: value.targetId };
	}
	if (value.kind === "control") {
		if (typeof value.id !== "string" || typeof value.action !== "string") return null;
		return {
			kind: "control",
			id: value.id,
			action: value.action,
			...(value.args === undefined ? {} : { args: value.args }),
		};
	}
	return null;
}

/** Validates a server frame at the wire boundary. */
export function parseServerFrame(value: unknown): ServerFrame | null {
	if (!isRecord(value)) return null;
	if (value.kind === "result" && typeof value.id === "string") {
		if (value.ok === true && Array.isArray(value.content)) {
			return {
				kind: "result",
				id: value.id,
				ok: true,
				content: value.content as ToolContent[],
				details: value.details as JsonValue,
			};
		}
		if (
			value.ok === false &&
			isRecord(value.error) &&
			typeof value.error.code === "string" &&
			typeof value.error.message === "string"
		) {
			return {
				kind: "result",
				id: value.id,
				ok: false,
				error: {
					code: value.error.code as HienaErrorCode,
					message: value.error.message,
					...(isRecord(value.error.details) ? { details: value.error.details } : {}),
				},
			};
		}
	}
	if (value.kind === "control_result" && typeof value.id === "string") {
		if (value.ok === true) {
			return { kind: "control_result", id: value.id, ok: true, result: value.result as JsonValue };
		}
		if (
			value.ok === false &&
			isRecord(value.error) &&
			typeof value.error.code === "string" &&
			typeof value.error.message === "string"
		) {
			return {
				kind: "control_result",
				id: value.id,
				ok: false,
				error: {
					code: value.error.code as HienaErrorCode,
					message: value.error.message,
					...(isRecord(value.error.details) ? { details: value.error.details } : {}),
				},
			};
		}
	}
	return null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
