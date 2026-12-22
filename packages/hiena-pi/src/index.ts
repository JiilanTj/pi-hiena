// Pi extension registering Hiena tools; all policy and storage lives in the Hiena service.

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { callServiceTool, formatToolError, type JsonValue, type ToolContent } from "@pi-hiena/core";
import { Type } from "typebox";
import { HIENA_INSTRUCTIONS, TOOLS } from "./tools.ts";

/** Pi extension entry point. */
export default function hiena(pi: ExtensionAPI): void {
	pi.on("before_agent_start", (event) => {
		const guidelines = event.systemPromptOptions.promptGuidelines;
		if (guidelines !== undefined && !guidelines.includes(HIENA_INSTRUCTIONS)) guidelines.push(HIENA_INSTRUCTIONS);
	});
	for (const spec of TOOLS) {
		pi.registerTool({
			name: spec.name,
			label: spec.label,
			description: spec.description,
			parameters: spec.parameters,
			outputSchema: Type.Any(),
			...(spec.guidelines === undefined ? {} : { promptGuidelines: spec.guidelines }),
			promptSnippet: spec.description.split(".")[0],
			execute: async (toolCallId, params, signal) => {
				const outcome = await callServiceTool(spec.name, params, {
					...(signal === undefined ? {} : { signal }),
					toolCallId,
				});
				if (outcome.ok) {
					return {
						content: outcome.content.map((part) => mapContent(part)),
						details: outcome.details,
						structuredContent: outcome.details,
					};
				}
				return {
					content: [{ type: "text" as const, text: formatToolError(outcome.error.code, outcome.error.message) }],
					details: toJsonValue({
						code: outcome.error.code,
						message: outcome.error.message,
						...(outcome.error.details === undefined ? {} : { details: outcome.error.details }),
					}),
					isError: true,
				};
			},
		});
	}
}

function mapContent(
	part: ToolContent,
): { type: "text"; text: string } | { type: "image"; data: string; mimeType: string } {
	if (part.type === "image") return { type: "image", data: part.data, mimeType: part.mimeType };
	return { type: "text", text: part.text };
}

// Serialization boundary: the service only emits JSON-serializable detail objects.
function toJsonValue(value: Record<string, unknown>): JsonValue {
	return value as JsonValue;
}

export { TOOLS };
