// Shared types and source IDs for the knowledge_grabber tool.

export const KNOWLEDGE_LOCAL_SOURCES = [
	"owasp-top10",
	"owasp-api",
	"owasp-wstg",
	"owasp-asvs",
	"owasp-cheatsheet",
	"owasp-llm",
	"owasp-agentic",
	"owasp-smart-contract",
	"mitre-atlas",
	"nist-ai",
	"masvs-mastg",
	"electron-tauri",
	"disclose",
	"portswigger",
	"hacktricks",
	"payloads",
] as const;

export const KNOWLEDGE_LIVE_SOURCES = ["cve", "cwe", "capec", "kev", "osv", "epss"] as const;

export const KNOWLEDGE_SOURCES = ["all", ...KNOWLEDGE_LOCAL_SOURCES, ...KNOWLEDGE_LIVE_SOURCES] as const;

/** Source filter / live source IDs accepted by knowledge_grabber. */
export type KnowledgeSource = (typeof KNOWLEDGE_SOURCES)[number];

export interface KnowledgeReference {
	title?: string;
	url: string;
}

/** One curated knowledge card stored in the service. */
export interface KnowledgeEntry {
	id: string;
	title: string;
	sources: readonly KnowledgeSource[];
	url: string;
	keywords: readonly string[];
	summary: string;
	checks: readonly string[];
	related?: readonly string[];
	cwes?: readonly string[];
	references?: readonly KnowledgeReference[];
}

/** One model-facing knowledge result (local card or live source lookup). */
export interface KnowledgeResult {
	id: string;
	title: string;
	source: string;
	sources: string[];
	url: string;
	summary: string;
	checks?: string[];
	related?: string[];
	cwes?: string[];
	references?: string[];
	keyPoints?: string[];
	fetched?: boolean;
}

export interface KnowledgePackageQuery {
	name: string;
	ecosystem: string;
	version?: string;
}

export interface KnowledgeGrabInput {
	query?: string;
	source?: KnowledgeSource;
	id?: string;
	package?: KnowledgePackageQuery;
	limit?: number;
}

export interface KnowledgeGrabResult {
	query?: string;
	source: KnowledgeSource;
	mode: "local" | "live";
	results: KnowledgeResult[];
	hint: string;
	note?: string;
}

export function isLiveSource(source: KnowledgeSource): boolean {
	return (KNOWLEDGE_LIVE_SOURCES as readonly string[]).includes(source);
}
