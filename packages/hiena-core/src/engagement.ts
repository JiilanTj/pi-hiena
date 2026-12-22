// Engagement lifecycle: create, list, select, open, and scope revision helpers.

import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { HienaError } from "./errors.ts";
import { newId } from "./ids.ts";
import {
	engagementPaths,
	ensureDirectory0700,
	ensureHienaHome,
	type HienaPaths,
	readJsonFile,
	resolveHienaPaths,
	writeJsonFile,
} from "./paths.ts";
import { clonePolicy, defaultScopePolicy, type ScopePolicy, validateScopePolicy } from "./scope/policy.ts";
import { ArtifactStore } from "./store/artifacts.ts";
import { HienaStore } from "./store/store.ts";

export interface EngagementSummary {
	id: string;
	name: string;
	createdAt: number;
}

interface StateFile {
	activeEngagement?: string;
}

/** Creates a new engagement with a default-deny scope and returns its summary. */
export function createEngagement(paths: HienaPaths, nameInput: string): EngagementSummary {
	const name = nameInput.trim();
	if (name === "") throw new HienaError("invalid_arguments", "Engagement name must not be empty");
	if (name.length > 200) throw new HienaError("invalid_arguments", "Engagement name must be at most 200 characters");
	ensureHienaHome(paths);
	const id = newId("eng");
	const pathsForEngagement = engagementPaths(paths, id);
	ensureDirectory0700(pathsForEngagement.dir);
	ensureDirectory0700(pathsForEngagement.exportsDir);
	ensureDirectory0700(pathsForEngagement.artifactsDir);
	ensureDirectory0700(pathsForEngagement.sandboxDir);
	const store = HienaStore.open(pathsForEngagement.dbFile);
	try {
		const createdAt = Date.now();
		store.initializeEngagement(id, name, createdAt, defaultScopePolicy(id));
		store.appendAudit({
			at: createdAt,
			actor: "user",
			action: "engagement_created",
			decision: "ok",
			scopeRevision: 1,
			detail: { engagementId: id, name },
		});
		writeJsonFile(paths.stateFile, { activeEngagement: id } satisfies StateFile);
		return { id, name, createdAt };
	} finally {
		store.close();
	}
}

/** Lists engagements found in the Hiena home, oldest first. */
export function listEngagements(paths: HienaPaths): EngagementSummary[] {
	if (!existsSync(paths.engagementsDir)) return [];
	const summaries: EngagementSummary[] = [];
	for (const entry of readdirSync(paths.engagementsDir, { withFileTypes: true })) {
		if (!entry.isDirectory() || !entry.name.startsWith("eng_")) continue;
		const engagement = engagementPaths(paths, entry.name);
		if (!existsSync(engagement.dbFile)) continue;
		try {
			const store = HienaStore.open(engagement.dbFile);
			try {
				const id = store.getMeta("engagement_id");
				const name = store.getMeta("name");
				const createdAt = store.getMeta("created_at");
				if (id !== undefined && name !== undefined && createdAt !== undefined) {
					summaries.push({ id, name, createdAt: Number(createdAt) });
				}
			} finally {
				store.close();
			}
		} catch {
			// Skip unreadable directories; they are not engagements we can open.
		}
	}
	return summaries.sort((a, b) => a.createdAt - b.createdAt);
}

/** Sets the active engagement in state.json (user CLI action). */
export function setActiveEngagement(paths: HienaPaths, engagementId: string): void {
	ensureEngagementExists(paths, engagementId);
	ensureHienaHome(paths);
	writeJsonFile(paths.stateFile, { activeEngagement: engagementId } satisfies StateFile);
}

/** Returns the active engagement id from HIENA_ENGAGEMENT or state.json. */
export function getActiveEngagementId(paths: HienaPaths): string {
	const fromEnv = process.env.HIENA_ENGAGEMENT;
	const id =
		fromEnv !== undefined && fromEnv !== "" ? fromEnv : readJsonFile<StateFile>(paths.stateFile)?.activeEngagement;
	if (id === undefined || id === "") {
		throw new HienaError("engagement_missing", "No active engagement. Run `hiena init <name>` or `hiena use <id>`.");
	}
	ensureEngagementExists(paths, id);
	return id;
}

function ensureEngagementExists(paths: HienaPaths, engagementId: string): void {
	if (!/^eng_[0-9a-f]{32}$/.test(engagementId)) {
		throw new HienaError("invalid_arguments", `Invalid engagement id: ${engagementId}`);
	}
	const engagement = engagementPaths(paths, engagementId);
	if (!existsSync(engagement.dbFile)) {
		throw new HienaError("engagement_missing", `Engagement not found: ${engagementId}`);
	}
}

/** An open engagement: store, artifact directory, and scope revision operations. */
export class Engagement {
	readonly id: string;
	readonly name: string;
	readonly createdAt: number;
	readonly paths: HienaPaths;
	readonly store: HienaStore;
	readonly artifacts: ArtifactStore;
	readonly dir: string;

	constructor(options: {
		id: string;
		name: string;
		createdAt: number;
		paths: HienaPaths;
		store: HienaStore;
		artifacts: ArtifactStore;
		dir: string;
	}) {
		this.id = options.id;
		this.name = options.name;
		this.createdAt = options.createdAt;
		this.paths = options.paths;
		this.store = options.store;
		this.artifacts = options.artifacts;
		this.dir = options.dir;
	}

	/** Current scope revision and policy. */
	currentScope(): { revision: number; policy: ScopePolicy } {
		return this.store.getScope();
	}

	/** Validates and stores a new scope revision; caller builds the complete policy. */
	commitScope(nextPolicy: ScopePolicy, note: string, actor: "user" | "system" = "user"): number {
		const current = this.currentScope();
		const validated = validateScopePolicy(clonePolicy(nextPolicy), current.policy.browser.profileId);
		const revision = this.store.transaction(() => {
			const created = this.store.insertScopeRevision(validated, note, actor);
			this.store.appendAudit({
				at: Date.now(),
				actor,
				action: "scope_revision_created",
				decision: "ok",
				scopeRevision: created,
				detail: { previousRevision: current.revision, note },
			});
			return created;
		});
		return revision;
	}

	/** Closes the underlying store. */
	close(): void {
		this.store.close();
	}
}

/** Opens an engagement by id. */
export function openEngagement(paths: HienaPaths, engagementId: string): Engagement {
	ensureEngagementExists(paths, engagementId);
	const directory = engagementPaths(paths, engagementId);
	mkdirSync(directory.dir, { recursive: true, mode: 0o700 });
	const store = HienaStore.open(directory.dbFile);
	const id = store.getMeta("engagement_id");
	const name = store.getMeta("name");
	const createdAtRaw = store.getMeta("created_at");
	if (id === undefined || name === undefined || createdAtRaw === undefined) {
		store.close();
		throw new HienaError("internal", `Engagement metadata is missing in ${directory.dbFile}`);
	}
	const scope = store.getScope();
	if (scope.policy.browser.profileId !== id) {
		// The initial policy is created with profileId = engagement id; keep this invariant explicit.
		store.close();
		throw new HienaError("internal", "Engagement profileId does not match engagement id");
	}
	return new Engagement({
		id,
		name,
		createdAt: Number(createdAtRaw),
		paths,
		store,
		artifacts: new ArtifactStore(directory.artifactsDir),
		dir: directory.dir,
	});
}

/** Opens the active engagement. */
export function openActiveEngagement(paths: HienaPaths): Engagement {
	return openEngagement(paths, getActiveEngagementId(paths));
}

/** Convenience helper for CLI/tests: default paths resolved from the environment. */
export function defaultPaths(): HienaPaths {
	return resolveHienaPaths();
}
