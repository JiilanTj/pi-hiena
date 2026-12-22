// Test helpers: isolated Hiena homes and engagements.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { vi } from "vitest";
import {
	createEngagement,
	defaultScopePolicy,
	type Engagement,
	type HienaPaths,
	openEngagement,
	resolveHienaPaths,
	type ScopeLimits,
	type ScopeRule,
} from "../src/index.ts";

export interface TestEngagement {
	dir: string;
	paths: HienaPaths;
	engagement: Engagement;
	cleanup(): void;
}

export interface TestEngagementOptions {
	name?: string;
	rules?: ScopeRule[];
	allowPrivate?: boolean;
	limits?: Partial<ScopeLimits>;
	profileId?: string;
}

/** Creates a temp home, an engagement, and a policy revision with the given rules. */
export function createTestEngagement(options: TestEngagementOptions = {}): TestEngagement {
	vi.stubEnv("HIENA_ENGAGEMENT", "");
	const dir = mkdtempSync(join(tmpdir(), "hiena-test-"));
	const paths = resolveHienaPaths(dir);
	const summary = createEngagement(paths, options.name ?? "test");
	const engagement = openEngagement(paths, summary.id);
	const policy = defaultScopePolicy(summary.id);
	if (options.profileId !== undefined) policy.browser.profileId = options.profileId;
	policy.rules = options.rules ?? [];
	policy.network.allowPrivateAddresses = options.allowPrivate ?? false;
	if (options.limits !== undefined) {
		policy.limits = {
			requestsPerSecond: options.limits.requestsPerSecond ?? policy.limits.requestsPerSecond,
			perHostPerSecond: options.limits.perHostPerSecond ?? policy.limits.perHostPerSecond,
			maxConcurrent: options.limits.maxConcurrent ?? policy.limits.maxConcurrent,
		};
	}
	engagement.commitScope(policy, "test policy");
	return {
		dir,
		paths,
		engagement,
		cleanup() {
			try {
				engagement.close();
			} catch {
				// already closed
			}
			rmSync(dir, { recursive: true, force: true });
		},
	};
}
