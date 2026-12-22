// Flow search benchmark at 100k rows: seeds a temporary engagement and measures indexed/listed filter p50/p95.
// Run: npm run bench:flow-search (from packages/hiena-core) or
// node --conditions=source --experimental-strip-types packages/hiena-core/test/flow-search-bench.ts

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import {
	createEngagement,
	type FlowRecord,
	type FlowSearchFilter,
	openActiveEngagement,
	resolveHienaPaths,
} from "../src/index.ts";

const TOTAL_ROWS = 100_000;
const WARMUP = 10;
const ITERATIONS = 50;
const P95_BUDGET_MS = 50;

interface Scenario {
	name: string;
	filter: FlowSearchFilter;
	limit: number;
}

const SCENARIOS: Scenario[] = [
	{ name: "recent page (no filter)", filter: {}, limit: 50 },
	{ name: "host filter", filter: { hosts: ["app.example.test"] }, limit: 50 },
	{ name: "status filter", filter: { statuses: [200] }, limit: 50 },
	{
		name: "host+method+status",
		filter: { hosts: ["api.example.test"], methods: ["GET"], statuses: [200] },
		limit: 50,
	},
	{ name: "urlText substring", filter: { urlText: "/api/v2/items" }, limit: 50 },
	{ name: "source filter", filter: { source: "replay" }, limit: 50 },
];

function seedFlow(index: number, baseTime: number): FlowRecord {
	const host = index % 3 === 0 ? "api.example.test" : index % 3 === 1 ? "app.example.test" : "static.example.test";
	const method = index % 11 === 0 ? "POST" : "GET";
	const status = index % 37 === 0 ? 500 : index % 13 === 0 ? 404 : 200;
	const source = index % 9 === 0 ? "replay" : index % 5 === 0 ? "proxy" : "http";
	const path =
		index % 10 === 0 ? `/api/v2/items/${index}?page=${index % 20}` : `/api/v1/asset/${index % 997}?q=${index % 50}`;
	const url = `https://${host}${path}`;
	const startedAt = baseTime + index;
	return {
		id: `flw_${index.toString(16).padStart(32, "0")}`,
		source,
		parentFlowId: null,
		tabId: null,
		startedAt,
		durationMs: 5,
		request: {
			method,
			url,
			host,
			port: 443,
			path,
			httpVersion: "HTTP/1.1",
			headers: [],
			body: null,
		},
		response: {
			status,
			httpVersion: "HTTP/1.1",
			mime: "application/json",
			headers: [],
			body: null,
		},
		error: null,
		scopeRevision: 1,
		createdAt: startedAt,
	};
}

function percentile(sorted: number[], fraction: number): number {
	const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * fraction) - 1));
	return sorted[index] ?? 0;
}

function main(): void {
	const dir = mkdtempSync(join(tmpdir(), "hiena-bench-"));
	const paths = resolveHienaPaths(dir);
	try {
		const summary = createEngagement(paths, "flow-search-benchmark");
		const engagement = openActiveEngagement(paths);
		try {
			const baseTime = Date.now() - TOTAL_ROWS;
			const seedStart = performance.now();
			engagement.store.transaction(() => {
				for (let index = 0; index < TOTAL_ROWS; index++) {
					engagement.store.insertFlow(seedFlow(index, baseTime));
				}
			});
			const seedMs = performance.now() - seedStart;
			const count = engagement.store.searchFlows({}, 1).items.length;
			if (count !== 1) throw new Error("benchmark seed check failed");
			console.log(
				`Seeded ${TOTAL_ROWS} flows in ${seedMs.toFixed(1)} ms (${summary.id}); measuring ${ITERATIONS} iterations/scenario\n`,
			);
			console.log(
				`${"scenario".padEnd(24)} ${"p50(ms)".padStart(9)} ${"p95(ms)".padStart(9)} ${"max(ms)".padStart(9)}  items`,
			);
			let failed = false;
			for (const scenario of SCENARIOS) {
				for (let warm = 0; warm < WARMUP; warm++) {
					engagement.store.searchFlows(scenario.filter, scenario.limit);
				}
				const samples: number[] = [];
				let items = 0;
				for (let iteration = 0; iteration < ITERATIONS; iteration++) {
					const started = performance.now();
					const result = engagement.store.searchFlows(scenario.filter, scenario.limit);
					samples.push(performance.now() - started);
					items = result.items.length;
				}
				samples.sort((a, b) => a - b);
				const p50 = percentile(samples, 0.5);
				const p95 = percentile(samples, 0.95);
				const max = samples[samples.length - 1] ?? 0;
				const over = p95 > P95_BUDGET_MS ? " OVER BUDGET" : "";
				if (p95 > P95_BUDGET_MS) failed = true;
				console.log(
					`${scenario.name.padEnd(24)} ${p50.toFixed(2).padStart(9)} ${p95.toFixed(2).padStart(9)} ${max.toFixed(2).padStart(9)}  ${items}${over}`,
				);
			}
			console.log(`\nBudget: p95 <= ${P95_BUDGET_MS} ms on every scenario (design.md section 12).`);
			if (failed) process.exitCode = 1;
		} finally {
			engagement.close();
		}
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

main();
