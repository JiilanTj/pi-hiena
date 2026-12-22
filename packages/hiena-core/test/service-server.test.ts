import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	callServiceTool,
	controlService,
	HienaService,
	resolveHienaPaths,
	type ServiceServer,
	startServiceServer,
} from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

describe("unix socket service", () => {
	it("serves tool calls and control actions with NDJSON frames and cleans up on close", async () => {
		const test = createTestEngagement({
			rules: [{ effect: "allow", hosts: ["app.example.test"], paths: ["/"], methods: ["GET"] }],
		});
		const service = new HienaService({ paths: test.paths });
		const server: ServiceServer = await startServiceServer(service, test.paths);
		cleanupFns.push(async () => {
			await server.close();
			test.cleanup();
		});
		expect(existsSync(test.paths.socketFile)).toBe(true);

		const status = await callServiceTool(
			"scope_status",
			{},
			{ paths: test.paths, autoStart: false, toolCallId: "socket-1", sessionId: "s1" },
		);
		expect(status.ok).toBe(true);
		if (status.ok) {
			expect(status.details).toMatchObject({
				engagement: { name: "test" },
				scopeRevision: 2,
				policy: { rules: [{ effect: "allow", hosts: ["app.example.test"] }] },
			});
		}
		const audit = test.engagement.store.listAudit();
		const toolCall = audit.find((event) => event.toolCallId === "socket-1");
		expect(toolCall?.action).toBe("tool_call");
		expect(toolCall?.sessionId).toBe("s1");

		const unknown = await callServiceTool("does_not_exist", {}, { paths: test.paths, autoStart: false });
		expect(unknown).toMatchObject({ ok: false, error: { code: "not_supported" } });

		const invalid = await callServiceTool(
			"flow_search",
			{ filter: { statuses: "nope" } },
			{ paths: test.paths, autoStart: false },
		);
		expect(invalid).toMatchObject({ ok: false, error: { code: "invalid_arguments" } });

		const browserStatus = await controlService("browser_status", { paths: test.paths, autoStart: false });
		expect(browserStatus).toEqual({ running: false, tabs: 0 });
		const resumed = await controlService("resume_user_wait", { paths: test.paths, autoStart: false });
		expect(resumed).toEqual({ resumed: 0 });

		const second = new HienaService({ paths: test.paths });
		await expect(startServiceServer(second, test.paths)).rejects.toMatchObject({ code: "service_unavailable" });
		await second.close();

		await server.close();
		expect(existsSync(test.paths.socketFile)).toBe(false);
		expect(existsSync(test.paths.lockFile)).toBe(false);
		const afterClose = await callServiceTool("scope_status", {}, { paths: test.paths, autoStart: false });
		expect(afterClose).toMatchObject({ ok: false, error: { code: "service_unavailable" } });
	});

	it("reports a clean error when no engagement is active", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-empty-"));
		const paths = resolveHienaPaths(dir);
		const service = new HienaService({ paths });
		const server = await startServiceServer(service, paths);
		cleanupFns.push(async () => {
			await server.close();
			rmSync(dir, { recursive: true, force: true });
		});
		const result = await callServiceTool("scope_status", {}, { paths, autoStart: false });
		expect(result).toMatchObject({ ok: false, error: { code: "engagement_missing" } });
	});
});
