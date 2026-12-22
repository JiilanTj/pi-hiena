import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	clonePolicy,
	engagementPaths,
	HienaService,
	type ReportDocument,
	type ReportResult,
	recordExchange,
} from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

async function setup(): Promise<{
	service: HienaService;
	test: ReturnType<typeof createTestEngagement>;
	flowId: string;
	replayFlowId: string;
	evidenceId: string;
	findingId: string;
	artifactHash: string;
}> {
	const test = createTestEngagement({
		rules: [{ effect: "allow", hosts: ["app.example.test"], paths: ["/api"], methods: ["GET", "POST"] }],
	});
	const scope = test.engagement.currentScope();
	const policy = clonePolicy(scope.policy);
	policy.redaction.extraHeaders = ["X-Custom"];
	test.engagement.commitScope(policy, "report redaction test");
	const service = new HienaService({ paths: test.paths });
	cleanupFns.push(async () => {
		await service.close();
		test.cleanup();
	});
	const revision = test.engagement.currentScope().revision;
	const flow = await recordExchange(
		test.engagement.store,
		test.engagement.artifacts,
		{
			source: "http",
			startedAt: 1000,
			durationMs: 4,
			scopeRevision: revision,
			request: {
				method: "POST",
				url: "https://app.example.test/api",
				headers: [
					["Cookie", "session=report-cookie-secret"],
					["Authorization", "Bearer report-auth-secret"],
					["X-Custom", "custom-secret"],
					["X-Keep", "ok"],
				],
				body: Buffer.from("request-body-secret"),
			},
			response: {
				status: 200,
				mime: "application/json",
				headers: [
					["Set-Cookie", "sid=report-resp-secret"],
					["Content-Type", "application/json"],
				],
				body: Buffer.from('{"token":"report-body-secret"}'),
			},
		},
		1024,
	);
	const replay = await recordExchange(
		test.engagement.store,
		test.engagement.artifacts,
		{
			source: "replay",
			parentFlowId: flow.id,
			startedAt: 2000,
			durationMs: 3,
			scopeRevision: revision,
			request: { method: "POST", url: "https://app.example.test/api", headers: [["X-Keep", "ok"]] },
			response: { status: 200, mime: "application/json", headers: [], body: Buffer.from('{"ok":true}') },
		},
		1024,
	);
	const artifact = await test.engagement.artifacts.store(Buffer.from("artifact-secret"), "text/plain");
	test.engagement.store.recordArtifact(artifact.hash, artifact.size, "text/plain");
	const evidence = test.engagement.store.createEvidence("Report evidence", "Evidence note", [
		{ kind: "flow", ref: flow.id },
		{ kind: "artifact", ref: artifact.hash },
	]);
	const finding = test.engagement.store.createFinding({
		title: "Report finding",
		severity: "high",
		category: "auth",
		cwe: "CWE-200",
		targetUrl: "https://app.example.test/api",
		summary: "Finding summary",
		steps: ["first step", "second step"],
		evidenceIds: [evidence.evidenceId],
	});
	test.engagement.store.updateFinding({
		findingId: finding.findingId,
		patch: { status: "reproduced" },
	});
	test.engagement.store.insertValidation({
		findingId: finding.findingId,
		sourceFlowId: flow.id,
		replayFlowId: replay.id,
		check: { kind: "status", equals: 200 },
		passed: true,
		detail: "status equals 200",
	});
	return {
		service,
		test,
		flowId: flow.id,
		replayFlowId: replay.id,
		evidenceId: evidence.evidenceId,
		findingId: finding.findingId,
		artifactHash: artifact.hash,
	};
}

describe("report export", () => {
	it("writes a redacted JSON report referencing findings, evidence, validations, and flows with 0600 mode", async () => {
		const fixture = await setup();
		const result = (await fixture.service.handleControl("report_export", {
			format: "json",
			out: "redacted.json",
		})) as unknown as ReportResult;
		expect(result).toMatchObject({
			fileName: "redacted.json",
			format: "json",
			raw: false,
			findings: 1,
			evidence: 1,
			flows: 2,
			artifacts: 1,
		});
		const exportsDir = engagementPaths(fixture.test.paths, fixture.test.engagement.id).exportsDir;
		expect(result.file).toBe(join(exportsDir, "redacted.json"));
		expect(existsSync(result.file)).toBe(true);
		expect(statSync(result.file).mode & 0o777).toBe(0o600);
		const text = readFileSync(result.file, "utf8");
		for (const secret of ["report-cookie-secret", "report-auth-secret", "custom-secret", "report-resp-secret"]) {
			expect(text).not.toContain(secret);
		}
		const document = JSON.parse(text) as ReportDocument;
		expect(document.schemaVersion).toBe(1);
		expect(document.raw).toBe(false);
		expect(document.engagement).toMatchObject({
			id: fixture.test.engagement.id,
			name: "test",
			scopeRevision: fixture.test.engagement.currentScope().revision,
		});
		expect(document.findings).toHaveLength(1);
		const finding = document.findings[0];
		expect(finding).toMatchObject({
			findingId: fixture.findingId,
			title: "Report finding",
			severity: "high",
			status: "verified",
			evidenceIds: [fixture.evidenceId],
			validation: {
				findingId: fixture.findingId,
				sourceFlowId: fixture.flowId,
				replayFlowId: fixture.replayFlowId,
				passed: true,
			},
		});
		expect(document.evidence).toEqual([
			expect.objectContaining({
				evidenceId: fixture.evidenceId,
				flowIds: [fixture.flowId],
				artifactHashes: [fixture.artifactHash],
			}),
		]);
		expect(document.validations).toHaveLength(1);
		expect(document.flows.map((flow) => flow.id).sort()).toEqual([fixture.flowId, fixture.replayFlowId].sort());
		expect(document.artifacts).toEqual([
			expect.objectContaining({ hash: fixture.artifactHash, size: "artifact-secret".length }),
		]);
		const flow = document.flows.find((entry) => entry.id === fixture.flowId);
		expect(flow?.request.headers).toContainEqual(["Cookie", "<redacted>"]);
		expect(flow?.request.headers).toContainEqual(["Authorization", "<redacted>"]);
		expect(flow?.request.headers).toContainEqual(["X-Custom", "<redacted>"]);
		expect(flow?.request.headers).toContainEqual(["X-Keep", "ok"]);
		expect(flow?.response.headers).toContainEqual(["Set-Cookie", "<redacted>"]);
		expect(flow?.request.body).toMatchObject({ kind: "text", encoding: "utf8", data: "request-body-secret" });
		expect(flow?.response.body?.data).toContain("report-body-secret");
		const audit = fixture.test.engagement.store.listAudit();
		const exportEvent = audit.find((event) => event.action === "export");
		expect(exportEvent).toMatchObject({
			actor: "user",
			detail: expect.objectContaining({ format: "json", raw: false, findings: 1 }),
		});
	});

	it("writes a redacted Markdown report, supports finding filtering, and rejects bad options", async () => {
		const fixture = await setup();
		const result = (await fixture.service.handleControl("report_export", {
			format: "markdown",
			out: "report.md",
			findingIds: [fixture.findingId],
		})) as unknown as ReportResult;
		expect(result.fileName).toBe("report.md");
		expect(result.format).toBe("markdown");
		const text = readFileSync(result.file, "utf8");
		expect(text).toContain("# Hiena engagement report: test");
		expect(text).toContain("## Findings (1)");
		expect(text).toContain("Report finding");
		expect(text).toContain(fixture.evidenceId);
		expect(text).toContain(fixture.flowId);
		expect(text).toContain("<redacted>");
		expect(text).toContain("Mode: redacted");
		for (const secret of ["report-cookie-secret", "report-auth-secret", "custom-secret", "report-resp-secret"]) {
			expect(text).not.toContain(secret);
		}
		await expect(
			fixture.service.handleControl("report_export", { format: "json", findingIds: ["fnd_missing"] }),
		).rejects.toMatchObject({ code: "finding_not_found" });
		await expect(
			fixture.service.handleControl("report_export", { format: "json", out: "../escape.json" }),
		).rejects.toMatchObject({ code: "invalid_arguments" });
		await expect(fixture.service.handleControl("report_export", { format: "html" })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
		await expect(
			fixture.service.handleControl("report_export", { format: "json", raw: "yes" }),
		).rejects.toMatchObject({ code: "invalid_arguments" });
		await expect(
			fixture.service.handleControl("report_export", { format: "json", bogus: true }),
		).rejects.toMatchObject({ code: "invalid_arguments" });
	});

	it("embeds raw headers and bodies only with explicit raw export and audits it", async () => {
		const fixture = await setup();
		const result = (await fixture.service.handleControl("report_export", {
			format: "json",
			raw: true,
			out: "raw.json",
		})) as unknown as ReportResult;
		expect(result.raw).toBe(true);
		const text = readFileSync(result.file, "utf8");
		for (const secret of ["report-cookie-secret", "report-auth-secret", "custom-secret", "report-resp-secret"]) {
			expect(text).toContain(secret);
		}
		const document = JSON.parse(text) as ReportDocument;
		const flow = document.flows.find((entry) => entry.id === fixture.flowId);
		expect(flow?.request.headers).toContainEqual(["Cookie", "session=report-cookie-secret"]);
		expect(flow?.request.headers).toContainEqual(["Authorization", "Bearer report-auth-secret"]);
		expect(flow?.response.headers).toContainEqual(["Set-Cookie", "sid=report-resp-secret"]);
		expect(flow?.request.body).toMatchObject({
			kind: "text",
			encoding: "utf8",
			data: "request-body-secret",
		});
		expect(flow?.response.body).toMatchObject({
			kind: "text",
			encoding: "utf8",
			data: '{"token":"report-body-secret"}',
		});
		const audit = fixture.test.engagement.store.listAudit();
		expect(
			audit.some((event) => event.action === "export" && event.actor === "user" && event.detail?.raw === true),
		).toBe(true);
		const markdown = (await fixture.service.handleControl("report_export", {
			format: "markdown",
			raw: true,
			out: "raw.md",
		})) as unknown as ReportResult;
		expect(readFileSync(markdown.file, "utf8")).toContain("Bearer report-auth-secret");
	});
});
