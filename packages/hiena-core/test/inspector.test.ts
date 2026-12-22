import { afterEach, describe, expect, it } from "vitest";
import { createEngagement, HienaService, type PresentedFlowDetails, recordExchange } from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

let cleanup: (() => Promise<void> | void) | null = null;
afterEach(async () => {
	await cleanup?.();
	cleanup = null;
});

describe("local web inspector", () => {
	it("requires the per-run token, serves redacted read-only flow/finding/evidence data on loopback, and stops cleanly", async () => {
		const test = createTestEngagement();
		const service = new HienaService({ paths: test.paths, mitmdumpPath: "/nonexistent/mitmdump" });
		cleanup = async () => {
			await service.close();
			test.cleanup();
		};
		const flow = await recordExchange(
			test.engagement.store,
			test.engagement.artifacts,
			{
				source: "http",
				startedAt: 1000,
				durationMs: 5,
				scopeRevision: 1,
				request: {
					method: "GET",
					url: "https://app.example.test/api",
					headers: [
						["Cookie", "session=inspector-secret"],
						["Authorization", "Bearer inspector-token"],
						["X-Keep", "visible"],
					],
				},
				response: {
					status: 200,
					mime: "text/plain",
					headers: [["Set-Cookie", "sid=resp-secret"]],
					body: Buffer.from("0123456789"),
				},
			},
			1024,
		);
		const evidence = test.engagement.store.createEvidence("Inspector evidence", "note", [
			{ kind: "flow", ref: flow.id },
		]);
		const finding = test.engagement.store.createFinding({
			title: "Inspector finding",
			severity: "medium",
			summary: "summary",
			steps: ["step one"],
			evidenceIds: [evidence.evidenceId],
		});

		const started = (await service.handleControl("inspector_start", { port: 0 })) as unknown as {
			port: number;
			url: string;
			token: string;
			running: boolean;
		};
		expect(started.running).toBe(true);
		expect(started.url.startsWith("http://127.0.0.1:")).toBe(true);
		const base = `http://127.0.0.1:${started.port}`;

		const unauthorizedPage = await fetch(`${base}/`);
		expect(unauthorizedPage.status).toBe(401);
		const health = await fetch(`${base}/health`);
		expect(health.status).toBe(200);
		expect(await health.json()).toEqual({ ok: true });
		const unauthorizedApi = await fetch(`${base}/api/flows`);
		expect(unauthorizedApi.status).toBe(401);
		expect(await unauthorizedApi.json()).toEqual({ error: "unauthorized" });
		const badToken = await fetch(`${base}/?token=wrong`);
		expect(badToken.status).toBe(401);
		const badApiToken = await fetch(`${base}/api/flows`, { headers: { authorization: "Bearer wrong" } });
		expect(badApiToken.status).toBe(401);
		const post = await fetch(`${base}/api/flows`, {
			method: "POST",
			headers: { authorization: `Bearer ${started.token}` },
		});
		expect(post.status).toBe(405);

		const page = await fetch(`${base}/?token=${encodeURIComponent(started.token)}`);
		expect(page.status).toBe(200);
		const html = await page.text();
		expect(html).toContain("Hiena Inspector");
		expect(html).toContain("textContent");
		const setCookie = page.headers.get("set-cookie");
		expect(setCookie).toContain("hiena_inspector=");
		const cookie = (setCookie ?? "").split(";")[0] as string;

		const engagementRes = await fetch(`${base}/api/engagement`, {
			headers: { authorization: `Bearer ${started.token}` },
		});
		expect(engagementRes.status).toBe(200);
		expect(await engagementRes.json()).toMatchObject({
			engagement: { id: test.engagement.id, name: "test" },
			scope: { revision: test.engagement.currentScope().revision },
		});

		const flows = (await (await fetch(`${base}/api/flows`, { headers: { cookie } })).json()) as {
			items: Array<{ id: string; status: number; url: string }>;
		};
		expect(flows.items.map((item) => item.id)).toEqual([flow.id]);

		const detailResponse = await fetch(`${base}/api/flows/${flow.id}`, { headers: { cookie } });
		expect(detailResponse.status).toBe(200);
		const detail = (await detailResponse.json()) as PresentedFlowDetails;
		expect(detail.request.headers).toContainEqual(["Cookie", "<redacted>"]);
		expect(detail.request.headers).toContainEqual(["Authorization", "<redacted>"]);
		expect(detail.request.headers).toContainEqual(["X-Keep", "visible"]);
		expect(detail.response.headers).toContainEqual(["Set-Cookie", "<redacted>"]);
		expect(JSON.stringify(detail)).not.toContain("inspector-secret");
		expect(JSON.stringify(detail)).not.toContain("inspector-token");
		expect(JSON.stringify(detail)).not.toContain("resp-secret");

		const limited = (await (
			await fetch(`${base}/api/flows/${flow.id}?bodyLimit=4`, { headers: { cookie } })
		).json()) as PresentedFlowDetails;
		expect(limited.response.body).toMatchObject({ kind: "text", text: "0123", truncated: true });

		const findings = (await (await fetch(`${base}/api/findings`, { headers: { cookie } })).json()) as {
			items: Array<{ findingId: string; title: string }>;
		};
		expect(findings.items).toEqual([
			expect.objectContaining({ findingId: finding.findingId, title: "Inspector finding" }),
		]);
		const findingRes = await fetch(`${base}/api/findings/${finding.findingId}`, { headers: { cookie } });
		expect(findingRes.status).toBe(200);
		expect(await findingRes.json()).toMatchObject({ title: "Inspector finding", status: "hypothesis" });
		const evidenceRes = await (await fetch(`${base}/api/evidence`, { headers: { cookie } })).json();
		expect(evidenceRes).toMatchObject({ items: [expect.objectContaining({ title: "Inspector evidence" })] });

		const missing = await fetch(`${base}/api/flows/flw_missing`, { headers: { cookie } });
		expect(missing.status).toBe(404);
		const notFound = await fetch(`${base}/api/nope`, { headers: { cookie } });
		expect(notFound.status).toBe(404);

		const stopped = (await service.handleControl("inspector_stop")) as unknown as { stopped: boolean };
		expect(stopped).toEqual({ stopped: true });
		await expect(fetch(`${base}/health`)).rejects.toThrow();
		const status = (await service.handleControl("inspector_status")) as unknown as { running: boolean };
		expect(status).toEqual({ running: false });
		const audit = test.engagement.store.listAudit();
		expect(audit.some((event) => event.action === "inspector_started" && event.actor === "user")).toBe(true);
		expect(audit.some((event) => event.action === "inspector_stopped" && event.actor === "user")).toBe(true);
	});

	it("stops the inspector when the engagement switches", async () => {
		const test = createTestEngagement();
		cleanup = test.cleanup;
		const service = new HienaService({ paths: test.paths, mitmdumpPath: "/nonexistent/mitmdump" });
		const started = (await service.handleControl("inspector_start", { port: 0 })) as unknown as { port: number };
		// Create a second engagement and switch the active pointer; inspector must close during refresh.
		const second = createEngagement(test.paths, "second");
		await service.refreshEngagement();
		await expect(fetch(`http://127.0.0.1:${started.port}/health`)).rejects.toThrow();
		void second;
		await service.close();
	});
});
