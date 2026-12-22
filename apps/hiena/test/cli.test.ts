import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
	callServiceTool,
	createEngagement,
	HienaService,
	openActiveEngagement,
	recordExchange,
	resolveHienaPaths,
	startServiceServer,
} from "@pi-hiena/core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type CliIo, runCli } from "../src/cli.ts";

function captureIo(): {
	io: CliIo;
	stdout: () => string;
	stderr: () => string;
	setStdin: (value: string) => void;
	setAsk: (answers: string[]) => void;
} {
	let out = "";
	let err = "";
	let stdin = "";
	const answers: string[] = [];
	return {
		io: {
			stdout: (text) => {
				out += text;
			},
			stderr: (text) => {
				err += text;
			},
			readStdin: async () => stdin,
			ask: async () => answers.shift(),
		},
		stdout: () => out,
		stderr: () => err,
		setStdin: (value) => {
			stdin = value;
		},
		setAsk: (list) => {
			answers.splice(0, answers.length, ...list);
		},
	};
}

const tempDirs: string[] = [];
const childCleanups: Array<() => void> = [];

afterEach(() => {
	for (const fn of childCleanups.splice(0)) fn();
	for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
	vi.unstubAllEnvs();
});

describe("hiena CLI", () => {
	it("creates engagements, edits scope through revisions, and lists flows, findings, evidence, and audit", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-cli-"));
		tempDirs.push(dir);
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);

		const init = captureIo();
		expect(await runCli(["init", "demo"], init.io)).toBe(0);
		const summary = JSON.parse(init.stdout()) as { id: string; name: string };
		expect(summary.name).toBe("demo");

		const list = captureIo();
		expect(await runCli(["list"], list.io)).toBe(0);
		expect(JSON.parse(list.stdout())).toMatchObject({
			active: summary.id,
			engagements: [{ id: summary.id, name: "demo" }],
		});

		const add = captureIo();
		expect(
			await runCli(
				[
					"scope",
					"add",
					"--effect",
					"allow",
					"--host",
					"app.example.test",
					"--scheme",
					"https",
					"--port",
					"443",
					"--path",
					"/",
					"--method",
					"GET",
				],
				add.io,
			),
		).toBe(0);
		const added = JSON.parse(add.stdout()) as { revision: number; policy: { rules: Array<{ hosts: string[] }> } };
		expect(added.revision).toBe(2);
		expect(added.policy.rules).toHaveLength(1);

		const show = captureIo();
		expect(await runCli(["scope", "show"], show.io)).toBe(0);
		expect(JSON.parse(show.stdout())).toMatchObject({ revision: 2 });

		const allowPrivate = captureIo();
		expect(await runCli(["scope", "allow-private", "on"], allowPrivate.io)).toBe(0);
		const privatePolicy = JSON.parse(allowPrivate.stdout()) as {
			revision: number;
			policy: { network: { allowPrivateAddresses: boolean } };
		};
		expect(privatePolicy.revision).toBe(3);
		expect(privatePolicy.policy.network.allowPrivateAddresses).toBe(true);

		const policyFile = join(dir, "policy.json");
		writeFileSync(policyFile, JSON.stringify(privatePolicy.policy));
		const set = captureIo();
		expect(await runCli(["scope", "set", "--file", policyFile], set.io)).toBe(0);
		expect((JSON.parse(set.stdout()) as { revision: number }).revision).toBe(4);

		const remove = captureIo();
		expect(await runCli(["scope", "remove", "1"], remove.io)).toBe(0);
		const removed = JSON.parse(remove.stdout()) as { revision: number; policy: { rules: unknown[] } };
		expect(removed.revision).toBe(5);
		expect(removed.policy.rules).toHaveLength(0);

		const engagement = openActiveEngagement(paths);
		let flowId = "";
		try {
			const flow = await recordExchange(
				engagement.store,
				engagement.artifacts,
				{
					source: "http",
					startedAt: 1000,
					durationMs: 3,
					scopeRevision: 1,
					request: { method: "GET", url: "https://app.example.test/api", headers: [["Cookie", "secret=1"]] },
					response: {
						status: 200,
						mime: "application/json",
						headers: [["Set-Cookie", "sid=1"]],
						body: Buffer.from("{}"),
					},
				},
				1024,
			);
			flowId = flow.id;
			const evidence = engagement.store.createEvidence("proof", "note", [{ kind: "flow", ref: flow.id }]);
			engagement.store.createFinding({
				title: "Finding",
				severity: "high",
				summary: "summary",
				steps: ["step"],
				evidenceIds: [evidence.evidenceId],
			});
		} finally {
			engagement.close();
		}

		const flowList = captureIo();
		expect(
			await runCli(
				["flow", "list", "--host", "app.example.test", "--method", "GET", "--status", "200"],
				flowList.io,
			),
		).toBe(0);
		expect(JSON.parse(flowList.stdout())).toMatchObject({ items: [{ id: flowId, method: "GET", status: 200 }] });

		const flowShow = captureIo();
		expect(await runCli(["flow", "show", flowId], flowShow.io)).toBe(0);
		expect(flowShow.stdout()).toContain("<redacted>");
		expect(flowShow.stdout()).not.toContain("secret=1");
		expect(flowShow.stdout()).not.toContain("sid=1");

		const evidenceList = captureIo();
		expect(await runCli(["evidence", "list", "--flow", flowId], evidenceList.io)).toBe(0);
		expect(JSON.parse(evidenceList.stdout())).toMatchObject({ items: [{ title: "proof", flowIds: [flowId] }] });

		const findingList = captureIo();
		expect(await runCli(["finding", "list", "--severity", "high"], findingList.io)).toBe(0);
		const findings = JSON.parse(findingList.stdout()) as { items: Array<{ findingId: string; title: string }> };
		expect(findings.items).toHaveLength(1);
		expect(findings.items[0]?.title).toBe("Finding");

		const findingShow = captureIo();
		expect(await runCli(["finding", "show", findings.items[0]?.findingId as string], findingShow.io)).toBe(0);
		expect(JSON.parse(findingShow.stdout())).toMatchObject({
			title: "Finding",
			severity: "high",
			status: "hypothesis",
		});

		const auditFile = join(dir, "audit.jsonl");
		const audit = captureIo();
		expect(await runCli(["audit", "export", "--out", auditFile], audit.io)).toBe(0);
		const lines = readFileSync(auditFile, "utf8").trim().split("\n");
		expect(lines.length).toBeGreaterThan(0);
		expect(JSON.parse(lines[0] as string)).toMatchObject({ actor: "user", action: "engagement_created" });

		const bad = captureIo();
		expect(await runCli(["nope"], bad.io)).toBe(1);
		expect(bad.stderr()).toContain("Error [invalid_arguments]");
	});

	it("routes gc and proxy status through the running service", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-cli-gc-"));
		tempDirs.push(dir);
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);
		createEngagement(paths, "gc-test");
		const engagement = openActiveEngagement(paths);
		let orphanHash = "";
		try {
			const stored = await engagement.artifacts.store(Buffer.from("orphan"), "text/plain");
			engagement.store.recordArtifact(stored.hash, stored.size, "text/plain");
			orphanHash = stored.hash;
		} finally {
			engagement.close();
		}
		const service = new HienaService({ paths, mitmdumpPath: "/nonexistent/mitmdump" });
		const server = await startServiceServer(service, paths);
		try {
			const proxyStatus = captureIo();
			expect(await runCli(["proxy", "status"], proxyStatus.io)).toBe(0);
			expect(JSON.parse(proxyStatus.stdout())).toMatchObject({
				available: false,
				running: false,
				capturedFlows: 0,
				droppedFlows: 0,
				ca: { trusted: false },
			});
			const proxyStop = captureIo();
			expect(await runCli(["proxy", "stop"], proxyStop.io)).toBe(0);
			expect(JSON.parse(proxyStop.stdout())).toEqual({ stopped: false });

			const gc = captureIo();
			expect(await runCli(["gc"], gc.io)).toBe(0);
			expect(JSON.parse(gc.stdout())).toEqual({ removedArtifacts: 1, removedBytes: 6 });
			const check = openActiveEngagement(paths);
			try {
				expect(check.store.artifactExists(orphanHash)).toBe(false);
			} finally {
				check.close();
			}
		} finally {
			await server.close();
		}
	});

	it("manages credentials, approvals, and the inspector through CLI control commands", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-cli-phase3-"));
		tempDirs.push(dir);
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);
		createEngagement(paths, "phase3-test");
		const secrets = new Map<string, string>();
		const keychainRunner = (_command: string, args: string[]) => {
			const flag = (name: string) => {
				const index = args.indexOf(name);
				return index === -1 ? undefined : args[index + 1];
			};
			const command = args[0];
			if (command === "find-generic-password") {
				const secret = secrets.get(flag("-a") ?? "");
				return secret === undefined
					? { status: 44, stdout: "", stderr: "could not be found" }
					: { status: 0, stdout: `${secret}\n`, stderr: "" };
			}
			if (command === "add-generic-password") {
				secrets.set(flag("-a") ?? "", flag("-w") ?? "");
				return { status: 0, stdout: "", stderr: "" };
			}
			if (command === "delete-generic-password") {
				secrets.delete(flag("-a") ?? "");
				return { status: 0, stdout: "", stderr: "" };
			}
			return { status: 1, stdout: "", stderr: "unknown command" };
		};
		const service = new HienaService({ paths, mitmdumpPath: "/nonexistent/mitmdump", keychainRunner });
		const server = await startServiceServer(service, paths);
		try {
			const approvalShow = captureIo();
			expect(await runCli(["approval", "show"], approvalShow.io)).toBe(0);
			expect(JSON.parse(approvalShow.stdout())).toEqual({ tools: [] });
			const approvalSet = captureIo();
			expect(
				await runCli(["approval", "set", "--tool", "scope_status", "--tool", "finding_verify"], approvalSet.io),
			).toBe(0);
			expect(JSON.parse(approvalSet.stdout())).toEqual({ tools: ["scope_status", "finding_verify"] });
			const approvalShow2 = captureIo();
			expect(await runCli(["approval", "show"], approvalShow2.io)).toBe(0);
			expect(JSON.parse(approvalShow2.stdout())).toEqual({ tools: ["scope_status", "finding_verify"] });
			const approvalClear = captureIo();
			expect(await runCli(["approval", "clear"], approvalClear.io)).toBe(0);
			expect(JSON.parse(approvalClear.stdout())).toEqual({ tools: [] });

			const credAdd = captureIo();
			credAdd.setStdin('{"headers":{"Authorization":"Bearer cli-secret"}}');
			expect(await runCli(["credential", "add", "api"], credAdd.io)).toBe(0);
			expect(JSON.parse(credAdd.stdout())).toEqual({ name: "api", headerNames: ["Authorization"] });
			expect(credAdd.stdout()).not.toContain("cli-secret");
			expect(credAdd.stderr()).toContain("credential headers");
			expect(secrets.size).toBe(1);
			const credList = captureIo();
			expect(await runCli(["credential", "list"], credList.io)).toBe(0);
			expect(JSON.parse(credList.stdout())).toEqual({ credentials: ["api"] });
			const credRemove = captureIo();
			expect(await runCli(["credential", "remove", "api"], credRemove.io)).toBe(0);
			expect(JSON.parse(credRemove.stdout())).toEqual({ removed: true });
			expect(secrets.size).toBe(0);
			const credBad = captureIo();
			credBad.setStdin("bad input");
			expect(await runCli(["credential", "add", "x"], credBad.io)).toBe(1);
			expect(credBad.stderr()).toContain("Error [invalid_arguments]");

			const payloadAdd = captureIo();
			payloadAdd.setStdin("alpha\nbeta&gamma\n");
			expect(await runCli(["payload", "add", "words"], payloadAdd.io)).toBe(0);
			expect(JSON.parse(payloadAdd.stdout())).toEqual({ name: "words", count: 2 });
			expect(payloadAdd.stderr()).toContain("payloads");
			const payloadList = captureIo();
			expect(await runCli(["payload", "list"], payloadList.io)).toBe(0);
			expect(JSON.parse(payloadList.stdout())).toEqual({
				payloadSets: [expect.objectContaining({ name: "words", count: 2 })],
			});
			const payloadJson = captureIo();
			payloadJson.setStdin('["one", "two", "three"]');
			expect(await runCli(["payload", "add", "json-set"], payloadJson.io)).toBe(0);
			expect(JSON.parse(payloadJson.stdout())).toEqual({ name: "json-set", count: 3 });
			const payloadBad = captureIo();
			payloadBad.setStdin("");
			expect(await runCli(["payload", "add", "empty"], payloadBad.io)).toBe(1);
			expect(payloadBad.stderr()).toContain("Error [invalid_arguments]");
			const payloadRemove = captureIo();
			expect(await runCli(["payload", "remove", "words"], payloadRemove.io)).toBe(0);
			expect(JSON.parse(payloadRemove.stdout())).toEqual({ removed: true });

			const inspectorStart = captureIo();
			expect(await runCli(["inspector", "start", "--port", "0"], inspectorStart.io)).toBe(0);
			const match = /http:\/\/127\.0\.0\.1:(\d+)\/\?token=([A-Za-z0-9_-]+)/.exec(inspectorStart.stdout());
			expect(match).not.toBeNull();
			const inspectorUrl = match?.[0] as string;
			const page = await fetch(inspectorUrl);
			expect(page.status).toBe(200);
			expect(await page.text()).toContain("Hiena Inspector");
			const inspectorStatus = captureIo();
			expect(await runCli(["inspector", "status"], inspectorStatus.io)).toBe(0);
			expect(JSON.parse(inspectorStatus.stdout())).toMatchObject({ running: true });
			const inspectorStop = captureIo();
			expect(await runCli(["inspector", "stop"], inspectorStop.io)).toBe(0);
			expect(JSON.parse(inspectorStop.stdout())).toEqual({ stopped: true });

			const strictStatus = captureIo();
			expect(await runCli(["strict", "status"], strictStatus.io)).toBe(0);
			expect(JSON.parse(strictStatus.stdout())).toEqual({ enabled: false });
			const strictOn = captureIo();
			expect(await runCli(["strict", "on"], strictOn.io)).toBe(0);
			expect(JSON.parse(strictOn.stdout())).toEqual({ enabled: true });
			const strictStatus2 = captureIo();
			expect(await runCli(["strict", "status"], strictStatus2.io)).toBe(0);
			expect(JSON.parse(strictStatus2.stdout())).toEqual({ enabled: true });
			const strictBad = captureIo();
			expect(await runCli(["strict", "maybe"], strictBad.io)).toBe(1);
			expect(strictBad.stderr()).toContain("Usage: hiena strict");
			const strictOff = captureIo();
			expect(await runCli(["strict", "off"], strictOff.io)).toBe(0);
			expect(JSON.parse(strictOff.stdout())).toEqual({ enabled: false });

			const exportRedacted = captureIo();
			expect(await runCli(["export", "--format", "json", "--out", "cli-redacted.json"], exportRedacted.io)).toBe(0);
			const exported = JSON.parse(exportRedacted.stdout()) as {
				fileName: string;
				file: string;
				format: string;
				raw: boolean;
				findings: number;
				evidence: number;
				flows: number;
			};
			expect(exported).toMatchObject({
				fileName: "cli-redacted.json",
				format: "json",
				raw: false,
				findings: 0,
				evidence: 0,
				flows: 0,
			});
			expect(existsSync(exported.file)).toBe(true);
			expect(JSON.parse(readFileSync(exported.file, "utf8"))).toMatchObject({
				raw: false,
				engagement: { name: "phase3-test" },
			});
			const exportRaw = captureIo();
			expect(await runCli(["export", "--format", "markdown", "--raw", "--out", "cli-raw.md"], exportRaw.io)).toBe(0);
			const rawExport = JSON.parse(exportRaw.stdout()) as { file: string; raw: boolean };
			expect(rawExport.raw).toBe(true);
			expect(readFileSync(rawExport.file, "utf8")).toContain("Mode: raw (unredacted)");
			const exportBad = captureIo();
			expect(await runCli(["export", "--format", "html"], exportBad.io)).toBe(1);
			expect(exportBad.stderr()).toContain("Error [invalid_arguments]");

			const runWithoutModel = captureIo();
			expect(await runCli(["run", "hello"], runWithoutModel.io)).toBe(1);
			expect(runWithoutModel.stderr()).toContain("Specify --model");
		} finally {
			await server.close();
		}
	});

	it("runs the service command in the foreground and answers socket tool calls", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-cli-service-"));
		tempDirs.push(dir);
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);
		createEngagement(paths, "service-test");
		const binPath = fileURLToPath(new URL("../src/bin.ts", import.meta.url));
		const child = spawn(process.execPath, ["--conditions=source", binPath, "service"], {
			env: { ...process.env, HIENA_HOME: dir, HIENA_ENGAGEMENT: "" },
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stderr = "";
		child.stderr?.on("data", (chunk: Buffer) => {
			stderr += chunk.toString();
		});
		childCleanups.push(() => {
			if (child.exitCode === null) child.kill("SIGKILL");
		});
		const deadline = Date.now() + 5000;
		while (!existsSync(paths.socketFile) && Date.now() < deadline) await sleep(25);
		expect(existsSync(paths.socketFile), stderr).toBe(true);
		const result = await callServiceTool("scope_status", {}, { paths, autoStart: false });
		expect(result).toMatchObject({ ok: true });
		child.kill("SIGTERM");
		const exitCode = await new Promise<number | null>((resolve) => child.once("exit", (code) => resolve(code)));
		expect(exitCode).toBe(0);
		expect(existsSync(paths.socketFile)).toBe(false);
	});
});

function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}
