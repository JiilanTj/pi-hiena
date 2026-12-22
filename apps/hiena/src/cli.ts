// Hiena CLI: engagement, scope, service, browser control, flows, evidence, findings, and audit.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import {
	clonePolicy,
	controlService,
	createEngagement,
	type Engagement,
	engagementPaths,
	type FindingSeverity,
	type FindingStatus,
	type FlowSearchFilter,
	getActiveEngagementId,
	HienaError,
	type HienaPaths,
	HienaService,
	listEngagements,
	openActiveEngagement,
	parseCredentialInput,
	parsePayloadSetInput,
	presentEvidence,
	presentFinding,
	presentFlowDetails,
	resolveHienaPaths,
	type ScopeRule,
	setActiveEngagement,
	startServiceServer,
	toHienaError,
	validateScopePolicy,
	writePrivateFileAtomic,
} from "@pi-hiena/core";
import { createCliModels } from "./models.ts";
import { openHienaRuntime, type PendingApproval, settledAnswerText, waitForSettled } from "./runtime.ts";

const USAGE = `Usage: hiena <command> [options]

Commands:
  init <name>                       Create an engagement (default-deny scope) and activate it
  use <id>                          Set the active engagement
  list                              List engagements
  scope show                        Print the active engagement's scope revision and policy as JSON
  scope add --effect <allow|deny> [--host <p>] [--scheme <s>] [--port <n>] [--path <p>] [--method <m>]
                                    Append a rule (flags may repeat) and create a new scope revision
  scope remove <index>              Remove rule <index> (1-based) and create a new scope revision
  scope set --file <path|->         Replace the policy from a JSON file (or stdin)
  scope allow-private <on|off>      Set network.allowPrivateAddresses
  service                           Run the Hiena service in the foreground
  browser <start|status|stop|resume>
                                    Control the engagement browser through the running service
  proxy start [--port <n>]          Start mitmdump bound to 127.0.0.1 and capture proxy traffic
  proxy stop                        Stop the proxy
  proxy status                      Show proxy availability, capture/drop counts, and CA status
  proxy trust-ca                    Show the CA fingerprint and trust it in the macOS user trust store
  proxy untrust-ca                  Remove the CA from the macOS user trust store
  credential add <name>             Read credential headers from stdin (JSON {headers} or 'Name: value' lines) and store them in the macOS Keychain
  credential list                   List credential profile names
  credential remove <name>          Delete a credential profile from the Keychain and the engagement
  inspector [start] [--port <n>]    Start the read-only local web inspector and print its URL with a per-run token
  inspector stop                    Stop the local web inspector
  inspector status                  Show whether the inspector is running
  chrome pair [--port <n>]          Start the Chrome extension bridge and print a one-time pairing code
  chrome status                     Show bridge status and shared tabs
  chrome stop                       Stop the Chrome extension bridge
  approval show                     Show tools that require user approval in the standalone runtime
  approval set --tool <name>...     Set the approval-gated tool list ("*" gates every tool)
  approval clear                    Clear the approval-gated tool list
  payload add <name>                Read payload items from stdin (JSON array or one per line) for fuzz_batch
  payload list                      List payload set names and counts
  payload remove <name>             Delete a payload set
  strict <on|off|status>            Enable/disable the strict profile (no host shell/file tools in Pi/session)
  export [--format markdown|json] [--raw] [--out <name>] [--finding <id>...]
                                    Write an engagement report into exports/ (redacted by default)
  run [--model provider/model] [--yes] <prompt...>
                                    Run one durable standalone session turn and print the answer
  chat [--model provider/model] [--yes]
                                    Interactive durable standalone session
  gc                                Remove unreferenced artifacts
  flow list [filters]               List captured flows
  flow show <flowId>                Show one flow (redacted)
  evidence list [filters]           List evidence records
  finding list [filters]            List findings
  finding show <findingId>          Show one finding
  audit export [--out <file>]       Export audit events as JSONL
  --help                            Show this help

Flow list filters: --host, --method, --status, --source, --url-text, --limit
Evidence list filters: --flow, --finding, --limit
Finding list filters: --status, --severity, --text, --limit
`;

export interface CliIo {
	stdout(text: string): void;
	stderr(text: string): void;
	readStdin?(): Promise<string>;
	ask?(question: string): Promise<string | undefined>;
}

function defaultIo(): CliIo {
	return {
		stdout: (text) => process.stdout.write(text),
		stderr: (text) => process.stderr.write(text),
		readStdin: async () => {
			const chunks: Buffer[] = [];
			for await (const chunk of process.stdin) chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
			return Buffer.concat(chunks).toString("utf8");
		},
		ask: async (question) => {
			const rl = createInterface({ input: process.stdin, output: process.stdout });
			try {
				return await rl.question(question);
			} catch {
				return undefined;
			} finally {
				rl.close();
			}
		},
	};
}

/** Runs the CLI with argv and IO, returning the process exit code. */
export async function runCli(argv: string[], io: CliIo = defaultIo()): Promise<number> {
	const paths = resolveHienaPaths();
	try {
		return await dispatch(argv, io, paths);
	} catch (error) {
		const he = toHienaError(error);
		io.stderr(`Error [${he.code}]: ${he.message}\n`);
		return 1;
	}
}

async function dispatch(argv: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [command, ...rest] = argv;
	if (command === undefined || command === "--help" || command === "-h" || command === "help") {
		io.stdout(USAGE);
		return command === undefined ? 1 : 0;
	}
	switch (command) {
		case "init":
			return await cmdInit(rest, io, paths);
		case "use":
			return cmdUse(rest, io, paths);
		case "list":
			return cmdList(io, paths);
		case "scope":
			return await cmdScope(rest, io, paths);
		case "service":
			return await cmdService(io, paths);
		case "browser":
			return await cmdBrowser(rest, io, paths);
		case "proxy":
			return await cmdProxy(rest, io, paths);
		case "credential":
			return await cmdCredential(rest, io, paths);
		case "inspector":
			return await cmdInspector(rest, io, paths);
		case "chrome":
			return await cmdChrome(rest, io, paths);
		case "approval":
			return await cmdApproval(rest, io, paths);
		case "payload":
			return await cmdPayload(rest, io, paths);
		case "strict":
			return await cmdStrict(rest, io, paths);
		case "export":
			return await cmdExport(rest, io, paths);
		case "run":
			return await cmdRun(rest, io, paths, false);
		case "chat":
			return await cmdChat(rest, io, paths);
		case "gc":
			return await cmdGc(io, paths);
		case "flow":
			return await cmdFlow(rest, io, paths);
		case "evidence":
			return await cmdEvidence(rest, io, paths);
		case "finding":
			return await cmdFinding(rest, io, paths);
		case "audit":
			return await cmdAudit(rest, io, paths);
		default:
			throw new HienaError("invalid_arguments", `Unknown command: ${command}\n\n${USAGE}`);
	}
}

function writeJson(io: CliIo, value: unknown): void {
	io.stdout(`${JSON.stringify(value, null, 2)}\n`);
}

async function cmdInit(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	if (args.length !== 1) throw new HienaError("invalid_arguments", "Usage: hiena init <name>");
	const summary = createEngagement(paths, args[0] as string);
	writeJson(io, summary);
	return 0;
}

function cmdUse(args: string[], io: CliIo, paths: HienaPaths): number {
	if (args.length !== 1) throw new HienaError("invalid_arguments", "Usage: hiena use <id>");
	setActiveEngagement(paths, args[0] as string);
	io.stdout(`Active engagement: ${args[0]}\n`);
	return 0;
}

function cmdList(io: CliIo, paths: HienaPaths): number {
	let active: string | null = null;
	try {
		active = getActiveEngagementId(paths);
	} catch {
		active = null;
	}
	writeJson(io, { active, engagements: listEngagements(paths) });
	return 0;
}

async function withEngagement<T>(paths: HienaPaths, fn: (engagement: Engagement) => T | Promise<T>): Promise<T> {
	const engagement = openActiveEngagement(paths);
	try {
		return await fn(engagement);
	} finally {
		engagement.close();
	}
}

interface ParsedFlags {
	flags: Record<string, string[]>;
	positionals: string[];
}

function parseFlags(
	args: string[],
	knownSingle: readonly string[] = [],
	booleanFlags: readonly string[] = [],
): ParsedFlags {
	const flags: Record<string, string[]> = {};
	const positionals: string[] = [];
	const single = new Set(knownSingle);
	const booleans = new Set(booleanFlags);
	for (let index = 0; index < args.length; index++) {
		const token = args[index] as string;
		if (!token.startsWith("--")) {
			positionals.push(token);
			continue;
		}
		if (booleans.has(token.slice(2))) {
			const list = flags[token.slice(2)] ?? [];
			list.push("true");
			flags[token.slice(2)] = list;
			continue;
		}
		const eq = token.indexOf("=");
		let key: string;
		let value: string | undefined;
		if (eq !== -1) {
			key = token.slice(2, eq);
			value = token.slice(eq + 1);
		} else {
			key = token.slice(2);
			if (single.has(key)) {
				value = args[index + 1];
				index += 1;
			} else {
				const next = args[index + 1];
				if (next !== undefined && !next.startsWith("--")) {
					value = next;
					index += 1;
				} else {
					value = "true";
				}
			}
		}
		if (value === undefined) throw new HienaError("invalid_arguments", `Missing value for --${key}`);
		const list = flags[key] ?? [];
		list.push(value);
		flags[key] = list;
	}
	return { flags, positionals };
}

function singleFlag(parsed: ParsedFlags, key: string): string | undefined {
	const values = parsed.flags[key];
	if (values === undefined) return undefined;
	if (values.length > 1) throw new HienaError("invalid_arguments", `--${key} may only be given once`);
	return values[0];
}

async function cmdScope(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === undefined)
		throw new HienaError("invalid_arguments", "Usage: hiena scope <show|add|remove|set|allow-private>");
	if (sub === "show") {
		return await withEngagement(paths, (engagement) => {
			const { revision, policy } = engagement.currentScope();
			writeJson(io, { revision, policy });
			return 0;
		});
	}
	if (sub === "add") {
		const parsed = parseFlags(rest);
		if (parsed.positionals.length > 0)
			throw new HienaError("invalid_arguments", "Unexpected positional arguments for scope add");
		const effect = singleFlag(parsed, "effect");
		if (effect !== "allow" && effect !== "deny")
			throw new HienaError("invalid_arguments", "--effect must be allow or deny");
		const rule: ScopeRule = { effect };
		const id = singleFlag(parsed, "id");
		if (id !== undefined) rule.id = id;
		const hosts = parsed.flags.host;
		if (hosts !== undefined) rule.hosts = hosts;
		const schemes = parsed.flags.scheme;
		if (schemes !== undefined) {
			for (const scheme of schemes) {
				if (scheme !== "http" && scheme !== "https")
					throw new HienaError("invalid_arguments", "--scheme must be http or https");
			}
			rule.schemes = schemes as ("http" | "https")[];
		}
		const ports = parsed.flags.port;
		if (ports !== undefined) {
			rule.ports = ports.map((value) => {
				const port = Number(value);
				if (!Number.isInteger(port)) throw new HienaError("invalid_arguments", `Invalid port: ${value}`);
				return port;
			});
		}
		const pathsFlag = parsed.flags.path;
		if (pathsFlag !== undefined) rule.paths = pathsFlag;
		const methods = parsed.flags.method;
		if (methods !== undefined) rule.methods = methods;
		return await withEngagement(paths, (engagement) => {
			const next = clonePolicy(engagement.currentScope().policy);
			next.rules.push(rule);
			const revision = engagement.commitScope(next, "cli: scope add");
			writeJson(io, { revision, policy: validateScopePolicy(next) });
			return 0;
		});
	}
	if (sub === "remove") {
		if (rest.length !== 1) throw new HienaError("invalid_arguments", "Usage: hiena scope remove <index>");
		const index = Number(rest[0]);
		return await withEngagement(paths, (engagement) => {
			const next = clonePolicy(engagement.currentScope().policy);
			if (!Number.isInteger(index) || index < 1 || index > next.rules.length) {
				throw new HienaError("invalid_arguments", `Rule index out of range: ${rest[0]}`);
			}
			next.rules.splice(index - 1, 1);
			const revision = engagement.commitScope(next, `cli: scope remove ${index}`);
			writeJson(io, { revision, policy: next });
			return 0;
		});
	}
	if (sub === "set") {
		const parsed = parseFlags(rest, ["file"]);
		const file = singleFlag(parsed, "file");
		if (file === undefined) throw new HienaError("invalid_arguments", "Usage: hiena scope set --file <path|->");
		let raw: string;
		if (file === "-") {
			if (io.readStdin === undefined) throw new HienaError("invalid_arguments", "stdin is not available");
			raw = await io.readStdin();
		} else {
			raw = readFileSync(file, "utf8");
		}
		let parsedPolicy: unknown;
		try {
			parsedPolicy = JSON.parse(raw);
		} catch {
			throw new HienaError("invalid_arguments", "Policy file is not valid JSON");
		}
		const candidate = parsedPolicy as { policy?: unknown };
		const input =
			typeof candidate === "object" && candidate !== null && "policy" in candidate ? candidate.policy : parsedPolicy;
		return await withEngagement(paths, (engagement) => {
			const policy = validateScopePolicy(input, engagement.currentScope().policy.browser.profileId);
			const revision = engagement.commitScope(policy, "cli: scope set");
			writeJson(io, { revision, policy });
			return 0;
		});
	}
	if (sub === "allow-private") {
		if (rest.length !== 1 || (rest[0] !== "on" && rest[0] !== "off")) {
			throw new HienaError("invalid_arguments", "Usage: hiena scope allow-private <on|off>");
		}
		const allow = rest[0] === "on";
		return await withEngagement(paths, (engagement) => {
			const next = clonePolicy(engagement.currentScope().policy);
			next.network.allowPrivateAddresses = allow;
			const revision = engagement.commitScope(next, `cli: allow-private ${allow ? "on" : "off"}`);
			writeJson(io, { revision, policy: next });
			return 0;
		});
	}
	throw new HienaError("invalid_arguments", `Unknown scope subcommand: ${sub}`);
}

async function cmdService(io: CliIo, paths: HienaPaths): Promise<number> {
	const service = new HienaService({ paths });
	const server = await startServiceServer(service, paths);
	io.stdout(`Hiena service listening on ${paths.socketFile}\n`);
	await new Promise<void>((resolve) => {
		const shutdown = () => {
			process.off("SIGINT", shutdown);
			process.off("SIGTERM", shutdown);
			void server.close().finally(resolve);
		};
		process.on("SIGINT", shutdown);
		process.on("SIGTERM", shutdown);
	});
	return 0;
}

async function cmdBrowser(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub] = args;
	const action =
		sub === "start"
			? "browser_start"
			: sub === "status"
				? "browser_status"
				: sub === "stop"
					? "browser_stop"
					: sub === "resume"
						? "resume_user_wait"
						: null;
	if (action === null) throw new HienaError("invalid_arguments", "Usage: hiena browser <start|status|stop|resume>");
	const result = await controlService(action, { paths });
	writeJson(io, result);
	return 0;
}

async function cmdProxy(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === "status") {
		writeJson(io, await controlService("proxy_status", { paths }));
		return 0;
	}
	if (sub === "start") {
		const parsed = parseFlags(rest);
		for (const key of Object.keys(parsed.flags)) {
			if (key !== "port") throw new HienaError("invalid_arguments", `Unknown option for proxy start: --${key}`);
		}
		if (parsed.positionals.length > 0)
			throw new HienaError("invalid_arguments", "Unexpected positional arguments for proxy start");
		const portRaw = singleFlag(parsed, "port");
		let port: number | undefined;
		if (portRaw !== undefined) {
			port = Number(portRaw);
			if (!Number.isInteger(port) || port < 1 || port > 65535) {
				throw new HienaError("invalid_arguments", `Invalid port: ${portRaw}`);
			}
		}
		writeJson(
			io,
			await controlService("proxy_start", {
				paths,
				args: port === undefined ? {} : { port },
				timeoutMs: 30_000,
			}),
		);
		return 0;
	}
	if (sub === "stop") {
		writeJson(io, await controlService("proxy_stop", { paths, timeoutMs: 30_000 }));
		return 0;
	}
	if (sub === "trust-ca" || sub === "untrust-ca") {
		const action = sub === "trust-ca" ? "proxy_trust_ca" : "proxy_untrust_ca";
		if (sub === "trust-ca") {
			let status = (await controlService("proxy_status", { paths })) as {
				ca?: { fingerprint?: string | null; certPath?: string | null };
			};
			if (status.ca?.fingerprint === null || status.ca?.fingerprint === undefined) {
				status = (await controlService("proxy_ensure_ca", { paths, timeoutMs: 30_000 })) as typeof status;
			}
			const fingerprint = status.ca?.fingerprint;
			const certPath = status.ca?.certPath;
			if (fingerprint === null || fingerprint === undefined) {
				throw new HienaError("proxy_unavailable", "Proxy CA certificate is not available");
			}
			io.stdout(`CA fingerprint (SHA-256): ${fingerprint}\n`);
			if (certPath !== null && certPath !== undefined) io.stdout(`CA certificate: ${certPath}\n`);
		}
		writeJson(io, await controlService(action, { paths, timeoutMs: 120_000 }));
		return 0;
	}
	throw new HienaError("invalid_arguments", "Usage: hiena proxy <start|stop|status|trust-ca|untrust-ca>");
}

async function cmdCredential(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === "list") {
		if (rest.length > 0) throw new HienaError("invalid_arguments", "Usage: hiena credential list");
		writeJson(io, await controlService("credential_list", { paths }));
		return 0;
	}
	if (sub === "add") {
		if (rest.length !== 1) {
			throw new HienaError(
				"invalid_arguments",
				"Usage: hiena credential add <name>  (secret headers are read from stdin)",
			);
		}
		const name = rest[0] as string;
		if (io.readStdin === undefined) throw new HienaError("invalid_arguments", "stdin is not available");
		io.stderr(`Enter credential headers for "${name}" (JSON or 'Name: value' lines), then end input (EOF):\n`);
		const input = await io.readStdin();
		const headers = parseCredentialInput(input);
		writeJson(io, await controlService("credential_add", { paths, args: { name, headers } }));
		return 0;
	}
	if (sub === "remove") {
		if (rest.length !== 1) throw new HienaError("invalid_arguments", "Usage: hiena credential remove <name>");
		writeJson(io, await controlService("credential_remove", { paths, args: { name: rest[0] } }));
		return 0;
	}
	throw new HienaError("invalid_arguments", "Usage: hiena credential <add|list|remove>");
}

async function cmdInspector(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === "stop") {
		writeJson(io, await controlService("inspector_stop", { paths, timeoutMs: 30_000 }));
		return 0;
	}
	if (sub === "status") {
		writeJson(io, await controlService("inspector_status", { paths }));
		return 0;
	}
	if (sub === "start" || sub === undefined) {
		const parsed = parseFlags(sub === undefined ? args : rest);
		for (const key of Object.keys(parsed.flags)) {
			if (key !== "port") throw new HienaError("invalid_arguments", `Unknown option for inspector: --${key}`);
		}
		const portRaw = singleFlag(parsed, "port");
		let port: number | undefined;
		if (portRaw !== undefined) {
			port = Number(portRaw);
			if (!Number.isInteger(port) || port < 0 || port > 65535) {
				throw new HienaError("invalid_arguments", `Invalid port: ${portRaw}`);
			}
		}
		const result = (await controlService("inspector_start", {
			paths,
			args: port === undefined ? {} : { port },
			timeoutMs: 30_000,
		})) as { port: number; url: string; token: string };
		io.stdout(`Hiena inspector (read-only, loopback only): ${result.url}\n`);
		io.stdout(`Port: ${result.port}\n`);
		return 0;
	}
	throw new HienaError("invalid_arguments", "Usage: hiena inspector [start] [--port <n>] | stop | status");
}

async function cmdChrome(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === "status") {
		writeJson(io, await controlService("chrome_status", { paths }));
		return 0;
	}
	if (sub === "stop") {
		writeJson(io, await controlService("chrome_stop", { paths, timeoutMs: 30_000 }));
		return 0;
	}
	if (sub === "pair") {
		const parsed = parseFlags(rest);
		for (const key of Object.keys(parsed.flags)) {
			if (key !== "port") throw new HienaError("invalid_arguments", `Unknown option for chrome pair: --${key}`);
		}
		const portRaw = singleFlag(parsed, "port");
		let port: number | undefined;
		if (portRaw !== undefined) {
			port = Number(portRaw);
			if (!Number.isInteger(port) || port < 1 || port > 65535) {
				throw new HienaError("invalid_arguments", `Invalid port: ${portRaw}`);
			}
		}
		const result = (await controlService("chrome_pair", {
			paths,
			args: port === undefined ? {} : { port },
			timeoutMs: 30_000,
		})) as { url: string; code: string; expiresAt: number };
		io.stdout(`Chrome extension bridge: ${result.url}\n`);
		io.stdout(`Pairing code (one-time, expires ${new Date(result.expiresAt).toISOString()}): ${result.code}\n`);
		io.stdout(
			"Load extensions/hiena-chrome in Chrome, open the extension popup, enter this URL and code, then share a tab.\n",
		);
		return 0;
	}
	throw new HienaError("invalid_arguments", "Usage: hiena chrome <pair [--port <n>]|status|stop>");
}

async function cmdApproval(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === "show") {
		writeJson(io, await controlService("approval_get", { paths }));
		return 0;
	}
	if (sub === "clear") {
		writeJson(io, await controlService("approval_set", { paths, args: { tools: [] } }));
		return 0;
	}
	if (sub === "set") {
		const parsed = parseFlags(rest);
		for (const key of Object.keys(parsed.flags)) {
			if (key !== "tool") throw new HienaError("invalid_arguments", `Unknown option for approval set: --${key}`);
		}
		const tools = parsed.flags.tool ?? [];
		if (tools.length === 0)
			throw new HienaError("invalid_arguments", "Usage: hiena approval set --tool <name> [--tool ...]");
		writeJson(io, await controlService("approval_set", { paths, args: { tools } }));
		return 0;
	}
	throw new HienaError("invalid_arguments", "Usage: hiena approval <show|set|clear>");
}

function parseModelFlag(value: string | undefined): { provider: string; modelId: string } {
	const raw = value ?? process.env.HIENA_MODEL;
	if (raw === undefined || raw.trim() === "") {
		throw new HienaError("invalid_arguments", "Specify --model provider/modelId (or set HIENA_MODEL)");
	}
	const slash = raw.indexOf("/");
	if (slash <= 0 || slash === raw.length - 1) {
		throw new HienaError("invalid_arguments", `Invalid model spec (expected provider/modelId): ${raw}`);
	}
	return { provider: raw.slice(0, slash), modelId: raw.slice(slash + 1) };
}

function approvalPrompter(io: CliIo, yes: boolean): (request: PendingApproval) => Promise<boolean> {
	return async (request) => {
		if (yes) return true;
		const argsText =
			request.arguments === undefined ? "(arguments unavailable after restart)" : JSON.stringify(request.arguments);
		const question = `Approve Hiena tool "${request.tool}" with arguments ${argsText.slice(0, 600)}? [y/N] `;
		const answer = io.ask === undefined ? undefined : await io.ask(question);
		return answer !== undefined && /^y(es)?$/i.test(answer.trim());
	};
}

async function openStandalone(
	paths: HienaPaths,
	modelSpec: string | undefined,
): Promise<{ runtime: Awaited<ReturnType<typeof openHienaRuntime>>; engagementName: string }> {
	const engagementId = getActiveEngagementId(paths);
	const engagementFile = engagementPaths(paths, engagementId).dbFile;
	const model = parseModelFlag(modelSpec);
	const models = createCliModels();
	if (models.getModel(model.provider, model.modelId) === undefined) {
		throw new HienaError("invalid_arguments", `Model not found in catalog: ${model.provider}/${model.modelId}`);
	}
	const strict = (await controlService("strict_get", { paths })) as { enabled?: unknown };
	const runtime = await openHienaRuntime({
		paths,
		engagementDbFile: engagementFile,
		models,
		model,
		strict: strict.enabled === true,
		approvalTools: async () => {
			const result = (await controlService("approval_get", { paths })) as { tools?: unknown };
			return Array.isArray(result.tools)
				? result.tools.filter((item): item is string => typeof item === "string")
				: [];
		},
	});
	return { runtime, engagementName: engagementId };
}

async function submitAndPrint(
	runtime: Awaited<ReturnType<typeof openHienaRuntime>>,
	prompt: string,
	io: CliIo,
	yes: boolean,
): Promise<boolean> {
	const submission = await runtime.conversation.submit({ type: "input", content: prompt }, BACKGROUND_CONTEXT);
	const settled = await waitForSettled(runtime, submission, { ask: approvalPrompter(io, yes) });
	if (settled.status !== "done" || settled.type !== "input") {
		const reason =
			settled.status === "unanswered"
				? `${settled.reason}${settled.detail === undefined ? "" : `: ${JSON.stringify(settled.detail)}`}`
				: settled.status;
		io.stderr(`Unanswered: ${reason}\n`);
		return false;
	}
	const text = await settledAnswerText(runtime, settled);
	io.stdout(`${text}\n`);
	return true;
}

async function cmdPayload(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === "list") {
		if (rest.length > 0) throw new HienaError("invalid_arguments", "Usage: hiena payload list");
		writeJson(io, await controlService("payload_list", { paths }));
		return 0;
	}
	if (sub === "add") {
		if (rest.length !== 1) {
			throw new HienaError("invalid_arguments", "Usage: hiena payload add <name>  (payloads are read from stdin)");
		}
		const name = rest[0] as string;
		if (io.readStdin === undefined) throw new HienaError("invalid_arguments", "stdin is not available");
		io.stderr(`Enter payloads for "${name}" (JSON array or one per line), then end input (EOF):\n`);
		const input = await io.readStdin();
		const items = parsePayloadSetInput(input);
		writeJson(io, await controlService("payload_add", { paths, args: { name, items } }));
		return 0;
	}
	if (sub === "remove") {
		if (rest.length !== 1) throw new HienaError("invalid_arguments", "Usage: hiena payload remove <name>");
		writeJson(io, await controlService("payload_remove", { paths, args: { name: rest[0] } }));
		return 0;
	}
	throw new HienaError("invalid_arguments", "Usage: hiena payload <add|list|remove>");
}

async function cmdStrict(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	if (args.length !== 1) throw new HienaError("invalid_arguments", "Usage: hiena strict <on|off|status>");
	const sub = args[0];
	if (sub === "status") {
		writeJson(io, await controlService("strict_get", { paths }));
		return 0;
	}
	if (sub === "on" || sub === "off") {
		writeJson(io, await controlService("strict_set", { paths, args: { enabled: sub === "on" } }));
		return 0;
	}
	throw new HienaError("invalid_arguments", "Usage: hiena strict <on|off|status>");
}

async function cmdExport(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const parsed = parseFlags(args, ["format", "out", "finding"], ["raw"]);
	for (const key of Object.keys(parsed.flags)) {
		if (key !== "format" && key !== "raw" && key !== "out" && key !== "finding") {
			throw new HienaError("invalid_arguments", `Unknown option for export: --${key}`);
		}
	}
	if (parsed.positionals.length > 0) throw new HienaError("invalid_arguments", "export takes no positional arguments");
	if (parsed.flags.raw?.some((value) => value !== "true")) {
		throw new HienaError("invalid_arguments", "--raw is a boolean flag");
	}
	const format = singleFlag(parsed, "format");
	if (format !== undefined && format !== "markdown" && format !== "json") {
		throw new HienaError("invalid_arguments", "--format must be markdown or json");
	}
	const out = singleFlag(parsed, "out");
	const findingIds = parsed.flags.finding;
	const result = await controlService("report_export", {
		paths,
		args: {
			...(format === undefined ? {} : { format }),
			raw: parsed.flags.raw !== undefined,
			...(out === undefined ? {} : { out }),
			...(findingIds === undefined ? {} : { findingIds }),
		},
		timeoutMs: 30_000,
	});
	writeJson(io, result);
	return 0;
}

async function cmdRun(args: string[], io: CliIo, paths: HienaPaths, chat: boolean): Promise<number> {
	const parsed = parseFlags(args, ["model"], ["yes"]);
	for (const key of Object.keys(parsed.flags)) {
		if (key !== "model" && key !== "yes")
			throw new HienaError("invalid_arguments", `Unknown option for run: --${key}`);
	}
	if (chat && parsed.positionals.length > 0) {
		throw new HienaError("invalid_arguments", "chat takes no prompt arguments; type prompts interactively");
	}
	if (!chat && parsed.positionals.length === 0) {
		throw new HienaError("invalid_arguments", "Usage: hiena run [--model provider/modelId] [--yes] <prompt...>");
	}
	const yes = parsed.flags.yes !== undefined;
	const { runtime } = await openStandalone(paths, singleFlag(parsed, "model"));
	try {
		if (!chat) {
			const ok = await submitAndPrint(runtime, parsed.positionals.join(" "), io, yes);
			return ok ? 0 : 1;
		}
		if (io.ask === undefined) throw new HienaError("invalid_arguments", "Interactive input is not available");
		for (;;) {
			const line = await io.ask("hiena> ");
			if (line === undefined) break;
			const prompt = line.trim();
			if (prompt === "") continue;
			if (prompt === "/exit" || prompt === "/quit") break;
			const ok = await submitAndPrint(runtime, prompt, io, yes);
			if (!ok) return 1;
		}
		return 0;
	} finally {
		await runtime.close();
	}
}

async function cmdChat(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	return await cmdRun(args, io, paths, true);
}

async function cmdGc(io: CliIo, paths: HienaPaths): Promise<number> {
	writeJson(io, await controlService("gc", { paths, timeoutMs: 120_000 }));
	return 0;
}

async function cmdFlow(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === "list") {
		const parsed = parseFlags(rest);
		const filter: FlowSearchFilter = {};
		const hosts = parsed.flags.host;
		if (hosts !== undefined) filter.hosts = hosts.map((host) => host.toLowerCase());
		const methods = parsed.flags.method;
		if (methods !== undefined) filter.methods = methods.map((method) => method.toUpperCase());
		const statuses = parsed.flags.status;
		if (statuses !== undefined) {
			filter.statuses = statuses.map((value) => {
				const status = Number(value);
				if (!Number.isInteger(status)) throw new HienaError("invalid_arguments", `Invalid status: ${value}`);
				return status;
			});
		}
		const source = singleFlag(parsed, "source");
		if (source !== undefined) {
			if (source !== "browser" && source !== "proxy" && source !== "http" && source !== "replay") {
				throw new HienaError("invalid_arguments", `Invalid source: ${source}`);
			}
			filter.source = source;
		}
		const urlText = singleFlag(parsed, "url-text");
		if (urlText !== undefined) filter.urlText = urlText;
		const limitRaw = singleFlag(parsed, "limit");
		const limit = limitRaw === undefined ? 50 : Number(limitRaw);
		if (!Number.isInteger(limit)) throw new HienaError("invalid_arguments", `Invalid limit: ${limitRaw}`);
		return await withEngagement(paths, (engagement) => {
			writeJson(io, engagement.store.searchFlows(filter, limit));
			return 0;
		});
	}
	if (sub === "show") {
		const parsed = parseFlags(rest, ["body-limit"]);
		const flowId = parsed.positionals[0];
		if (flowId === undefined) throw new HienaError("invalid_arguments", "Usage: hiena flow show <flowId>");
		const bodyLimitRaw = singleFlag(parsed, "body-limit");
		const bodyLimit = bodyLimitRaw === undefined ? undefined : Number(bodyLimitRaw);
		if (bodyLimit !== undefined && !Number.isFinite(bodyLimit))
			throw new HienaError("invalid_arguments", "Invalid body limit");
		return await withEngagement(paths, async (engagement) => {
			const flow = engagement.store.getFlow(flowId);
			if (flow === undefined) throw new HienaError("flow_not_found", `Flow not found: ${flowId}`);
			const details = await presentFlowDetails(
				flow,
				engagement.artifacts,
				engagement.currentScope().policy.redaction.extraHeaders,
				bodyLimit,
			);
			writeJson(io, details);
			return 0;
		});
	}
	throw new HienaError("invalid_arguments", "Usage: hiena flow <list|show>");
}

async function cmdEvidence(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub !== "list") throw new HienaError("invalid_arguments", "Usage: hiena evidence list [filters]");
	const parsed = parseFlags(rest);
	const flowId = singleFlag(parsed, "flow");
	const findingId = singleFlag(parsed, "finding");
	const limitRaw = singleFlag(parsed, "limit");
	const limit = limitRaw === undefined ? undefined : Number(limitRaw);
	if (limit !== undefined && !Number.isInteger(limit))
		throw new HienaError("invalid_arguments", `Invalid limit: ${limitRaw}`);
	return await withEngagement(paths, (engagement) => {
		const items = engagement.store
			.listEvidence({
				...(flowId === undefined ? {} : { flowId }),
				...(findingId === undefined ? {} : { findingId }),
				...(limit === undefined ? {} : { limit }),
			})
			.map(presentEvidence);
		writeJson(io, { items });
		return 0;
	});
}

async function cmdFinding(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub === "list") {
		const parsed = parseFlags(rest);
		const status = singleFlag(parsed, "status");
		if (
			status !== undefined &&
			status !== "hypothesis" &&
			status !== "reproduced" &&
			status !== "verified" &&
			status !== "rejected"
		) {
			throw new HienaError("invalid_arguments", `Invalid status: ${status}`);
		}
		const severity = singleFlag(parsed, "severity");
		if (
			severity !== undefined &&
			severity !== "info" &&
			severity !== "low" &&
			severity !== "medium" &&
			severity !== "high" &&
			severity !== "critical"
		) {
			throw new HienaError("invalid_arguments", `Invalid severity: ${severity}`);
		}
		const text = singleFlag(parsed, "text");
		const limitRaw = singleFlag(parsed, "limit");
		const limit = limitRaw === undefined ? 50 : Number(limitRaw);
		if (!Number.isInteger(limit)) throw new HienaError("invalid_arguments", `Invalid limit: ${limitRaw}`);
		return await withEngagement(paths, (engagement) => {
			const items = engagement.store
				.listFindings(
					{
						...(status === undefined ? {} : { status: status as FindingStatus }),
						...(severity === undefined ? {} : { severity: severity as FindingSeverity }),
						...(text === undefined ? {} : { text }),
					},
					limit,
				)
				.map(presentFinding);
			writeJson(io, { items });
			return 0;
		});
	}
	if (sub === "show") {
		if (rest.length !== 1) throw new HienaError("invalid_arguments", "Usage: hiena finding show <findingId>");
		return await withEngagement(paths, (engagement) => {
			const finding = engagement.store.getFinding(rest[0] as string);
			if (finding === undefined) throw new HienaError("finding_not_found", `Finding not found: ${rest[0]}`);
			writeJson(io, presentFinding(finding));
			return 0;
		});
	}
	throw new HienaError("invalid_arguments", "Usage: hiena finding <list|show>");
}

async function cmdAudit(args: string[], io: CliIo, paths: HienaPaths): Promise<number> {
	const [sub, ...rest] = args;
	if (sub !== "export") throw new HienaError("invalid_arguments", "Usage: hiena audit export [--out <file>]");
	const parsed = parseFlags(rest, ["out"]);
	const outFile = singleFlag(parsed, "out");
	return await withEngagement(paths, (engagement) => {
		const lines = engagement.store
			.listAudit()
			.map((event) => JSON.stringify(event))
			.join("\n");
		const content = lines === "" ? "" : `${lines}\n`;
		if (outFile === undefined) {
			io.stdout(content);
		} else {
			const target = outFile.startsWith("/") ? outFile : join(process.cwd(), outFile);
			writePrivateFileAtomic(target, content);
			io.stdout(`Wrote audit export to ${target}\n`);
		}
		return 0;
	});
}
