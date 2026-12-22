// `pihiena` launcher: ensure an engagement, optionally apply --scope, then start Pi with the Hiena extension.

import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
	clonePolicy,
	createEngagement,
	getActiveEngagementId,
	HienaError,
	type HienaPaths,
	listEngagements,
	openActiveEngagement,
	parseScopeSpecs,
	resolveHienaPaths,
	type ScopeRule,
	setActiveEngagement,
	toHienaError,
} from "@pi-hiena/core";
import { prepareHienaAgentConfig } from "./agent-config.ts";

const HELP = `Usage: pihiena [options] [-- <pi args...>]

Launch Pi with Hiena (engagement + the Hiena extension). On the first prompt when the scope is empty,
Hiena detects URLs/domains in your bug-bounty text and opens an editor for you to confirm the allow scope.
By default only Hiena tools are exposed (no Pi built-in bash/file tools, MCP, or skills). Pi uses an isolated
profile under $HIENA_HOME/agent (Hiena theme/header/status, no Pi update notices); on first run it migrates
provider auth and default model from the legacy ~/.pi/agent profile without printing secrets.

Options:
  --scope <spec>            Allow target: host, *.host, or https://host[:port]/path (repeatable)
  --engagement <name|id>    Use/create an engagement (default: active, or create "pihiena")
  --allow-private           Allow loopback/private target addresses for this engagement
  --with-builtin-tools      Keep Pi built-in tools/extensions/skills instead of strict Hiena-only mode
  --help, -h                Show this help (use "-- --help" for Pi's own help)

Inside Pi:
  /login, /model            Connect a provider / choose a model
  /hiena-scope [targets]    Show scope or add allow targets (user action)
  /exit                     Quit

Examples:
  pihiena
  pihiena --scope example.com --scope '*.example.com'
  pihiena --scope https://app.example.com/api --model provider/model-id
`;

export interface PihienaDeps {
	stdout(text: string): void;
	stderr(text: string): void;
	paths?: HienaPaths;
	spawnPi?(command: string, args: string[], env: NodeJS.ProcessEnv): Promise<number>;
}

interface ParsedPihienaArgs {
	scopeSpecs: string[];
	engagement?: string;
	allowPrivate: boolean;
	withBuiltinTools: boolean;
	help: boolean;
	piArgs: string[];
}

function parsePihienaArgs(argv: string[]): ParsedPihienaArgs {
	const parsed: ParsedPihienaArgs = {
		scopeSpecs: [],
		allowPrivate: false,
		withBuiltinTools: false,
		help: false,
		piArgs: [],
	};
	for (let index = 0; index < argv.length; index++) {
		const arg = argv[index] as string;
		if (arg === "--") {
			parsed.piArgs.push(...argv.slice(index + 1));
			break;
		}
		if (arg === "--help" || arg === "-h") {
			parsed.help = true;
			continue;
		}
		if (arg === "--allow-private") {
			parsed.allowPrivate = true;
			continue;
		}
		if (arg === "--with-builtin-tools") {
			parsed.withBuiltinTools = true;
			continue;
		}
		if (arg === "--scope" || arg.startsWith("--scope=")) {
			const value = arg === "--scope" ? argv[++index] : arg.slice("--scope=".length);
			if (value === undefined || value === "") {
				throw new HienaError("invalid_arguments", "Missing value for --scope");
			}
			parsed.scopeSpecs.push(value);
			continue;
		}
		if (arg === "--engagement" || arg.startsWith("--engagement=")) {
			const value = arg === "--engagement" ? argv[++index] : arg.slice("--engagement=".length);
			if (value === undefined || value === "") {
				throw new HienaError("invalid_arguments", "Missing value for --engagement");
			}
			parsed.engagement = value;
			continue;
		}
		parsed.piArgs.push(arg);
	}
	return parsed;
}

function existingPathOrNull(value: string | undefined): string | null {
	if (value === undefined || value === "") return null;
	return existsSync(value) ? value : null;
}

function packageRoot(specifier: string): string | null {
	try {
		const resolved = fileURLToPath(import.meta.resolve(specifier));
		if (resolved.endsWith("/src/index.ts") || resolved.endsWith("/dist/index.js")) {
			return dirname(dirname(resolved));
		}
		return null;
	} catch {
		return null;
	}
}

function findPiCli(): string {
	const override = existingPathOrNull(process.env.PIHIENA_PI_BIN);
	if (override !== null) return override;
	const root = packageRoot("@earendil-works/pi-coding-agent");
	if (root !== null) {
		const bundled = join(root, "dist", "bundle", "cli.js");
		if (existsSync(bundled)) return bundled;
	}
	const fallback = fileURLToPath(new URL("../../../packages/coding-agent/dist/bundle/cli.js", import.meta.url));
	if (existsSync(fallback)) return fallback;
	throw new HienaError(
		"internal",
		"Pi CLI not found. Run `npm run build` in the repo or set PIHIENA_PI_BIN to the Pi cli.js path.",
	);
}

function findHienaExtension(): string {
	const override = existingPathOrNull(process.env.PIHIENA_EXTENSION);
	if (override !== null) return override;
	const root = packageRoot("@pi-hiena/pi");
	if (root !== null) {
		const built = join(root, "dist", "index.js");
		if (existsSync(built)) return built;
	}
	const fallback = fileURLToPath(new URL("../../../packages/hiena-pi/dist/index.js", import.meta.url));
	if (existsSync(fallback)) return fallback;
	throw new HienaError(
		"internal",
		"Hiena Pi extension not found. Run `npm run build` in the repo or set PIHIENA_EXTENSION to packages/hiena-pi/dist/index.js.",
	);
}

function resolveEngagement(paths: HienaPaths, requested: string | undefined, stdout: (text: string) => void): string {
	const engagements = listEngagements(paths);
	if (requested !== undefined) {
		const byId = engagements.find((entry) => entry.id === requested);
		if (byId !== undefined) {
			setActiveEngagement(paths, byId.id);
			return byId.id;
		}
		const byName = engagements.filter((entry) => entry.name === requested);
		if (byName.length === 1) {
			const found = byName[0] as (typeof engagements)[number];
			setActiveEngagement(paths, found.id);
			return found.id;
		}
		if (byName.length > 1) {
			throw new HienaError(
				"invalid_arguments",
				`More than one engagement is named "${requested}"; pass the engagement id instead.`,
			);
		}
		const created = createEngagement(paths, requested);
		stdout(`Engagement dibuat: ${created.name} (${created.id})\n`);
		return created.id;
	}
	try {
		return getActiveEngagementId(paths);
	} catch (error) {
		const he = toHienaError(error);
		if (he.code !== "engagement_missing") throw he;
	}
	const created = createEngagement(paths, "pihiena");
	stdout(`Engagement dibuat: ${created.name} (${created.id})\n`);
	return created.id;
}

function applyScopeSpecs(
	engagement: ReturnType<typeof openActiveEngagement>,
	specs: string[],
): { hasPrivateHost: boolean } {
	const parsed = parseScopeSpecs(specs);
	const next = clonePolicy(engagement.currentScope().policy);
	next.rules.push(...parsed.rules);
	engagement.commitScope(next, "pihiena: scope");
	return { hasPrivateHost: parsed.hasPrivateHost };
}

function enableAllowPrivate(engagement: ReturnType<typeof openActiveEngagement>): void {
	const next = clonePolicy(engagement.currentScope().policy);
	next.network.allowPrivateAddresses = true;
	engagement.commitScope(next, "pihiena: allow private addresses");
}

function scopeStats(rules: readonly ScopeRule[]): { allow: number; deny: number } {
	let allow = 0;
	let deny = 0;
	for (const rule of rules) {
		if (rule.effect === "allow") allow += 1;
		else deny += 1;
	}
	return { allow, deny };
}

/** Runs the launcher; returns the process exit code. */
export async function runPihiena(argv: string[], deps: Partial<PihienaDeps> = {}): Promise<number> {
	const stdout = deps.stdout ?? ((text: string) => process.stdout.write(text));
	const stderr = deps.stderr ?? ((text: string) => process.stderr.write(text));
	const paths = deps.paths ?? resolveHienaPaths();
	let parsed: ParsedPihienaArgs;
	try {
		parsed = parsePihienaArgs(argv);
	} catch (error) {
		const he = toHienaError(error);
		stderr(`Error [${he.code}]: ${he.message}\n`);
		return 1;
	}
	if (parsed.help) {
		stdout(HELP);
		return 0;
	}
	let engagement: ReturnType<typeof openActiveEngagement> | undefined;
	try {
		const engagementId = resolveEngagement(paths, parsed.engagement, stdout);
		engagement = openActiveEngagement(paths);
		let addedPrivateHost = false;
		if (parsed.scopeSpecs.length > 0) {
			try {
				addedPrivateHost = applyScopeSpecs(engagement, parsed.scopeSpecs).hasPrivateHost;
			} catch (error) {
				const he = toHienaError(error);
				stderr(`Error [${he.code}]: ${he.message}\n`);
				return 1;
			}
		}
		const current = engagement.currentScope();
		if (parsed.allowPrivate) {
			if (!current.policy.network.allowPrivateAddresses) enableAllowPrivate(engagement);
		} else if (addedPrivateHost && !current.policy.network.allowPrivateAddresses) {
			stderr(
				"Catatan: host lokal/private terdeteksi tapi allowPrivateAddresses mati; jalankan `hiena scope allow-private on` atau tambah --allow-private.\n",
			);
		}
		const latest = engagement.currentScope();
		const stats = scopeStats(latest.policy.rules);
		stdout(`Engagement: ${engagement.name} (${engagementId})\n`);
		stdout(
			`Scope: revision ${latest.revision}, ${stats.allow} allow, ${stats.deny} deny${
				latest.policy.network.allowPrivateAddresses ? ", private addresses allowed" : ""
			}\n`,
		);
		if (stats.allow === 0) {
			stdout(
				"Scope kosong (default-deny). Tempel detail bug bounty + scope di prompt pertama Pi; Hiena akan mendeteksi target dan minta kamu edit/konfirmasi sebelum mencatat scope. Atau pakai /hiena-scope <target>.\n",
			);
		}
		stdout("Di Pi: /login untuk konek provider AI, /model untuk pilih model, /exit untuk keluar.\n");
	} catch (error) {
		const he = toHienaError(error);
		stderr(`Error [${he.code}]: ${he.message}\n`);
		return 1;
	} finally {
		engagement?.close();
	}

	let piCli: string;
	let extensionPath: string;
	try {
		piCli = findPiCli();
		extensionPath = findHienaExtension();
	} catch (error) {
		const he = toHienaError(error);
		stderr(`Error [${he.code}]: ${he.message}\n`);
		return 1;
	}
	let agentConfig: ReturnType<typeof prepareHienaAgentConfig>;
	try {
		agentConfig = prepareHienaAgentConfig(paths);
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		stderr(`Gagal menyiapkan profil Hiena: ${message}\n`);
		return 1;
	}
	if (agentConfig.migratedAuth || agentConfig.migratedSettings) {
		stdout(
			"Profil Hiena disiapkan dari ~/.pi/agent (auth + model default dimigrasikan; file lama tidak dipakai lagi).\n",
		);
	}
	const args = parsed.withBuiltinTools
		? ["--agent-dir", agentConfig.agentDir, "-e", extensionPath, ...parsed.piArgs]
		: [
				"--no-extensions",
				"-e",
				extensionPath,
				"--no-builtin-tools",
				"--no-mcp",
				"--no-skills",
				"--agent-dir",
				agentConfig.agentDir,
				...parsed.piArgs,
			];
	const env: NodeJS.ProcessEnv = {
		...process.env,
		HIENA_HOME: paths.home,
		PI_SKIP_VERSION_CHECK: "1",
		PI_APP_TITLE: "Hiena",
	};
	const spawnPi = deps.spawnPi ?? defaultSpawnPi;
	try {
		return await spawnPi(piCli, args, env);
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		stderr(`Gagal menjalankan Pi: ${message}\n`);
		return 1;
	}
}

function defaultSpawnPi(command: string, args: string[], env: NodeJS.ProcessEnv): Promise<number> {
	return new Promise<number>((resolve, reject) => {
		const isJs = command.endsWith(".js") || command.endsWith(".mjs") || command.endsWith(".cjs");
		const child = spawn(isJs ? process.execPath : command, isJs ? [command, ...args] : args, {
			stdio: "inherit",
			env,
		});
		child.on("error", reject);
		child.on("close", (code, signal) => resolve(code ?? (signal === null ? 1 : 0)));
	});
}
