// mitmdump discovery, CA fingerprint/trust inspection, and explicit macOS trust commands.

import { spawn, spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { accessSync, existsSync, constants as fsConstants, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
import { HienaError } from "../errors.ts";
import { ensureDirectory0700 } from "../paths.ts";

/** Command runner used for macOS security commands; injectable in tests. */
export type SecurityRunner = (command: string, args: string[]) => { status: number; stdout: string; stderr: string };

export interface MitmdumpInfo {
	path: string;
	version: string | null;
}

export interface CaInfo {
	certPath: string;
	fingerprint256: string;
	subject: string;
	validTo: string;
	trusted: boolean;
}

const CA_CERT_FILE = "mitmproxy-ca-cert.pem";

/** Finds mitmdump from HIENA_MITMDUMP_PATH or PATH; returns null when unavailable. */
export function findMitmdump(env: NodeJS.ProcessEnv = process.env): string | null {
	const configured = env.HIENA_MITMDUMP_PATH;
	if (configured !== undefined && configured !== "") return isExecutable(configured) ? configured : null;
	const names = process.platform === "win32" ? ["mitmdump.exe", "mitmdump"] : ["mitmdump"];
	for (const dir of (env.PATH ?? "").split(delimiter)) {
		if (dir === "") continue;
		for (const name of names) {
			const candidate = join(dir, name);
			if (isExecutable(candidate)) return candidate;
		}
	}
	return null;
}

function isExecutable(file: string): boolean {
	try {
		if (!statSync(file).isFile()) return false;
		accessSync(file, fsConstants.X_OK);
		return true;
	} catch {
		return false;
	}
}

/** Reads mitmdump's reported version (first line of `--version`), or null on failure. */
export function readMitmdumpVersion(path: string): string | null {
	const result = spawnSync(path, ["--version"], { encoding: "utf8", timeout: 5000 });
	if (result.status !== 0) return null;
	const match = /Mitmproxy:\s*(\S+)/i.exec(result.stdout) ?? /(\d+\.\d+\.\d+)/.exec(result.stdout);
	return match?.[1] ?? null;
}

/** Inspects a found mitmdump; returns null when not available. */
export function mitmdumpInfo(env: NodeJS.ProcessEnv = process.env): MitmdumpInfo | null {
	const path = findMitmdump(env);
	if (path === null) return null;
	return { path, version: readMitmdumpVersion(path) };
}

/** Path of the mitmproxy CA certificate inside the confdir. */
export function caCertPath(confdir: string): string {
	return join(confdir, CA_CERT_FILE);
}

/** Checks whether a CA certificate is trusted in the macOS trust store. */
export function isCaTrusted(certPath: string): boolean {
	if (process.platform !== "darwin") return false;
	if (!existsSync(certPath)) return false;
	const result = spawnSync("security", ["verify-cert", "-c", certPath, "-p", "basic", "-L"], {
		encoding: "utf8",
		timeout: 5000,
	});
	return result.status === 0;
}

/** Reads CA metadata and trust state; returns null when no CA certificate exists yet. */
export function readCaInfo(confdir: string): CaInfo | null {
	const certPath = caCertPath(confdir);
	if (!existsSync(certPath)) return null;
	let pem: string;
	try {
		pem = readFileSync(certPath, "utf8");
	} catch {
		return null;
	}
	let cert: X509Certificate;
	try {
		cert = new X509Certificate(pem);
	} catch {
		return null;
	}
	return {
		certPath,
		fingerprint256: cert.fingerprint256,
		subject: cert.subject,
		validTo: cert.validTo,
		trusted: isCaTrusted(certPath),
	};
}

/** Generates the mitmproxy CA in the confdir by briefly starting mitmdump when it does not exist yet. */
export async function ensureCaFiles(confdir: string, mitmdumpPath: string): Promise<void> {
	if (existsSync(caCertPath(confdir))) return;
	ensureDirectory0700(confdir);
	const child = spawn(
		mitmdumpPath,
		["--quiet", "--listen-host", "127.0.0.1", "--listen-port", "0", "--set", `confdir=${confdir}`],
		{ stdio: "ignore" },
	);
	let exited = false;
	child.once("exit", () => {
		exited = true;
	});
	try {
		const deadline = Date.now() + 5000;
		while (Date.now() < deadline) {
			if (existsSync(caCertPath(confdir))) return;
			if (exited) break;
			await new Promise((resolve) => setTimeout(resolve, 50));
		}
		if (!existsSync(caCertPath(confdir))) {
			throw new HienaError("proxy_unavailable", "mitmdump did not generate the proxy CA certificate");
		}
	} finally {
		if (child.exitCode === null) {
			child.kill("SIGTERM");
			await new Promise<void>((resolve) => {
				const timer = setTimeout(() => {
					if (child.exitCode === null) child.kill("SIGKILL");
					resolve();
				}, 1000);
				child.once("exit", () => {
					clearTimeout(timer);
					resolve();
				});
			});
		}
	}
}

function defaultRunner(command: string, args: string[]): { status: number; stdout: string; stderr: string } {
	const result = spawnSync(command, args, { encoding: "utf8", timeout: 60_000, stdio: ["ignore", "pipe", "pipe"] });
	return {
		status: result.status ?? 1,
		stdout: result.stdout ?? "",
		stderr: result.stderr ?? (result.error === undefined ? "" : result.error.message),
	};
}

function loginKeychainPath(): string {
	return join(homedir(), "Library", "Keychains", "login.keychain-db");
}

/** Trusts the CA in the user's macOS trust store (explicit CLI action; may prompt for authentication). */
export function trustCa(confdir: string, runner: SecurityRunner = defaultRunner): CaInfo {
	const certPath = caCertPath(confdir);
	if (!existsSync(certPath)) {
		throw new HienaError("proxy_unavailable", "Proxy CA certificate does not exist yet; start the proxy first");
	}
	const result = runner("security", ["add-trusted-cert", "-r", "trustRoot", "-k", loginKeychainPath(), certPath]);
	if (result.status !== 0) {
		throw new HienaError("internal", `security add-trusted-cert failed: ${(result.stderr || result.stdout).trim()}`);
	}
	const info = readCaInfo(confdir);
	if (info === null) throw new HienaError("internal", "Proxy CA certificate is unreadable after trusting");
	return info;
}

/** Removes the CA from the user's macOS trust store when it is currently trusted. */
export function untrustCa(confdir: string, runner: SecurityRunner = defaultRunner): CaInfo | null {
	const certPath = caCertPath(confdir);
	if (!existsSync(certPath)) return null;
	if (!isCaTrusted(certPath)) return readCaInfo(confdir);
	const result = runner("security", ["remove-trusted-cert", certPath]);
	if (result.status !== 0) {
		throw new HienaError(
			"internal",
			`security remove-trusted-cert failed: ${(result.stderr || result.stdout).trim()}`,
		);
	}
	return readCaInfo(confdir);
}
