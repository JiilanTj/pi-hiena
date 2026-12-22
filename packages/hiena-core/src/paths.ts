// Hiena home directory layout and small permission-safe filesystem helpers.

import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

/** Resolved paths under one HIENA_HOME. */
export interface HienaPaths {
	home: string;
	configFile: string;
	stateFile: string;
	chromeClientsFile: string;
	lockFile: string;
	runDir: string;
	socketFile: string;
	profilesDir: string;
	proxyConfDir: string;
	engagementsDir: string;
}

/** Resolves the directory layout for a Hiena home (default `~/.pi-hiena`). */
export function resolveHienaPaths(home = process.env.HIENA_HOME ?? join(homedir(), ".pi-hiena")): HienaPaths {
	return {
		home,
		configFile: join(home, "config.json"),
		stateFile: join(home, "state.json"),
		chromeClientsFile: join(home, "chrome-clients.json"),
		lockFile: join(home, "service.lock"),
		runDir: join(home, "run"),
		socketFile: join(home, "run", "hiena.sock"),
		profilesDir: join(home, "profiles"),
		proxyConfDir: join(home, "proxy-conf"),
		engagementsDir: join(home, "engagements"),
	};
}

/** Paths of one engagement directory. */
export interface EngagementPaths {
	dir: string;
	dbFile: string;
	artifactsDir: string;
	exportsDir: string;
	sandboxDir: string;
}

/** Resolves the files of one engagement. */
export function engagementPaths(paths: HienaPaths, engagementId: string): EngagementPaths {
	const dir = join(paths.engagementsDir, engagementId);
	return {
		dir,
		dbFile: join(dir, "hiena.sqlite"),
		artifactsDir: join(dir, "artifacts"),
		exportsDir: join(dir, "exports"),
		sandboxDir: join(dir, "sandbox"),
	};
}

/** Creates a directory tree with mode 0700 if missing. */
export function ensureDirectory0700(dir: string): void {
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	chmodSync(dir, 0o700);
}

/** Creates the Hiena home directories with restrictive permissions. */
export function ensureHienaHome(paths: HienaPaths): void {
	ensureDirectory0700(paths.home);
	ensureDirectory0700(paths.runDir);
	ensureDirectory0700(paths.profilesDir);
	ensureDirectory0700(paths.engagementsDir);
	ensureDirectory0700(paths.proxyConfDir);
}

/** Writes a file atomically with mode 0600. */
export function writePrivateFileAtomic(file: string, content: string): void {
	ensureDirectory0700(dirname(file));
	const temp = `${file}.tmp-${process.pid}-${Date.now()}`;
	writeFileSync(temp, content, { mode: 0o600 });
	renameSync(temp, file);
	chmodSync(file, 0o600);
}

/** Reads a JSON file, returning undefined when it does not exist. */
export function readJsonFile<T>(file: string): T | undefined {
	if (!existsSync(file)) return undefined;
	return JSON.parse(readFileSync(file, "utf8")) as T;
}

/** Writes JSON with 0600 permissions atomically. */
export function writeJsonFile(file: string, value: unknown): void {
	writePrivateFileAtomic(file, `${JSON.stringify(value, null, 2)}\n`);
}
