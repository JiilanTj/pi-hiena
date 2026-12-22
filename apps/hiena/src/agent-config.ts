// Isolated Pi agent profile for pihiena: Hiena themes, defaults, and one-way migration from ~/.pi/agent.

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { ensureDirectory0700, type HienaPaths, writePrivateFileAtomic } from "@pi-hiena/core";
import { HIENA_THEME_DARK, HIENA_THEME_LIGHT, type HienaThemeDefinition, serializeHienaTheme } from "./hiena-theme.ts";

export interface HienaAgentConfig {
	agentDir: string;
	themesDir: string;
	settingsFile: string;
	authFile: string;
	migratedAuth: boolean;
	migratedSettings: boolean;
}

export interface PrepareHienaAgentConfigOptions {
	/** Overrides the legacy Pi agent directory (default `~/.pi/agent`); tests pass a temp directory. */
	legacyAgentDir?: string;
}

/** Default Hiena theme pair (light/dark chosen from the terminal appearance). */
export const HIENA_DEFAULT_THEME = "hiena-light/hiena-dark";

const MIGRATED_SETTINGS_KEYS = [
	"defaultProvider",
	"defaultModel",
	"defaultThinkingLevel",
	"modelThinkingLevels",
] as const;

type JsonObject = Record<string, unknown>;

function readJsonObject(file: string): JsonObject | undefined {
	if (!existsSync(file)) return undefined;
	try {
		const parsed = JSON.parse(readFileSync(file, "utf8")) as unknown;
		if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
		return parsed as JsonObject;
	} catch {
		return undefined;
	}
}

function writeIfChanged(file: string, content: string): void {
	if (existsSync(file) && readFileSync(file, "utf8") === content) return;
	writePrivateFileAtomic(file, content);
}

function ensureThemeFile(themesDir: string, theme: HienaThemeDefinition): void {
	writeIfChanged(join(themesDir, `${theme.name}.json`), serializeHienaTheme(theme));
}

/** Copies one legacy JSON file to the Hiena profile when the target is missing and the source parses as an object. */
function migratePrivateJson(source: string, target: string): boolean {
	if (existsSync(target)) return false;
	if (readJsonObject(source) === undefined) return false;
	writePrivateFileAtomic(target, readFileSync(source, "utf8"));
	return true;
}

/**
 * Prepares `$HIENA_HOME/agent` for Pi: creates directories with 0700, writes Hiena themes, sets Hiena defaults,
 * and migrates auth/models/default model keys from the legacy `~/.pi/agent` once without logging values.
 */
export function prepareHienaAgentConfig(
	paths: HienaPaths,
	options: PrepareHienaAgentConfigOptions = {},
): HienaAgentConfig {
	const agentDir = join(paths.home, "agent");
	const themesDir = join(agentDir, "themes");
	ensureDirectory0700(agentDir);
	ensureDirectory0700(themesDir);
	ensureThemeFile(themesDir, HIENA_THEME_DARK);
	ensureThemeFile(themesDir, HIENA_THEME_LIGHT);

	const legacyAgentDir = options.legacyAgentDir ?? join(homedir(), ".pi", "agent");
	const authFile = join(agentDir, "auth.json");
	const settingsFile = join(agentDir, "settings.json");

	const migratedAuth = migratePrivateJson(join(legacyAgentDir, "auth.json"), authFile);
	migratePrivateJson(join(legacyAgentDir, "models.json"), join(agentDir, "models.json"));

	const existingSettings = readJsonObject(settingsFile);
	const settings: JsonObject = existingSettings === undefined ? {} : { ...existingSettings };
	const legacySettings = readJsonObject(join(legacyAgentDir, "settings.json"));
	let migratedSettings = false;
	if (legacySettings !== undefined) {
		for (const key of MIGRATED_SETTINGS_KEYS) {
			if (settings[key] === undefined && legacySettings[key] !== undefined) {
				settings[key] = legacySettings[key];
				migratedSettings = true;
			}
		}
	}
	let settingsChanged = existingSettings === undefined;
	if (settings.theme === undefined) {
		settings.theme = HIENA_DEFAULT_THEME;
		settingsChanged = true;
	}
	if (settings.quietStartup === undefined) {
		settings.quietStartup = "header";
		settingsChanged = true;
	}
	if (settingsChanged) {
		writePrivateFileAtomic(settingsFile, `${JSON.stringify(settings, null, 2)}\n`);
	}

	return {
		agentDir,
		themesDir,
		settingsFile,
		authFile,
		migratedAuth,
		migratedSettings,
	};
}
