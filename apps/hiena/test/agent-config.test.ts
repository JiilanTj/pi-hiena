import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveHienaPaths } from "@pi-hiena/core";
import { afterEach, describe, expect, it } from "vitest";
import { HIENA_DEFAULT_THEME, prepareHienaAgentConfig } from "../src/agent-config.ts";

const cleanup: Array<() => void> = [];
afterEach(() => {
	for (const fn of cleanup.splice(0).reverse()) fn();
});

function tempPaths(): { dir: string; paths: ReturnType<typeof resolveHienaPaths> } {
	const dir = mkdtempSync(join(tmpdir(), "pihiena-agent-config-"));
	cleanup.push(() => rmSync(dir, { recursive: true, force: true }));
	return { dir, paths: resolveHienaPaths(dir) };
}

function writeLegacyAgent(dir: string, files: Record<string, string>): string {
	const legacy = join(dir, "legacy-agent");
	mkdirSync(legacy, { recursive: true });
	for (const [name, content] of Object.entries(files)) {
		writeFileSync(join(legacy, name), content);
	}
	return legacy;
}

describe("pihiena agent config", () => {
	it("writes Hiena themes/defaults and migrates legacy auth, models, and model defaults", () => {
		const { dir, paths } = tempPaths();
		const authText = `${JSON.stringify({ "test-provider": { type: "api_key", key: "test-secret" } })}\n`;
		const modelsText = `${JSON.stringify({ providers: [{ id: "custom" }] })}\n`;
		const legacy = writeLegacyAgent(dir, {
			"auth.json": authText,
			"models.json": modelsText,
			"settings.json": JSON.stringify({
				defaultProvider: "openai-codex",
				defaultModel: "gpt-6.1-sol",
				defaultThinkingLevel: "medium",
				theme: "dark",
				quietStartup: false,
				enableAnalytics: true,
			}),
		});
		const config = prepareHienaAgentConfig(paths, { legacyAgentDir: legacy });
		expect(config).toMatchObject({
			agentDir: join(paths.home, "agent"),
			migratedAuth: true,
			migratedSettings: true,
		});
		expect(statSync(config.agentDir).mode & 0o777).toBe(0o700);
		expect(statSync(config.authFile).mode & 0o777).toBe(0o600);
		expect(readFileSync(config.authFile, "utf8")).toBe(authText);
		expect(readFileSync(join(config.agentDir, "models.json"), "utf8")).toBe(modelsText);

		const settings = JSON.parse(readFileSync(config.settingsFile, "utf8")) as Record<string, unknown>;
		expect(settings).toEqual({
			defaultProvider: "openai-codex",
			defaultModel: "gpt-6.1-sol",
			defaultThinkingLevel: "medium",
			theme: HIENA_DEFAULT_THEME,
			quietStartup: "header",
		});

		const dark = JSON.parse(readFileSync(join(config.themesDir, "hiena-dark.json"), "utf8")) as {
			name: string;
			appearance: string;
			colors: Record<string, string>;
		};
		const light = JSON.parse(readFileSync(join(config.themesDir, "hiena-light.json"), "utf8")) as {
			name: string;
			appearance: string;
			colors: Record<string, string>;
		};
		expect(dark).toMatchObject({ name: "hiena-dark", appearance: "dark" });
		expect(light).toMatchObject({ name: "hiena-light", appearance: "light" });
		expect(dark.colors.accent).toBeTruthy();
		expect(light.colors.accent).toBeTruthy();
	});

	it("keeps existing target profile values and does not report migration", () => {
		const { dir, paths } = tempPaths();
		const agentDir = join(paths.home, "agent");
		mkdirSync(agentDir, { recursive: true });
		const targetAuth = `${JSON.stringify({ existing: { key: "keep" } })}\n`;
		writeFileSync(join(agentDir, "auth.json"), targetAuth);
		writeFileSync(
			join(agentDir, "settings.json"),
			JSON.stringify({ theme: "solarized-dark", defaultProvider: "existing-provider", quietStartup: false }),
		);
		const legacy = writeLegacyAgent(dir, {
			"auth.json": JSON.stringify({ old: { key: "old" } }),
			"settings.json": JSON.stringify({ defaultProvider: "legacy-provider" }),
		});
		const config = prepareHienaAgentConfig(paths, { legacyAgentDir: legacy });
		expect(config.migratedAuth).toBe(false);
		expect(config.migratedSettings).toBe(false);
		expect(readFileSync(config.authFile, "utf8")).toBe(targetAuth);
		const settings = JSON.parse(readFileSync(config.settingsFile, "utf8")) as Record<string, unknown>;
		expect(settings).toEqual({
			theme: "solarized-dark",
			defaultProvider: "existing-provider",
			quietStartup: false,
		});
		expect(existsSync(join(config.themesDir, "hiena-dark.json"))).toBe(true);
	});

	it("initializes a fresh profile when no legacy agent directory exists", () => {
		const { dir, paths } = tempPaths();
		const config = prepareHienaAgentConfig(paths, { legacyAgentDir: join(dir, "missing-legacy") });
		expect(config.migratedAuth).toBe(false);
		expect(config.migratedSettings).toBe(false);
		expect(JSON.parse(readFileSync(config.settingsFile, "utf8"))).toEqual({
			theme: HIENA_DEFAULT_THEME,
			quietStartup: "header",
		});
		expect(existsSync(config.authFile)).toBe(false);
	});
});
