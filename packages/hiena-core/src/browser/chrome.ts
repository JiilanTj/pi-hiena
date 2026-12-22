// Locates a Chromium-family browser executable for the dedicated profile.

import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { HienaError } from "../errors.ts";

const MACOS_CANDIDATES = [
	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	"Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	"/Applications/Chromium.app/Contents/MacOS/Chromium",
	"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
	"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
	"/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
];

/** Returns the configured Chrome executable or finds the standard macOS installation. */
export function findChromeExecutable(env: NodeJS.ProcessEnv = process.env): string {
	const configured = env.HIENA_CHROME_PATH;
	if (configured !== undefined && configured !== "") {
		if (!existsSync(configured)) {
			throw new HienaError("browser_unavailable", `HIENA_CHROME_PATH does not exist: ${configured}`);
		}
		return configured;
	}
	const home = env.HOME ?? homedir();
	for (const candidate of MACOS_CANDIDATES) {
		const fullPath = candidate.startsWith("Applications/") ? join(home, candidate) : candidate;
		if (existsSync(fullPath)) return fullPath;
	}
	throw new HienaError("browser_unavailable", "Chrome executable not found; install Chrome or set HIENA_CHROME_PATH");
}
