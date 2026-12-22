// Credential profile parsing and macOS Keychain access via the `security` CLI.

import { spawnSync } from "node:child_process";
import { HienaError } from "../errors.ts";
import type { HeaderPair } from "../store/types.ts";

const PROFILE_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const KEYCHAIN_SERVICE = "hiena";

/** Command runner for the macOS `security` binary; injectable in tests. */
export type KeychainRunner = (command: string, args: string[]) => { status: number; stdout: string; stderr: string };

/** Validates a credential profile name. */
export function validateCredentialProfileName(name: string): string {
	if (!PROFILE_NAME.test(name)) {
		throw new HienaError("invalid_arguments", "Credential profile name must match [A-Za-z0-9][A-Za-z0-9_-]{0,63}");
	}
	return name;
}

/** Keychain account for one engagement's profile (service is always "hiena"). */
export function keychainAccount(engagementId: string, name: string): string {
	return `${engagementId}/${name}`;
}

/** Validates and normalizes header pairs from credential input (rejecting CR/LF injection). */
export function validateCredentialHeaders(value: unknown): HeaderPair[] {
	if (!Array.isArray(value))
		throw new HienaError("invalid_arguments", "Credential headers must be an array of [name, value] pairs");
	const headers: HeaderPair[] = [];
	for (const entry of value) {
		if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== "string" || typeof entry[1] !== "string") {
			throw new HienaError("invalid_arguments", "Credential headers must be [name, value] string pairs");
		}
		const name = entry[0].trim();
		const headerValue = entry[1];
		if (!HEADER_NAME.test(name))
			throw new HienaError("invalid_arguments", `Invalid header name in credential: ${name}`);
		if (headerValue.includes("\r") || headerValue.includes("\n")) {
			throw new HienaError("invalid_arguments", `Invalid header value in credential for ${name}`);
		}
		headers.push([name, headerValue]);
	}
	if (headers.length === 0) throw new HienaError("invalid_arguments", "Credential must define at least one header");
	return headers;
}

function headersFromJson(value: unknown): HeaderPair[] | null {
	if (Array.isArray(value)) return validateCredentialHeaders(value);
	if (typeof value === "object" && value !== null) {
		const pairs: Array<[string, string]> = [];
		for (const [name, headerValue] of Object.entries(value)) {
			if (typeof headerValue !== "string") return null;
			pairs.push([name, headerValue]);
		}
		return validateCredentialHeaders(pairs);
	}
	return null;
}

/**
 * Parses credential input from stdin/CLI: JSON (`{ "headers": ... }` or an array/object of headers) or lines of
 * `Name: value`. Never reads secrets from argv.
 */
export function parseCredentialInput(text: string): HeaderPair[] {
	const trimmed = text.trim();
	if (trimmed === "") throw new HienaError("invalid_arguments", "Credential input is empty");
	if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			throw new HienaError("invalid_arguments", "Credential JSON is invalid");
		}
		if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) && "headers" in parsed) {
			const headers = headersFromJson((parsed as { headers?: unknown }).headers);
			if (headers !== null) return headers;
			throw new HienaError("invalid_arguments", "Credential headers must be pairs or an object of strings");
		}
		const headers = headersFromJson(parsed);
		if (headers !== null) return headers;
		throw new HienaError(
			"invalid_arguments",
			'Credential JSON must be {"headers": ...} or an array of [name, value] pairs',
		);
	}
	const pairs: Array<[string, string]> = [];
	for (const rawLine of trimmed.split(/\r?\n/)) {
		const line = rawLine.trim();
		if (line === "" || line.startsWith("#")) continue;
		const colon = line.indexOf(":");
		if (colon <= 0) throw new HienaError("invalid_arguments", "Each credential line must be 'Name: value'");
		pairs.push([line.slice(0, colon).trim(), line.slice(colon + 1).trim()]);
	}
	return validateCredentialHeaders(pairs);
}

/** Parses a stored credential secret JSON back into header pairs. */
export function parseCredentialSecret(secret: string): HeaderPair[] {
	let parsed: unknown;
	try {
		parsed = JSON.parse(secret);
	} catch {
		throw new HienaError("internal", "Stored credential profile is corrupt");
	}
	if (typeof parsed !== "object" || parsed === null || !("headers" in parsed)) {
		throw new HienaError("internal", "Stored credential profile is corrupt");
	}
	const headers = headersFromJson((parsed as { headers?: unknown }).headers);
	if (headers === null) throw new HienaError("internal", "Stored credential profile is corrupt");
	return headers;
}

function defaultRunner(command: string, args: string[]): { status: number; stdout: string; stderr: string } {
	if (process.platform !== "darwin") {
		return { status: 1, stdout: "", stderr: "macOS Keychain is required for credential profiles" };
	}
	const result = spawnSync(command, args, { encoding: "utf8", timeout: 30_000, stdio: ["ignore", "pipe", "pipe"] });
	return {
		status: result.status ?? 1,
		stdout: result.stdout ?? "",
		stderr: result.stderr ?? (result.error === undefined ? "" : result.error.message),
	};
}

/** Reads a credential profile secret from the Keychain; returns null when the item does not exist. */
export function readCredentialSecret(account: string, runner: KeychainRunner = defaultRunner): string | null {
	const result = runner("security", ["find-generic-password", "-a", account, "-s", KEYCHAIN_SERVICE, "-w"]);
	if (result.status === 0) return result.stdout.replace(/\r?\n$/, "");
	if (result.status === 44 || result.stderr.includes("could not be found")) return null;
	throw new HienaError("internal", `Keychain read failed: ${(result.stderr || result.stdout).trim().slice(0, 200)}`);
}

/** Writes (or updates) a credential profile secret in the Keychain. */
export function storeCredentialSecret(account: string, secret: string, runner: KeychainRunner = defaultRunner): void {
	const result = runner("security", [
		"add-generic-password",
		"-U",
		"-a",
		account,
		"-s",
		KEYCHAIN_SERVICE,
		"-w",
		secret,
	]);
	if (result.status !== 0) {
		throw new HienaError(
			"internal",
			`Keychain write failed: ${(result.stderr || result.stdout).trim().slice(0, 200)}`,
		);
	}
}

/** Removes a credential profile secret from the Keychain. */
export function deleteCredentialSecret(account: string, runner: KeychainRunner = defaultRunner): boolean {
	const result = runner("security", ["delete-generic-password", "-a", account, "-s", KEYCHAIN_SERVICE]);
	if (result.status === 0) return true;
	if (result.status === 44 || result.stderr.includes("could not be found")) return false;
	throw new HienaError("internal", `Keychain delete failed: ${(result.stderr || result.stdout).trim().slice(0, 200)}`);
}
