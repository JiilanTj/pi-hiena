#!/usr/bin/env node
// The `pihiena` command entry point.

import { runPihiena } from "./pihiena.ts";

runPihiena(process.argv.slice(2)).then(
	(code) => {
		process.exitCode = code;
	},
	(error: unknown) => {
		const message = error instanceof Error ? error.message : String(error);
		process.stderr.write(`${message}\n`);
		process.exitCode = 1;
	},
);
