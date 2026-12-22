#!/usr/bin/env node
// The `hiena` command entry point.

import { runCli } from "./cli.ts";

runCli(process.argv.slice(2)).then(
	(code) => {
		process.exitCode = code;
	},
	(error: unknown) => {
		const message = error instanceof Error ? error.message : String(error);
		process.stderr.write(`${message}\n`);
		process.exitCode = 1;
	},
);
