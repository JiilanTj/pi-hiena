// Detached service entry point spawned by the client when no service is running.

import { appendFileSync } from "node:fs";
import { join } from "node:path";
import { ensureHienaHome, resolveHienaPaths } from "../paths.ts";
import { startServiceServer } from "./server.ts";
import { HienaService } from "./service.ts";

async function main(): Promise<void> {
	const paths = resolveHienaPaths();
	ensureHienaHome(paths);
	const service = new HienaService({ paths });
	const server = await startServiceServer(service, paths);
	const shutdown = () => {
		void server.close().finally(() => process.exit(0));
	};
	process.on("SIGTERM", shutdown);
	process.on("SIGINT", shutdown);
	process.on("disconnect", shutdown);
}

main().catch((error: unknown) => {
	try {
		const paths = resolveHienaPaths();
		ensureHienaHome(paths);
		const message = error instanceof Error ? (error.stack ?? error.message) : String(error);
		appendFileSync(join(paths.runDir, "service.log"), `${new Date().toISOString()} ${message}\n`, { mode: 0o600 });
	} catch {
		// nothing else to do
	}
	process.exit(1);
});
