// Built-in pi-ai model collection for the standalone CLI (providers resolve credentials from env/auth files).

import type { MutableModels } from "@earendil-works/pi-ai/models";
import { builtinModels } from "@earendil-works/pi-ai/providers/all";

/** Creates a Models collection with every built-in provider registered. */
export function createCliModels(): MutableModels {
	return builtinModels();
}
