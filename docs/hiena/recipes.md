# Hiena code mode recipes

These recipes are meant for Pi's `codemode` tool, where Hiena tools are callable as `tools.<name>(args)` and
return the structured tool result (`details`). Scope, redaction, rate limits, approval gates, and audit still
apply to every tool call. The fenced `js` blocks below are executed offline by
`packages/hiena-core/test/recipes.test.ts` against a local fixture server, so they stay runnable.

## Recon then probe

Find a captured HTML flow, extract endpoint candidates without sending anything, pick an in-scope `/api`
candidate, and probe it with `http_send`. Only the compact summary returns to the model.

```js
const flows = await tools.flow_search({
  filter: { hosts: ["127.0.0.1"], statuses: [200] },
  limit: 10,
});
const source = flows.items.find((flow) => flow.mime && flow.mime.includes("html"));
if (!source) return { error: "no HTML flow" };
const recon = await tools.recon_endpoints({ flowIds: [source.id], limit: 20 });
const target = recon.candidates.find(
  (candidate) => candidate.inScope && candidate.path.startsWith("/api"),
);
if (!target) return { error: "no in-scope API candidate", candidates: recon.candidates.length };
const probe = await tools.http_send({ method: "GET", url: target.url });
return {
  sourceFlow: source.id,
  candidate: target.url,
  status: probe.response ? probe.response.status : null,
  flowId: probe.flowId,
};
```

## Bounded fuzz batch

Replay a captured `/echo` flow once per payload from a user-created payload set, with bounded limits and
per-request scope/rate checks. Create the set first with `hiena payload add fuzz-demo` (stdin items).

```js
const flows = await tools.flow_search({
  filter: { hosts: ["127.0.0.1"], methods: ["GET"], statuses: [200] },
  limit: 10,
});
const source = flows.items.find((flow) => flow.url.includes("/echo"));
if (!source) return { error: "no echo flow" };
const run = await tools.fuzz_batch({
  flowId: source.id,
  payloadSet: "fuzz-demo",
  placement: { kind: "query", name: "q" },
  limit: 3,
  concurrency: 1,
});
return {
  selected: run.selected,
  attempted: run.attempted,
  statuses: run.results.map((item) => item.status),
};
```
