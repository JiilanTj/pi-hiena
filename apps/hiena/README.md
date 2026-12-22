# hiena

The `hiena` command: engagement and scope management, service entry point, dedicated browser control, and read/export
commands for flows, evidence, findings, and audit events.

`pihiena` is the one-command launcher: it prepares the isolated `$HIENA_HOME/agent` profile (Hiena themes,
migrating legacy `~/.pi/agent` auth/model defaults once without printing secrets), ensures an engagement, and
starts Pi with the Hiena extension, Hiena TUI header/status, a fullscreen right side panel (session, scope
targets, live tool activity), and Hiena-only tools; when scope is empty, the first user prompt's URLs/domains
are offered in an editor for user-confirmed scope setup (`/hiena-scope` adds more later). Run `pihiena --help`
for options.

Logo: [docs/hiena/assets/pi-hiena.svg](../../docs/hiena/assets/pi-hiena.svg) (MIT; adapted from Pi's logo).

See `docs/hiena/README.md`, `docs/hiena/roadmap.md`, and `docs/hiena/tools.md` at the repository root.
