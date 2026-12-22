# @pi-hiena/pi

Pi extension package registering the Hiena phase 1 tools. It forwards every tool call to the Hiena service
over `$HIENA_HOME/run/hiena.sock`; scope, redaction, audit, and storage live in `@pi-hiena/core`.

Build the workspace, then load the package with Pi (for example `pi -e ./packages/hiena-pi` or install the
package into a Pi package settings entry). See `docs/hiena/README.md` for the workflow and `docs/hiena/tools.md`
for tool contracts.
