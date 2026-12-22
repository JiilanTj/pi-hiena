# Hiena Chrome Bridge (MV3)

Personal Chrome mode for Hiena. The extension attaches `chrome.debugger` only to tabs the user explicitly shares
from the popup, and relays CDP commands/events to the local Hiena service over a loopback-only WebSocket. It
never reads profile files, cookies, or unshared tabs; unshared tabs' URLs/titles never leave the extension.

## Pair and share (Chrome 136+ on macOS; developer-mode unpacked install)

1. Start the bridge and get a one-time pairing code (valid 10 minutes):

   ```bash
   hiena chrome pair            # default ws://127.0.0.1:7633/extension
   hiena chrome pair --port 7633
   ```

2. Open `chrome://extensions`, enable Developer mode, choose **Load unpacked**, and select this
   `extensions/hiena-chrome` folder.
3. Open the extension popup, enter the printed WebSocket URL and pairing code, and click **Pair**. On success the
   extension stores a per-install token in `chrome.storage.local` and reconnects with it on startup.
4. Navigate to the tab you want the agent to use and click **Share this tab** in the popup. Chrome shows its
   debugging infobar; the tab appears in `browser_tabs` with a `tab_*` handle and works with all browser tools
   (`browser_snapshot`, `browser_click`, `browser_navigate`, `http_send` with `auth: { kind: "browser", tab }`,
   `flow_replay` with `transport: "tab"`, etc.). The service captures network traffic from the shared tab as
   source `browser`.
5. Click **Stop sharing**, close the tab, or detach in Chrome to end sharing. Old `tab_*` handles fail cleanly
   with `tab_not_found`; the service never sees other tabs.

Security notes: only pair with a local Hiena service you started; the bridge binds `127.0.0.1` only. The pairing
code is one-time and expires; tokens are stored hashed in `$HIENA_HOME/chrome-clients.json` (0600). Chrome may
refuse `chrome.debugger.attach` when DevTools is already open on that tab.
