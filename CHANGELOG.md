# Changelog

All notable changes to zusb-bridge are documented here. GitHub Release notes
are generated from the matching section of this file.

## v1.14.1

- Clarify that HDC/ADB devices are shared through the debug service channel:
  `list` prints a note and `share` prints the routing to stderr.
- The USB/IP `SHARED` column remains `no` for HDC/ADB service shares.

## v1.14.0

- Every `share` token now embeds a random 128-bit share ID, so each share
  produces a different connection string even for the same device and code.
- `connect` prints the share ID; the token format is version 2 and the legacy
  version 1 token is still accepted.

## v1.13.0

- `use` and `connect` automatically pick a free control API port in 8322-8331
  when the configured port is busy, so the HDC/ADB tunnel keeps running even if
  a GUI/access instance already uses 8322.

## v1.12.0

- `share` no longer occupies the foreground: it starts a detached background
  access side when none is running, prints the token and exits.
- Add `zusb-bridge sessions` to list current access/use sessions, shared
  devices, services and service tunnels, with `--json`.
- `share` scans ports 8322-8335 for an existing access instance before starting
  a new one.

## v1.11.0

- Replace the URL-style connection string with a case-sensitive alphanumeric
  token: `ZUSB1` + base62(binary payload).
- The token contains the signaling/access address, shared port, pairing code
  and busid or service; `connect`/`conn` decodes it on the use side.
- The legacy `zusb-bridge://` URL is still accepted for compatibility.

## v1.10.1

- `share` now recognizes HDC devices by VID:PID (Rockchip 2207:5000) even when
  hdc is not holding the device, and starts the HDC/ADB server automatically
  when it is not running.
- `share --service hdc|adb` also starts the server if needed.
- Avoid false hdc/adb process matches in diagnostics by checking the executable
  name instead of the full command line.

## v1.10.0

- Add `zusb-bridge stop-all` to stop every local control API instance on
  ports 8322-8335, unshare exported devices, detach imported ports and
  terminate remaining access/use/connect/gui processes.
- Make `/api/stop` exit the process after stopping, so `zusb-bridge stop`
  frees the listening port.

## v1.9.0

- `share` now detects devices held by hdc/adb and routes them to the HDC/ADB
  protocol channel instead of USB/IP, so hdc/adb no longer need to be killed.
- Add `share --service hdc|adb` and `share --usbip` for explicit selection.
- `connect` starts the protocol service tunnel for `service=` connection strings
  and prints the local port and environment variable.

## v1.8.1

- Add `zusb-bridge install` to place a symlink (or copy) in `/usr/local/bin`,
  so `sudo zusb-bridge` works without typing the full path.
- Automatically re-exec with `sudo` when not running as root.

## v1.8.0

- Add a simplified sharing flow: `list` shows indices, `share <index>` prints a
  connection string, and `connect`/`conn` consumes it.
- The connection string carries the signaling URL, shared port, pairing code and
  device busid; `connect` falls back to the direct address if signaling fails.
- `share` starts an in-process access side when no control API is running.

## v1.7.0

- Add HDC/ADB protocol sharing: the access side detects the HDC and ADB
  servers and the use side forwards them through the authenticated P2P tunnel.
- Add `use --service hdc|adb`, service start/stop API and web/native UI cards.
- This avoids the USB/IP driver handoff that can reset HDC devices.

## v1.6.1

- Make diagnostics role-aware: usbipd service, sysfs and `usbip list` are
  informational or skipped on the use side.
- Add a role check and an install hint for the missing usbip-win client.

## v1.6.0

- Add `zusb-bridge diagnose` for a single batch report: program/config,
  privileges, USB/IP dependencies, devices, holders, network/signaling and updates.
- Add `--busid`, `--test-export`, `--no-network` and `--json`.
- The export test records driver state and kernel log lines, detects
  device-initiated re-enumeration, and restores the device afterwards.

## v1.5.2

- Release the generic `usb` driver before retrying `usbip bind`, fixing devices
  that stay on `usb` instead of `usbip-host`.
- Show the correct "update installed, restart required" message.
- Decode chunked local HTTP responses byte-safely in the native GUI.
- Open the Use tab when the configured role is use.

## v1.5.1

- Avoid polling the device list from the native GUI every two seconds; use the
  status snapshot and refresh explicitly.

## v1.5.0

- Add a native Rust GUI on Windows (egui/eframe) instead of opening a browser.
- Keep the browser UI available with `gui --web`.
- Retry `usbip bind` when a device re-enumerates during export.
- Improve export failure diagnostics with adb/hdc hints.

## v1.4.0

- Publish all access-side LAN addresses alongside the configured public endpoint.
- Prefer a same-subnet LAN route using the real interface netmask; otherwise
  choose the lowest-latency reachable candidate.
- Probe candidates in parallel and drop unreachable ones when possible.
- Fall back to the next candidate automatically if a route fails the handshake.

## v1.3.0

- Check GitHub Releases for a newer version from the CLI and web UI.
- Add `zusb-bridge update` with `--check` and `--yes`.
- Add an **Update** card in the web UI with release notes.
- Verify downloaded binaries with SHA-256 before replacing the executable.
- Publish `SHA256SUMS` and release notes with every release.

## v1.2.2

- Report usbipd's "reboot may be required" hint without failing the share.
- Show the hint on the device in the UI and in the logs.

## v1.2.1

- Windows access side refinements and release metadata.

## v1.2.0

- Windows access side via [usbipd-win](https://github.com/dorssel/usbipd-win):
  enumerate devices with `usbipd list`, share/unshare with `usbipd bind/unbind`.
- Require administrator rights and a running `usbipd` service for Windows access.
- Add Windows doctor checks, a force-share UI option and device-list caching.
- Document usbipd-win prerequisites and update the platform matrix.

## v1.1.0

- Optional Cloudflare signaling for the pre-connection rendezvous.
- Publish the access endpoint under `scrypt(code, salt)` and verify it with an
  HMAC derived from the pairing code.
- Relay AES-256-GCM encrypted signal messages between the two sides.
- Add `--signal-url` to the CLI and a signaling URL field to the web UI.

## v1.0.3

- Cross-platform roles: Linux can be the use side; Windows is use-only.
- Packaging and documentation updates for the Rust client.
