# zusb-bridge (Rust)

Client-only USB over IP for remote flashing. Forward USB devices from a Linux or Windows access machine to a Linux or Windows use machine so vendor flashing tools recognize them as if they were plugged in locally.

**No relay for USB data.** The access side uses the local USB/IP host (`usbipd` on Linux, `usbipd-win` on Windows) and listens directly; the use side connects by `IP:port` and an 8-character pairing code. An optional **Cloudflare signaling** service can handle the pre-connection rendezvous so the use side only needs the pairing code.

```
[Access client: Linux or Windows]          [Use client: Linux or Windows]
 devices + usbipd/usbipd-win (3240)         usbip + vhci / usbip.exe + usbip-win
      |                                            |
      +------------- wss://IP:9443/ws -------------+
```

## Security

- Pairing code is **never sent**: both sides exchange `scrypt(code, salt)`.
- **Mutual authentication**: both sides HMAC the TLS certificate fingerprint with a code-derived key; a MITM presenting a different certificate fails.
- All traffic is **WSS/TLS** (self-signed certificate, verified via the pairing code).
- With Cloudflare signaling, the access endpoint is authenticated with an **HMAC derived from the code**; Cloudflare never sees the code and cannot substitute another endpoint.

## Downloads (v1.14.1)

Release page: https://github.com/Zoxiang/zusb-bridge/releases/tag/v1.14.1

| Platform | File | Notes |
|---|---|---|
| Linux x86_64 | `zusb-bridge-linux-x86_64` | Access side: root. Use side: `usbip` + `vhci_hcd` |
| Windows x64 | `zusb-bridge-windows-x86_64.exe` | Access side: usbipd-win + administrator. Use side: usbip-win + administrator |

## Platform support

| Access side (shares devices) | Use side (connects devices) |
|---|---|
| **Linux** (root, `usbip` + `usbipd`) | **Linux** (`usbip` client + `vhci_hcd`), **Windows** ([usbip-win](https://github.com/cezanne/usbip-win/releases)) |
| **Windows** ([usbipd-win](https://github.com/dorssel/usbipd-win/releases) + administrator) | **Linux**, **Windows** |

All role combinations are supported: Linux↔Linux, Linux↔Windows, Windows↔Linux,
and Windows↔Windows (usbipd-win host + usbip-win client).

### Linux access side

```bash
sudo apt install -y linux-tools-generic linux-tools-common hwdata
sudo modprobe usbip-host
```

### Windows access side

Install [usbipd-win](https://github.com/dorssel/usbipd-win/releases) (signed MSI,
provides the USB/IP host service on TCP 3240), then run zusb-bridge as
administrator:

```powershell
zusb-bridge.exe access --listen-port 9443 --share 1-1
```

The client uses `usbipd list` / `usbipd bind` / `usbipd unbind` to share devices;
no custom kernel driver is required. Allow inbound TCP 9443 in Windows Firewall
for direct connections.

### Linux use side

```bash
sudo apt install -y linux-tools-generic linux-tools-common hwdata
sudo modprobe vhci-hcd
```

Then run `zusb-bridge use --pair CODE --host IP:9443 --attach 1-1`.

## Quick start

### Access side (Ubuntu, root)

Requirements: `usbip` tools, `usbipd` (auto-started when root).

```bash
sudo apt install -y linux-tools-generic linux-tools-common hwdata
chmod +x zusb-bridge-linux-x86_64
sudo -E ./zusb-bridge-linux-x86_64 access --listen-port 9443 --share 1-1
```

The client prints an 8-character pairing code and the local address (e.g. `192.0.2.10:9443`).

If a device is held by `hdc`/`adb`, stop the holder first (`hdc kill`), otherwise the device resets after export.

On Windows, install usbipd-win first and run the client as administrator. The
client shares devices through `usbipd bind`; if the device is in use, retry with
the **force** option in the UI.

### Use side (Windows)

1. Install the [usbip-win](https://github.com/cezanne/usbip-win/releases) driver (vhci).
2. Run `zusb-bridge-windows-x86_64.exe` (or `zusb-bridge.exe use --pair CODE --host IP:9443 --attach 1-1`).
3. Choose **Device use side**, enter the access address and pairing code, then **Pair** and **Connect**.

### GUI

- **Windows**: run without arguments (or `gui`) to open the **native Rust window**
  (egui/eframe). No browser or WebView is used. Use `gui --web` if you want the
  old browser UI.
- **Linux**: `gui` serves the local web UI and opens the browser.

### Internet use

Forward TCP 9443 to the access machine and enter the public IP on the use side. There is no NAT traversal; both sides behind NAT require port forwarding or a VPN.

## Cloudflare signaling (optional)

When the use side does not know the access machine's address, deploy the
included Worker to your own Cloudflare account (free tier is enough):

```bash
cd cloudflare
npm install
npx wrangler login
openssl rand -hex 32 | npx wrangler secret put PAIR_SALT
npx wrangler deploy
```

Then start the access side with the Worker URL and a public endpoint:

```bash
zusb-bridge access \
  --signal-url https://zusb-bridge-signal.<account>.workers.dev \
  --public-endpoint 203.0.113.10:9443 \
  --share 1-1
```

The use side only needs the pairing code:

```bash
zusb-bridge use \
  --signal-url https://zusb-bridge-signal.<account>.workers.dev \
  --pair ABCD1234 --attach 1-1
```

Cloudflare handles **only the rendezvous before the direct connection**: the
access side publishes its endpoints under `scrypt(code, salt)`, the use side
resolves them, and every endpoint is verified with an HMAC derived from the code.
USB/IP traffic still flows directly between the two clients; it never passes
through Cloudflare. See [cloudflare/README.md](cloudflare/README.md) for the
protocol, deployment details, and security model.

### Route selection

The access side publishes all of its addresses: the configured
`--public-endpoint` plus every non-loopback LAN address. The use side probes the
candidates in parallel and prefers, in order:

1. A **same-subnet LAN address** (using the real interface netmask)
2. Otherwise, the lowest-latency reachable candidate, private or public
3. Loopback/link-local/invalid candidates last; unreachable candidates are
   dropped when at least one candidate answers

So if both devices are on the same LAN, the USB/IP traffic stays on the LAN even
when a public endpoint is configured. If the LAN handshake fails, the client
automatically tries the next candidate.

## Windows native GUI

The Windows build includes a native Rust GUI. Double-click
`zusb-bridge-windows-x86_64.exe` (or run `zusb-bridge.exe gui`) and the window
opens directly; there is no browser redirect. It supports the same access-side
device sharing, use-side pairing, logs, settings and update checks as the web UI.

```powershell
# Native window (default)
zusb-bridge.exe gui

# Optional: old browser UI
zusb-bridge.exe gui --web
```

The access side still needs administrator rights for `usbipd bind`. Run the
executable as administrator, or use `sudo`/elevation for the CLI.

## Install into the root PATH

To avoid typing the full path every time, install the executable into
`/usr/local/bin` (the default sudo `secure_path` includes it):

```bash
zusb-bridge install
```

If the current shell is not root, the command invokes `sudo` automatically. By
default it creates a symlink to the current executable; use `--copy` to copy the
binary instead:

```bash
sudo zusb-bridge install --copy
```

After that:

```bash
sudo zusb-bridge access --listen-port 9443 --share 1-1
sudo zusb-bridge diagnose
```

The symlink keeps pointing at the updated user binary after `zusb-bridge update`.
Use `--prefix <dir>` to install somewhere else.

## Simplified sharing flow

On the access side, list devices by index:

```bash
zusb-bridge list
```

```text
#    BUSID      VID:PID     CLASS            SHARED DEVICE
1    1-1        2207:5000   composite        no     Spacemit "HDC Device"
2    1-10       0e8d:7961   composite        no     MediaTek Inc. Wireless_Device
```

The `SHARED` column only reflects USB/IP export. HDC/ADB devices are shared
through their debug service channel; `share` prints a note and `sessions` shows
the service. USB/IP `SHARED` stays `no` for those devices.

Share by index (or busid):

```bash
zusb-bridge share 1
```

The command shares the device, prints a case-sensitive alphanumeric token and
returns immediately. If no access side is running, it starts one as a detached
background process:

```text
ZUSB15ERehu241btwgNBUv8FlXpVQrNOpwQmKIzvFHgenUMRXSvkpVQgnT
```

The token starts with `ZUSB1` and contains only letters and digits. The use
side decodes it to recover the signaling URL (or direct access address), the
shared WSS port, the pairing code and the device busid. Every share also embeds
a random 128-bit share ID, so two `share` calls never produce the same string.
Because there is no `&` or `://`, it is safe to paste directly into PowerShell
or cmd without quoting.

If the selected device is held by `hdc`/`adb`, or is a known HDC device
(Rockchip `2207:5000`), `share` automatically routes it to the HDC/ADB protocol
channel instead of USB/IP. It starts the HDC/ADB server if it is not running;
no need to kill hdc/adb and no USB driver reset. The token then carries a
service instead of a busid.

Use `--service` to select a protocol service explicitly (the server is started
if needed), or `--usbip` to force USB/IP sharing:

```bash
zusb-bridge share --service hdc
zusb-bridge share --service adb
zusb-bridge share --usbip 1
```

On the use side:

```bash
zusb-bridge connect ZUSB15ERehu241btwgNBUv8FlXpVQrNOpwQmKIzvFHgenUMRXSvkpVQgnT
# alias:
zusb-bridge conn ZUSB1...
```

`connect` decodes the token (including the share ID), pairs through signaling
(with direct fallback), and then either attaches the USB device or starts the
HDC/ADB protocol tunnel. It prints the share ID, the local port and environment
variable and keeps running to hold the tunnel. If the default control port 8322 is busy, it automatically picks a free
port in 8322-8331 and prints the actual URL. No shell quoting is needed because
the token contains only letters and digits. The legacy
`zusb-bridge://connect?...` URL is still accepted for compatibility.

The environment variable printed by `connect` is a hint: set it in the **same
PowerShell window** before running the vendor client:

```powershell
$env:OHOS_HDC_SERVER_PORT = "18710"
hdc list targets
```

`share` uses a running access instance if one exists (it scans ports
8322-8335). If none is running, it starts a detached background access side,
prints the token and exits. The background access side keeps serving the control
API; view it with `zusb-bridge sessions` and stop it with `zusb-bridge stop-all`.

> HDC/ADB devices that reset when USB/IP takes over are routed to the protocol
> channel automatically by `share`, or explicitly with `share --service hdc|adb`.

## HDC/ADB protocol sharing

Instead of exporting a USB device through USB/IP, zusb-bridge can share the
**HDC or ADB debug service** at the protocol level. This avoids the USB/IP
driver handoff that can reset some HDC devices.

On the access side, start the HDC and/or ADB server as usual. zusb-bridge
detects:

- HDC server on `127.0.0.1:8710`
- ADB server on `127.0.0.1:5037`

After pairing, the use side shows a **Debug services** card with **Start**.
Starting a service opens a local TCP listener (default `18710` for HDC,
`15037` for ADB; the actual port is displayed) and forwards it through the
authenticated P2P tunnel.

HDC:

```bash
export OHOS_HDC_SERVER_PORT=<localPort>
hdc list targets
```

ADB:

```bash
export ANDROID_ADB_SERVER_PORT=<localPort>
# or: export ADB_SERVER_SOCKET=tcp:127.0.0.1:<localPort>
adb devices
```

CLI shortcut:

```bash
zusb-bridge use --pair CODE --host IP:9443 --service hdc
zusb-bridge use --pair CODE --host IP:9443 --service adb
```

If the HDC/ADB server starts after pairing, pair again so the service list is
refreshed. The access side does not start these servers itself.

## View current sessions

`sessions` lists every local access/use instance and its shared devices,
services and tunnels:

```bash
zusb-bridge sessions
```

```text
Control API 127.0.0.1:8322
  Role: access
  Pairing code: Z3NHQW34
  Listen: wss://0.0.0.0:9443/ws
  Shared: (none)
  Services: hdc (8710)

Control API 127.0.0.1:8326
  Role: use
  Access side: 10.20.72.27:9443
  Use devices: (none)
  Service tunnel: hdc -> 127.0.0.1:18710
```

Use `zusb-bridge sessions --json` for machine-readable output.

## Stop all sharing and usage

`stop-all` cleans up every local zusb-bridge session on this machine:

```bash
sudo zusb-bridge stop-all
```

It:

- stops every local control API instance found on ports 8322-8335
- unshares exported devices
- detaches imported USB/IP ports
- terminates remaining `access`/`use`/`connect`/`gui` processes

`zusb-bridge stop` stops the configured instance and exits the process; use
`stop-all` when several instances or test ports are running.

## Diagnostic mode

`diagnose` runs one batch report covering the program, USB/IP dependencies,
devices, optional real bind test, network/signaling and update status:

```bash
# Read-only report
zusb-bridge diagnose

# Focus on one device
zusb-bridge diagnose --busid 1-1

# Perform a real bind/unbind test (requires root; may reset the device)
sudo zusb-bridge diagnose --busid 1-1 --test-export

# Machine-readable report
zusb-bridge diagnose --json > report.json

# Skip network checks
zusb-bridge diagnose --no-network
```

The export test records the driver before/after `usbip bind`, checks whether the
device stays exported, captures matching kernel log lines and restores the
device afterwards. If the device disconnects immediately after `usbip-host`
registers, the report marks it as a device-initiated reset and suggests HDC
keepalive, HDC TCP mode or fastboot/Loader mode.

## CLI

```bash
# Access side
zusb-bridge access --listen-port 9443 --share 1-1,1-10
zusb-bridge share 1-10
zusb-bridge unshare 1-1
zusb-bridge list
zusb-bridge code --refresh
zusb-bridge status
zusb-bridge sessions
zusb-bridge stop
sudo zusb-bridge stop-all
zusb-bridge diagnose

# Use side (direct)
zusb-bridge use --pair ABCD1234 --host 192.0.2.10:9443 --attach 1-1
zusb-bridge use --pair ABCD1234 --host 192.0.2.10:9443 --service hdc

# Use side (resolve the access address through Cloudflare signaling)
zusb-bridge use --pair ABCD1234 --signal-url https://zusb-bridge-signal.<account>.workers.dev

# Test a signaling deployment without USB devices
zusb-bridge signal --url https://zusb-bridge-signal.<account>.workers.dev \
  --role access --code ABCD1234 --endpoint 203.0.113.10:9443 --wait 60
zusb-bridge signal --url https://zusb-bridge-signal.<account>.workers.dev \
  --role use --code ABCD1234
```

GUI and CLI share one running instance via the local control API (`127.0.0.1:8322`).

## Update

The client checks GitHub Releases and can install the latest build:

```bash
zusb-bridge update --check   # show the latest version and release notes
zusb-bridge update           # download, verify SHA-256 and install
zusb-bridge update --yes     # install without asking for confirmation
```

The web UI has a **Version and update** card in Settings: check for updates,
read the release notes and install. Restart the program after an update.

Downloads are verified against the release's `SHA256SUMS` before the executable
is replaced. This protects against corrupted or truncated downloads; the trust
anchor is the HTTPS GitHub release itself. The downloaded file is never executed
automatically; you restart the program yourself. If the executable is installed
in a system directory, run the update with the same privileges used to install
it (for example `sudo`).

Release notes for every version are in [CHANGELOG.md](CHANGELOG.md); starting
with v1.3.0, CI also publishes the matching section as the GitHub Release body.

## Build from source

```bash
cargo build --release
```

Windows builds are produced by GitHub Actions (`.github/workflows/release.yml`).

## Troubleshooting

| Symptom | Fix |
|---|---|
| Access side fails to start | Run as root; install usbip tools; ensure usbipd is available |
| Export fails: device occupied | Stop `hdc`/`adb`, then share |
| Pairing fails | Check code, `IP:9443`, firewall/port forwarding |
| attach fails | Install usbip-win driver; run as administrator |
| Device Manager shows unknown device | Preinstall WinUSB/VCP driver |
| Self-signed certificate warning | Expected; the client verifies via the pairing code |
| Windows access: `usbipd bind` fails | Run as administrator; install usbipd-win; close the program using the device or use force |
| Windows access: shared device missing after bind | usbipd may require a reboot after switching drivers; reboot and retry |
| Windows access: no devices | Start the `usbipd` service; run `usbipd list`; reinstall usbipd-win |
| Windows access: `usbipd` not found | Add its install folder to PATH, or set `ZUSB_USBIPD` to the full path of `usbipd.exe` |
| Windows use: attach fails | Install usbip-win driver; run as administrator |

## License

MIT. See [LICENSE](LICENSE).
