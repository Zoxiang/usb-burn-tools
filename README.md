# zusb-bridge (Rust)

Client-only USB over IP for remote flashing. Forward USB devices from an Ubuntu machine to Windows so vendor flashing tools recognize them as if they were plugged in locally.

**No relay for USB data. No daemon.** The access-side client listens directly; the use-side client connects by `IP:port` and an 8-character pairing code. An optional **Cloudflare signaling** service can handle the pre-connection rendezvous so the use side only needs the pairing code.

```
[Ubuntu access client]                      [Windows use client]
 devices + usbipd (3240)                     usbip.exe + usbip-win driver
      |                                            |
      +------------- wss://IP:9443/ws -------------+
```

## Security

- Pairing code is **never sent**: both sides exchange `scrypt(code, salt)`.
- **Mutual authentication**: both sides HMAC the TLS certificate fingerprint with a code-derived key; a MITM presenting a different certificate fails.
- All traffic is **WSS/TLS** (self-signed certificate, verified via the pairing code).
- With Cloudflare signaling, the access endpoint is authenticated with an **HMAC derived from the code**; Cloudflare never sees the code and cannot substitute another endpoint.

## Downloads (v1.1.0)

Release page: https://github.com/Zoxiang/zusb-bridge/releases/tag/v1.1.0

| Platform | File | Notes |
|---|---|---|
| Linux x86_64 (access side) | `zusb-bridge-linux-x86_64` | Run as root (`sudo -E`) |
| Windows x64 (use side) | `zusb-bridge-windows-x86_64.exe` | Run as administrator for attach |

## Platform support

| Access side (shares devices) | Use side (connects devices) |
|---|---|
| **Linux** (root, `usbip` + `usbipd`) | **Linux** (`usbip` client + `vhci_hcd`), **Windows** ([usbip-win](https://github.com/cezanne/usbip-win/releases)) |
| **Windows** | Not supported as an access side: Windows has no USB/IP host driver (usbip-win is a client only) |

Both ends can be Ubuntu, or one Ubuntu and one Windows (Ubuntu as access, Windows as use).
Two Windows machines cannot form a pair because neither can export devices.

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

### Use side (Windows)

1. Install the [usbip-win](https://github.com/cezanne/usbip-win/releases) driver (vhci).
2. Run `zusb-bridge-windows-x86_64.exe` (or `zusb-bridge.exe use --pair CODE --host IP:9443 --attach 1-1`).
3. Choose **Device use side**, enter the access address and pairing code, then **Pair** and **Connect**.

### GUI

Run without arguments (or `gui`): the client serves a local web UI and opens the browser.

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
access side publishes its endpoint under `scrypt(code, salt)`, the use side
resolves it, and the endpoint is verified with an HMAC derived from the code.
USB/IP traffic still flows directly between the two clients; it never passes
through Cloudflare. See [cloudflare/README.md](cloudflare/README.md) for the
protocol, deployment details, and security model.

## CLI

```bash
# Access side
zusb-bridge access --listen-port 9443 --share 1-1,1-10
zusb-bridge share 1-10
zusb-bridge unshare 1-1
zusb-bridge list
zusb-bridge code --refresh
zusb-bridge status
zusb-bridge stop

# Use side (direct)
zusb-bridge use --pair ABCD1234 --host 192.0.2.10:9443 --attach 1-1

# Use side (resolve the access address through Cloudflare signaling)
zusb-bridge use --pair ABCD1234 --signal-url https://zusb-bridge-signal.<account>.workers.dev

# Test a signaling deployment without USB devices
zusb-bridge signal --url https://zusb-bridge-signal.<account>.workers.dev \
  --role access --code ABCD1234 --endpoint 203.0.113.10:9443 --wait 60
zusb-bridge signal --url https://zusb-bridge-signal.<account>.workers.dev \
  --role use --code ABCD1234
```

GUI and CLI share one running instance via the local control API (`127.0.0.1:8322`).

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

## License

MIT. See [LICENSE](LICENSE).
