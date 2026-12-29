# SNI-Spoofing-Go

A Go implementation of the [SNI-Spoofing](https://github.com/patterniha/SNI-Spoofing) DPI bypass technique.

This repository provides a local TCP proxy that injects a fake TLS ClientHello with a spoofed SNI during the TCP handshake. The real TLS connection is then relayed, allowing DPI devices to see a decoy SNI while the client continues to talk to the intended target.

Two interfaces share the same proxy core: the **CLI** (`sni-spoofing*`) and an experimental **GUI** (`sni-spoofing-gui*`) — see [GUI (experimental)](#gui-experimental).

<img width="1086" height="753" alt="image" src="https://github.com/user-attachments/assets/9a1881b2-d8bd-4840-83ce-1b7615f08d0f" />


## Quick Usage Guide

### CLI

At minimum, provide `-listen` and `-connect`. Use `-fake-sni` when `-connect` is an IP address.

```bash
./sni-spoofing -listen 127.0.0.1:40443 -connect 104.19.229.21:443 -fake-sni hcaptcha.com -utls firefox
```

Platform-specific notes (CLI only):

- **Linux/OpenWrt:** run as `root` or with `sudo`.
- **macOS:** run with `sudo`; BPF requires root privileges.
- **Windows:** run as Administrator.

### Listen / Connect

- `-listen` sets the local proxy address, e.g. `127.0.0.1:40443`.
- `-connect` sets the upstream server hostname, `IPv4:port`, or a comma-separated list of IPv4s sharing one port, e.g. `104.19.229.21,104.27.195.12:443`.
- `-connect-file` loads an ordered IPv4 list from a file (one IP or `ip:port` per line, `#` comments allowed, capped at 20 IPs) as an alternative to `-connect`.
- `-connect-port` sets the default upstream port (default `443`) for bare IPs in `-connect-file`.

If `-connect` is a hostname, the tool resolves it automatically. If `-connect` uses IPv4 addresses or `-connect-file` is used, `-fake-sni` must be provided.

### Fake SNI and TLS fingerprint

- `-fake-sni` specifies the decoy hostname that DPI should see. Accepts a comma-separated list to rotate across multiple decoys.
- `-utls` selects the ClientHello fingerprint preset.

Common presets:

- `firefox`
- `chrome`
- `edge`
- `safari`
- `ios`
- `qq`
- `360browser`
- `none`

Run `-h` for a full list of supported `-utls` names.

## Configuration (CLI)

You can use CLI flags or a config file. If `-config` is not specified, the CLI loads `./config.ini` automatically when present. CLI flags override config values. The GUI does not use `config.ini`; settings are edited in the app.

Example `config.ini`:

```ini
listen = 127.0.0.1:40443
connect = 104.19.229.21:443
fake-sni = hcaptcha.com
utls = firefox
fake-repeat = 1
fake-delay = 2ms
ack-timeout = 2s
injector = active
enable-fragment = false
split-tls-record = false
fragment-delay = 20ms
sni-chunk = 3
fake-ttl = 0
fake-auto-ttl = 0
fake-bad-checksum = false
fake-bad-ts = false
fake-md5sig = false
fake-noack = false
fake-rst = false
fake-rst-repeat = 1
wrong-seq-offset = 0
```

## Common Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-config` | `./config.ini` if available | Load INI config file |
| `-listen` | none | Local address to accept client connections |
| `-connect` | none | Upstream hostname, `IPv4:port`, or comma-separated IPv4 list (`ip1,ip2:443`) |
| `-connect-file` | none | Path to IPv4 list file (one IP or `ip:port` per line; mutually exclusive with `-connect`) |
| `-connect-port` | `443` | Default upstream port for bare IPs in `-connect-file` |
| `-fake-sni` | hostname from `-connect` | Decoy SNI in the fake ClientHello (comma-separated list supported) |
| `-injector` | `active` (`passive` on macOS) | Injector backend |
| `-fake-repeat` | `1` | Number of fake ClientHello packets |
| `-fake-delay` | `2ms` | Delay before forwarding real traffic (jittered +/-25%) |
| `-fake-ttl` | `0` | Fixed IPv4 TTL for fake packets (`0` = OS default) |
| `-fake-auto-ttl` | `0` | Set fake packet TTL to inferred hop count minus `n` (`0` = off) |
| `-fake-bad-checksum` | `false` | Corrupt TCP checksum on fake packets |
| `-fake-bad-ts` | `false` | Corrupt TCP timestamp option on fake packets |
| `-fake-md5sig` | `false` | Append fake RFC 2385 TCP MD5 signature option to fake packets |
| `-fake-noack` | `false` | Clear TCP ACK flag on fake packets (PSH only; RST only when combined with `-fake-rst`) |
| `-fake-rst` | `false` | Send invalidated fake RST after fake ClientHello (requires at least one invalidation flag) |
| `-fake-rst-repeat` | `1` | Number of fake RST packets when `-fake-rst` is enabled |
| `-wrong-seq-offset` | `0` | Extra negative TCP sequence offset on fake packets |
| `-ack-timeout` | `2s` | Max wait for server response after fake injection |
| `-utls` | `firefox` | TLS fingerprint preset |
| `-enable-fragment` | `false` | Split the real ClientHello across TCP writes (also handles TLS 1.3 HelloRetryRequest second ClientHello) |
| `-split-tls-record` | `false` | Split the real ClientHello into multiple TLS records across SNI (also handles TLS 1.3 HelloRetryRequest second ClientHello) |
| `-fragment-delay` | `20ms` | Delay between fragmented writes |
| `-sni-chunk` | `3` | Max SNI bytes per fragment write (`0` = whole hostname) |
| `-auto-switch` | `false` | Enable active periodic health probes and spoof-verified IP switching across multi-IP pools |
| `-switch-probe-sni` | first `-fake-sni` | Single target hostname used by `-auto-switch` probes to verify real DPI bypass |
| `-switch-probe-interval` | `60s` | Interval between active IP health probes |
| `-switch-max-latency` | `2s` | Max healthy probe latency before testing standby IPs |
| `-test` | disabled | Run built-in method test matrix |
| `-test-extended` | `false` | Include `split-tls-record`, `fake-md5sig`, `fake-rst`, and other newer strategies in `-test` |
| `-test-fast` | `false` | Stop `-test` on the first passing case |
| `-test-requests` | `3` | Keep-alive HTTP requests per passing `-test` case |
| `-skip-preflight` | `false` | Skip preflight IP check in `-test` |

## Multi-IP Failover and Auto-Switch

When you supply multiple IPv4s via comma-separated `-connect` or `-connect-file` (up to 20 IPs, all registered into the OS packet injector once at startup), the proxy stays pinned to IP #1 instead of splitting connections across IPs:

- **Automatic sticky passive failover:** Enabled automatically for explicit multi-IP pools with zero background traffic. After 3 consecutive handshake failures (`dial`, `ACK timeout`, or `unexpected_close`) on the active IP, the proxy puts that IP into exponential backoff (`2m`, `5m`, `15m`) and rotates to the next healthy IP.
- **Opt-in active spoof-verified switching (`-auto-switch`):** Runs a lightweight TLS + HTTP probe through the live injector and fragmentation path every `-switch-probe-interval` (default `60s`). If the active IP fails 2 probes in a row, exceeds `-switch-max-latency` (default `2s`), or hits 3 live handshake failures, the proxy tests standby IPs in order using `-switch-probe-sni` and only promotes an IP that passes real DPI-bypass verification. Existing connections finish on the old IP while new connections use the promoted IP.

Example `config.ini` with `-connect-file` and `-auto-switch`:

```ini
listen = 127.0.0.1:40443
connect-file = ips.txt
connect-port = 443
fake-sni = hcaptcha.com

auto-switch = true
switch-probe-sni = your.domain.com
switch-probe-interval = 60s
switch-max-latency = 2s
```

Set `switch-probe-sni` to a single real target domain (for example, your Cloudflare-proxied domain) rather than your allowed `fake-sni` so pre-switch probes verify actual DPI bypass.

## Injector Modes

`-injector` controls the packet injection backend.

- `active`: default on Linux/Windows.
- `passive`: use a passive observer/injector backend where available. In many cases, passive mode may also offer better performance.

Platform behavior:

- **Linux:** `active` uses nfqueue + raw socket (with `xt_connbytes` handshake-only bypass when available, falling back to full-stream nfqueue), `passive` uses AF_PACKET with header-only BPF capture and link-layer writes.
- **Windows:** `active` uses WinDivert reinjection, `passive` uses WinDivert sniff/send.
- **macOS:** only `passive` is supported by BPF tap and link-layer writes.

## Example Commands

Run the proxy on Linux:

```bash
sudo ./sni-spoofing-linux-amd64 \
  -listen 127.0.0.1:40443 \
  -connect 104.19.229.21:443 \
  -fake-sni hcaptcha.com \
  -utls firefox
```

Run the proxy on Windows (amd64):

```powershell
.\sni-spoofing-windows-amd64.exe -listen 127.0.0.1:40443 -connect 104.19.229.21:443 -fake-sni hcaptcha.com -utls firefox
```

On Windows arm64, use `sni-spoofing-windows-arm64.exe` (same flags). Use the WinDivert DLL that matches your binary architecture.

Run with passive injector mode:

```bash
sudo ./sni-spoofing-linux-amd64 -listen 127.0.0.1:40443 -connect 104.19.229.21:443 -fake-sni hcaptcha.com -injector passive
```

## Docker Usage

Run the official Docker image with host networking and required capabilities:

```bash
docker run --rm -it \
  --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  ghcr.io/aleskxyz/sni-spoofing-go:latest \
  -listen 127.0.0.1:40443 \
  -connect 104.19.229.21:443 \
  -fake-sni hcaptcha.com \
  -utls firefox
```

If Docker is unavailable, Podman can be used alternatively.

## Testing and Validation

Use `-test` to validate the selected upstream IP and fake SNI before normal operation.

```bash
./sni-spoofing-linux-amd64 -test -connect 104.19.229.21:443 -fake-sni hcaptcha.com
```

The test mode performs a preflight check and then runs a small matrix of endpoint combinations. If it reports failures, try a different upstream IP, a different fake SNI, or another `-utls` preset.

Example `-test` output:

```text
Preflight
  external IP: 198.51.100.1
  internal IP: 198.51.100.1
  result: IPs match; running e2e matrix

Matrix
UTLS     Fake-Repeat Fragment Result
none     1           off      PASS
none     1           on       PASS
none     2           off      PASS
none     2           on       PASS
firefox  1           off      PASS
firefox  1           on       PASS
firefox  2           off      PASS
firefox  2           on       PASS
chrome   1           off      PASS
chrome   1           on       PASS
chrome   2           off      PASS
chrome   2           on       PASS
safari   1           off      PASS
safari   1           on       PASS
safari   2           off      PASS
safari   2           on       PASS
ios      1           off      PASS
ios      1           on       PASS
ios      2           off      PASS
ios      2           on       PASS
edge     1           off      PASS
edge     1           on       PASS
edge     2           off      PASS
edge     2           on       PASS

All 24 cases passed.

Press Enter to exit...
```

## Practical Usage Tips

- This is a plain TCP proxy, not an HTTP or SOCKS proxy.
- Use `curl --resolve` to test HTTPS through the local listener while preserving the client hostname.
- The real target hostname comes from the client request, while `-fake-sni` is the decoy seen by DPI.
- If `-connect` is an IP address, supply `-fake-sni` explicitly.

Example test command:

```bash
curl -sSLf --resolve one.one.one.one:40443:127.0.0.1 https://one.one.one.one:40443/ | grep '^\.\.'
```

Expected output:

```text
............................................................
.........1............1............1............1...........
........11...........11...........11...........11...........
.......111..........111..........111..........111...........
......1111.........1111.........1111.........1111...........
........11...........11...........11...........11...........
........11...........11...........11...........11...........
........11...........11...........11...........11...........
........11....ooo....11....ooo....11....ooo....11...........
......111111..ooo..111111..ooo..111111..ooo..111111.........
............................................................
```

## Platforms

| Platform | CLI | GUI |
|----------|-----|-----|
| Linux/OpenWrt | Requires root. Uses nfqueue + raw socket by default. | Normal user at launch; `sudo`/`pkexec` when starting proxy or tests. |
| macOS | Requires sudo. Uses BPF tap and passive injection. | Normal user at launch; elevation when starting proxy or tests. |
| Windows | Requires Administrator. Uses WinDivert. Binaries: `sni-spoofing-windows-amd64.exe`, `sni-spoofing-windows-arm64.exe`. | Normal user at launch; UAC when starting proxy or tests. Binaries: `sni-spoofing-gui-windows-amd64.exe`, `sni-spoofing-gui-windows-arm64.exe`. |

### OpenWrt setup for active injector mode

On OpenWrt, install the required nfqueue packages before running in active injector mode:

```bash
apk update
apk install iptables-mod-nfqueue kmod-nfnetlink-queue
```

## GUI (experimental)

Desktop app ([Wails](https://wails.io) + Svelte) in [gui/](gui/) — English/Persian UI, same proxy core as the CLI. Separate `gui/go.mod` keeps Wails out of the CLI build.

The GUI runs **without** admin at launch. When you **Start** the proxy or **Run test matrix**, it spawns an elevated **helper** process (same binary, `-helper` mode) and talks to it over authenticated localhost TCP. You approve UAC / `sudo` / `pkexec` at that point — typically once per app session, not on every start/stop.

```bash
make deps-linux    # Linux: GTK + WebKit (once)
make gui           # this machine → dist/
make gui-dist      # all GUI targets for this host
```

Go 1.25+, Node 20.19+. `make gui*` installs Wails to `$(go env GOPATH)/bin/wails`. Linux release builds need `-tags webkit2_41` (Ubuntu 24.04+, Debian 13). `gui-linux-arm64` needs an arm64 host, not x86 cross-compile.

Settings are edited in the UI (no `config.ini`). Logs and test results appear in the app; helper diagnostics are appended to `%LOCALAPPDATA%\sni-spoofing-gui\helper.log` on Windows (or the platform user-cache equivalent).

### GUI development (live reload)

From `gui/` after `make install-wails` (or any `make gui*`):

```bash
cd gui
$(go env GOPATH)/bin/wails dev
```

Wails runs the Vite dev server and reloads the UI on frontend changes. Add `$(go env GOPATH)/bin` to `PATH` if you want to type `wails` directly.

**Linux:** install deps with `make deps-linux` first. If `wails dev` fails on WebKitGTK 4.1-only distros, use `wails dev -tags webkit2_41`.

**Windows:** the GUI manifest uses `asInvoker` — run `wails dev` from a normal terminal. Elevation is requested when you start the proxy or run the test matrix in the UI, not at app launch.

**macOS:** install Xcode Command Line Tools ([Wails docs](https://wails.io/docs/gettingstarted/installation)).

## Building

| Location | Contents |
|----------|----------|
| `dist/` | Release binaries |
| `.build/` | Local dev CLI; npm/Wails scratch |

```bash
make build            # .build/sni-spoofing
make dist             # CLI → dist/
make gui-dist         # GUI → dist/ (host-dependent set)
make dist-checksums   # after dist + gui-dist if you want GUI in SHA256SUMS too
make clean
```

**CLI** (`make dist`): `sni-spoofing-windows-amd64.exe`, `sni-spoofing-windows-arm64.exe`, `sni-spoofing-linux-*`, `sni-spoofing-darwin-*` — via `make windows-amd64`, `windows-arm64`, `linux-amd64`, `linux-arm64`, `linux-armv7`, `linux-mipsle`, `linux-mips`, `darwin-amd64`, `darwin-arm64`

**GUI** (`dist/`): `sni-spoofing-gui-linux-amd64`, `sni-spoofing-gui-linux-arm64`, `sni-spoofing-gui-windows-amd64.exe`, `sni-spoofing-gui-windows-arm64.exe`, `sni-spoofing-gui-darwin-universal.zip` — via `make gui-linux-amd64`, `gui-linux-arm64`, `gui-windows-amd64`, `gui-windows-arm64`, `gui-darwin-universal`.

Put `config.ini` next to the **CLI** binary you run, not in `dist/`. The GUI does not read `config.ini`. Run `make help` for all targets.

## License

This project is licensed under the **GNU General Public License v3.0**.

See [LICENSE](LICENSE) for details.

## Original Project

Based on [https://github.com/patterniha/SNI-Spoofing](https://github.com/patterniha/SNI-Spoofing) by [@patterniha](https://github.com/patterniha).
