# ESP32-S3-N16R8 Wireless Router (ESP-IDF v5.x / v6.x)

A full ESP-IDF wireless router firmware for **ESP32-S3-N16R8** (16 MB Flash, 8 MB Octal PSRAM) compatible with both **ESP-IDF v5.x** and **ESP-IDF v6.x** (PSA Crypto / Mbed TLS 4.0, GCC 15 `-Werror`, explicit DHCP Option 6). Features a USB Host CDC-ECM Type-C Ethernet uplink with automatic Windows CD-ROM (Zero-CD) bypass, L2 MAC ACLs, L3 IPv4 packet filtering & token-bucket QoS, per-device Wi-Fi data meters and configurable session quotas, DNAT port forwarding, an OpenWRT-style UDP DNS forwarder/adblocker, staged NVS `uci` configuration, ESP-WIFI-MESH Root Host preparation/runtime, and a strictly terminal-controlled OTA-only web server.

The persistent blocklist and adblock data use LittleFS on the dedicated 8 MiB `storage` partition. Tailscale/MicroLink support is also available as an opt-in node or exit node:

```text
tailscale authkey tskey-auth-...
tailscale hostname esp32s3-wrt
tailscale enable 1
tailscale exit 1
tailscale advertise_wan 1
tailscale wan_napt 1
tailscale start
tailscale status
tailscale routes
```

Exit-node mode advertises `0.0.0.0/0` plus the SoftAP and USB-WAN LAN subnets to Tailscale. `tailscale advertise_wan 1` enables the USB-WAN subnet advertisement, and `tailscale wan_napt 1` source-NATs packets entering through WireGuard before forwarding them to the home LAN. Both settings persist in NVS and default to enabled for new configurations. Administrative route approval is still required in the Tailscale/Headscale control plane. Changing these settings refreshes the tunnel routes.

## Hardware Target & Wiring

- **Board**: `ESP32-S3-N16R8` (16 MB QIO Flash + 8 MB Octal PSRAM)
- **USB OTG Host (WAN Uplink)**: `GPIO19` (D-) and `GPIO20` (D+) connected to the Type-C Ethernet adapter.
  - Note: USB Host mode requires **5V VBUS** supplied to the Type-C receptacle (via board VBUS jumper/solder bridge or a 5V boost controlled by `CONFIG_ROUTER_USB_VBUS_GPIO`).
- **UART0 Console**: `GPIO43` (TX) / `GPIO44` (RX) via onboard USB-UART bridge (or external adapter).

## Build & Flash

```bash
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor
```

## Terminal Access (`nc` / `telnet` / UART)

Connect over Wi-Fi (`SSID: ESP32S3-WRT`, `Pass: OpenWrtS3Pass`, Router IP: `192.168.4.1`):

```bash
nc 192.168.4.1 2323
# login: root
# password: esp32s3wrt
```

The same authenticated terminal is available over the Tailscale network. Use
the VPN IPv4 address shown by `tailscale status`:

```bash
nc <tailscale-ip> 2323
```

If the advertised SoftAP subnet route is approved, clients can instead connect
to the router's LAN address while connected to the tailnet. The listener accepts
LAN or Tailscale source addresses only; terminal login is still required.

## Arona Router Assistant

The authenticated terminal can use a Gemini API key from Google AI Studio to analyze
router status and propose safe shell commands:

```text
arona status
arona key set <AI-Studio-key>
arona model gemini-2.5-flash
arona route auto
arona ask Why is the WAN disconnected?
arona run Increase the DHCP pool and diagnose DNS
arona Can you add example.com to the blocklist?
arona key clear
```

The key, model, and API route are stored in NVS. Gemini requests run on the S3;
`arona route auto` is the default and `arona route s3` explicitly selects the same
local route. `arona status` shows the selected route and target.
Gemini's HTTPS/TLS workload runs on the S3 and can increase memory pressure while
Tailscale is active.
`arona ask` is diagnostic and does not execute commands. `arona run` limits Gemini
to a vetted command allowlist and asks for explicit confirmation for each
proposed command. Each command can be approved,
skipped, approved for all remaining commands, or cancelled. Credentials and destructive commands are
never included in the allowlist. The Gemini API call requires working WAN/DNS
connectivity and HTTPS access. Its TLS client trusts the self-signed Google Trust
Services GTS Root R1 and R4 certificates embedded in the firmware. Questions about
connected Wi-Fi client counts include a current count in the assistant context; this
is not a count of every wired or downstream LAN device.

Arona can also propose `task add` commands; `arona run` asks for confirmation before
saving them. A confirmed task runs automatically when due.

### Scheduled task queue

The authenticated terminal can schedule one-shot or daily router-command scripts
using a 24-hour clock time in Philippine time (PHT).
Jobs are stored in NVS and survive reboot. The router must have synchronized its
clock through SNTP before adding or running tasks; tasks that become due while the
router is offline run once time synchronization is available. Daily jobs skip
missed days and remain anchored to the selected clock time.
`task list` shows each active task's persisted run count and the total number of
scheduled executions, including completed one-shot tasks. Counts are saved before
each execution starts. Existing tasks are retained when upgrading, but their new
per-task counts start at zero.
If power is lost while a command sequence is running, that due job may run again
after reboot; scripts should therefore use repeat-safe operations where possible.

```text
task add 18:30 once "sysinfo; dns block list"
task add 06:15 daily "sta list"
task list
task cancel 1
```

The time must be `HH:MM` from `00:00` to `23:59`. `once` runs at the next
occurrence of that time; `daily` repeats at the same time each day. A script is
limited to eight semicolon-separated, supported router commands and 255 bytes.
Execution results are written to the system log
(`logread`). It is not a general POSIX shell: pipes, redirection, loops, arbitrary
programs, credentials, and nested task/Arona commands are not supported. Commands
use the same vetted set available to Arona, and the task queue holds at most eight
jobs.

### Sending router system information to Blynk with a NodeMCU ESP8266

The router sends a line of system telemetry over UART1 every 30 seconds. Defaults
are 9600 baud, 8-N-1, S3 TX GPIO17 and RX GPIO18. UART is bidirectional so the
router can provision the NodeMCU and synchronize its DNS rules. Connect the pins
crossed:

| ESP32-S3 router | NodeMCU ESP8266 |
| --- | --- |
| GPIO17 TX | D5 / GPIO14 RX |
| GPIO18 RX | D6 / GPIO12 TX |
| GND | GND |

UART RX/TX are 3.3 V logic. Do not connect 5 V to either RX pin. UART pins and
baud can be changed under the router project's `Router Configuration` menu; keep
the NodeMCU sketch baud in sync. At boot and after Wi-Fi settings are committed,
the S3 sends the current SSID/password and network settings over UART. The
NodeMCU keeps credentials in RAM and reconnects automatically; it does not log
or persist them. If either board restarts, the NodeMCU requests provisioning
again. The S3 assigns it a stable address outside the DHCP pool and configured
static leases (the default router configuration gives it `192.168.4.2`).

The NodeMCU also runs a UDP DNS sinkhole at that address. It mirrors the S3's
active DNS block rules (up to 32) over UART and forwards other queries to
`1.1.1.1`, retrying `8.8.8.8`. Updating rules with `dns block add` or
`dns block del` synchronizes them to the NodeMCU. Extra domains that exist only
in the S3's bulk LittleFS list are not mirrored. Wi-Fi clients continue using the
S3's existing DNS proxy and blocklist; set a device's DNS manually to the
NodeMCU address if you want it to use the second sinkhole. The NodeMCU resolver
serves UDP DNS; TCP fallback for oversized DNS responses is not supported.

Open [the NodeMCU sketch](./nodemcu_blynk/NodeMCU_Blynk/NodeMCU_Blynk.ino) in
Arduino IDE, install the **Blynk** library, select
**NodeMCU 1.0 (ESP-12E Module)**, and fill in the Blynk template ID, template
name, and device auth token at the top of the sketch. Create Blynk datastreams
for these virtual pins:

| Pin | Value |
| --- | --- |
| V0 | Router uptime (seconds) |
| V1 | Firmware version (text) |
| V2 | Free internal heap (bytes) |
| V3 | Free PSRAM (bytes) |
| V4 | USB WAN link (1 = up, 0 = down) |
| V5 | USB WAN IP address (text) |
| V6 | USB WAN received bytes |
| V7 | USB WAN transmitted bytes |
| V8 | DNS queries |
| V9 | Blocked DNS queries |
| V10 | NodeMCU DNS queries |
| V11 | NodeMCU blocked DNS queries |
| V12 | NodeMCU DNS server IP address (text) |

The S3's system telemetry populates V0-V9, while the NodeMCU's own DNS counters
and resolver address populate V10-V12. The NodeMCU needs internet access through
the router's WAN to connect to Blynk Cloud.

To allowlist the NodeMCU on the router, open Arduino IDE's Serial Monitor at
115200 baud and reset the board. On startup it prints its Wi-Fi station MAC
address as `NodeMCU station MAC: ...`.

### Using the NodeMCU sinkhole from Tailnet

The NodeMCU is not itself a Tailscale peer. It is reachable through the S3's
advertised SoftAP subnet route. Start Tailscale on the S3 and approve its LAN
route in the Tailnet admin console (the default subnet is `192.168.4.0/24`).
Then add the NodeMCU DNS IP shown in the S3 log or Blynk V12 as a nameserver in
the Tailnet DNS settings. Tailnet clients must accept the S3 subnet route; enable
DNS override in Tailnet settings if this should be the default resolver for all
Tailnet queries. The S3's existing Wi-Fi DHCP DNS setting is unchanged.

The resolver listens on UDP port 53 on the private SoftAP network; do not expose
that port through a WAN port-forward.

## Key Terminal Workflows

### Router configuration

The firmware is configured through the authenticated terminal (not the OpenWrt LuCI web interface). Changes made with `uci set` are staged; `uci commit` persists and applies the LAN/Wi-Fi configuration. Admin and Wi-Fi credentials can be changed without exposing them in `uci show`:

```text
uci set system.admin_user admin
passwd <new-admin-password>
uci set wireless.ap_ssid "ルーター"
uci set wireless.ap_pass <new-wifi-password>
uci set network.lan_ip 192.168.10.1
uci set network.lan_mask 255.255.255.0
uci set dhcp.start 192.168.10.100
uci set dhcp.end 192.168.10.199
uci set dns.proxy 1
uci set dns.upstream1 1.1.1.1
uci set dns.upstream2 8.8.8.8
uci commit
```

The SSID accepts valid UTF-8, including Japanese characters, and is limited to 32 **bytes** (not 32 Unicode characters). Quote an SSID if it contains spaces. If your terminal/serial program converts Japanese input to `?`, enter its UTF-8 bytes with `\xHH` escapes instead; for `ルーター`:

```text
uci set wireless.ap_ssid "\xE3\x83\xAB\xE3\x83\xBC\xE3\x82\xBF\xE3\x83\xBC"
uci commit
```

The AP password is 8-63 characters, or empty for an open network.

**DHCP limits:** the pool must be within the LAN subnet and exclude the network, broadcast, and router addresses. Its size is limited to 100 addresses; the DHCP server and SoftAP allow at most 10 simultaneous Wi-Fi clients. Up to 16 static host entries are supported. Changing the LAN address will move the terminal to the new address. `uci revert` discards staged changes; `uci show staged` previews them.

DNS proxy mode serves local router/static-host names, applies the domain blocklist, and forwards queries to `dns.upstream1`, retrying `dns.upstream2` if the primary does not answer. When proxy mode is disabled, clients are offered the configured upstream DNS addresses directly. Configure a static WAN with `uci set wan.dhcp 0`, `uci set wan.static_ip <address>`, `uci set wan.static_mask <mask>`, and `uci set wan.static_gw <gateway>`, commit, then run `usb rebind` to apply it to the USB Ethernet adapter. Use `uci set wan.dhcp 1` to return to DHCP. `sysinfo` shows USB WAN RX/TX counters; `usb status` includes detailed link and error counts.

### Per-device data meters and limits

The `data` terminal commands meter Wi-Fi upload and download bytes per connection. Session usage resets on reconnect; per-device caps and exemption settings persist. Limits are in MiB, are staged like other UCI settings, and take effect after `uci commit`. Reaching a cap blocks that device's traffic until it reconnects or its limit/enforcement setting changes. Limit enforcement is off by default; meters continue while enforcement is off. `data meter 0` disables all metering and quota enforcement; counters pause until metering is enabled again.

```text
data limit aa:bb:cc:dd:ee:ff 1024
data exempt aa:bb:cc:dd:ee:ff 1
data meter 1
data enable 1
uci commit
data list
sta list
```

`data exempt <mac> 1` bypasses that device's cap while keeping its meter active; use `0` to remove the exemption. `data clear <mac>` removes its cap. `data enable` toggles per-device quota enforcement, while `data meter` toggles the entire metering/enforcement extension. The equivalent staged UCI keys are `traffic.metering_enabled`, `traffic.enabled`, `traffic.device.<mac>.limit_mb`, and `traffic.device.<mac>.exempt`. Up to 10 devices can have a limit or exemption configured.

1. **USB CDC-ECM & CD-ROM Bypass Diagnostics**:
   ```text
   usb status
   usb skip_cdrom 1
   usb rebind
   ```
2. **MAC Filtering (ACLs) & L3 Firewall / Port Forwarding**:
   ```text
   acl add aa:bb:cc:dd:ee:ff laptop
   acl mode allow
   fw rule add drop tcp any any 23 0 block_telnet
   fw rule add drop tcp 192.168.4.0/24 any 23 0 block_subnet_telnet
   fw portmap add tcp 8080 192.168.4.10 80 web_srv
   ```
   Firewall source and destination selectors accept IPv4 CIDR notation (for example
   `192.168.4.0/24`); omit the prefix for a single host or use `any` for all addresses.
   Add permitted clients before enabling allow mode. If the command is run from Wi-Fi, the active administrator station is added automatically to prevent a lockout.
3. **Strictly Terminal-Controlled OTA Web Server**:
   ```text
   ota server start 8080 300
   # Open http://192.168.4.1:8080/ and upload the firmware .bin after signing in.
   ota server stop
   ```
   OTA uses the dual 4 MiB slots in `partitions.csv`. The new image remains pending for one hour after startup; any reset in that window (including a manual reboot or power loss) causes the bootloader to return to the previous image. Keep the device powered and allow the hour-long health window to finish. Rollback requires the rollback-enabled bootloader; a one-time serial/full flash updates the bootloader because OTA uploads only an application image. Basic Auth is sent over plain HTTP, so only expose this temporary server on a trusted LAN.
4. **Prepare & Launch Mesh Root Host**:
   ```text
   mesh config id 77:52:54:53:33:01
   mesh config channel 6
   mesh config max_layer 6
   mesh config topology tree
   mesh config ap_auth wpa2
   mesh config ap_pass MeshHostS3Secret
   mesh prepare
   mesh start
   mesh topology
   ```
