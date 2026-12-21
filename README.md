# XRay One

A light web panel that sits beside a headless Xray core: inbounds, clients, subscriptions and middle-server tunnels, with Xray's own `config.json` as the only source of truth.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/sahand363/xrayone/main/install.sh)
```

Run it as root. It installs the panel on a free random port with a secret path and a random password, prints the panel address and login, offers to install Xray if it is missing, then opens the SSH menu.

![XRay One panel](docs/panel.png)

## Features

- **Works beside Xray.** Finds the running Xray, its version, service and real config file. Inbounds made by hand or by other tools show up as they are; key order and unknown fields are kept.
- **Changes apply live.** Adding, editing or removing an inbound or client goes through the Xray API without a restart, so other users stay connected. Other changes are checked with `xray run -test`, backed up, and rolled back if Xray does not come up.
- **Inbounds:** quick setup presets (VLESS REALITY / TLS / Encryption, Hysteria2, Shadowsocks 2022, SOCKS, HTTP, WireGuard) or a full add/edit form, free-port check, certificates already on the server, folders.
- **Hysteria2** with optional Salamander obfs: hides the QUIC fingerprint; the password goes into share links and subscriptions.
- **Clients:** one name across many inbounds, expiry, traffic limit, start counting at first connection, monthly reset, daily usage chart, rename that keeps the subscription link.
- **Subscriptions:** `/sub/<token>` for apps and a subscription page for browsers (usage, configs, QR codes, 15 languages). Optional extra addresses and a mirror on a middle server.
- **Middle-server tunnels:** user → middle server → this server. 11 methods (WS, XHTTP, REALITY, Direct, WireGuard, mKCP, Hysteria 2, GRE, FRP, Backhaul, SSH) that rotate when one gets blocked, plus a reverse path, data probe and speed test on every method.
- **Unblocker:** DNS + SNI proxy for chosen sites, only for activated client IPs.
- **WARP** for chosen sites or inbounds, **BBR** switch, **Xray install and update** from the panel.
- **Backup / move server**, panel rescue, redacted debug file.
- Live traffic, CPU and RAM charts; themes (Classic, X1, X1 Violet, X1 Mint; light, dark, black); UI in 15 languages.

## Requirements

- Linux, x86_64 or arm64, with systemd and root access.
- Xray-core. The installer and the SSH menu install the official release if it is missing.
- For TLS inbounds and the WS/XHTTP tunnel: a domain pointing at the server. The SSH menu gets a Let's Encrypt certificate (renewed automatically) or reuses one already on the server.
- Some features need a newer Xray: Hysteria2 inbounds (and their obfs) and the Hysteria 2 tunnel 26.3.27+; the mKCP, Direct and GRE tunnels 26.6.1+. The panel tells you when an update is needed.

## Middle server (tunnel) quick start

1. On the main server's panel, open **Tunnel** → **New middle server**. Give it a name and pick a starting method (any one works; WS is the default).
2. Copy the install command it shows and run it as root on the middle server. It is valid for 24 hours and void once the server connects. With the middle server's SSH address and password you can use **Deploy over SSH** instead.
3. When the card turns **Connected**, open **Inbounds** → **⇄ Tunnel** on an inbound and tick the middle servers it should use. Each one gets its own link, and users connect to the middle server.

If the running method gets blocked, the middle server moves to the next method in its pool by itself. On the middle server, `xray-one` opens its own menu: connect or switch main server, ports, restart, logs, subscription mirror, debug file, uninstall.

## SSH menu

Run `xray-one` on the server any time:

| | |
|---|---|
| 1 | Username / password |
| 2 | Panel port |
| 3 | Secret path |
| 4 | SSL certificate (Let's Encrypt, reuse an existing one, or off) |
| 5 | Access & link address |
| 6 | Install / update Xray |
| 7 | Restart panel |
| 8 | Logs |
| 9 | Update XRay One |
| 10 | Uninstall XRay One |
| 11 | Backup / restore (moving to a new server) |
| 12 | Panel rescue (domain / SSL / Cloudflare broken) |
| 13 | Debug file (no keys or UUIDs, to share) |

The same from the command line: `xray-one update | install-xray | backup [FILE] | restore FILE | rescue | debug [FILE] | detect | version | uninstall`.

## Update and uninstall

- **Update:** `xray-one update` (or menu 9). It downloads the latest release and checks it against `SHA256SUMS`. Middle servers update when you run their install command again.
- **Uninstall the panel:** `xray-one uninstall` (or menu 10). Xray and its config stay as they are.
- **Uninstall a middle server:** `xray-one uninstall -y` on that server.

## Building

```bash
CGO_ENABLED=0 go build -o xray-one .
```

Needs Go 1.26 or newer (see `go.mod`). Releases are built by GitHub Actions for linux amd64 and arm64 when a `v*` tag is pushed. After editing `i18n/*.json`, run `python3 i18n/build.py`.

## فارسی (خلاصه)

XRay One یک پنل وب سبک است که کنار هسته‌ی Xray کار می‌کند و `config.json` خود Xray را تنها منبع حقیقت نگه می‌دارد. برای نصب، دستور بالای همین صفحه را با کاربر root اجرا کنید؛ آدرس پنل و رمز ورود نمایش داده می‌شود و بعد منوی SSH باز می‌شود. هر وقت خواستید `xray-one` را اجرا کنید.

- تغییر اینباندها و کاربرها بدون ری‌استارت Xray و به‌صورت زنده اعمال می‌شود.
- تونل از طریق سرور میانی: در تب «تونل» سرور میانی بسازید، دستور نصب را روی سرور میانی اجرا کنید و بعد در اینباند گزینه‌ی «تونل» را بزنید.
- Hysteria2 با رمز اختیاری Salamander برای پنهان کردن اثر انگشت QUIC؛ همه‌ی کلاینت‌ها باید همان رمز را داشته باشند.
- رابط کاربری فارسی هم دارد (از دکمه‌ی زبان بالای صفحه).
