# v2rayNG Family: logs & configs server

This fork (`com.v2ray.ang.family`) adds two things to v2rayNG:

1. **Russian defaults** for fresh installs (see "Defaults" below).
2. **Remote management**: every install reports to `ngmgmt`, a small server that hands out the
   desired configuration and collects state, events, measurements and logs. The administrator (or
   an agent) drives it with the `ngctl` CLI.

```
 phone (v2rayNG Family)                                server <name>:9443 (ngmgmt, SQLite)
 ├─ VPN daemon process ── MgmtAgent ── sync / long-poll ──▶  /v1/sync  /v1/poll  /v1/logs  /v1/results
 │    logcat stream (xray GoLog + app), probes, net events      │
 └─ WorkManager (:bg) ─── MgmtSyncWorker, every 15 min ─────▶   │ profiles + per-device overrides
      (while the VPN is off)                                     ▼
                                                       Mac / agent: ngctl ─▶ /v1/admin/*
```

The app's own traffic is excluded from its VPN, so the phone reaches the server over its physical
network even when the tunnel is broken; that is also why "direct" probes measure the ISP path.
The channel is HTTPS with a 30-year self-signed certificate whose SPKI hash is pinned in the app
and in `ngctl`. Neither checks the host name, so the same key answers under any DNS name or IP (no
CA, no renewals).

### Alerts to the administrator

A person who presses *Something is not working* in the app (event `user_report`) is told that
the administrator was informed, so the server sends that event to Telegram. Off until both keys
are set in `/etc/ngmgmt/config.json` (the token never goes into this repository):

```json
"alerts": {"telegram_bot_token": "<bot token>", "telegram_chat_id": "<chat id>"}
```

Optional: `events` (default `["user_report"]`), `min_interval_sec` (default 120: further presses
from the same device within that time are counted into the next alert, a resent event is
ignored). Sending never delays the device's sync; failures are retried twice and logged without
the token. Check delivery with `ngmgmt alert-test -config /etc/ngmgmt/config.json`.

An invite's progress (link opened, app downloaded, app opened, settings received, VPN on) goes
to the same chat, one message per step; `"invites_off": true` in the `alerts` block stops that.
Two warnings come the same way, each at most once a day: somebody opened a link that is closed,
and a phone showed the app a code that is used, expired or revoked (it then waits for approval
like a phone without an invite).

### Invite links

The device API uses a self-signed certificate that only the apps trust, so invite pages are
served by a second listener with a certificate browsers accept:

```json
"public": {
  "listen": ":<port>",
  "base_url": "https://<server-name>:<port>",
  "cert": "/etc/ngmgmt/public.crt", "key": "/etc/ngmgmt/public.key",
  "contact": "Напишите мне в Telegram"
}
```

`cert`/`key` are read again when the files change, so a renewal needs no restart. Set
`NGMGMT_PUBLIC_CERT` and `NGMGMT_PUBLIC_KEY` in `deploy.env` to the server's browser-trusted
fullchain and key: `deploy.sh` then installs `ngmgmt-public-cert.path`, which copies both files
there (readable by the `ngmgmt` group) now and after every renewal. Open the port in the firewall. The listener serves only `GET /i/<code>` (the page),
`/i/<code>/app.apk` (the app with that invite's code in its signing block; the signature stays
valid because only padding bytes are replaced) and `/i/<code>/status` (the steps reached, for the
page). No admin or device endpoint is reachable through it, and a code the server does not know
gets the same bare 404 as any other path. Requests are rate-limited per address (per /64 for
IPv6), wrong codes more strictly, and at most 24 downloads run at once (6 per invite).
`base_url` is required. If the listener cannot start (a missing certificate, a busy port) the
log says `invite links are OFF` and the device API runs on without it. Other keys:
`android_package`, `app_name`, `app_scheme`, `apk_file_name` (defaults fit the family app),
`no_auto_match`.

### Server addresses

The APK bakes in one URL, normally a DNS name, so the server can move to a new IP by editing the A
record (phones re-resolve within the record's TTL). On top of that the server tells every app its
full address list: `device_urls` in `/etc/ngmgmt/config.json`, sent as agent parameter `mgmt_urls`
(a profile's `telemetry` section may override it). The app tries the list in order, then the
baked URL:

- It moves on to the next address only when no connection was made (DNS failure, refused or timed
  out connect, pin mismatch). Such a request never reached the server, so sending it again is safe.
- An address that failed is tried after the others for 10 minutes.
- A URL typed by hand on the *Remote management* screen is used alone.

So a new name, or the bare IP as a fallback for a phone whose DNS is broken, reaches the phones
without a new APK, as long as the list is published while the old address still works. Set
`NGMGMT_DEVICE_URLS` (space-separated, best first) in `deploy.env`; `deploy.sh` writes it to the
server config on every deploy. `ngctl devices` shows each phone's `mgmt_url`, the address its last
successful request used (apps from 2.3.13-family.5, device info `"mgmt_caps"` includes `"urls"`).
Moving to another server means copying `/etc/ngmgmt/` (keep `tls.key`, or every pin breaks) and
the database.

## Files

| path | what |
|---|---|
| `mgmt/server/` | `ngmgmt` server (Go, pure-Go SQLite) and `cmd/ngctl` CLI |
| `mgmt/server/invite.html`, `public_strings.go` | the invite page and its texts (Russian, English) |
| `mgmt/server/API.md` | API, config-document schema, commands, measurement kinds (also `ngctl help-api`) |
| `mgmt/deploy/` | `deploy.sh` (build + install/upgrade on Moscow), systemd unit, backup script |
| `mgmt/profiles/family.example.json` | example shared profile (the live one stays in `~/.config/ngctl/profiles/`) |
| `mgmt/build-apk.sh` | builds the signed arm64 release APK |
| `mgmt/dashboard/` | local read-only monitoring dashboard (`npm start` → http://127.0.0.1:5280), see its README |
| `V2rayNG/app/src/main/java/com/v2ray/ang/handler/mgmt/` | the app side |
| `V2rayNG/app/src/main/java/com/v2ray/ang/ui/mgmt/` | "Remote management" screen (drawer) |
| `V2rayNG/app/src/main/java/com/v2ray/ang/ui/welcome/`, `ui/update/` | first-run screen of a new install, "App update" screen |

Secrets and infrastructure details live only on the admin Mac in `~/.config/ngctl/` (mode 700):
`config.json` (server URL, admin token, pin), `enroll_token`, `pin`, `deploy.env` (SSH target,
name, device address list),
`profiles/` (live profiles), the release key `v2rayng-family.jks` and its
`signing.properties`. **Back up the release key**: without it the family's installed apps cannot be
updated in place. The server keeps only SHA-256 hashes of the tokens.

## Server operations

- Unit `ngmgmt.service` (user `ngmgmt`, MemoryMax 250M, CPUWeight 20, Nice 5), binary
  `/opt/ngmgmt/ngmgmt`, config `/etc/ngmgmt/config.json`, cert `/etc/ngmgmt/tls.{crt,key}`,
  data `/var/lib/ngmgmt/ngmgmt.db`.
- Daily backup `ngmgmt-backup.timer` 01:45 → `/var/backups/ngmgmt/` (7 kept).
- Retention: logs 14 days / 3M rows, states 30 days, events and measurements 120 days.
- Published APKs: `/var/lib/ngmgmt/apk/` (`apk_dir`), one file per version code. They are not in
  the database backup: publish again from the build after a restore.
- Invite links: a second listener for browsers, off until the `public` block is set (below).
- Upgrade: `mgmt/deploy/deploy.sh` (no flags). First install was `deploy.sh --init`.
- Logs: `journalctl -u ngmgmt`. Health: `curl -k https://<server-name>:9443/healthz`.

## Adding a family member

With an invite link (Android), nothing has to be done after the person starts:

1. Once per app version: build the APK (`mgmt/build-apk.sh`) and publish it:
   `ngctl apk publish <file.apk>`.
2. Prepare the phone before it exists. `ngctl invite create` takes the same things an approval
   and an overrides document would:

   ```
   ngctl invite create mama --greeting "Мама" --profile family \
     --overrides '{"subscriptions":{"items":[{"id":"mama","remarks":"VPN","url":"https://<panel>:2096/sub/<subId>"}]}}'
   ```

   It prints the link (`url`).
3. Send the link. On the phone it opens a page in the person's language (Russian or English)
   that starts the download, explains the install prompts and shows three steps turning green.
   The downloaded APK carries the invite code, so the installed app enrolls as `mama`, already
   approved, with that profile and those overrides. Its first screen has one button: *Turn on
   VPN*; then it asks once to let the app update itself.
4. `ngctl invites` shows how far each phone got (`opened`, `downloaded`, `enrolled`, `applied`,
   `vpn_on`); with alerts configured, each step also arrives in Telegram.

A link works for one phone and for 7 days (`--ttl 3d`, at most 90 days). `ngctl invite revoke`
closes it, `ngctl invite reopen` gives a closed or expired one a new term. If the APK loses its
code on the way (a messenger re-packed the file, the app came from another copy), the page's
*Open the app* button hands the code to the installed app; and a newly installed app that
enrolls without any code within 30 minutes of the download, from the same address, is matched to
that invite when it is the only open one. The Telegram message then says the phone was matched
without a code, with its model: anyone else behind that address who installs the plain app in
that half hour would be matched instead, so check it. `"no_auto_match": true` in the `public`
block turns matching off; a phone that was known before, or that showed some other code, is
never matched.

Without an invite (an iPhone, or the invite listener is off):

1. Build the APK (`mgmt/build-apk.sh`), send it, install it.
2. Open the app once: it enrolls itself and shows "Waiting for the administrator…" under
   *Remote management*.
3. `ngctl devices` → find the new pending device, then:

   ```
   ngctl approve <id-prefix> --name mama --profile family
   ngctl overrides mama put '{"subscriptions":{"items":[{"id":"mama","remarks":"VPN","url":"https://<panel>:2096/sub/<subId>"}]},"select":{"remarks":"Bomboclat"}}'
   ```
4. The phone picks it up within about a minute: a pending phone checks back every minute for
   30 minutes after the app was opened (and every minute while its VPN runs); later it waits for
   the next idle sync (≤ 15 min). It downloads the subscription and selects the server. Tap the
   button once to grant the VPN permission (Android 17 also asks for "nearby devices": Allow);
   "start on boot" is on in the `family` profile. For a fully hands-off setup turn on Android's
   *Always-on VPN* for the app.
5. Optional: *Remote management → Allow network diagnostics* (location "while using the app" +
   phone). Android shows the Wi-Fi name only while the app is open, so reports carry the name
   recorded at the last app open for the same network (`"ssid_source": "cached"`).

## Updating the Android app

Apps from 2.3.13-family.6 on update themselves:

```
ngctl apk publish <file.apk>                       # upload; name and version code are read from the file
ngctl apk announce <version code> --device mama    # try it on one phone first
ngctl apk announce <version code> --profile family # then everyone
ngctl apk announce off --profile family            # stop offering it
```

A phone that learns of a newer version at its next sync downloads it from this server (resumable,
checked against the published size and SHA-256, the package name and the version code) and
installs it without asking once the phone is put away (screen off, no call). The VPN stops for
the few seconds of the install and comes back if it was on; a VPN that was off stays off, also
with *start on boot* set. The server gets an `app_updated` event, or `app_update_failed` with the
reason. `ngctl device <dev>` shows `app_update` (state, installed and target version, `error` or
`last_error`).

What the phone does when it goes wrong: a file that is not what was announced (checksum, package,
version, built for another processor) is reported and not fetched again for a day, unless it is
published again; an unattended install that failed is tried again an hour later, three times in
all, and after that the person is asked to tap *Update now*.

Two things need the person once. Android asks them to allow the app to install updates: the first
screen of a new install asks for it, and an existing phone gets a notification *Allow the VPN app
to update* that opens the right switch. And on Android 11 and older, or when Android refuses a
silent install, the phone shows a notification that opens an *Update now* button instead. With
notifications turned off, the same screen appears when the person opens the app (once a day).

Options of the announcement (`ngctl profile patch family '{"telemetry":{"android_update":{…}}}'`):
`mode` `auto` | `prompt` (always ask with the notification) | `off`, which `apk announce` sets at
every call (`--mode`, `auto` when left out); `unmetered_only`
(download on Wi-Fi only); `stop_vpn_first` (stop the VPN before installing; not needed normally).
`ngctl cmd <dev> update_app` makes one phone try now. An announcement of a version that is not
published is not sent to phones. Invite links serve the version the invite's profile announces,
or the newest published one when it announces none.

A phone with an older app is updated by hand one last time: install the new APK over the old one
(same release key). After an update installed by hand, *start on boot* starts the VPN again within
seconds.

## Debugging recipes

```
ngctl devices                                   # who is online, which network/ISP, VPN on, config in sync
ngctl timeline mama --since 6h                  # state changes, events, probes, warnings in one list
ngctl stats --since 7d --by kind,target,net     # success rate / p50 / p90 per server per access network
ngctl probe mama '{"servers":"group"}'          # direct TCP+TLS, real ping, proxy/direct HTTP, now
ngctl loglevel mama info 30                     # xray access + DNS logs for 30 min (core restarts)
ngctl live mama 20                              # logs every 3 s, sync every minute
ngctl logs mama --since 15m --tag GoLog -f      # follow the core log
ngctl cmd mama exec '{"argv":["ping","-c","5","77.88.8.8"]}' --wait 60
ngctl profile patch family '{"settings":{"pref_mux_enabled":true}}'   # everyone, at next sync
```

DNS: `ngctl dns [mama] --since 24h` shows each core resolver per access network (success rate,
p50/p90, how often it lost the parallel race, filtered answers), the phone's own resolver (uncached
probes of `ya.ru`, `youtube.com` every 15 min — what bypassed apps use), the top errors and failing
domains. The data comes from xray's `dnsLog` (one line per upstream query, every query, at any log
level), turned into `dns` measurements by the server, so `ngctl stats --kind dns --by target,hour`
and `ngctl measurements --kind dns` work too; failed lookups also appear in the timeline.

Core (xray) lines carry xray's own level (`[Error]` → E, `[Warning]` → W), so `--level W` and the
timeline show core errors; the cancelled loser of a parallel DoQ+DoH lookup and the per-core start
banner are stored as D/I.

Commands go `queued` → `sent` → `running` (the phone started it) → `done`/`failed`. Apps from
2.3.13-family.4 on acknowledge each command when they start it, and the server re-sends one still
`sent` after 90 s (up to 5 deliveries), so a command caught in a VPN restart arrives late instead
of never; the phone skips ids it already started. `ngctl cmd`'s output shows `deliveries`. A resent
command can run late (up to its TTL; default 1 h). A probe's
`real_ping` that hangs (a stalled REALITY handshake) is cut off at 2 × `timeout_ms` (≥ 15 s) and
recorded as `error: "timeout"`.

`tcp_connect` / `tls_handshake` failing while `http_direct` to ya.ru works means the path to that
server port is blocked (DPI); `core_delay` failing while the direct probes pass points at the server
or the exit behind it. Measurements carry `net` like `cellular/MTS-AS` or `wifi/MGTS-PPPOE`.

## Defaults (fresh install)

- Domestic DNS `77.88.8.8` (Yandex) instead of AliDNS; local DNS split on (Russian domains resolve
  via Yandex directly, the rest via the remote resolver through the tunnel).
- Routing preset "Russia whitelist" (+ `.ru .su .рф`), domain strategy `IPIfNonMatch` so
  `geoip:ru` also catches Russian-hosted sites on foreign TLDs.
- xray-core TUN instead of hev-socks5-tunnel (hev added ~215 ms per DNS lookup in field tests).
- Per-app bypass for ~50 Russian banking/government/marketplace/carrier apps that refuse to work
  over a VPN (`AppConfig.RU_BYPASS_APPS`).
- Geo files source `runetfreedom/russia-v2ray-rules-dat`; Russia preset listed first.
- Update check looks at this fork's GitHub releases.
