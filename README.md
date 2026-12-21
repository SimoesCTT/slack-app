# SimoesCTT Tools for Slack

Six SimoesCTT ops tools in one Slack app (Bolt for Python): RPM spec audit,
offline SQL-injection pattern analysis, EWMA anomaly alerts, Linux server
health alerts, UniC static check, and read-only robot fleet status.

> **Safety:** UniC is **check-only** in Slack — code is never executed here.
> Constantine is **read-only** — it never controls a robot; safety interlocks
> stay on the robot. Tesseract never fetches URLs or touches a database.

## Commands

| Command | What it does |
|---|---|
| `/ctt-ferrilint audit <spec text>` | Audit pasted RPM spec text: identity fields, plain-HTTP sources, network fetches in `%prep`, dangerous scriptlets, world-writable/setuid modes, hardening flags, `%check`/`%changelog`; 0–100 hygiene score. |
| `/ctt-tesseract analyze <SQL or URL query>` | Offline SQLi pattern triage (tautologies, `UNION SELECT`, `information_schema`, time-delay, stacked queries, double-encoding, …). |
| `/ctt-riemann status\|test\|help` | EWMA residual anomaly detector (alpha 0.2, 8-sample warmup) fed by webhook. |
| `/ctt-watchtower status\|test\|help` | Server health: disk/memory/load thresholds and failed services, fed by webhook. |
| `/ctt-unic check <code>` | Static lexical check of a Uni snippet. `/ctt-unic run` is refused by design. |
| `/ctt-constantine status\|test\|help` | Read-only robot status/fault alerts, fed by webhook. |

Replies are ephemeral. Command names carry the `ctt-` prefix to avoid
collisions, per Slack Marketplace slash-command guidance.

## Alert webhooks

Secret-authenticated (constant-time compare, disabled until the secret env
var is set, 16 KiB body cap). Alerts post to `channel_id` in the payload or
`SLACK_ALERT_CHANNEL_ID`.

```http
POST /webhooks/riemann        X-Riemann-Secret: <secret>
{"metric": "api.latency_ms", "value": 812.5, "team_id": "T…", "channel_id": "C…"}

POST /webhooks/watchtower     X-Watchtower-Secret: <secret>
{"host":"web-1","disk_used_percent":93.2,"memory_used_percent":61.0,
 "load1":3.4,"cpu_count":4,"failed_services":["nginx.service"]}

POST /webhooks/constantine    X-Constantine-Secret: <secret>
{"robot_id":"arm-01","state":"running","battery_percent":73,
 "fault_codes":[],"estop":false}
```

Ready agents: `examples/watchtower-agent.sh`, `examples/constantine-agent.sh`
(secrets from the environment, never printed).

## Run it

You need a Slack workspace you can create apps in and a public HTTPS host
(TLS 1.2+). Full step-by-step: [SUBMISSION.md](SUBMISSION.md).

```sh
docker build -t simoesctt-slack .
docker run -p 3000:3000 --env-file .env -v slack-data:/data simoesctt-slack
```

Secrets come from the environment only (see `.env.example`): signing secret,
client ID/secret for multi-workspace OAuth (or a bot token for single-workspace
dev), and one secret per webhook. Bolt verifies every Slack request signature.
Scopes are least-privilege: `commands` and `chat:write` only — no message
history, no user data.

Tests: `python -m pytest tests -q` (pure logic, stdlib only).

## Original packages

This app is the in-chat first pass / alerting piece. The full products:

- **ferrilint** — Rust RPM/spec/CPIO/ELF security auditor:
  <https://github.com/SimoesCTT/ferrilint> · [Buy on Payhip](https://payhip.com/b/UzBgk)
- **Tesseract CTT** — evidence-driven SQL-injection verification for authorised
  targets: <https://github.com/SimoesCTT/Tesseract-CTT-Rust> · [Buy on Payhip](https://payhip.com/b/25RIu)
- **Riemann-CTT Reservoir** — the full model (this app is a compact EWMA
  detector, not the Reservoir): <https://github.com/SimoesCTT/Riemann-CTT-Reservoir> · [Payhip](https://payhip.com/b/6zHrs)
- **Watchtower** — managed Linux monitoring:
  [S$299/month per server](https://buy.stripe.com/cNi3co6aze4p7ZL1rlbbG06),
  starting with a [Server Audit — S$499](https://buy.stripe.com/aFa3co0Qf3pL1BnfibbbG05)
- **UniC** — pure-Rust, std-only Uni compiler (VM, C, JS, Python, Rust, WASM,
  x86-64): <https://github.com/SimoesCTT/UniC> · [Buy on Payhip](https://payhip.com/b/OZlFm)
- **Constantine** — robotics platform:
  <https://github.com/SimoesCTT/Constantine-Rust-Platform> · [Buy on Payhip](https://payhip.com/b/A96nj) (US$29.99)

Mattermost versions: <https://github.com/SimoesCTT/ferrilint-mattermost-plugin>
(and the matching `*-mattermost-plugin` repos for the other five).

## Privacy & support

Drafts for Marketplace review: [docs/PRIVACY.md](docs/PRIVACY.md),
[docs/SUPPORT.md](docs/SUPPORT.md), landing page [docs/index.html](docs/index.html).
Support: amexsimoes@gmail.com · <https://github.com/SimoesCTT/slack-app/issues>

## Licence

Source-Available Licence 1.0 (see LICENSE). Individual and organisational use
in Slack is permitted; Linux distributions may not package or redistribute it
without prior written permission.
