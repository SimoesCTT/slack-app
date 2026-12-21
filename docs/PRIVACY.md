# Privacy Policy — SimoesCTT Tools for Slack

_Draft for Slack Marketplace review. Host this at a public HTTPS URL (no
login) and link it from the landing page before submitting. Last updated:
2026-12-22. Publisher: A. Simões (SimoesCTT), Singapore. Contact:
amexsimoes@gmail.com._

## What data is collected

- **Slack slash-command payloads** you send the app: the command text you
  type (e.g. pasted RPM spec text, SQL text, Uni code), plus Slack-supplied
  identifiers (team, channel and user IDs) needed to reply.
- **Webhook reports** your own agents send: metric names/values (Riemann),
  host health figures (Watchtower), and robot status (Constantine).
- **OAuth installation records**: the bot token and workspace ID Slack issues
  when a workspace installs the app, stored server-side to post alerts.
- The app requests only the `commands` and `chat:write` scopes. It does not
  read channel history, files, profiles or email addresses, and it does not
  use Slack data to train any model.

## How data is used

Command text is analysed in memory to produce the reply you see; it is not
sold, shared, or used for advertising. Webhook reports are evaluated against
thresholds to decide whether to post an alert to your configured channel.
Identifiers are used only to route replies and alerts to the right workspace.

## How long data is kept

- Command text: not stored after the reply is sent (transient server logs may
  contain request metadata, never tokens or secrets, and rotate within
  30 days).
- Latest webhook report per metric/host/robot: kept in memory while the
  service runs so `status` commands can show it; it is not written to a
  database and is lost on restart.
- Installation records: kept while the app is installed in your workspace and
  deleted when the app is uninstalled or on request.

## Access, transfer and deletion requests

Email amexsimoes@gmail.com from an address that identifies your workspace.
We will confirm what installation data we hold, provide it, or delete it
(including revoking the bot token) within 30 days, and sooner where the law
requires. Uninstalling the app in Slack also ends its access immediately.

## Security

All endpoints require HTTPS (TLS 1.2+). Slack requests are verified with the
app signing secret; webhooks require a per-tool shared secret. Tokens and
secrets are held in server-side secret storage, never logged, and never
exposed to end users. UniC snippets are never executed; Constantine status
is read-only.

## Changes

Material changes will be posted on this page with a new date before they take
effect for installed workspaces.
