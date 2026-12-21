# Support — SimoesCTT Tools for Slack

_Draft for Slack Marketplace review. Host at a public HTTPS URL (no login, no
new account needed to get help)._

## Get help

- **Email:** amexsimoes@gmail.com — no account needed. We respond within
  **2 business days**.
- **GitHub issues:** https://github.com/SimoesCTT/slack-app/issues (optional;
  email works without any account).

Include your workspace name, the command you ran, and what you expected.
Never send tokens, signing secrets, or webhook secrets.

## Quick answers

- **Command not found?** The app must be installed in your workspace and the
  bot invited to private channels (`/invite @SimoesCTT Tools`).
- **No alerts?** Check the webhook secret env var is set on the server, the
  agent sends the matching `X-…-Secret` header, and `SLACK_ALERT_CHANNEL_ID`
  (or payload `channel_id`) points at a channel the bot is in. Riemann needs
  8 warmup samples per metric before anomaly alerts (absolute `threshold`
  alerts immediately).
- **Can UniC run my code?** No — by design. `/ctt-unic check` is a static
  check only; run code with the UniC product (https://github.com/SimoesCTT/UniC).
- **Can Constantine move a robot?** No — by design. It displays read-only
  status only; control and safety interlocks stay on the robot.
- **Uninstall:** Workspace settings → Manage apps → SimoesCTT Tools → Remove.
  Installation data is deleted on request (see the privacy policy).

## Full products

ferrilint, Tesseract, Riemann-CTT Reservoir, Watchtower, UniC and
Constantine full versions are linked from the app landing page and README.
