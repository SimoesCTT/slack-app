"""SimoesCTT tools for Slack — one app, six slash commands + alert webhooks.

Bolt for Python verifies every Slack request with the signing secret
(X-Slack-Signature HMAC). Secrets come from the environment only.
UniC is check-only (never executes code). Constantine is read-only.
"""
import hmac
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import logic  # noqa: E402

from flask import Flask, jsonify, request  # noqa: E402
from slack_bolt import App  # noqa: E402
from slack_bolt.adapter.flask import SlackRequestHandler  # noqa: E402

MAX_BODY = 16 * 1024
_lock = threading.Lock()
_series = {}        # (team, metric) -> logic.Series
_watchtower = {}    # (team, host) -> report dict
_constantine = {}   # (team, robot) -> report dict
MAX_KEYS = 200


def _bolt_app():
    signing_secret = os.environ["SLACK_SIGNING_SECRET"]
    client_id = os.environ.get("SLACK_CLIENT_ID")
    client_secret = os.environ.get("SLACK_CLIENT_SECRET")
    if client_id and client_secret:
        # Multi-workspace (Marketplace) mode: OAuth v2 with state parameter,
        # per-workspace installation storage. Tokens are never logged.
        from slack_bolt.oauth.oauth_settings import OAuthSettings
        from slack_sdk.oauth.installation_store.file import FileInstallationStore
        from slack_sdk.oauth.state_store.file import FileOAuthStateStore
        data_dir = os.environ.get("SLACK_DATA_DIR", "/data")
        oauth = OAuthSettings(
            client_id=client_id, client_secret=client_secret,
            scopes=["commands", "chat:write"],
            installation_store=FileInstallationStore(base_dir=data_dir),
            state_store=FileOAuthStateStore(expiration_seconds=600, base_dir=data_dir),
        )
        return App(signing_secret=signing_secret, oauth_settings=oauth,
                   token_verification_enabled=False)
    # Single-workspace dev mode: fixed authorize result for the one bot token.
    # Request signing is still verified by Bolt on every request.
    from slack_bolt.authorization import AuthorizeResult
    token = os.environ["SLACK_BOT_TOKEN"]
    def authorize(enterprise_id, team_id, user_id, **_kw):
        return AuthorizeResult(enterprise_id=enterprise_id, team_id=team_id,
                               bot_token=token, user_id=user_id)
    return App(signing_secret=signing_secret, authorize=authorize,
               token_verification_enabled=False)


bolt = _bolt_app()
flask_app = Flask(__name__)
handler = SlackRequestHandler(bolt)

HELP = {
    "ctt-ferrilint": "`/ctt-ferrilint audit <spec text>` — audit pasted RPM spec text. `/ctt-ferrilint help`",
    "ctt-tesseract": "`/ctt-tesseract analyze <SQL or URL query>` — offline SQLi pattern analysis; never fetches URLs.",
    "ctt-riemann": "`/ctt-riemann status|test|help` — EWMA anomaly detector fed by the signed webhook.",
    "ctt-watchtower": "`/ctt-watchtower status|test|help` — server health alerts from the signed webhook.",
    "ctt-unic": "`/ctt-unic check <code>` — static check only; code is never executed in Slack.",
    "ctt-constantine": "`/ctt-constantine status|test|help` — read-only robot fleet status; never controls a robot.",
}


def _team(body):
    return (body or {}).get("team_id", "single")


def _reply(ack, respond, text):
    ack(text=text, response_type="ephemeral")


@bolt.command("/ctt-ferrilint")
def cmd_ferrilint(ack, respond, command):
    text = (command.get("text") or "").strip()
    sub, _, rest = text.partition(" ")
    if sub.lower() == "audit" and rest.strip():
        _reply(ack, respond, logic.format_spec_report(logic.audit_spec(logic.strip_code_fence(rest))))
    else:
        _reply(ack, respond, HELP["ctt-ferrilint"])


@bolt.command("/ctt-tesseract")
def cmd_tesseract(ack, respond, command):
    text = (command.get("text") or "").strip()
    sub, _, rest = text.partition(" ")
    payload = rest if sub.lower() == "analyze" else text
    if payload.strip() and sub.lower() != "help":
        _reply(ack, respond, logic.format_sql_report(logic.analyze_sql(payload.strip())))
    else:
        _reply(ack, respond, HELP["ctt-tesseract"])


@bolt.command("/ctt-riemann")
def cmd_riemann(ack, respond, command, body):
    sub = (command.get("text") or "help").strip().lower()
    if sub == "test":
        s = logic.Series()
        for v in [100, 101, 99, 100, 102, 98, 100, 101, 99, 100]:
            logic.observe(s, v)
        obs = logic.observe(s, 900)
        _reply(ack, respond, logic.format_riemann_alert("synthetic.latency_ms", 900, obs)
               if obs["alert"] else "Synthetic spike did not alert (unexpected).")
    elif sub == "status":
        team = _team(body)
        with _lock:
            rows = [f"• `{m}`: n={s.count} mean={s.mean:.4g} last={s.last:.4g}"
                    for (t, m), s in _series.items() if t == team]
        _reply(ack, respond, "*Riemann status* (EWMA alpha 0.2, warmup 8)\n" +
               ("\n".join(rows) if rows else "No metrics tracked yet; POST samples to the webhook."))
    else:
        _reply(ack, respond, HELP["ctt-riemann"])


@bolt.command("/ctt-watchtower")
def cmd_watchtower(ack, respond, command, body):
    sub = (command.get("text") or "help").strip().lower()
    if sub == "test":
        r = {"host": "synthetic", "disk_used_percent": 95, "memory_used_percent": 61,
             "load1": 3.4, "cpu_count": 4, "failed_services": ["nginx.service"]}
        _reply(ack, respond, logic.format_watchtower(r, logic.evaluate_watchtower(r)))
    elif sub == "status":
        team = _team(body)
        with _lock:
            rows = [logic.format_watchtower(r, logic.evaluate_watchtower(r))
                    for (t, _h), r in _watchtower.items() if t == team]
        _reply(ack, respond, "\n\n".join(rows) if rows else "No host reports yet; POST to the webhook.")
    else:
        _reply(ack, respond, HELP["ctt-watchtower"])


@bolt.command("/ctt-unic")
def cmd_unic(ack, respond, command):
    text = (command.get("text") or "").strip()
    sub, _, rest = text.partition(" ")
    if sub.lower() == "check" and rest.strip():
        _reply(ack, respond, logic.format_unic_check(logic.strip_code_fence(rest)))
    elif sub.lower() == "run":
        _reply(ack, respond, "UniC in Slack is check-only: code is never executed here. "
                             "Use `/ctt-unic check <code>`, or run it with the UniC product.")
    else:
        _reply(ack, respond, HELP["ctt-unic"])


@bolt.command("/ctt-constantine")
def cmd_constantine(ack, respond, command, body):
    sub = (command.get("text") or "help").strip().lower()
    if sub == "test":
        r = {"robot_id": "synthetic-arm", "state": "fault", "battery_percent": 12,
             "fault_codes": ["X1"], "estop": False}
        _reply(ack, respond, logic.format_constantine(r, logic.evaluate_constantine(r)))
    elif sub == "status":
        team = _team(body)
        with _lock:
            rows = [logic.format_constantine(r, logic.evaluate_constantine(r))
                    for (t, _id), r in _constantine.items() if t == team]
        _reply(ack, respond, "\n\n".join(rows) if rows else "No robot reports yet; POST status to the webhook. Read-only only.")
    else:
        _reply(ack, respond, HELP["ctt-constantine"])


# ---------------- alert webhooks (shared-secret, constant-time) ----------------
def _webhook_ok(env_name, header):
    secret = os.environ.get(env_name, "")
    if not secret:
        return False  # disabled until a secret is set
    return hmac.compare_digest(request.headers.get(header, ""), secret)


def _post_alert(team_id, channel, text):
    """Post via the workspace's bot token. Returns True if posted."""
    channel = channel or os.environ.get("SLACK_ALERT_CHANNEL_ID", "")
    if not channel:
        return False
    token = os.environ.get("SLACK_BOT_TOKEN", "")
    if not token and team_id:
        try:
            inst = bolt.installation_store.find_installation(team_id=team_id)
            token = inst.bot_token if inst else ""
        except Exception:
            token = ""
    if not token:
        return False
    from slack_sdk import WebClient
    WebClient(token=token).chat_postMessage(channel=channel, text=text)
    return True


def _json_body():
    if request.content_length and request.content_length > MAX_BODY:
        return None
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


@flask_app.route("/webhooks/riemann", methods=["POST"])
def wh_riemann():
    if not _webhook_ok("RIEMANN_WEBHOOK_SECRET", "X-Riemann-Secret"):
        return jsonify(error="unauthorized or webhook disabled"), 401
    d = _json_body()
    if not d or not d.get("metric") or not isinstance(d.get("value"), (int, float)):
        return jsonify(error="expected {metric, value}"), 400
    team = str(d.get("team_id", "single"))
    with _lock:
        if len(_series) >= MAX_KEYS and (team, d["metric"]) not in _series:
            return jsonify(error="metric cap reached"), 429
        s = _series.setdefault((team, str(d["metric"])), logic.Series())
        obs = logic.observe(s, float(d["value"]),
                            abs_threshold=float(d.get("threshold") or 0))
    posted = _post_alert(team, d.get("channel_id"),
                         logic.format_riemann_alert(str(d["metric"]), float(d["value"]), obs)) if obs["alert"] else False
    return jsonify(alert=obs["alert"], warmup=obs["warmup"], posted=posted)


@flask_app.route("/webhooks/watchtower", methods=["POST"])
def wh_watchtower():
    if not _webhook_ok("WATCHTOWER_WEBHOOK_SECRET", "X-Watchtower-Secret"):
        return jsonify(error="unauthorized or webhook disabled"), 401
    d = _json_body()
    if not d or not d.get("host"):
        return jsonify(error="expected host health report"), 400
    team = str(d.get("team_id", "single"))
    breaches = logic.evaluate_watchtower(d)
    with _lock:
        if len(_watchtower) < MAX_KEYS or (team, d["host"]) in _watchtower:
            _watchtower[(team, str(d["host"]))] = d
    posted = _post_alert(team, d.get("channel_id"), logic.format_watchtower(d, breaches)) if breaches else False
    return jsonify(breaches=breaches, posted=posted)


@flask_app.route("/webhooks/constantine", methods=["POST"])
def wh_constantine():
    if not _webhook_ok("CONSTANTINE_WEBHOOK_SECRET", "X-Constantine-Secret"):
        return jsonify(error="unauthorized or webhook disabled"), 401
    d = _json_body()
    if not d or not logic.validate_constantine(d):
        return jsonify(error="invalid robot status report"), 400
    team = str(d.get("team_id", "single"))
    alerts = logic.evaluate_constantine(d)
    with _lock:
        if len(_constantine) < MAX_KEYS or (team, d["robot_id"]) in _constantine:
            _constantine[(team, str(d["robot_id"]))] = d
    posted = _post_alert(team, d.get("channel_id"), logic.format_constantine(d, alerts)) if alerts else False
    return jsonify(alerts=alerts, posted=posted, read_only=True)


@flask_app.route("/slack/events", methods=["POST"])
def slack_events():
    return handler.handle(request)


@flask_app.route("/slack/install", methods=["GET"])
def slack_install():
    return handler.handle(request)


@flask_app.route("/slack/oauth_redirect", methods=["GET"])
def slack_oauth_redirect():
    return handler.handle(request)


@flask_app.route("/healthz", methods=["GET"])
def healthz():
    return jsonify(ok=True)


if __name__ == "__main__":
    flask_app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "3000")))
