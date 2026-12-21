"""Pure logic ported faithfully from the six Mattermost plugins' Go logic.go.

Stdlib only, no network, no execution. UniC is check-only here: Slack
Marketplace guidelines list remote server execution as unsuitable, and this
app never runs untrusted code. Constantine is read-only status only.
"""
import math
import re
import time
from urllib.parse import unquote_plus

ICONS = {"critical": ":red_square:", "high": ":orange_square:",
         "medium": ":yellow_square:", "low": ":white_large_square:"}

# ---------------- ferrilint (RPM spec audit) ----------------
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_COST = {"critical": 25, "high": 12, "medium": 5, "low": 2}
_RE_FIELD = re.compile(r"^([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.*)$")
_RE_SECTION = re.compile(r"^%(prep|build|install|check|clean|files|changelog|description|pre|post|preun|postun|pretrans|posttrans|verifyscript|triggerin|triggerun)\b")
_RE_ATTR = re.compile(r"%attr\(\s*([0-7]{3,4}|-)\s*,")
_RE_INSTALL_MODE = re.compile(r"install\s+[^|;&]*-m\s*([0-7]{3,4})")
_RE_CHMOD_MODE = re.compile(r"chmod\s+(?:-R\s+)?([0-7]{3,4})\b")


def audit_spec(spec):
    out = []
    def add(sev, code, line, msg):
        out.append({"severity": sev, "code": code, "line": line, "message": msg})
    fields, sections, section, hardening = {}, {}, "", False
    for i, raw in enumerate(spec.split("\n")):
        ln, line = i + 1, raw.strip()
        lower = line.lower()
        if line.startswith("#") or line == "":
            continue
        m = _RE_SECTION.match(line)
        if m:
            section = m.group(1); sections[section] = ln; continue
        if section == "":
            m = _RE_FIELD.match(line)
            if m:
                fields[m.group(1).lower()] = m.group(2).strip()
                if m.group(1).lower().startswith("source"):
                    v = m.group(2).strip()
                    if v.startswith("http://"):
                        add("high", "FL001", ln, "Source fetched over plain HTTP; use HTTPS so the tarball cannot be swapped in transit.")
                    if "://" not in v and not v.startswith("%{"):
                        add("low", "FL002", ln, "Source has no URL; reviewers cannot verify provenance.")
                continue
        if any(s in lower for s in ("_hardened_build", "-fstack-protector", "_fortify_source",
                                    "-wl,-z,relro", "%set_build_flags", "%{build_cflags}")):
            hardening = True
        if section in ("prep", "build", "install"):
            if re.search(r"\b(curl|wget)\b", lower) or "git clone" in lower:
                add("high", "FL010", ln, "Network fetch during build; builds must be hermetic and use declared Sources.")
        if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)\b", lower):
            add("critical", "FL020", ln, "Pipes downloaded code into a shell; never do this.")
        if section in ("pre", "post", "preun", "postun", "pretrans", "posttrans", "verifyscript", "install"):
            if "setenforce 0" in lower:
                add("critical", "FL021", ln, "Disables SELinux enforcement from a package scriptlet.")
            elif re.search(r"\brm\s+-rf\s+(/|\$\{?buildroot\}?/\s*$|/\*)", lower) and "%{buildroot}" not in lower:
                add("critical", "FL022", ln, "Recursive force-delete of an absolute path in a scriptlet.")
            elif "chmod 777" in lower or "chmod -r 777" in lower:
                add("high", "FL023", ln, "chmod 777 makes files world-writable; set exact modes instead.")
            elif "chmod +s" in lower or "chmod u+s" in lower:
                add("high", "FL024", ln, "Sets the setuid bit; justify it or drop it.")
            elif re.search(r"\buseradd\b", lower) and "-r" not in lower and "--system" not in lower:
                add("medium", "FL025", ln, "useradd without --system creates a regular login-capable account; use sysusers.d or useradd -r.")
            elif "systemctl enable" in lower and section != "post":
                add("low", "FL026", ln, "systemctl enable outside %post; prefer %systemd_post macros.")
            elif "eval " in lower:
                add("medium", "FL027", ln, "eval in a scriptlet makes behaviour hard to audit.")
        for rx in (_RE_ATTR, _RE_INSTALL_MODE, _RE_CHMOD_MODE):
            if rx is _RE_CHMOD_MODE and "chmod 777" in lower:
                continue
            m = rx.search(line)
            if m:
                try:
                    mode = int(m.group(1), 8)
                except ValueError:
                    continue
                if mode & 0o002:
                    add("high", "FL030", ln, f"Mode {m.group(1)} is world-writable.")
                if mode & 0o4000 or mode & 0o2000:
                    add("high", "FL031", ln, f"Mode {m.group(1)} sets setuid/setgid.")
        if section == "files" and ("/etc/cron" in line or "cron.d/" in line):
            add("medium", "FL032", ln, "Installs a cron entry; confirm the schedule and user are intended.")
    for field, sev in (("name", "high"), ("version", "high"), ("summary", "medium"), ("license", "high")):
        if not fields.get(field):
            add(sev, "FL040", 0, f"Missing {field} field.")
    if "%{" in fields.get("name", ""):
        add("low", "FL041", 0, f"Name is macro-valued ({fields['name']}); literal identity fields audit more cleanly.")
    if "%{" in fields.get("version", ""):
        add("low", "FL042", 0, f"Version is macro-valued ({fields['version']}); literal identity fields audit more cleanly.")
    lic = fields.get("license", "").lower()
    if lic and not re.search(r"(mit|apache|gpl|lgpl|bsd|mpl|isc|zlib|cc0|unlicense|epl|artistic|python|boost|openssl|public domain|source-available|proprietary)", lic):
        add("medium", "FL043", 0, f'License value "{fields["license"]}" is not a recognised SPDX-style identifier.')
    if "check" not in sections:
        add("low", "FL050", 0, "No %check section; upstream tests never run at build time.")
    if "changelog" not in sections:
        add("low", "FL051", 0, "No %changelog section.")
    if "description" not in sections:
        add("low", "FL052", 0, "No %description section.")
    if not hardening:
        add("medium", "FL060", 0, "No compiler-hardening signals found (_hardened_build, stack-protector, FORTIFY, RELRO, %set_build_flags).")
    out.sort(key=lambda f: (SEV_RANK[f["severity"]], f["line"]))
    return out


def spec_score(findings):
    return max(0, 100 - sum(SEV_COST[f["severity"]] for f in findings))


def format_spec_report(findings):
    lines = [f"*ferrilint spec audit — hygiene score {spec_score(findings)}/100*"]
    if not findings:
        lines.append("No findings. Clean spec text by this rule set.")
    for f in findings:
        where = f"line {f['line']}" if f["line"] > 0 else "file"
        lines.append(f"• {ICONS[f['severity']]} *{f['severity']}* `{f['code']}` ({where}): {f['message']}")
    lines.append("_Spec-text subset of ferrilint; built RPM/ELF artifact auditing is the full product._")
    return "\n".join(lines)

# ---------------- Tesseract (offline SQLi pattern analysis) ----------------
def _rule(sev, code, msg, pat):
    return (sev, code, msg, re.compile(pat, re.I))

SQL_RULES = [
    _rule("critical", "TS001", "UNION SELECT — classic data-extraction injection.", r"\bunion\s+(all\s+)?select\b"),
    _rule("critical", "TS002", "Stacked query with destructive statement.", r";\s*(drop|delete|update|insert|truncate|alter)\b"),
    _rule("critical", "TS003", "xp_cmdshell — OS command execution via SQL Server.", r"\bxp_cmdshell\b"),
    _rule("critical", "TS004", "INTO OUTFILE/DUMPFILE — file write via SQL.", r"\binto\s+(outfile|dumpfile)\b"),
    _rule("high", "TS010", "Tautology (OR 1=1 style) — authentication/logic bypass probe.", r"\b(or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?"),
    _rule("high", "TS011", "information_schema access — schema enumeration.", r"\binformation_schema\b"),
    _rule("high", "TS012", "Time-delay function — blind injection probe.", r"\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b"),
    _rule("high", "TS013", "LOAD_FILE — file read via SQL.", r"\bload_file\s*\("),
    _rule("high", "TS014", "Error-based extraction function.", r"\b(extractvalue|updatexml)\s*\("),
    _rule("medium", "TS020", "Comment truncation after a quote (-- or #).", r"['\"]\s*(--|#)"),
    _rule("medium", "TS021", "Boolean-blind probe shape (AND SUBSTRING/ASCII comparison).", r"\band\s+(substring|substr|ascii|ord|length)\s*\("),
    _rule("medium", "TS022", "Hex literal, often used to smuggle strings past filters.", r"\b0x[0-9a-f]{4,}\b"),
    _rule("medium", "TS023", "CHAR() string construction, often used to evade keyword filters.", r"\bchar\s*\(\s*\d+\s*(,\s*\d+\s*)+\)"),
    _rule("low", "TS030", "SQL comment sequence present.", r"(/\*|\*/|--\s)"),
    _rule("low", "TS031", "CAST/CONVERT present; benign alone, common in extraction payloads.", r"\b(cast|convert)\s*\("),
]


def decode_layers(s):
    layers = 0
    for _ in range(3):
        d = unquote_plus(s)
        if d == s:
            break
        s, layers = d, layers + 1
    return s, layers


def analyze_sql(inp):
    decoded, layers = decode_layers(inp)
    norm = " ".join(re.sub(r"/\*.*?\*/", " ", decoded, flags=re.S).split())
    out = []
    if layers >= 2:
        out.append({"severity": "medium", "code": "TS040",
                    "message": f"Input was URL-encoded {layers} times; double-encoding is a filter-evasion signal."})
    for sev, code, msg, rx in SQL_RULES:
        if rx.search(norm):
            out.append({"severity": sev, "code": code, "message": msg})
    if norm.count("'") % 2 == 1:
        out.append({"severity": "low", "code": "TS050",
                    "message": "Odd number of single quotes; the fragment may break out of a string literal."})
    return out


def sql_verdict(findings):
    worst = ""
    for f in findings:
        if f["severity"] == "critical":
            return "looks like an injection payload"
        if f["severity"] == "high":
            worst = "suspicious — likely injection syntax"
        elif not worst:
            worst = "some injection-adjacent patterns"
    return worst or "no injection patterns found"


def format_sql_report(findings):
    lines = [f"*Tesseract analysis — {sql_verdict(findings)}*"]
    if not findings:
        lines.append("No known injection patterns in the pasted text.")
    for f in findings:
        lines.append(f"• {ICONS[f['severity']]} *{f['severity']}* `{f['code']}`: {f['message']}")
    lines.append("_Offline pattern triage only; nothing was fetched or executed. Parameterised queries are the fix._")
    return "\n".join(lines)

# ---------------- Riemann (EWMA residual detector) ----------------
EWMA_ALPHA, WARMUP = 0.2, 8


class Series:
    def __init__(self):
        self.mean = self.var = self.last = 0.0
        self.count = 0
        self.updated = 0


def observe(s, value, z_threshold=4.0, min_residual=0.0, abs_threshold=0.0):
    if z_threshold <= 0:
        z_threshold = 4.0
    obs = {"alert": False, "reason": "", "expected": s.mean,
           "residual": value - s.mean, "z": 0.0, "warmup": s.count < WARMUP}
    sigma = math.sqrt(s.var)
    if sigma > 0:
        obs["z"] = obs["residual"] / sigma
    if abs_threshold != 0 and value > abs_threshold:
        obs["alert"] = True
        obs["reason"] = f"value {value:.4g} exceeds absolute threshold {abs_threshold:.4g}"
    elif not obs["warmup"] and sigma > 0 and abs(obs["z"]) >= z_threshold and abs(obs["residual"]) >= min_residual:
        obs["alert"] = True
        obs["reason"] = f"residual {obs['residual']:.4g} is {obs['z']:.1f}σ from expected {obs['expected']:.4g}"
    if s.count == 0:
        s.mean, s.var = value, 0.0
    else:
        delta = value - s.mean
        s.mean += EWMA_ALPHA * delta
        s.var = (1 - EWMA_ALPHA) * (s.var + EWMA_ALPHA * delta * delta)
    s.count += 1
    s.last = value
    s.updated = int(time.time())
    return obs


def format_riemann_alert(metric, value, obs):
    return (f":rotating_light: *Riemann anomaly: `{metric}`*\n"
            f"• value: *{value:.4g}*\n• expected: {obs['expected']:.4g}\n"
            f"• residual: {obs['residual']:.4g} ({obs['z']:.1f}σ)\n• reason: {obs['reason']}\n"
            "_EWMA residual detector (alpha 0.2); not the full Riemann-CTT Reservoir model._")

# ---------------- Watchtower (server health) ----------------
def evaluate_watchtower(r, disk=90.0, memory=90.0, load=8.0):
    disk = disk if disk > 0 else 90.0
    memory = memory if memory > 0 else 90.0
    load_t = load if load > 0 else 8.0
    breaches = []
    if r.get("disk_used_percent", 0) >= disk:
        breaches.append(f"disk {r['disk_used_percent']:.1f}% ≥ {disk:.0f}%")
    if r.get("memory_used_percent", 0) >= memory:
        breaches.append(f"memory {r['memory_used_percent']:.1f}% ≥ {memory:.0f}%")
    load_v, label = r.get("load1", 0.0), "load1"
    if r.get("cpu_count", 0) > 0:
        load_v, label = load_v / r["cpu_count"], "load1/cpu"
    if load_v >= load_t:
        breaches.append(f"{label} {load_v:.2f} ≥ {load_t:.2f}")
    for svc in r.get("failed_services") or []:
        breaches.append("failed service: " + str(svc))
    return breaches


def format_watchtower(r, breaches):
    icon = ":rotating_light:" if breaches else ":white_check_mark:"
    head = f"{icon} *Watchtower: `{r.get('host','')}`*\n• disk {r.get('disk_used_percent',0):.1f}% · memory {r.get('memory_used_percent',0):.1f}% · load1 {r.get('load1',0):.2f}"
    if r.get("cpu_count", 0) > 0:
        head += f" ({r['cpu_count']} CPUs)"
    lines = [head]
    if not breaches:
        lines.append("• healthy: no threshold breaches")
    lines += [f"• :warning: {b}" for b in breaches]
    return "\n".join(lines)

# ---------------- UniC (check-only, NEVER executes) ----------------
MAX_SOURCE_BYTES = 16 * 1024


def strip_code_fence(text):
    t = text.strip()
    if t.startswith("```"):
        t = t[3:]
        if "\n" in t:
            first, rest = t.split("\n", 1)
            t = rest if first.strip().isalpha() or first.strip() == "" else t
        if t.rstrip().endswith("```"):
            t = t.rstrip()[:-3]
    return t.strip()


def check_unic(source):
    """Static lexical check only. Returns list of problems; [] = no problems found.
    This is not the UniC compiler and never executes the snippet."""
    problems = []
    if len(source.encode()) > MAX_SOURCE_BYTES:
        return ["source too large (16 KiB cap)"]
    if not source.strip():
        return ["empty source"]
    # Strip strings and // comments for delimiter balance.
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', source)
    cleaned = re.sub(r"//[^\n]*", "", cleaned)
    pairs = {")": "(", "]": "[", "}": "{"}
    stack = []
    for ch in cleaned:
        if ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack[-1] != pairs[ch]:
                problems.append(f"unbalanced delimiter: unexpected `{ch}`")
                break
            stack.pop()
    if stack and not problems:
        problems.append(f"unbalanced delimiter: unclosed `{stack[-1]}`")
    if not re.search(r"\bfn\s+main\s*\(", cleaned):
        problems.append("no `fn main(` entry point found")
    if re.search(r"\b(system|exec|popen|shell)\s*\(", cleaned):
        problems.append("note: shell/exec-style call present — check-only here, nothing was run")
    return problems


def format_unic_check(source):
    problems = check_unic(source)
    lines = ["*UniC check (static, check-only — code is never executed in Slack)*"]
    if not problems:
        lines.append(":white_check_mark: No lexical problems found: delimiters balanced, `fn main(` present, within 16 KiB cap.")
    else:
        lines += [f"• :warning: {p}" for p in problems]
    lines.append("_Full parse/type-check and running happen in the UniC product, not in chat._")
    return "\n".join(lines)

# ---------------- Constantine (READ-ONLY fleet status) ----------------
VALID_STATES = {"idle", "running", "paused", "charging", "fault", "estop", "offline", "maintenance"}


def validate_constantine(r):
    if not r.get("robot_id") or len(str(r["robot_id"])) > 128:
        return False
    if str(r.get("state", "")).lower() not in VALID_STATES:
        return False
    try:
        batt = float(r.get("battery_percent", -1))
    except (TypeError, ValueError):
        return False
    if batt < 0 or batt > 100:
        return False
    faults = r.get("fault_codes") or []
    if len(faults) > 50 or any(not f or len(str(f)) > 64 for f in faults):
        return False
    return True


def evaluate_constantine(r, battery_low=20.0):
    if battery_low <= 0:
        battery_low = 20.0
    alerts, state = [], str(r.get("state", "")).lower()
    if r.get("estop") or state == "estop":
        alerts.append("E-STOP ACTIVE")
    if state == "fault":
        alerts.append("robot in fault state")
    if state == "offline":
        alerts.append("robot offline")
    for f in r.get("fault_codes") or []:
        alerts.append("fault code: " + str(f))
    if float(r.get("battery_percent", 0)) <= battery_low and state != "charging":
        alerts.append(f"battery {float(r['battery_percent']):.0f}% ≤ {battery_low:.0f}%")
    return alerts


def format_constantine(r, alerts):
    icon = ":rotating_light:" if alerts else ":white_check_mark:"
    lines = [f"{icon} *Constantine: `{r.get('robot_id','')}`*",
             f"• state: {r.get('state','')} · battery {float(r.get('battery_percent',0)):.0f}% · estop: {bool(r.get('estop'))}"]
    if not alerts:
        lines.append("• nominal: no alerts")
    lines += [f"• :warning: {a}" for a in alerts]
    lines.append("• Read-only status only. This app never controls a robot; safety interlocks stay on the robot.")
    return "\n".join(lines)
