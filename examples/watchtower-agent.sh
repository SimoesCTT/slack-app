#!/bin/sh
# Watchtower agent: POST one Linux health report to the Slack app webhook.
# Usage:
#   WATCHTOWER_URL=https://YOUR-HOST/webhooks/watchtower \
#   WATCHTOWER_SECRET=... ./watchtower-agent.sh
# Run from cron or a systemd timer every few minutes. The secret is read from
# the environment and never printed.
set -eu
: "${WATCHTOWER_URL:?set WATCHTOWER_URL}"
: "${WATCHTOWER_SECRET:?set WATCHTOWER_SECRET}"

host=$(hostname)
disk=$(df -P / | awk 'NR==2 {gsub(/%/,"",$5); print $5}')
mem=$(awk '/MemTotal:/{t=$2} /MemAvailable:/{a=$2} END{printf "%.1f", (t-a)*100/t}' /proc/meminfo)
load1=$(awk '{print $1}' /proc/loadavg)
cpus=$(nproc 2>/dev/null || echo 1)
uptime_s=$(awk '{printf "%d", $1}' /proc/uptime)
failed=""
if command -v systemctl >/dev/null 2>&1; then
  failed=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | head -20 | paste -sd, - || true)
fi

# Build the failed_services JSON array without needing jq.
failed_json="[]"
if [ -n "$failed" ]; then
  failed_json=$(printf '%s' "$failed" | awk -F, '{printf "["; for(i=1;i<=NF;i++){gsub(/"/,"",$i); printf "%s\"%s\"", (i>1?",":""), $i} printf "]"}')
fi

payload=$(printf '{"host":"%s","disk_used_percent":%s,"memory_used_percent":%s,"load1":%s,"cpu_count":%s,"failed_services":%s,"uptime_seconds":%s}' \
  "$host" "$disk" "$mem" "$load1" "$cpus" "$failed_json" "$uptime_s")

curl -fsS -X POST "$WATCHTOWER_URL" \
  -H "Content-Type: application/json" \
  -H "X-Watchtower-Secret: $WATCHTOWER_SECRET" \
  --data "$payload"
echo
