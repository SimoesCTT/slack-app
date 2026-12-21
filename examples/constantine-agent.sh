#!/bin/sh
# Constantine fleet status reporter (read-only). Posts one status JSON.
# Usage: MM_URL=https://chat.example.com SECRET=... ROBOT=arm-01 \
#        STATE=running BATTERY=73 ESTOP=false ./constantine-agent.sh
set -eu
: "${MM_URL:?}" "${SECRET:?}" "${ROBOT:?}"
STATE="${STATE:-idle}"; BATTERY="${BATTERY:-100}"; ESTOP="${ESTOP:-false}"
curl -fsS -X POST "$MM_URL/webhooks/constantine" \
  -H "Content-Type: application/json" \
  -H "X-Constantine-Secret: $SECRET" \
  -d "{\"robot_id\":\"$ROBOT\",\"state\":\"$STATE\",\"battery_percent\":$BATTERY,\"fault_codes\":[],\"estop\":$ESTOP}"
echo
