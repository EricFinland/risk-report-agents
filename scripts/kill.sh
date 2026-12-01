#!/bin/sh
# Emergency kill switch without Python. Prefer `riskreport kill`; use this if the
# Python environment is broken. Stops every sandbox session immediately.
set -u
cd "$(dirname "$0")/.." || exit 1
mkdir -p output/.sessions && date -u +%FT%TZ > output/.sessions/KILL
ids=$(docker ps -aq --filter label=riskreport.session 2>/dev/null)
[ -n "$ids" ] && docker rm --force --volumes $ids
nets=$(docker network ls -q --filter label=riskreport.session 2>/dev/null)
[ -n "$nets" ] && docker network rm $nets
find workspaces -mindepth 1 -maxdepth 1 -type d -exec rm -rf {} + 2>/dev/null
printf '{"timestamp":"%s","event":"session_killed","via":"scripts/kill.sh"}\n' "$(date -u +%FT%TZ)" >> output/audit.log.jsonl
echo "KILL SWITCH ENGAGED. Reset with: riskreport kill --reset --operator NAME"
