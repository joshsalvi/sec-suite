#!/bin/bash
# Unraid User Scripts plugin — schedule: daily (e.g. custom cron "15 3 * * *")
# 1) rotate Suricata logs (SIGHUP makes Suricata reopen its files)
# 2) archive to the array, prune old archives
# 3) update rules weekly (Sundays) and hot-reload
ENV_FILE=/mnt/user/appdata/sec-suite/stack/.env
envget() { grep -E "^$1=" "$ENV_FILE" | tail -n1 | cut -d= -f2-; }
LOG="$(envget SEC_CACHE)/suricata/log"
ARCH="$(envget SEC_BULK)/archive/suricata"
KEEP_DAYS=30
TS="$(date +%Y%m%d-%H%M)"

docker ps --format '{{.Names}}' | grep -qx sec-suricata || { echo "sec-suricata not running"; exit 0; }

mkdir -p "$ARCH"
for f in eve.json eve-alerts.json fast.log stats.log suricata.log; do
  [[ -s "$LOG/$f" ]] && mv "$LOG/$f" "$LOG/$f.$TS"
done
docker kill -s HUP sec-suricata >/dev/null
sleep 5
for f in "$LOG"/*."$TS"; do
  [[ -f "$f" ]] && gzip -6 "$f" && mv "$f.gz" "$ARCH/"
done
find "$ARCH" -name '*.gz' -mtime +"$KEEP_DAYS" -delete

if [[ "$(date +%u)" == "7" ]]; then
  docker exec --user suricata sec-suricata suricata-update -f --no-test >/dev/null 2>&1 \
    && docker exec --user suricata sec-suricata suricatasc -c reload-rules \
    && echo "rules updated + reloaded"
fi
echo "rotation done: $TS"
