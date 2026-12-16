#!/bin/bash
# sec-suite installer entrypoint
#   ACTION=install  first-time setup (default; safe to repeat)
#   ACTION=update   refresh stack files/configs from this image, pull images,
#                   recreate changed containers
#   ACTION=none     only serve the status page
#   AUTO_START=true start the stack after install/update
set -uo pipefail
SRC=/opt/sec-suite
export SEC_BULK="${SEC_BULK:-/mnt/user/appdata/sec-suite}"
LOG_DIR="${SEC_BULK}/stack/logs"; mkdir -p "$LOG_DIR"
LOG="${LOG_DIR}/installer-$(date +%Y%m%d-%H%M%S).log"
ACTION="${ACTION:-install}"
STATUS_PORT="${STATUS_PORT:-8471}"
VERSION="$(cat $SRC/VERSION)"

say() { echo "[sec-suite] $*" | tee -a "$LOG"; }

# The template mounts the chosen pool (e.g. /mnt/cache_primary) at /mnt/cache. Compose runs on the
# host and needs host paths, so find the mount's host source and make that same path resolve here too.
pool_src=""
for me in "$(hostname)" "${CONTAINER_NAME:-sec-suite}"; do
  pool_src="$(docker inspect "$me" -f '{{range .Mounts}}{{if eq .Destination "/mnt/cache"}}{{.Source}}{{end}}{{end}}' 2>/dev/null)"
  [[ -n "$pool_src" ]] && break
done
if [[ -n "$pool_src" && "$pool_src" != "/mnt/cache" ]]; then
  mkdir -p "$(dirname "$pool_src")" && ln -sfn /mnt/cache "$pool_src"
fi
export SEC_POOL="${SEC_POOL:-${pool_src:-/mnt/cache}}"

preflight() {
  local ok=1
  [[ -S /var/run/docker.sock ]] || { say "ERROR: /var/run/docker.sock not mounted"; ok=0; }
  [[ -d /mnt/cache ]] || { say "ERROR: no pool mounted at /mnt/cache (set 'Cache pool' to e.g. /mnt/cache_primary)"; ok=0; }
  say "Pool for databases and indices: ${SEC_POOL}"
  [[ -d /mnt/user ]]  || { say "ERROR: /mnt/user not mounted"; ok=0; }
  [[ -d /boot/config ]] || { say "ERROR: /boot/config not mounted"; ok=0; }
  [[ -d /boot/config/plugins/compose.manager ]] || say "WARN: Compose Manager plugin not installed — install it from Apps for UI control"
  [[ $ok -eq 1 ]]
}

stack_up() {
  local cm="/boot/config/plugins/compose.manager/projects/${STACK_NAME:-sec-suite}"
  local f="$cm/docker-compose.yml" e="$cm/.env"
  [[ -f "$f" ]] || { f="${SEC_BULK}/stack/docker-compose.yml"; e="${SEC_BULK}/stack/.env"; }
  say "Pulling images (first run downloads several GB)…"
  docker compose -f "$f" --env-file "$e" pull --ignore-pull-failures 2>&1 | tail -n 5 | tee -a "$LOG"
  say "Starting stack…"
  docker compose -f "$f" --env-file "$e" up -d --remove-orphans 2>&1 | tee -a "$LOG"
}

status_page() {
  local env="${SEC_BULK}/stack/.env" www=/srv/www
  mkdir -p "$www"
  get() { grep -E "^$1=" "$env" 2>/dev/null | tail -n1 | cut -d= -f2-; }
  local D X U C; D="$(get PORTAL_DOMAIN)"; X="$(get PORTAL_SUB_PREFIX)"; U="$(get PORTAL_URL_PORT)"; C="$(get SEC_CACHE)"
  [[ -f "$C/portal/certs/ca.crt" ]] && cp -f "$C/portal/certs/ca.crt" "$www/sec-suite-ca.crt"
  cp -f "$LOG" "$www/install.log" 2>/dev/null
  cp -f "$SRC/docs/DEPLOYMENT.md" "$www/DEPLOYMENT.md"
  local rows="" n
  for n in home auth kasm wazuh dojo pwndoc ai traefik; do
    rows+="<tr><td>${n}</td><td><a href=\"https://${X}${n}.${D}${U}\">https://${X}${n}.${D}${U}</a></td></tr>"
  done
  local ps; ps="$(docker ps -a --filter name=sec- --format '{{.Names}}\t{{.Status}}' | sort | sed 's/&/\&amp;/g; s/</\&lt;/g')"
  cat > "$www/index.html" <<HTML
<!doctype html><html><head><meta charset="utf-8"><title>sec-suite ${VERSION}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;background:#111;color:#ddd}
a{color:#7cc4ff}table{border-collapse:collapse;width:100%}td{padding:.3rem .6rem;border-bottom:1px solid #333}
pre{background:#1b1b1b;padding:1rem;overflow:auto}code{background:#1b1b1b;padding:0 .3rem}</style></head><body>
<h1>sec-suite ${VERSION}</h1>
<p><b>1.</b> LAN mode only (skip with Cloudflare): install the local CA on this device: <a href="sec-suite-ca.crt">sec-suite-ca.crt</a>
(macOS: Keychain → System → Always Trust; Windows: Trusted Root Certification Authorities; iOS: Settings → General → About → Certificate Trust Settings).</p>
<p><b>2.</b> Sign in at <a href="https://${X}home.${D}${U}">https://${X}home.${D}${U}</a> as <code>akadmin</code>.
The password is <code>AUTHENTIK_ADMIN_PASSWORD</code> in <code>${SEC_BULK}/stack/.env</code> (not shown here).</p>
<h2>Apps</h2><table>${rows}</table>
<h2>Containers</h2><pre>${ps:-none running}</pre>
<p><a href="DEPLOYMENT.md">Deployment guide</a> · <a href="install.log">Install log</a> · refreshed $(date)</p>
</body></html>
HTML
}

say "sec-suite installer ${VERSION} — action: ${ACTION}"
case "$ACTION" in
  install|update)
    if preflight; then
      bash "$SRC/scripts/init-unraid-dirs.sh" 2>&1 | tee -a "$LOG"
      if [[ "$ACTION" == update ]]; then
        bash "$SRC/scripts/bootstrap-modules.sh" portal 2>&1 | tee -a "$LOG"
      else
        bash "$SRC/scripts/bootstrap-modules.sh" all 2>&1 | tee -a "$LOG"
      fi
      if [[ "${AUTO_START:-true}" == "true" || "$ACTION" == update ]]; then stack_up; fi
      say "Done."
    else
      say "Preflight failed — fix the mounts in the container template and restart."
    fi ;;
  none) ;;
  *) say "Unknown ACTION=${ACTION}" ;;
esac

# Serve the status page; if the port is taken (e.g. by another app on the
# host network), use the next free one and say so in the log.
while ss -Hltn "sport = :${STATUS_PORT}" 2>/dev/null | grep -q .; do
  say "Port ${STATUS_PORT} in use — trying $((STATUS_PORT+1))"
  STATUS_PORT=$((STATUS_PORT+1))
done
say "Status page: http://<tower-ip>:${STATUS_PORT}"
# Settings app (portal: https://<prefix>home.<domain>/settings): adds new .env keys, renders Homepage tiles
( while true; do python3 "$SRC/installer/settings_app.py" serve >>"${LOG_DIR}/settings.log" 2>&1; sleep 5; done ) &
status_page
( while sleep 60; do status_page; done ) &
exec busybox-extras httpd -f -p "${STATUS_PORT}" -h /srv/www
