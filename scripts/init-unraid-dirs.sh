#!/bin/bash
# =============================================================================
#  init-unraid-dirs.sh — sec-suite step 1
#  Directory tree + ownership, .env with generated secrets, kernel setting,
#  port/subnet preflight, install into Compose Manager.
#
#  Run as root on Unraid (or via the sec-suite installer container):
#    bash scripts/init-unraid-dirs.sh
#  Re-runnable: existing dirs, .env and secrets are never overwritten.
#  On first run, any variable from .env.example that is also set in the
#  environment (e.g. from the Unraid template) overrides the default.
# =============================================================================
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
STACK_NAME="${STACK_NAME:-sec-suite}"
CM_ROOT="/boot/config/plugins/compose.manager/projects"
CM_DIR="${CM_ROOT}/${STACK_NAME}"

red()   { printf '\e[31m%s\e[0m\n' "$*"; }
green() { printf '\e[32m%s\e[0m\n' "$*"; }
yellow(){ printf '\e[33m%s\e[0m\n' "$*"; }

[[ $EUID -eq 0 ]] || { red "Run as root."; exit 1; }
# Pool for fast data (DBs, indices, models): SEC_POOL, else /mnt/cache, else the pool appdata lives on.
if [[ -z "${SEC_POOL:-}" ]]; then
  if [[ -d /mnt/cache ]]; then SEC_POOL=/mnt/cache
  else
    p="$(grep -oP '^shareCachePool="\K[^"]+' /boot/config/shares/appdata.cfg 2>/dev/null || true)"
    SEC_POOL="/mnt/${p:-cache}"
  fi
fi
[[ -d "$SEC_POOL" ]] || { red "Pool ${SEC_POOL} not found. Set SEC_POOL (or the template's Cache pool) to an existing pool, e.g. /mnt/cache_primary."; exit 1; }

# ---- 1. .env (generate once) ------------------------------------------------
BULK_DEFAULT="${SEC_BULK:-/mnt/user/appdata/sec-suite}"
ENV_FILE="${BULK_DEFAULT}/stack/.env"
mkdir -p "${BULK_DEFAULT}/stack"

rand() { tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$1" || true; }
setkv() {  # setkv KEY VALUE — literal replace of KEY= line
  local k="$1" v="$2"
  K="$k" V="$v" awk 'BEGIN{k=ENVIRON["K"]; v=ENVIRON["V"]} index($0, k"=")==1 {print k"="v; next} {print}' \
    "$ENV_FILE" > "${ENV_FILE}.tmp" && mv "${ENV_FILE}.tmp" "$ENV_FILE"
}

if [[ ! -f "$ENV_FILE" ]]; then
  cp "${SRC_DIR}/.env.example" "$ENV_FILE"
  [[ "$SEC_POOL" == "/mnt/cache" ]] || sed -i "s#=/mnt/cache/#=${SEC_POOL}/#" "$ENV_FILE"

  # Auto-detect host IP (installer runs with host networking)
  detected_ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
  ip="${HOST_IP:-$detected_ip}"
  if [[ -n "$ip" ]]; then
    setkv HOST_IP "$ip"
    setkv PORTAL_DOMAIN "sec.${ip//./-}.sslip.io"
    setkv SURICATA_HOME_NET "[${ip%.*}.0/24,172.31.0.0/16]"
  fi

  # Template/environment overrides for any key in .env.example
  while IFS= read -r key; do
    val="${!key-}"
    [[ -n "$val" ]] && setkv "$key" "$val"
  done < <(grep -oE '^[A-Z0-9_]+' "${SRC_DIR}/.env.example" | sort -u)

  # Portal mode. Cloudflare: tunnel token + a real domain → sec-<app>.<domain>, no port.
  # LAN: <app>.<domain>:<PORTAL_HTTPS_PORT>.
  envv() { grep -E "^$1=" "$ENV_FILE" | tail -n1 | cut -d= -f2-; }
  if [[ -n "$(envv CLOUDFLARE_TUNNEL_TOKEN)" ]]; then
    if [[ "$(envv PORTAL_DOMAIN)" == *sslip.io ]]; then
      red "CLOUDFLARE_TUNNEL_TOKEN is set but PORTAL_DOMAIN is still sslip.io — set it to your Cloudflare domain."
      rm -f "$ENV_FILE"; exit 1
    fi
    [[ -n "${PORTAL_SUB_PREFIX:-}" ]] || setkv PORTAL_SUB_PREFIX "sec-"
    setkv PORTAL_URL_PORT ""
    profiles="$(envv COMPOSE_PROFILES)"
    [[ ",${profiles}," == *",remote,"* ]] || setkv COMPOSE_PROFILES "${profiles},remote"
    green "Cloudflare mode: https://$(envv PORTAL_SUB_PREFIX)home.$(envv PORTAL_DOMAIN)"
  else
    setkv PORTAL_URL_PORT ":$(envv PORTAL_HTTPS_PORT)"
  fi

  # Secrets: 24 alnum + ".Aa1" satisfies the Wazuh API complexity rule
  while grep -q '__GENERATE__' "$ENV_FILE"; do sed -i "0,/__GENERATE__/s//$(rand 24).Aa1/" "$ENV_FILE"; done
  while grep -q '__GENERATE64__' "$ENV_FILE"; do sed -i "0,/__GENERATE64__/s//$(rand 64)/" "$ENV_FILE"; done
  while grep -q '__GENERATE32__' "$ENV_FILE"; do sed -i "0,/__GENERATE32__/s//$(rand 32)/" "$ENV_FILE"; done
  chmod 600 "$ENV_FILE"
  green "Created ${ENV_FILE} with generated secrets."
else
  yellow "Keeping existing ${ENV_FILE}."
  # Add any keys introduced by a newer .env.example (upgrade path)
  while IFS= read -r line; do
    key="${line%%=*}"
    grep -q "^${key}=" "$ENV_FILE" && continue
    line="${line/__GENERATE64__/$(rand 64)}"; line="${line/__GENERATE32__/$(rand 32)}"
    line="${line/__GENERATE__/$(rand 24).Aa1}"
    echo "$line" >> "$ENV_FILE"; yellow "  added new key ${key}"
  done < <(grep -E '^[A-Z0-9_]+=' "${SRC_DIR}/.env.example")
fi

envget() { grep -E "^$1=" "$ENV_FILE" | tail -n1 | cut -d= -f2-; }
SEC_CACHE="$(envget SEC_CACHE)"; SEC_BULK="$(envget SEC_BULK)"
PUID="$(envget PUID)"; PGID="$(envget PGID)"
OLLAMA_MODELS_DIR="$(envget OLLAMA_MODELS_DIR)"

# ---- 2. Directory tree -------------------------------------------------------
CACHE_DIRS=(
  kasm/opt kasm/profiles
  suricata/etc suricata/lib suricata/log
  wazuh/indexer-data
  wazuh/manager/{api_configuration,etc,logs,queue,var_multigroups,integrations,active_response,agentless,wodles,filebeat_etc,filebeat_var}
  wazuh/dashboard/{config,custom}
  crowdsec/config crowdsec/data
  defectdojo/postgres defectdojo/valkey defectdojo/extra_settings
  pwndoc/mongo-data pwndoc/config pwndoc/custom
  open-webui
  portal/certs portal/traefik portal/traefik-logs portal/homepage portal/authentik-blueprints
  authentik/postgres authentik/data authentik/certs authentik/templates
)
BULK_DIRS=(
  stack/config
  defectdojo/media
  pwndoc/report-templates pwndoc/backup
  wordlists scan-output
  archive/suricata archive/pcap
)
for d in "${CACHE_DIRS[@]}"; do mkdir -p "${SEC_CACHE}/${d}"; done
for d in "${BULK_DIRS[@]}";  do mkdir -p "${SEC_BULK}/${d}";  done
mkdir -p "$OLLAMA_MODELS_DIR"

# ---- 3. Ownership -------------------------------------------------------------
# Only the bulk dirs this script owns — never "${SEC_BULK}" itself: on a pool-only appdata share
# SEC_BULK and SEC_CACHE are the same folder, and a recursive chown there re-owns Wazuh certs and DBs.
for d in "${BULK_DIRS[@]}"; do chown -R "${PUID}:${PGID}" "${SEC_BULK}/${d}"; done
chown "${PUID}:${PGID}" "${SEC_BULK}" "${SEC_BULK}/stack"
chown -R "${PUID}:${PGID}" "${SEC_CACHE}/suricata" "${SEC_CACHE}/portal/homepage"
# Wazuh certs (if already generated): indexer/dashboard 1000, manager 999 — as wazuh-certs-tool sets them
WCERTS="$(envget WAZUH_DIR)/config/wazuh_indexer_ssl_certs"
if [[ -d "$WCERTS" ]]; then
  chown -R 1000:1000 "$WCERTS"
  chown 999:999 "$WCERTS"/wazuh.manager* "$WCERTS"/root-ca-manager* 2>/dev/null || true
fi
chown -R 1000:1000 "${SEC_CACHE}/wazuh/indexer-data"                     # wazuh-indexer
chown -R 1000:1000 "${SEC_CACHE}/authentik/"{data,certs,templates}       # authentik
chown -R 1001:1001 "${SEC_BULK}/defectdojo/media"                         # defectdojo
chmod 0777 "${SEC_BULK}/scan-output"                                       # Kasm sessions: uid 1000
chmod 700 "${SEC_CACHE}/defectdojo/postgres" "${SEC_CACHE}/authentik/postgres"
# kasm/opt, DB dirs, ollama, open-webui: images chown on first start.

# ---- 4. Stack files ------------------------------------------------------------
cp -rf "${SRC_DIR}/config/." "${SEC_BULK}/stack/config/"
cp -f "${SRC_DIR}/docker-compose.yml" "${SEC_BULK}/stack/docker-compose.yml"
cp -f "${SRC_DIR}/.env.example" "${SEC_BULK}/stack/.env.example"

# ---- 5. Kernel setting (Wazuh indexer / OpenSearch) ------------------------
# Not namespaced: needs host root. Via a short-lived privileged container when
# running inside the installer, directly otherwise.
if sysctl -w vm.max_map_count=262144 >/dev/null 2>&1; then :
else docker run --rm --privileged alpine:3 sysctl -w vm.max_map_count=262144 >/dev/null
fi
if [[ -f /boot/config/go ]] && ! grep -q 'vm.max_map_count=262144' /boot/config/go; then
  printf '\n# sec-suite: Wazuh indexer requirement\nsysctl -w vm.max_map_count=262144\n' >> /boot/config/go
  green "Persisted vm.max_map_count in /boot/config/go"
fi

# ---- 6. Preflight: ports -------------------------------------------------------
echo; echo "Port preflight (IN USE must be changed in .env):"
for v in KASM_SETUP_PORT KASM_PORT WAZUH_DASHBOARD_PORT DD_HTTP_PORT PWNDOC_PORT OPENWEBUI_PORT PORTAL_HTTP_PORT PORTAL_HTTPS_PORT; do
  p="$(envget "$v")"
  owner="$(docker ps --format '{{.Names}} {{.Ports}}' | grep -E ":${p}->" | awk '{print $1}' | head -n1 || true)"
  if [[ "$owner" == sec-* ]]; then
    green "  ${v}=${p}  used by ${owner} (this stack)"
  elif ss -Hltn "sport = :${p}" 2>/dev/null | grep -q .; then
    # taken by something else: move to the next free port so the stack can start
    np=$((p + 1))
    while ss -Hltn "sport = :${np}" 2>/dev/null | grep -q . || grep -qE "^[A-Z_]+_PORT=${np}$" "$ENV_FILE"; do np=$((np + 1)); done
    setkv "$v" "$np"
    yellow "  ${v}=${p} in use ${owner:+by ${owner} }→ moved to ${np}"
  else
    green "  ${v}=${p}  free"
  fi
done
for p in 1514 1515; do
  owner="$(docker ps --format '{{.Names}} {{.Ports}}' | grep -E ":${p}->" | awk '{print $1}' | head -n1 || true)"
  if [[ "$owner" == sec-* ]]; then green "  Wazuh ${p}  used by ${owner}"
  elif ss -Hltn "sport = :${p}" 2>/dev/null | grep -q .; then red "  Wazuh agent port ${p} IN USE"
  else green "  Wazuh agent port ${p} free"; fi
done

# ---- 7. Preflight: subnet collisions -----------------------------------------
echo; echo "Subnet preflight:"
existing="$(docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null || true)"
for s in 172.31.10.0/24 172.31.20.0/24 172.31.25.0/24 172.31.26.0/24 172.31.30.0/24; do
  hit="$(echo "$existing" | grep -F "$s" | grep -v '^sec_' || true)"
  [[ -n "$hit" ]] && red "  ${s} already used by: ${hit%% *}" || green "  ${s} free"
done

# ---- 8. Install into Compose Manager -----------------------------------------
echo
if [[ -d "$CM_ROOT" ]]; then
  if [[ ! -d "$CM_DIR" ]]; then
    mkdir -p "$CM_DIR" && echo "$STACK_NAME" > "${CM_DIR}/name"
    green "Created Compose Manager stack '${STACK_NAME}'."
  fi
  cp -f "${SEC_BULK}/stack/docker-compose.yml" "${CM_DIR}/docker-compose.yml"
  cp -f "$ENV_FILE" "${CM_DIR}/.env"
  chmod 600 "${CM_DIR}/.env"
  green "Installed compose + .env into Compose Manager stack '${STACK_NAME}'."
else
  yellow "Compose Manager plugin not found (${CM_ROOT})."
  yellow "  Install it from Apps, then re-run. Files are ready in ${SEC_BULK}/stack/."
fi

echo
green "Step 1 complete. Next: bootstrap-modules.sh"
