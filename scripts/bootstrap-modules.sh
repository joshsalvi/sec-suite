#!/bin/bash
# =============================================================================
#  bootstrap-modules.sh — sec-suite step 2 (run once, before first start)
#    - Wazuh: clone wazuh-docker, generate TLS certs, set passwords, add the
#             Suricata/Unraid <localfile> blocks to the manager config
#    - Suricata: seed default config, apply eve-log + HOME_NET patch
#    - PwnDoc: seed report templates, config and custom libs from the official image
#    - Portal: local CA + wildcard cert, CA bundle, Traefik/Authentik/Homepage config
#  Needs docker, docker compose and openssl. git/yq run from containers.
#
#  Usage:  bash scripts/bootstrap-modules.sh [portal|wazuh|suricata|pwndoc|all]
# =============================================================================
set -euo pipefail

ENV_FILE="${SEC_BULK:-/mnt/user/appdata/sec-suite}/stack/.env"
[[ -f "$ENV_FILE" ]] || { echo "Run init-unraid-dirs.sh first."; exit 1; }
envget() { grep -E "^$1=" "$ENV_FILE" | tail -n1 | cut -d= -f2-; }

SEC_CACHE="$(envget SEC_CACHE)"; SEC_BULK="$(envget SEC_BULK)"
PUID="$(envget PUID)"; PGID="$(envget PGID)"
WAZUH_VERSION="$(envget WAZUH_VERSION)"; WAZUH_DIR="$(envget WAZUH_DIR)"
SURICATA_TAG="$(envget SURICATA_TAG)"

green() { printf '\e[32m%s\e[0m\n' "$*"; }
yellow(){ printf '\e[33m%s\e[0m\n' "$*"; }
red()   { printf '\e[31m%s\e[0m\n' "$*"; }

git_clone() {  # git_clone <repo-url> <branch/tag> <dest>
  local url="$1" ref="$2" dest="$3"
  if [[ -d "$dest/.git" ]]; then yellow "  $dest exists — skipping clone"; return; fi
  mkdir -p "$(dirname "$dest")"
  docker run --rm -v "$(dirname "$dest")":/git alpine/git:latest \
    clone --depth 1 -b "$ref" "$url" "/git/$(basename "$dest")"
}

# -----------------------------------------------------------------------------
bootstrap_wazuh() {
  echo "== Wazuh ${WAZUH_VERSION} =="
  local repo_root; repo_root="$(dirname "$WAZUH_DIR")"
  git_clone https://github.com/wazuh/wazuh-docker.git "v${WAZUH_VERSION}" "$repo_root"

  # 1. Certificates (idempotent: skip if root CA already present)
  if [[ ! -f "${WAZUH_DIR}/config/wazuh_indexer_ssl_certs/root-ca.pem" ]]; then
    (cd "$WAZUH_DIR" && docker compose -f generate-indexer-certs.yml run --rm generator)
    green "  certificates generated"
  else
    yellow "  certificates exist — skipping"
  fi

  # 2. Password hashes for internal users (before the security index exists)
  local marker="${WAZUH_DIR}/.sec-suite-passwords-set"
  if [[ ! -f "$marker" ]]; then
    hash_pw() {
      docker run --rm -e PW="$1" "wazuh/wazuh-indexer:${WAZUH_VERSION}" bash -c \
        'export JAVA_HOME=/usr/share/wazuh-indexer/jdk; bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$PW"' \
        2>/dev/null | grep -E '^\$2[aby]\$' | tail -n1
    }
    local admin_hash kib_hash
    admin_hash="$(hash_pw "$(envget WAZUH_INDEXER_PASSWORD)")"
    kib_hash="$(hash_pw "$(envget WAZUH_DASHBOARD_PASSWORD)")"
    if [[ -z "$admin_hash" || -z "$kib_hash" ]]; then
      red "  Could not hash passwords. Check that wazuh/wazuh-indexer:${WAZUH_VERSION} pulls."; exit 1
    fi
    local users="${WAZUH_DIR}/config/wazuh_indexer/internal_users.yml"
    cp "$users" "${users}.orig"
    ADMIN_HASH="$admin_hash" KIB_HASH="$kib_hash" awk '
      /^[A-Za-z0-9_-]+:[[:space:]]*$/ { user=$1; sub(":","",user) }
      /^[[:space:]]+hash:/ {
        if (user=="admin")        { sub(/hash:.*/, "hash: \"" ENVIRON["ADMIN_HASH"] "\"") }
        if (user=="kibanaserver") { sub(/hash:.*/, "hash: \"" ENVIRON["KIB_HASH"] "\"") }
      }
      { print }' "${users}.orig" > "$users"

    # Dashboard -> API credentials file
    local wyml="${WAZUH_DIR}/config/wazuh_dashboard/wazuh.yml"
    cp "$wyml" "${wyml}.orig"
    API_PW="$(envget WAZUH_API_PASSWORD)" awk '
      /^[[:space:]]+password:/ { match($0,/^[[:space:]]+/); print substr($0,1,RLENGTH) "password: \"" ENVIRON["API_PW"] "\""; next }
      { print }' "${wyml}.orig" > "$wyml"
    touch "$marker"
    green "  admin / kibanaserver / wazuh-wui passwords applied"
  else
    yellow "  passwords already applied — skipping (see DEPLOYMENT.md to rotate)"
  fi

  # 3. Insert localfile blocks before the LAST </ossec_config>
  local conf="${WAZUH_DIR}/config/wazuh_cluster/wazuh_manager.conf"
  local snippet="${SEC_BULK}/stack/config/wazuh/localfile-manager.xml"
  if ! grep -q 'sec-suite localfile' "$conf"; then
    cp "$conf" "${conf}.orig"
    local last; last="$(grep -n '</ossec_config>' "$conf" | tail -n1 | cut -d: -f1)"
    { head -n $((last-1)) "${conf}.orig"; cat "$snippet"; tail -n +"$last" "${conf}.orig"; } > "$conf"
    green "  localfile blocks added to wazuh_manager.conf"
  else
    yellow "  localfile blocks already present"
  fi
}

# -----------------------------------------------------------------------------
bootstrap_suricata() {
  echo "== Suricata ${SURICATA_TAG} =="
  local etc="${SEC_CACHE}/suricata/etc"
  if [[ ! -f "${etc}/suricata.yaml" ]]; then
    # Entrypoint populates an empty /etc/suricata, then --build-info exits
    docker run --rm -e PUID="$PUID" -e PGID="$PGID" -v "${etc}:/etc/suricata" \
      "jasonish/suricata:${SURICATA_TAG}" --build-info >/dev/null
    green "  default config seeded"
  fi
  [[ -f "${etc}/suricata.yaml" ]] || { red "  suricata.yaml missing after seeding"; exit 1; }

  if [[ -f "${etc}/.sec-suite-patched" ]]; then yellow "  config already patched"
  else
  cp "${etc}/suricata.yaml" "${etc}/suricata.yaml.orig"

  # yq cannot parse the %YAML 1.1 directive: strip, edit, restore
  sed '/^%YAML/d' "${etc}/suricata.yaml.orig" > "${etc}/suricata.work.yaml"
  docker run --rm -u 0 -e HOME_NET="$(envget SURICATA_HOME_NET)" -v "${etc}:/workdir" mikefarah/yq:4 -i '
    .vars."address-groups".HOME_NET = strenv(HOME_NET) |
    (.outputs[] | select(has("eve-log")) | ."eve-log".enabled) = "yes" |
    (.outputs[] | select(has("eve-log")) | ."eve-log".filename) = "eve.json" |
    (.outputs[] | select(has("eve-log")) | ."eve-log"."community-id") = true |
    .outputs += [{"eve-log": {
        "enabled": "yes",
        "filetype": "regular",
        "filename": "eve-alerts.json",
        "community-id": true,
        "types": [{"alert": {"tagged-packets": "yes", "metadata": "yes"}}]
    }}]
  ' suricata.work.yaml
  { echo '%YAML 1.1'; echo '---'; grep -v '^---$' "${etc}/suricata.work.yaml"; } > "${etc}/suricata.yaml"
  rm -f "${etc}/suricata.work.yaml"
  chown "${PUID}:${PGID}" "${etc}/suricata.yaml"
  touch "${etc}/.sec-suite-patched"
  green "  eve.json (full) + eve-alerts.json (Wazuh feed) configured; HOME_NET set"
  fi

  # Rules: fetch ET Open now so the sensor starts with rules (weekly updates come from the user script)
  local lib="${SEC_CACHE}/suricata/lib"; mkdir -p "$lib"
  if [[ ! -s "${lib}/rules/suricata.rules" ]]; then
    if docker run --rm -v "${etc}:/etc/suricata" -v "${lib}:/var/lib/suricata" --entrypoint suricata-update \
         "jasonish/suricata:${SURICATA_TAG}" -f --no-test >/tmp/suricata-update.log 2>&1; then
      green "  ET Open rules downloaded ($(grep -c '^alert' "${lib}/rules/suricata.rules" 2>/dev/null || echo ?) rules)"
    else
      yellow "  rule download failed (see /tmp/suricata-update.log); the sensor starts without rules until the weekly update"
    fi
    chown -R "${PUID}:${PGID}" "$lib"
  fi

  # Validate config with the same image
  if docker run --rm -v "${etc}:/etc/suricata" -v "${lib}:/var/lib/suricata" --entrypoint suricata \
       "jasonish/suricata:${SURICATA_TAG}" -T -c /etc/suricata/suricata.yaml -i lo >/tmp/suricata-test.log 2>&1; then
    green "  suricata -T passed"
  else
    red "  suricata -T failed — see /tmp/suricata-test.log (restore with suricata.yaml.orig)"
  fi
}

# -----------------------------------------------------------------------------
bootstrap_pwndoc() {
  echo "== PwnDoc =="
  local img; img="$(envget PWNDOC_IMAGE)-backend:$(envget PWNDOC_TAG)"
  docker pull -q "$img" >/dev/null
  # Seed report templates (array) and backend config (cache) from the image
  if [[ -z "$(ls -A "${SEC_BULK}/pwndoc/report-templates" 2>/dev/null)" ]]; then
    docker run --rm --entrypoint sh "$img" -c 'tar -C /app/report-templates -cf - .' \
      | tar -C "${SEC_BULK}/pwndoc/report-templates" -xf -
    chown -R "${PUID}:${PGID}" "${SEC_BULK}/pwndoc/report-templates"
    green "  report templates seeded"
  fi
  local pair src dst
  for pair in "/app/src/config:${SEC_CACHE}/pwndoc/config" "/app/src/lib/custom:${SEC_CACHE}/pwndoc/custom"; do
    src="${pair%%:*}"; dst="${pair#*:}"
    if [[ -z "$(ls -A "$dst" 2>/dev/null)" ]]; then
      docker run --rm --entrypoint sh "$img" -c "[ -d $src ] && tar -C $src -cf - . || true" | tar -C "$dst" -xf - 2>/dev/null || true
      green "  seeded $dst"
    fi
  done
}

# -----------------------------------------------------------------------------
bootstrap_portal() {
  echo "== Portal (Traefik + Authentik + Homepage) =="
  local D; D="$(envget PORTAL_DOMAIN)"
  local P="${SEC_CACHE}/portal" C="${SEC_CACHE}/portal/certs"
  mkdir -p "$C"

  # 1. Local CA (10 y) + wildcard leaf (825 d: the max Apple platforms accept)
  if [[ ! -f "$C/ca.crt" ]]; then
    openssl req -x509 -new -nodes -newkey rsa:4096 -sha256 -days 3650 \
      -keyout "$C/ca.key" -out "$C/ca.crt" -subj "/CN=sec-suite Local CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    chmod 600 "$C/ca.key"
    green "  local CA created: $C/ca.crt (install this on your devices)"
  fi
  if [[ ! -f "$C/wildcard.crt" ]] || ! openssl x509 -in "$C/wildcard.crt" -noout -ext subjectAltName 2>/dev/null | grep -qF "*.${D}"; then
    openssl req -new -nodes -newkey rsa:2048 -keyout "$C/wildcard.key" -out "$C/wildcard.csr" -subj "/CN=*.${D}" 2>/dev/null
    printf 'subjectAltName=DNS:*.%s,DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n' "$D" "$D" > "$C/leaf.ext"
    openssl x509 -req -in "$C/wildcard.csr" -CA "$C/ca.crt" -CAkey "$C/ca.key" -CAcreateserial \
      -out "$C/wildcard.crt" -days 825 -sha256 -extfile "$C/leaf.ext" 2>/dev/null
    rm -f "$C/wildcard.csr" "$C/leaf.ext"
    chmod 600 "$C/wildcard.key"
    green "  wildcard certificate issued for *.${D}"
  fi
  # 2. CA bundle = system roots + local CA (lets containers verify SSO over TLS)
  local sys=""
  for f in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
    [[ -s "$f" ]] && { sys="$f"; break; }
  done
  { [[ -n "$sys" ]] && cat "$sys"; cat "$C/ca.crt"; } > "$C/ca-bundle.pem"
  chmod 644 "$C/ca-bundle.pem" "$C/ca.crt" "$C/wildcard.crt"

  # 3. Configs (overwritten from the release on every run; edit copies in
  #    homepage/ freely — only missing files are restored there)
  cp -f "${SEC_BULK}/stack/config/traefik/dynamic.yml" "$P/traefik/dynamic.yml"
  cp -f "${SEC_BULK}/stack/config/authentik/sec-suite.yaml" "$P/authentik-blueprints/sec-suite.yaml"
  cp -n "${SEC_BULK}/stack/config/homepage/"*.yaml "$P/homepage/" 2>/dev/null || true
  chown -R "${PUID}:${PGID}" "$P/homepage"
  green "  configs installed. Portal: https://home.${D}:$(envget PORTAL_HTTPS_PORT)"
}

case "${1:-all}" in
  wazuh)    bootstrap_wazuh ;;
  suricata) bootstrap_suricata ;;
  pwndoc)   bootstrap_pwndoc ;;
  portal)   bootstrap_portal ;;
  all)      bootstrap_portal; bootstrap_wazuh; bootstrap_suricata; bootstrap_pwndoc ;;
  *) echo "usage: $0 [portal|wazuh|suricata|pwndoc|all]"; exit 1 ;;
esac
echo; green "Bootstrap done. Start the stack: Docker tab → Compose → sec-suite → Compose Up."
