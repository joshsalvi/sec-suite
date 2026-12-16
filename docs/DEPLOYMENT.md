# sec-suite — Deployment & Verification

Kasm, Suricata, Wazuh, CrowdSec, DefectDojo, PwnDoc, Ollama/Open WebUI and lab targets as one Compose Manager stack, behind one SSO portal. Each module is a Compose profile and can be turned on or off on its own.

---

## 1. Repository

```
sec-suite/
├── docker-compose.yml          # all modules, selected by COMPOSE_PROFILES
├── .env.example
├── config/
│   ├── traefik/dynamic.yml     # routes + forward auth (Go-templated)
│   ├── authentik/sec-suite.yaml# blueprint: portal provider + OIDC clients
│   ├── homepage/*.yaml         # start page
│   ├── suricata/ wazuh/ crowdsec/
├── scripts/
│   ├── init-unraid-dirs.sh     # dirs, perms, .env + secrets, sysctl, preflight, Compose Manager
│   ├── bootstrap-modules.sh    # portal certs/config, Wazuh certs/passwords, Suricata, PwnDoc seed
│   └── userscript-suricata-maintenance.sh
├── installer/                  # joshsalvi/sec-suite image (runs the two scripts, serves a status page)
├── unraid/sec-suite.xml        # Community Applications template
└── .github/workflows/publish.yml  # installer image → GHCR + Docker Hub
```

---

## 2. Host layout created on Unraid

```
<pool>/appdata/sec-suite/            (e.g. /mnt/cache or /mnt/cache_primary; NVMe, high I/O)
├── kasm/{opt,profiles}                  # DinD storage + persistent session profiles
├── suricata/{etc,lib,log}               # config, rules, live eve.json
├── wazuh/
│   ├── wazuh-docker/single-node/        # cloned repo: certs + configs
│   ├── indexer-data/                    # SIEM indices (uid 1000)
│   ├── manager/{api_configuration,etc,logs,queue,var_multigroups,integrations,
│   │            active_response,agentless,wodles,filebeat_etc,filebeat_var}
│   └── dashboard/{config,custom}
├── crowdsec/{config,data}
├── defectdojo/{postgres,valkey,extra_settings}
├── pwndoc/{config,custom,mongo-data}
├── portal/{certs,traefik,traefik-logs,homepage,authentik-blueprints}
├── authentik/{postgres,data,certs,templates}
├── ollama/                              # models
└── open-webui/

/mnt/user/appdata/sec-suite/             (array, bulk/archival)
├── stack/{.env,docker-compose.yml,config/,logs/}
├── defectdojo/media                     # uploaded scan files (uid 1001)
├── pwndoc/{report-templates,backup}     # .docx templates, PwnDoc backups
├── wordlists/                           # mounted read-only into Kasm sessions
├── scan-output/                         # mounted read-write into Kasm sessions
└── archive/{suricata,pcap}              # rotated eve logs
```

---

## 3. Install

### Option A — Community Applications (recommended)
1. **Apps → install "Docker Compose Manager"**. For GPU, also install **Nvidia-Driver**.
2. **Apps → search "sec-suite" → Install.** Leave Host IP and Portal domain blank so they're auto-detected. Pick modules. Set *Auto start* to `true` if you want everything to come up straight away.
3. Open the container's **WebUI** (port 8471). Follow the two steps there: install the CA certificate, then sign in to the portal.
4. After that, use **Docker → Compose → sec-suite** to start, stop or update the stack. To change settings, edit `/mnt/user/appdata/sec-suite/stack/.env` and restart the installer with `ACTION=update`.

### Option B — scripts
1. Install the Compose Manager plugin, then copy this repo to Tower.
2. Run `bash scripts/init-unraid-dirs.sh` (as root). Fix anything the preflight marks in red.
3. Run `bash scripts/bootstrap-modules.sh all`.
4. **Docker → Compose → sec-suite → Compose Up.**

### Both
- Add `userscript-suricata-maintenance.sh` to **User Scripts** on a daily schedule (`15 3 * * *`).
- Run `docker exec --user suricata sec-suricata suricata-update -f` once after the first start.

> **Secrets** live in `/mnt/user/appdata/sec-suite/stack/.env` and in Compose Manager's copy on the flash drive. Set the `flash` SMB share to Private or No.

> **The installer mounts the Docker socket and `/boot/config`.** That's root-equivalent. It only runs at install and update time. Stop the container afterwards if you don't want it running permanently (the status page goes with it).

### Remote access through Cloudflare (optional)
The portal goes out through a Cloudflare Tunnel (outbound only, no router ports). Cloudflare Access sits in front, and Authentik is behind it as a second login. Apps become `sec-<app>.<yourdomain>`: one subdomain level, because Cloudflare's free edge certificate doesn't cover `*.sub.domain`.

1. **Networking → Tunnels → Create tunnel** (Cloudflared). Copy the token.
2. **Install sec-suite with *Cloudflare tunnel token* and *Portal domain*** (your domain, e.g. `example.com`). The installer switches to Cloudflare mode and adds the `remote` profile.
**Shortcut for steps 3–4:** `tools/cloudflare-setup.py` does both through the API (see the script header for the token permissions), then you revoke the token.

3. **Tunnel → Published application routes**. Add these 8 hostnames, all with service `https://traefik:443` and **TLS → No TLS Verify = on** (Traefik uses the local CA on the inside): `sec-home`, `sec-auth`, `sec-kasm`, `sec-wazuh`, `sec-dojo`, `sec-pwndoc`, `sec-ai`, `sec-traefik`. Cloudflare creates the DNS records.
4. **Zero Trust → Access controls → Applications → Self-hosted**. Add the same 8 hostnames as one application, with a policy of *Include → Emails → your address*. Session length 24 h.
5. **Authentik:** turn on 2FA for `akadmin` (user settings → MFA) before you rely on remote access.

> In Cloudflare mode, use the public URLs on the LAN too: OIDC redirects are registered without a port, so the `:4443` LAN URLs won't complete SSO.

> Scanners posting to DefectDojo's API should use `http://TOWER:8088` on the LAN. Through Cloudflare, Access blocks them unless you add an Access service token.

> CrowdSec sees Cloudflare's connector as the client, so per-IP portal detections are weaker in this mode. Cloudflare's WAF and Access cover that edge.

---

## 4. Port map

| Service | Host port | Container | Networks | Access |
|---|---|---|---|---|
| **Portal (Traefik)** | 4443 / 4080 | same | frontend, internal | `https://home.<PORTAL_DOMAIN>:4443` |
| Installer status page | 8471 | host | host | `http://TOWER:8471` |
| Kasm setup wizard | 3000 | 3000 | frontend, lab | `https://TOWER:3000` (first run only) |
| Kasm Workspaces | 8444 | 8444 | frontend, lab | `https://TOWER:8444` |
| PwnDoc | 8443 | 8443 | frontend, internal | `https://TOWER:8443` |
| DefectDojo | 8088 | 8080 | frontend, internal | `http://TOWER:8088` |
| Wazuh dashboard | 9443 | 5601 | frontend, internal | `https://TOWER:9443` |
| Wazuh agent channel | 1514/tcp | 1514 | frontend | agents |
| Wazuh enrollment | 1515/tcp | 1515 | frontend | agents |
| Open WebUI | 3010 | 8080 | frontend, ai | `http://TOWER:3010` |
| Wazuh indexer | — | 9200 | internal | manager + dashboard only |
| Ollama | — | 11434 | ai, egress | `http://ollama:11434` (internal DNS) |
| mcpo (PwnDoc tools) | — | 8000 | ai | `http://mcpo-pwndoc:8000` |
| Suricata | — | host network | host | no listener |
| CrowdSec LAPI | — | 8080 | frontend | not published |
| Authentik | — | 9000 | frontend, internal | `https://auth.<PORTAL_DOMAIN>:4443` |
| Homepage | — | 3000 | frontend, internal | `https://home.<PORTAL_DOMAIN>:4443` |
| Juice Shop | — | 3000 | lab | `http://172.31.30.10:3000` from Kasm |
| WebGoat | — | 8080 | lab | `http://172.31.30.11:8080/WebGoat` from Kasm |

| Network | Subnet | Internal (no egress) | Purpose |
|---|---|---|---|
| `sec_frontend` | 172.31.10.0/24 | no | Web UIs, published ports |
| `sec_internal` | 172.31.20.0/24 | **yes** | Postgres, Valkey, MongoDB, app backends, Wazuh indexer |
| `sec_ai_net` | 172.31.25.0/24 | **yes** | Ollama API, MCP bridge; no route to the DBs |
| `sec_egress` | 172.31.26.0/24 | no | Ollama model pulls only, no published ports |
| `sec_lab` | 172.31.30.0/24 | **yes** | Vulnerable targets; bridge named `br-sec-lab` |

---

## 5. First-run logins

### Portal (do this first)
- **Hostnames:** with the default `PORTAL_DOMAIN=sec.<ip-dashes>.sslip.io`, every name resolves to Tower through public DNS. No local DNS is needed. If your router blocks private-IP answers (DNS rebinding protection), allow `sslip.io`, or use your own wildcard (`*.sec.lan` → Tower) and set `PORTAL_DOMAIN=sec.lan`.
- **Trust the local CA:** install `/mnt/cache/appdata/sec-suite/portal/certs/ca.crt`, also downloadable from the installer page, on each device you use.
- **Sign in:** `https://home.<PORTAL_DOMAIN>:4443` as `akadmin` with the *Portal admin password* you set in the template (or, if you left it blank, `AUTHENTIK_ADMIN_PASSWORD` in `stack/.env`). That one login covers every app below.

| App | Portal URL | App login after SSO |
|---|---|---|
| Homepage | `home.` | none |
| Kasm | `kasm.` | Kasm account (forward auth only) |
| Wazuh | `wazuh.` | `admin` (forward auth only) |
| DefectDojo | `dojo.` | Its own login (`DD_ADMIN_USER` / `DD_ADMIN_PASSWORD` in `.env`). Open-source DefectDojo 3.x has no SSO, so the portal sign-in protects the page and DefectDojo asks again |
| PwnDoc | `pwndoc.` | PwnDoc account (forward auth only) |
| Open WebUI | `ai.` | **Continue with Authentik**; new users start as *pending* |
| Traefik | `traefik.` | none |
| Authentik admin | `auth.` → `/if/admin/` | — |

> **Forward auth** means nobody reaches an app's login page without an Authentik session first. Kasm, Wazuh and PwnDoc keep their own login as a second factor, because native OIDC for those three is either manual (Kasm) or invasive (Wazuh security plugin). See §8 to add it later.

> **Once the portal works, close the direct ports:** set `UI_BIND=127.0.0.1` in `.env` and Compose Up again. DefectDojo's `/api/` stays reachable through the portal without SSO (it's token-authenticated), so scanners keep working.


### Kasm
1. Open the portal → **Settings** → **Finish Kasm setup** (the button carries the wizard's one-time token), or go to `https://TOWER:3000/#token=<token>` with the token from `docker logs sec-kasm`. Complete the wizard and set the admin and user passwords. Until then, `kasm.<domain>` shows the wizard; afterwards it shows Kasm.
2. **Workspaces → Registry** → the default Kasm registry → install **Kali Linux** and **ParrotOS**. Each image is several GB and downloads into `kasm/opt`.
3. **Persistent profiles:** Workspaces → edit Kali → *Persistent Profile Path* = `/profiles/{username}/{image_id}/`. Then go to Access Management → Groups → All Users → Settings → add `allow_persistent_profile` = `True`.
4. **Shared folders:** Workspaces → edit Kali → *Volume Mappings*:
   ```json
   {
     "/shared/wordlists":   {"bind": "/home/kasm-user/wordlists", "mode": "ro", "uid": 1000, "gid": 1000, "required": true, "skip_check": false},
     "/shared/scan-output": {"bind": "/home/kasm-user/scan-output", "mode": "rw", "uid": 1000, "gid": 1000, "required": true, "skip_check": false}
   }
   ```
5. **GPU (Hashcat):** set `KASM_RUNTIME=nvidia` and `KASM_GPU_DEVICES=all`, then Compose Up. In Kasm, go to Infrastructure → Agents to confirm the GPU count, then set **GPUs = 1** on the workspace.
6. If sessions hang on "Requesting Kasm…", go to Infrastructure → Zones → default → *Proxy Port* and set it to `8444`, or `0` to use the browser's port.

### Wazuh
- `https://TOWER:9443` → `admin` / `WAZUH_INDEXER_PASSWORD`.

### DefectDojo
- `http://TOWER:8088` → `DD_ADMIN_USER` / `DD_ADMIN_PASSWORD`.
- To get an API key, go to the user menu → **API v2 Key**, or run:
  ```bash
  curl -s -X POST http://TOWER:8088/api/v2/api-token-auth/ \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"DD_ADMIN_PASSWORD"}'
  ```

### PwnDoc
- `https://TOWER:8443`. The first visit asks you to create the admin account.
- For the AI bridge, create a second user `ai-bridge` with role **user**, not admin, and password `PWNDOC_MCP_PASSWORD`.

### Open WebUI
- `http://TOWER:3010`. The first account created becomes admin. Signup is turned off after that.
- Pull a model that supports tool calls and fits in 12 GB:
  ```bash
  docker exec sec-ollama ollama pull qwen3:8b
  docker exec sec-ollama ollama pull llama3.1:8b
  ```
- For an air-gapped Ollama, remove `sec_egress` from the `ollama` service after pulling and Compose Up again.

---

## Settings page

`https://<prefix>home.<domain>/settings` (also the **Settings** tile on the portal). It needs the Authentik group
`authentik Admins` (`akadmin` is in it). From there you can:

- turn modules on or off (containers of a module you turn off are stopped and removed; data stays on disk)
- point the AI tiles and `ai.<domain>` at the Ollama and Open WebUI you already run (*AI mode: external*)
- change ports, the Suricata interface, GPU runtimes, image versions and the tunnel token
- list Authentik users, see container status and logs, restart a container
- apply: runs `docker compose up -d` for you

The Homepage tiles are generated from the enabled modules, so edits to `services.yaml` are overwritten; put your own
links in `bookmarks.yaml`. The page is served by the installer container on port 8472 and only answers Traefik
(a secret header Traefik adds, from a Docker address, for a signed-in admin).

## 6. Workflow integrations

### Scan output → DefectDojo (from a Kasm session)
```bash
DD=https://dojo.<PORTAL_DOMAIN>:4443; KEY=<api key>   # or http://TOWER:8088 while UI_BIND=0.0.0.0
nmap -sV -oX ~/scan-output/lab.xml 172.31.30.0/24
curl -s -X POST "$DD/api/v2/import-scan/" -H "Authorization: Token $KEY" \
  -F scan_type="Nmap Scan" -F file=@$HOME/scan-output/lab.xml \
  -F product_type_name="Home Lab" -F product_name="Lab Targets" \
  -F engagement_name="Recon" -F auto_create_context=true \
  -F active=true -F verified=false -F minimum_severity=Info
```
Other `scan_type` values include `"Nuclei Scan"`, `"ZAP Scan"` and `"Burp XML"`. OpenVAS naming has changed between releases, so check the exact strings with `curl -s -H "Authorization: Token $KEY" "$DD/api/v2/test_types/?limit=300" | grep -o '"name":"[^"]*"'`.

Kasm sessions reach DefectDojo through Tower's LAN IP. The `sec_internal` network does not reach the sessions.

### PwnDoc ↔ Ollama
PwnDoc has **no** built-in LLM setting, and no environment variable connects it to Ollama. The bridge in this stack works like this:

```
Open WebUI ──OpenAPI──▶ mcpo-pwndoc:8000 ──SSE──▶ pwndoc-mcp:8080/sse ──HTTPS──▶ pwndoc-frontend:8443/api
     │
     └──▶ ollama:11434   (OLLAMA_BASE_URL=http://ollama:11434)
```

1. Add `aibridge` to `COMPOSE_PROFILES`. It needs `reporting` and `ai` as well. Then Compose Up.
2. Open WebUI → Admin Settings → **External Tools** → **+** → Type **OpenAPI** → URL `http://mcpo-pwndoc:8000`, Auth **Bearer** = `MCPO_API_KEY`.
3. In chat, enable the tool. Under the model's Advanced Params, set Function Calling to **Native**.
4. Example prompt: *"List my PwnDoc audits, then draft remediation text for the SQL injection finding in audit X."* Review every write before saving.

`pwndoc-mcp-server` is a community project. Read its source before you give it credentials, and keep the `ai-bridge` account non-admin.

---

## 7. Verification

Run these on Tower. Each one shows what a passing result looks like.

### Portal
```bash
D=$(grep ^PORTAL_DOMAIN= /mnt/user/appdata/sec-suite/stack/.env | cut -d= -f2)
CA=/mnt/cache/appdata/sec-suite/portal/certs/ca.crt
curl -s --cacert $CA -o /dev/null -w '%{http_code}\n' https://auth.$D:4443/-/health/ready/      # 200 (Authentik is up)
curl -s --cacert $CA -o /dev/null -w '%{http_code}\n' https://kasm.$D:4443/                    # 302 to auth.$D (forward auth works)
docker logs sec-authentik-worker 2>&1 | grep -i "sec-suite" | tail -n 3                        # blueprint applied, no errors
docker exec sec-dd-uwsgi python -c "import requests;print(requests.get('https://auth.$D:4443/application/o/defectdojo/.well-known/openid-configuration').status_code)"  # 200 = CA bundle + alias OK
```

### Stack state
```bash
docker ps --filter name=sec- --format 'table {{.Names}}\t{{.Status}}'
# every service Up; healthchecks (healthy); sec-dd-initializer Exited (0)
```

### Segmentation
```bash
# internal networks must NOT reach the internet  → expect timeout/failure
docker run --rm --network sec_internal curlimages/curl -sS -m 5 https://example.com || echo "BLOCKED (good)"
docker run --rm --network sec_lab      curlimages/curl -sS -m 5 https://example.com || echo "BLOCKED (good)"
# AI net cannot see the databases  → expect failure
docker run --rm --network sec_ai_net busybox nc -zv -w 3 dd-postgres 5432 || echo "ISOLATED (good)"
# Ollama is not on the LAN  → expect connection refused
curl -s -m 3 http://192.168.1.224:11434 || echo "NOT EXPOSED (good)"
# Kasm reaches the lab
docker exec sec-kasm curl -s -m 5 http://172.31.30.10:3000 | grep -o '<title>[^<]*'   # <title>OWASP Juice Shop
```

### Suricata
```bash
docker exec --user suricata sec-suricata suricata-update -f      # first rule download
docker exec --user suricata sec-suricata suricatasc -c reload-rules
docker exec sec-suricata suricatasc -c uptime                    # {"message": <seconds>, "return": "OK"}
curl -s http://testmynids.org/uid/index.html >/dev/null           # fires SID 2100498
tail -n 1 /mnt/cache/appdata/sec-suite/suricata/log/eve-alerts.json   # alert JSON with "GPL ATTACK_RESPONSE id check returned root"
```
For an interface sanity check, run `grep -E "capture|Threads created" /mnt/cache/appdata/sec-suite/suricata/log/suricata.log`.

### Wazuh
```bash
docker exec sec-wazuh-manager /var/ossec/bin/wazuh-control status        # all daemons running
docker exec sec-wazuh-manager grep -E "Analyzing file.*(eve-alerts|syslog)" /var/ossec/logs/ossec.log
docker exec sec-wazuh-manager grep -c '"suricata"' /var/ossec/logs/alerts/alerts.json   # >0 after the testmynids hit
docker exec sec-wazuh-indexer curl -sk -u "admin:$(grep ^WAZUH_INDEXER_PASSWORD= /mnt/user/appdata/sec-suite/stack/.env | cut -d= -f2)" \
  "https://localhost:9200/_cluster/health?pretty" | grep status           # green or yellow (yellow is normal single-node)
```
In the dashboard, go to **Threat Hunting**, filter `rule.groups: suricata`, and check that the test alert is there.

### CrowdSec
```bash
docker exec sec-crowdsec cscli metrics          # Acquisition table shows /var/log/host/syslog lines read
docker exec sec-crowdsec cscli collections list
docker exec sec-crowdsec cscli alerts list
```

### DefectDojo
```bash
docker logs sec-dd-initializer 2>&1 | tail -n 5           # ends without errors
curl -s -o /dev/null -w '%{http_code}\n' http://192.168.1.224:8088/login   # 200
docker exec sec-dd-celeryworker celery -A dojo inspect ping | grep -c pong # 1
```

### PwnDoc
```bash
curl -sk https://192.168.1.224:8443/api/users/init      # {"status":"success","datas":true} before first admin exists
docker logs sec-pwndoc-backend 2>&1 | grep -i "listening\|connected"
```

### AI layer + bridge
```bash
docker exec sec-open-webui curl -s http://ollama:11434/api/tags | head -c 300         # model list JSON
docker exec sec-open-webui curl -s http://localhost:8080/health                       # {"status":true}
docker exec sec-pwndoc-mcp pwndoc-mcp test                                            # connected + authenticated
docker exec sec-open-webui curl -s -H "Authorization: Bearer $(grep ^MCPO_API_KEY= /mnt/user/appdata/sec-suite/stack/.env | cut -d= -f2)" \
  http://mcpo-pwndoc:8000/openapi.json | head -c 200                                  # OpenAPI spec with PwnDoc tools
# GPU in use (when OLLAMA_RUNTIME=nvidia):
docker exec sec-ollama ollama ps        # PROCESSOR column shows "100% GPU"
```

---

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Indexer restarts, logs `max virtual memory areas ... too low` | sysctl lost after reboot | Check the `/boot/config/go` line; run `sysctl -w vm.max_map_count=262144` |
| Dashboard "Wazuh API not reachable" | `wazuh.yml` password ≠ `WAZUH_API_PASSWORD` | Re-check `config/wazuh_dashboard/wazuh.yml`, restart the dashboard |
| Dashboard login rejected with the new password | security index created before hashes applied | Run the securityadmin command below |
| Kasm sessions stuck or Kasm won't start | `/opt` on `/mnt/user` or wrong `KASM_PORT` | `/opt` must be on cache; `KASM_PORT` must match on both sides of the port map |
| Suricata `af-packet` errors / no packets | wrong NIC or offload | `ip -br link`; `ethtool -K eth0 gro off lro off` |
| No `/sse` endpoint on pwndoc-mcp | upstream path differs | `docker logs sec-pwndoc-mcp`, then fix the URL in the `mcpo-pwndoc` command |
| Browser cert warning on the portal | CA not trusted on this device | Install `ca.crt`, then restart the browser |
| Portal hostnames don't resolve | router DNS-rebind protection blocks sslip.io | Allow `sslip.io`, or use a local wildcard + `PORTAL_DOMAIN` |
| Redirect loop / 500 after login | blueprint not applied, or `PORTAL_DOMAIN` changed after first run | Authentik → Customization → Blueprints → `sec-suite` → Apply. If you changed the domain, re-run `bootstrap-modules.sh portal` (re-issues the cert) |
| SSO button errors with an SSL error | CA bundle missing in the container | `bootstrap-modules.sh portal`, then recreate dd-* and open-webui |
| Kasm sessions hang behind the portal | zone proxy port | Kasm → Infrastructure → Zones → *Proxy Port* = `0` |

**Re-apply Wazuh internal users (securityadmin):**
```bash
docker exec sec-wazuh-indexer bash -c '
export JAVA_HOME=/usr/share/wazuh-indexer/jdk C=/usr/share/wazuh-indexer/config
bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
  -cd $C/opensearch-security/ -nhnv -cacert $C/certs/root-ca.pem \
  -cert $C/certs/admin.pem -key $C/certs/admin-key.pem -p 9200 -icl -h wazuh.indexer'
```

**Rotating Wazuh passwords later:** edit `.env`, delete `wazuh-docker/single-node/.sec-suite-passwords-set`, restore `internal_users.yml.orig` and `wazuh.yml.orig`, then run `bootstrap-modules.sh wazuh`, then the securityadmin command, then Compose Up. The `wazuh-wui` API password also has to change inside the manager: see Wazuh's *Changing the default password of Wazuh users* doc for 4.14.

---

## 9. Resource notes

- **RAM, rough steady state:** Wazuh about 3–4 GB (1 GB indexer heap plus JVM overhead), DefectDojo about 1.5 GB, PwnDoc Mongo capped at 3 GB, Kasm about 1 GB plus about 2–4 GB per active session, and Ollama is the model size. Raise `WAZUH_INDEXER_HEAP` to `2g` once you have more than about 10 agents.
- **GPU:** one 12 GB RTX 3060 is shared by Sunshine, any existing Ollama, sec-ollama and Kasm. NVENC sessions and an 8B Q4 model (about 5–6 GB VRAM) can run together. Two LLM servers each holding a model will not fit.
- **Pinned versions:** Wazuh is pinned to 4.14.11. 5.0 is still at RC and changes the compose layout, so don't move to 5.x until the 5.x single-node compose has been checked. Everything else uses `latest`/`main`. Pin tags in `.env` once things are stable.
- **Lab safety:** nothing on `sec_lab` can reach the LAN or the internet. To add targets, attach them only to `sec_lab` and never publish their ports.
