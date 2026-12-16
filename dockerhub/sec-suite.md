# sec-suite installer

One-click setup for **sec-suite** on Unraid: a modular security lab and reporting stack run through Docker Compose Manager.

| Module | Apps |
|---|---|
| portal | Traefik, Authentik SSO, Homepage: one URL and one login |
| remote | Cloudflare Tunnel for access from anywhere |
| workspace | Kasm Workspaces (Kali, Parrot in the browser) |
| nsm | Suricata IDS + Wazuh 4.14 SIEM |
| defense | CrowdSec |
| reporting | DefectDojo, PwnDoc |
| ai | Ollama + Open WebUI (optional PwnDoc tool bridge) |
| lab | OWASP Juice Shop, WebGoat on an isolated network |

The installer creates the folders, generates secrets and TLS certificates, configures Wazuh and Suricata, and registers the `sec-suite` stack in Compose Manager. It then serves a status page on port 8471 with app links and the local CA certificate.

**It mounts the Docker socket and `/boot/config`.** It needs them to create the stack and to set `vm.max_map_count`. Only install it if you're comfortable with that.

Requirements: Unraid 7.x, a cache pool named `cache`, the Compose Manager plugin, and about 16 GB of free RAM for the full stack.

Source, docs and issues: https://github.com/joshsalvi/sec-suite
