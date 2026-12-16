# sec-suite

A modular security lab and reporting stack for Unraid, run through the Docker Compose Manager plugin, with one URL and one login in front of everything.

| Profile | What runs |
|---|---|
| `portal` | Traefik, Authentik SSO, Homepage |
| `workspace` | Kasm Workspaces: Kali / Parrot desktops in the browser |
| `nsm` | Suricata IDS → Wazuh 4.14 SIEM (manager, indexer, dashboard) |
| `defense` | CrowdSec (detect + alert) |
| `reporting` | DefectDojo, PwnDoc |
| `ai` | Ollama + Open WebUI |
| `aibridge` | PwnDoc tools inside Open WebUI (MCP via mcpo) |
| `lab` | Juice Shop + WebGoat on an internal-only network, reachable from Kasm |

## Install

**Unraid Community Applications:** install *Docker Compose Manager*, then search Apps for **sec-suite** and install it. The installer sets everything up and registers a `sec-suite` stack in Compose Manager. Its WebUI (port 8099) has the links and the CA certificate.

**Manually:** see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Design notes

- Only Kasm runs privileged (Docker-in-Docker). Suricata gets `NET_ADMIN`/`NET_RAW`/`SYS_NICE`.
- Databases, the Wazuh indexer, the Ollama API and lab targets sit on `internal: true` networks with no internet egress.
- High-I/O data goes on `/mnt/cache`, bulk data (reports, archives, wordlists) on `/mnt/user`.
- The portal uses a local CA and a wildcard certificate. `sslip.io` hostnames mean no local DNS is needed.
- PwnDoc has no official images, so this repo's CI builds them from upstream source weekly (`joshsalvi/sec-suite-pwndoc-*`).

## Images

| Image | Source |
|---|---|
| `joshsalvi/sec-suite` | `installer/` |
| `joshsalvi/sec-suite-pwndoc-backend` / `-frontend` | github.com/pwndoc/pwndoc (unmodified) |

Everything else is pulled from upstream publishers.

## License

MIT for this repository. Each bundled application keeps its own license.
