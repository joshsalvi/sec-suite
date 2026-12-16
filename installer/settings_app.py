#!/usr/bin/env python3
"""
sec-suite Settings: a small web app served at https://<prefix>home.<domain>/settings behind Authentik.

- Edits the stack .env (both copies: Compose Manager project + appdata/stack) for a fixed set of keys.
- Applies changes with `docker compose up -d`, and stops containers of modules you turned off.
- Renders the Homepage tiles (services.yaml) from the enabled modules and the AI mode.
- Lists Authentik users (read-only) and container status; restarts single containers.

Only Traefik can use it: requests must carry the secret X-Sec-Settings-Key that Traefik adds,
come from a Docker network address, and belong to a user in SETTINGS_ADMIN_GROUP.
Stdlib only.  Usage: settings_app.py serve | sync | render
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

SRC = Path(os.environ.get("SEC_SRC", "/opt/sec-suite"))
BULK = Path(os.environ.get("SEC_BULK", "/mnt/user/appdata/sec-suite"))
STACK_ENV = BULK / "stack" / ".env"
CM_DIR = Path("/boot/config/plugins/compose.manager/projects") / os.environ.get("STACK_NAME", "sec-suite")
DOCKER_NETS = [ipaddress.ip_network(n) for n in ("172.16.0.0/12", "127.0.0.0/8")]

MODULES = [  # (profile, label, description)
    ("workspace", "Workspace", "Kasm: Kali/Parrot desktops in the browser"),
    ("nsm", "Network monitoring", "Suricata IDS + Wazuh SIEM"),
    ("defense", "Defense", "CrowdSec behaviour detection"),
    ("reporting", "Reporting", "DefectDojo + PwnDoc"),
    ("ai", "Bundled AI", "sec-suite's own Ollama + Open WebUI (set by AI mode)"),
    ("aibridge", "PwnDoc AI bridge", "MCP tools for Open WebUI (needs bundled AI + reporting)"),
    ("lab", "Lab targets", "Juice Shop + WebGoat (deliberately vulnerable)"),
]
PROFILE_KEYS = {m[0] for m in MODULES}

# key: (group, label, type, help, choices)
FIELDS = {
    "AI_MODE": ("AI", "AI mode", "choice",
                "external = use the Ollama/Open WebUI you already run; bundled = sec-suite's own; off = none",
                ["external", "bundled", "off"]),
    "EXTERNAL_OPENWEBUI_URL": ("AI", "Your Open WebUI URL", "url", "e.g. http://192.168.1.224:8345", None),
    "EXTERNAL_OLLAMA_URL": ("AI", "Your Ollama URL", "url", "e.g. http://192.168.1.224:11434", None),
    "SURICATA_IFACE": ("Suricata", "Interface", "word", "NIC to sniff, e.g. br0", None),
    "SURICATA_HOME_NET": ("Suricata", "HOME_NET", "text", "Applied to suricata.yaml at the next setup run", None),
    "SURICATA_EXTRA_OPTS": ("Suricata", "Extra options", "text", "", None),
    "UI_BIND": ("Ports", "Direct-port bind address", "choice",
                "127.0.0.1 = apps only through the portal; 0.0.0.0 = also on their LAN ports",
                ["0.0.0.0", "127.0.0.1"]),
    "KASM_PORT": ("Ports", "Kasm", "port", "", None),
    "KASM_SETUP_PORT": ("Ports", "Kasm setup wizard", "port", "", None),
    "WAZUH_DASHBOARD_PORT": ("Ports", "Wazuh dashboard", "port", "", None),
    "DD_HTTP_PORT": ("Ports", "DefectDojo", "port", "", None),
    "PWNDOC_PORT": ("Ports", "PwnDoc", "port", "", None),
    "OPENWEBUI_PORT": ("Ports", "Bundled Open WebUI", "port", "", None),
    "KASM_RUNTIME": ("GPU", "Kasm runtime", "choice", "nvidia = GPU in Kasm sessions", ["runc", "nvidia"]),
    "KASM_GPU_DEVICES": ("GPU", "Kasm GPU devices", "word", "void = none, all, or a GPU UUID", None),
    "OLLAMA_RUNTIME": ("GPU", "Bundled Ollama runtime", "choice", "", ["runc", "nvidia"]),
    "OLLAMA_GPU_DEVICES": ("GPU", "Bundled Ollama GPU devices", "word", "", None),
    "TZ": ("General", "Time zone", "word", "e.g. America/New_York", None),
    "CLOUDFLARE_TUNNEL_TOKEN": ("Remote access", "Cloudflare tunnel token", "secret",
                                "Leave blank to keep the current token", None),
}
TAG_RE = re.compile(r"^[A-Z0-9_]+_(TAG|VERSION)$")


# ---------------------------------------------------------------- .env helpers
def env_files() -> list[Path]:
    files = [STACK_ENV]
    cm = CM_DIR / ".env"
    if cm.exists() and not cm.is_symlink() and cm.resolve() != STACK_ENV.resolve():
        files.append(cm)
    return files


def read_env(p: Path = STACK_ENV) -> dict[str, str]:
    out = {}
    try:
        for line in p.read_text().splitlines():
            if re.match(r"^[A-Z0-9_]+=", line):
                k, _, v = line.partition("=")
                out[k] = v
    except OSError:
        pass
    return out


def write_env(changes: dict[str, str]) -> None:
    for p in env_files():
        lines = p.read_text().splitlines()
        seen = set()
        for i, line in enumerate(lines):
            k = line.partition("=")[0]
            if k in changes and re.match(r"^[A-Z0-9_]+=", line):
                lines[i] = f"{k}={changes[k]}"
                seen.add(k)
        lines += [f"{k}={v}" for k, v in changes.items() if k not in seen]
        tmp = p.with_suffix(".tmp")
        tmp.write_text("\n".join(lines) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(p)


def ensure_keys() -> list[str]:
    """Add keys introduced by newer releases (secrets generated), so ACTION=none installs get them."""
    added = {}
    have = read_env()
    for line in (SRC / ".env.example").read_text().splitlines():
        if not re.match(r"^[A-Z0-9_]+=", line):
            continue
        k, _, v = line.partition("=")
        if k in have:
            continue
        v = v.replace("__GENERATE64__", secrets.token_hex(32)).replace("__GENERATE32__", secrets.token_hex(16))
        v = v.replace("__GENERATE__", secrets.token_urlsafe(18) + ".Aa1")
        added[k] = v
    env = {**have, **added}
    host = env.get("HOST_IP", "")
    if not env.get("SETTINGS_UPSTREAM"):
        added["SETTINGS_UPSTREAM"] = f"http://172.31.10.1:{env.get('SETTINGS_PORT', '8472')}"
    if "OPENWEBUI_UPSTREAM" not in have:
        added["OPENWEBUI_UPSTREAM"] = upstream_for(env)
    if added:
        write_env(added)
    return sorted(added)


def profiles(env: dict) -> list[str]:
    return [p for p in env.get("COMPOSE_PROFILES", "").split(",") if p]


def upstream_for(env: dict) -> str:
    mode = env.get("AI_MODE", "")
    if mode == "external" and env.get("EXTERNAL_OPENWEBUI_URL"):
        return env["EXTERNAL_OPENWEBUI_URL"].rstrip("/")
    return "http://open-webui:8080"


# ---------------------------------------------------------------- Homepage tiles
def render_homepage(env: dict | None = None) -> Path:
    env = env or read_env()
    on = set(profiles(env))
    mode = env.get("AI_MODE", "bundled" if "ai" in on else "off")
    url = "https://{{HOMEPAGE_VAR_PREFIX}}%s.{{HOMEPAGE_VAR_DOMAIN}}{{HOMEPAGE_VAR_URLPORT}}"
    groups: list[tuple[str, list[dict]]] = []

    def tile(name, desc, icon, href=None, container=None, monitor=None):
        t = {"name": name, "description": desc, "icon": icon}
        if href:
            t["href"] = href
        if container:
            t["server"], t["container"] = "tower", container
        if monitor:
            t["siteMonitor"] = monitor
        return t

    ws = []
    if "workspace" in on:
        ws.append(tile("Kasm Workspaces", "Kali / Parrot desktops in the browser", "mdi-monitor-dashboard",
                       url % "kasm", "sec-kasm"))
    if "lab" in on:
        ws.append(tile("Lab targets", "Juice Shop 172.31.30.10:3000 · WebGoat 172.31.30.11:8080 (from Kasm)",
                       "mdi-target", container="sec-lab-juiceshop"))
    groups.append(("Workspace", ws))
    mon = []
    if "nsm" in on:
        mon += [tile("Wazuh", "SIEM: Suricata alerts, host logs, agents", "mdi-shield-search", url % "wazuh",
                     "sec-wazuh-dashboard"),
                tile("Suricata", "IDS sensor (feeds Wazuh)", "mdi-radar", container="sec-suricata")]
    if "defense" in on:
        mon.append(tile("CrowdSec", "Behaviour detection on Unraid + proxy logs", "mdi-account-alert",
                        container="sec-crowdsec"))
    groups.append(("Monitoring", mon))
    rep = []
    if "reporting" in on:
        rep += [tile("DefectDojo", "Findings, dedupe, scan imports", "mdi-bug-check", url % "dojo", "sec-dd-uwsgi"),
                tile("PwnDoc", "Pentest reports (.docx)", "mdi-file-document-edit", url % "pwndoc",
                     "sec-pwndoc-frontend")]
    groups.append(("Reporting", rep))
    ai = []
    if mode == "bundled":
        ai += [tile("Open WebUI", "Local LLM chat", "mdi-robot", url % "ai", "sec-open-webui"),
               tile("Ollama", "Model server (internal only)", "mdi-chip", container="sec-ollama")]
    elif mode == "external":
        if env.get("EXTERNAL_OPENWEBUI_URL"):
            ai.append(tile("Open WebUI", "Your Open WebUI, behind the portal login", "mdi-robot", url % "ai",
                           monitor=env["EXTERNAL_OPENWEBUI_URL"]))
        if env.get("EXTERNAL_OLLAMA_URL"):
            ai.append(tile("Ollama", f"Your model server ({env['EXTERNAL_OLLAMA_URL']})", "mdi-chip",
                           monitor=env["EXTERNAL_OLLAMA_URL"].rstrip("/") + "/api/version"))
    groups.append(("AI", ai))
    groups.append(("Platform", [
        tile("Settings", "Modules, AI, ports, users, containers", "mdi-cog",
             (url % "home") + "/settings/"),
        tile("Authentik", "Single sign-on: users, groups, MFA", "mdi-key-chain", (url % "auth") + "/if/admin/",
             "sec-authentik-server"),
        tile("Traefik", "Reverse proxy dashboard", "mdi-routes", url % "traefik", "sec-traefik"),
    ]))

    out = ["# Generated by sec-suite Settings from the enabled modules. Edits here are overwritten;",
           "# put your own links in bookmarks.yaml."]
    for g, items in groups:
        if not items:
            continue
        out.append(f"- {g}:")
        for t in items:
            out.append(f"    - {t['name']}:")
            for k in ("href", "description", "icon", "server", "container", "siteMonitor"):
                if k in t:
                    out.append(f"        {k}: {json.dumps(t[k]) if k == 'description' else t[k]}")
    path = Path(env.get("SEC_CACHE", "/mnt/cache/appdata/sec-suite")) / "portal" / "homepage" / "services.yaml"
    if path.parent.is_dir():
        path.write_text("\n".join(out) + "\n")
        try:
            os.chown(path, int(env.get("PUID", 99)), int(env.get("PGID", 100)))
        except OSError:
            pass
    return path


def sync_traefik(env: dict) -> None:
    dst = Path(env.get("SEC_CACHE", "")) / "portal" / "traefik" / "dynamic.yml"
    src = SRC / "config" / "traefik" / "dynamic.yml"
    if dst.parent.is_dir() and src.exists() and (not dst.exists() or dst.read_bytes() != src.read_bytes()):
        dst.write_bytes(src.read_bytes())


# ---------------------------------------------------------------- docker
def sh(cmd: list[str], timeout=60) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def compose_args() -> list[str]:
    f = CM_DIR / "docker-compose.yml"
    e = CM_DIR / ".env"
    if not f.exists():
        f, e = BULK / "stack" / "docker-compose.yml", STACK_ENV
    return ["docker", "compose", "-p", os.environ.get("STACK_NAME", "sec-suite"), "-f", str(f), "--env-file", str(e)]


def compose_services() -> dict[str, dict]:
    rc, out = sh(compose_args() + ["--profile", "*", "config", "--format", "json"], 60)
    try:
        return json.loads(out[out.index("{"):])["services"] if rc == 0 else {}
    except (ValueError, KeyError):
        return {}


def containers() -> list[dict]:
    rc, out = sh(["docker", "ps", "-a", "--filter", "name=sec-", "--format", "{{json .}}"])
    rows = []
    for line in out.splitlines():
        try:
            c = json.loads(line)
        except json.JSONDecodeError:
            continue
        rows.append({"name": c["Names"], "status": c["Status"], "state": c["State"], "image": c["Image"]})
    return sorted(rows, key=lambda r: r["name"])


JOB = {"running": False, "log": "", "started": None, "ended": None, "rc": None}
JOB_LOCK = threading.Lock()


def apply_job():
    def log(s):
        JOB["log"] += s if s.endswith("\n") else s + "\n"
    try:
        env = read_env()
        on = set(profiles(env))
        log(f"$ compose up -d (modules: {', '.join(sorted(on))})")
        p = subprocess.Popen(compose_args() + ["up", "-d", "--remove-orphans"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        for line in p.stdout:
            log(line.rstrip())
        p.wait()
        rc = p.returncode
        # containers of modules that are now off: stop and remove (data is on bind mounts, kept)
        off = []
        for name, svc in compose_services().items():
            prof = set(svc.get("profiles") or [])
            if prof and not prof & on and svc.get("container_name"):
                off.append(svc["container_name"])
        running = {c["name"] for c in containers()}
        for cname in sorted(set(off) & running):
            r, o = sh(["docker", "rm", "-f", cname])
            log(f"removed {cname} (module off){'' if r == 0 else ': ' + o.strip()}")
        JOB["rc"] = rc
        log("done" if rc == 0 else f"compose exited {rc}")
    except Exception as e:  # report, don't die
        JOB["rc"] = 1
        log(f"error: {e}")
    finally:
        JOB["running"] = False
        JOB["ended"] = time.time()


def start_apply() -> bool:
    with JOB_LOCK:
        if JOB["running"]:
            return False
        JOB.update(running=True, log="", started=time.time(), ended=None, rc=None)
    threading.Thread(target=apply_job, daemon=True).start()
    return True


def kasm_setup() -> dict:
    """Kasm needs its first-run wizard (with a one-time token from its log) before the app exists."""
    st = next((c for c in containers() if c["name"] == "sec-kasm"), None)
    if not st or st["state"] != "running":
        return {"state": "absent" if not st else st["state"]}
    env = read_env()
    rc, _ = sh(["docker", "exec", "sec-kasm", "sh", "-c",
                f"wget -q --no-check-certificate -O /dev/null https://127.0.0.1:{env.get('KASM_PORT', '8444')}/ "
                f"|| curl -skf -o /dev/null https://127.0.0.1:{env.get('KASM_PORT', '8444')}/"], 15)
    if rc == 0:
        return {"state": "installed"}
    rc, out = sh(["docker", "logs", "sec-kasm"], 30)
    tok = re.findall(r"#token=([0-9a-f]{32,})", out)
    return {"state": "setup", "token": tok[-1] if tok else None}


AK_USERS = r"""
import json
from authentik.core.models import User
out=[]
for u in User.objects.exclude(username__startswith="ak-outpost").exclude(username="AnonymousUser").order_by("username"):
    if getattr(u,"type","")=="internal_service_account": continue
    out.append({"username":u.username,"name":u.name,"email":u.email,"active":u.is_active,
                "groups":[g.name for g in u.ak_groups.all()],"last_login":u.last_login.isoformat() if u.last_login else None})
print("JSON"+json.dumps(out))
"""


def ak_users() -> list[dict] | dict:
    rc, out = sh(["docker", "exec", "sec-authentik-worker", "ak", "shell", "-c", AK_USERS], 90)
    m = re.search(r"JSON(\[.*\])", out)
    return json.loads(m[1]) if m else {"error": out.strip()[-400:]}


# ---------------------------------------------------------------- validation
def validate(changes: dict) -> dict[str, str]:
    env = read_env()
    clean = {}
    for k, v in changes.items():
        if k == "MODULES":
            if not isinstance(v, list) or not set(v) <= PROFILE_KEYS:
                raise ValueError("unknown module")
            continue
        if k not in FIELDS and not (TAG_RE.match(k) and k in env):
            raise ValueError(f"{k} can't be changed here")
        v = str(v).strip()
        if "\n" in v or "\r" in v:
            raise ValueError(f"{k}: one line only")
        typ = FIELDS[k][2] if k in FIELDS else "word"
        if typ == "port" and not (v.isdigit() and 1 <= int(v) <= 65535):
            raise ValueError(f"{FIELDS[k][1]}: port 1–65535")
        if typ == "choice" and v not in FIELDS[k][4]:
            raise ValueError(f"{FIELDS[k][1]}: pick one of {', '.join(FIELDS[k][4])}")
        if typ == "url" and v and not re.match(r"^https?://[A-Za-z0-9.\-]+(:\d+)?(/[^\s]*)?$", v):
            raise ValueError(f"{FIELDS[k][1]}: needs http(s)://host:port")
        if typ in ("word",) and v and not re.match(r"^[A-Za-z0-9_.:/+\-]+$", v):
            raise ValueError(f"{k}: letters, digits and . _ : / + - only")
        if typ == "secret":
            if not v:
                continue
            if not re.match(r"^eyJ[A-Za-z0-9+/=_\-]{40,}$", v):
                raise ValueError("Tunnel token: should start with eyJ (copy it from the tunnel's page)")
        clean[k] = v
    # modules + derived keys
    merged = {**env, **clean}
    mods = set(changes.get("MODULES", [p for p in profiles(env) if p in PROFILE_KEYS]))
    mode = merged.get("AI_MODE", "off")
    if mode == "external" and not merged.get("EXTERNAL_OPENWEBUI_URL"):
        raise ValueError("AI mode external needs your Open WebUI URL")
    mods.discard("ai")
    if mode == "bundled":
        mods.add("ai")
    if "aibridge" in mods and not {"ai", "reporting"} <= mods:
        raise ValueError("PwnDoc AI bridge needs bundled AI and Reporting")
    prof = ["portal"] + [m for m, _, _ in MODULES if m in mods]
    if merged.get("CLOUDFLARE_TUNNEL_TOKEN"):
        prof.append("remote")
    clean["COMPOSE_PROFILES"] = ",".join(prof)
    clean["OPENWEBUI_UPSTREAM"] = upstream_for(merged)
    ports = [merged.get(k) for k, f in FIELDS.items() if f[2] == "port"]
    if len(ports) != len(set(ports)):
        raise ValueError("two apps share a port")
    return {k: v for k, v in clean.items() if env.get(k) != v}


def state() -> dict:
    env = read_env()
    on = profiles(env)
    fields = []
    for k, (g, label, typ, hlp, choices) in FIELDS.items():
        v = env.get(k, "")
        fields.append({"key": k, "group": g, "label": label, "type": typ, "help": hlp, "choices": choices,
                       "value": ("set" if v else "") if typ == "secret" else v})
    tags = [{"key": k, "group": "Image versions", "label": k, "type": "word", "help": "", "choices": None,
             "value": v} for k, v in sorted(env.items()) if TAG_RE.match(k)]
    return {"modules": [{"key": m, "label": l, "help": h, "on": m in on} for m, l, h in MODULES],
            "fields": fields + tags, "containers": containers(), "job": JOB,
            "domain": env.get("PORTAL_DOMAIN"), "prefix": env.get("PORTAL_SUB_PREFIX"),
            "urlport": env.get("PORTAL_URL_PORT", ""), "version": (SRC / "VERSION").read_text().strip()}


# ---------------------------------------------------------------- HTTP
class H(BaseHTTPRequestHandler):
    server_version = "sec-suite-settings"

    def log_message(self, *a):
        pass

    def reply(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, default=str)
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(b)

    def allowed(self) -> str | None:
        key = read_env().get("SETTINGS_KEY", "")
        try:
            ip_ok = any(ipaddress.ip_address(self.client_address[0]) in n for n in DOCKER_NETS)
        except ValueError:
            ip_ok = False
        if not (key and ip_ok and hmac.compare_digest(self.headers.get("X-Sec-Settings-Key", ""), key)):
            self.reply(403, {"error": "Open Settings through the sec-suite portal."})
            return None
        group = os.environ.get("SETTINGS_ADMIN_GROUP") or read_env().get("SETTINGS_ADMIN_GROUP", "authentik Admins")
        groups = [g.strip() for g in self.headers.get("X-authentik-groups", "").split("|")]
        if group not in groups:
            self.reply(403, {"error": f"Settings need membership of the '{group}' group in Authentik."})
            return None
        return self.headers.get("X-authentik-username", "?")

    def path_rel(self):
        p = urlparse(self.path).path
        return p[len("/settings"):] if p.startswith("/settings") else p

    def do_GET(self):
        user = self.allowed()
        if not user:
            return
        p = self.path_rel()
        if p in ("", "/"):
            return self.reply(200, PAGE, "text/html; charset=utf-8")
        if p == "/api/state":
            s = state()
            s["user"] = user
            return self.reply(200, s)
        if p == "/api/job":
            return self.reply(200, JOB)
        if p == "/api/kasm":
            return self.reply(200, kasm_setup())
        if p == "/api/users":
            return self.reply(200, ak_users())
        m = re.fullmatch(r"/api/logs/(sec-[a-z0-9.\-]+)", p)
        if m:
            rc, out = sh(["docker", "logs", "--tail", "80", m[1]])
            return self.reply(200, {"log": out[-20000:]})
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        user = self.allowed()
        if not user:
            return
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")
        origin = urlparse(self.headers.get("Origin") or self.headers.get("Referer") or "").netloc
        if origin != host or "application/json" not in self.headers.get("Content-Type", ""):
            return self.reply(403, {"error": "cross-origin request refused"})
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 65536)) or b"{}")
        except ValueError:
            return self.reply(400, {"error": "bad JSON"})
        p = self.path_rel()
        if p == "/api/save":
            try:
                ch = validate(body.get("changes") or {})
            except ValueError as e:
                return self.reply(400, {"error": str(e)})
            if ch:
                write_env(ch)
            env = read_env()
            render_homepage(env)
            applied = bool(body.get("apply")) and start_apply()
            return self.reply(200, {"changed": sorted(ch), "applying": applied})
        if p == "/api/apply":
            return self.reply(200 if start_apply() else 409, JOB)
        m = re.fullmatch(r"/api/restart/(sec-[a-z0-9.\-]+)", p)
        if m and m[1] != "sec-suite":
            rc, out = sh(["docker", "restart", m[1]], 120)
            return self.reply(200 if rc == 0 else 500, {"ok": rc == 0, "out": out.strip()[-500:]})
        self.reply(404, {"error": "not found"})


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>sec-suite · Settings</title>
<style>
:root{--bg:#0f1115;--p:#171a21;--l:#272c36;--t:#e5e7eb;--m:#8b93a3;--a:#60a5fa;--ok:#22c55e;--w:#f59e0b;--c:#ef4444}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--t);font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}
header{display:flex;align-items:center;gap:14px;padding:16px 24px;border-bottom:1px solid var(--l)}header a{color:var(--m);text-decoration:none}
h1{font-size:18px;margin:0}main{max-width:1100px;margin:0 auto;padding:20px 24px 90px}
.card{background:var(--p);border:1px solid var(--l);border-radius:10px;padding:16px 18px;margin-bottom:16px}
.card h2{font-size:14px;margin:0 0 12px;color:#cbd5e1}.muted{color:var(--m);font-size:12.5px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px 20px}
label.f{display:block;font-size:13px;margin-bottom:4px}input,select{width:100%;background:var(--bg);color:var(--t);border:1px solid var(--l);border-radius:7px;padding:7px 9px;font:inherit}
input:focus,select:focus{outline:none;border-color:var(--a)}input.ch,select.ch{border-color:var(--w)}
.mod{display:flex;gap:10px;align-items:flex-start;padding:8px;border:1px solid var(--l);border-radius:8px}.mod input{width:auto;margin-top:3px}
.mod.lock{opacity:.6}
button{background:#232833;color:var(--t);border:1px solid var(--l);border-radius:7px;padding:7px 13px;font:inherit;cursor:pointer}
button:hover{border-color:var(--a)}button.p{background:var(--a);border-color:var(--a);color:#06101f;font-weight:600}button:disabled{opacity:.5}
table{width:100%;border-collapse:collapse}td,th{padding:6px 8px;border-bottom:1px solid var(--l);text-align:left;font-size:13px}th{color:var(--m);font-weight:500}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}.running{background:var(--ok)}.exited,.dead{background:var(--c)}.created,.restarting,.paused{background:var(--w)}
pre{background:var(--bg);border:1px solid var(--l);border-radius:8px;padding:10px;max-height:320px;overflow:auto;font-size:12px;white-space:pre-wrap}
.bar{position:fixed;left:0;right:0;bottom:0;background:#12151bf0;border-top:1px solid var(--l);padding:10px 24px;display:flex;gap:10px;align-items:center;justify-content:flex-end}
#msg{margin-right:auto}.err{color:var(--c)}.okc{color:var(--ok)}
</style></head><body>
<header><h1>sec-suite Settings</h1><span class="muted" id="who"></span><span style="flex:1"></span><a id="home" href="/">← Portal</a></header>
<main>
<div class="card" id="kasm-card" hidden><h2>Kasm setup</h2><div id="kasm-body"></div></div>
<div class="card"><h2>Modules</h2><div class="grid" id="mods"></div>
<p class="muted">Turning a module off stops and removes its containers when you apply. Their data stays on disk.</p></div>
<div id="groups"></div>
<div class="card"><h2>Users <span class="muted">(Authentik)</span></h2>
<p class="muted">Add users, reset passwords and set up MFA in Authentik. Settings needs the <b>authentik Admins</b> group; every other app needs a sign-in only.</p>
<p><a id="ak-users" target="_blank">Open Authentik → Users</a> · <a id="ak-groups" target="_blank">Groups</a> · <button id="load-users">List users</button></p>
<table id="users"></table></div>
<div class="card"><h2>Containers</h2><table id="ctr"></table><pre id="clog" hidden></pre></div>
<div class="card"><h2>Last apply</h2><pre id="job">—</pre></div>
</main>
<div class="bar"><span id="msg" class="muted"></span><button id="revert">Discard</button><button id="apply">Apply without changes</button><button class="p" id="save">Save &amp; apply</button></div>
<script>
const $=s=>document.querySelector(s), esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const base=location.pathname.replace(/\/+$/,"")+"/";let S=null;
async function api(p,opt){const r=await fetch(base+p,opt);const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.status);return j}
const post=(p,b)=>api(p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b||{})});
function msg(t,c){$("#msg").className=c||"muted";$("#msg").textContent=t}
async function load(keep){S=await api("api/state");$("#who").textContent="signed in as "+S.user+" · v"+S.version;
 const u=`https://${S.prefix||""}auth.${S.domain}${S.urlport||""}`;$("#ak-users").href=u+"/if/admin/#/identity/users";$("#ak-groups").href=u+"/if/admin/#/identity/groups";
 if(!keep){renderForm()}renderCtr();renderJob(S.job)}
function renderForm(){
 $("#mods").innerHTML=`<div class="mod lock"><input type="checkbox" checked disabled><div><b>Portal</b><div class="muted">Traefik, Authentik, Homepage (always on)</div></div></div>`+
  S.modules.filter(m=>m.key!=="ai").map(m=>`<label class="mod"><input type="checkbox" data-mod="${m.key}" ${m.on?"checked":""}><div><b>${esc(m.label)}</b><div class="muted">${esc(m.help)}</div></div></label>`).join("");
 const g={};S.fields.forEach(f=>(g[f.group]=g[f.group]||[]).push(f));
 $("#groups").innerHTML=Object.entries(g).map(([n,fs])=>`<div class="card"><h2>${esc(n)}</h2><div class="grid">${fs.map(f=>{
  const ctl=f.type==="choice"?`<select data-k="${f.key}">${f.choices.map(c=>`<option ${c===f.value?"selected":""}>${esc(c)}</option>`).join("")}</select>`
   :`<input data-k="${f.key}" ${f.type==="secret"?'type="password" placeholder="'+(f.value?"set — leave blank to keep":"not set")+'"':""} value="${f.type==="secret"?"":esc(f.value)}">`;
  return `<div><label class="f">${esc(f.label)}</label>${ctl}${f.help?`<div class="muted">${esc(f.help)}</div>`:""}</div>`}).join("")}</div></div>`).join("");
 document.querySelectorAll("[data-k],[data-mod]").forEach(e=>e.addEventListener("input",dirty));dirty()}
function changes(){const c={};S.fields.forEach(f=>{const e=document.querySelector(`[data-k="${f.key}"]`);if(!e)return;
  const v=e.value.trim();const ch=f.type==="secret"?v!=="":v!==(f.value??"");e.classList.toggle("ch",ch);if(ch)c[f.key]=v});
 const mods=[...document.querySelectorAll("[data-mod]")].filter(e=>e.checked).map(e=>e.dataset.mod);
 const was=S.modules.filter(m=>m.on&&m.key!=="ai").map(m=>m.key);if(mods.sort().join()!==was.sort().join())c.MODULES=mods;return c}
function dirty(){const n=Object.keys(changes()).length;msg(n?n+" unsaved change"+(n>1?"s":""):"")}
function renderCtr(){$("#ctr").innerHTML="<tr><th>Container</th><th>Status</th><th>Image</th><th></th></tr>"+S.containers.map(c=>`<tr><td><span class="dot ${c.state}"></span>${esc(c.name)}</td><td>${esc(c.status)}</td><td class="muted">${esc(c.image)}</td>
 <td style="white-space:nowrap"><button data-log="${c.name}">Logs</button> ${c.name==="sec-suite"?"":`<button data-rs="${c.name}">Restart</button>`}</td></tr>`).join("")}
function renderJob(j){$("#job").textContent=j.log||"—";$("#apply").disabled=$("#save").disabled=!!j.running;if(j.running)setTimeout(poll,2000)}
async function poll(){try{const j=await api("api/job");renderJob(j);if(!j.running){msg(j.rc===0?"Applied.":"Apply finished with errors — see Last apply.",j.rc===0?"okc":"err");load(true)}}
 catch(e){msg("Reconnecting… (the portal restarts when Traefik is recreated)");setTimeout(poll,3000)}}
$("#save").onclick=async()=>{const c=changes();try{const r=await post("api/save",{changes:c,apply:true});msg(r.changed.length?"Saved "+r.changed.join(", ")+". Applying…":"Nothing changed. Applying…");renderJob({running:true,log:"starting…"});await load(false);poll()}catch(e){msg("Not saved: "+e.message,"err")}};
$("#apply").onclick=async()=>{try{await post("api/apply");renderJob({running:true,log:"starting…"});poll()}catch(e){msg(e.message,"err")}};
$("#revert").onclick=()=>{renderForm();msg("")};
$("#load-users").onclick=async()=>{$("#users").innerHTML="<tr><td class=muted>Loading (takes ~10 s)…</td></tr>";try{const u=await api("api/users");
 if(u.error)throw new Error(u.error);$("#users").innerHTML="<tr><th>User</th><th>Name</th><th>Email</th><th>Groups</th><th>Last login</th></tr>"+u.map(x=>`<tr><td>${x.active?"":"⛔ "}${esc(x.username)}</td><td>${esc(x.name)}</td><td>${esc(x.email)}</td><td>${esc(x.groups.join(", "))}</td><td class=muted>${esc((x.last_login||"never").slice(0,16).replace("T"," "))}</td></tr>`).join("")}
 catch(e){$("#users").innerHTML=`<tr><td class=err>${esc(e.message)}</td></tr>`}};
document.addEventListener("click",async e=>{const r=e.target.closest("[data-rs]"),l=e.target.closest("[data-log]");
 if(r){r.disabled=true;r.textContent="…";try{await post("api/restart/"+r.dataset.rs);msg("Restarted "+r.dataset.rs,"okc")}catch(x){msg(x.message,"err")}load(true)}
 if(l){const j=await api("api/logs/"+l.dataset.log);$("#clog").hidden=false;$("#clog").textContent=l.dataset.log+"\n\n"+j.log;$("#clog").scrollTop=1e9}});
async function kasm(){try{const k=await api("api/kasm");if(k.state!=="setup")return;$("#kasm-card").hidden=false;
 const u=`https://${S.prefix||""}kasm.${S.domain}${S.urlport||""}/`;
 $("#kasm-body").innerHTML=k.token?`<p>Kasm isn't installed yet. Its setup wizard runs at the Kasm address until you finish it (about 10–20 minutes, depending on the images you pick).</p>
 <p><a class="btn" target="_blank" href="${esc(u)}#token=${esc(k.token)}"><button class="p">Finish Kasm setup</button></a></p><p class="muted">The link carries the wizard's one-time token. Set the Kasm admin password in the wizard; Kasm keeps its own login.</p>`
 :`<p>Kasm isn't installed yet, but its setup token isn't in the log. Restart sec-kasm below, then reload this page.</p>`}catch(e){}}
load().then(kasm).catch(e=>{document.body.innerHTML=`<main><div class=card><h2>Settings unavailable</h2><p class=err>${esc(e.message)}</p></div></main>`});
</script></body></html>"""


def main():
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if not STACK_ENV.exists():
        print("[settings] no stack .env yet; nothing to do")
        if cmd != "serve":
            return
        while not STACK_ENV.exists():
            time.sleep(30)
    added = ensure_keys()
    if added:
        print(f"[settings] added keys: {', '.join(added)}")
    env = read_env()
    sync_traefik(env)
    render_homepage(env)
    if cmd in ("sync", "render"):
        return
    port = int(env.get("SETTINGS_PORT", "8472"))
    print(f"[settings] serving on :{port} (via the portal at /settings)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()


if __name__ == "__main__":
    main()
