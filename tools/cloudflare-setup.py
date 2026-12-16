#!/usr/bin/env python3
"""
sec-suite: configure Cloudflare for remote access, in one run.

  1. Tunnel routes   sec-<app>.<domain>  ->  https://traefik:443 (No TLS Verify)
  2. DNS             proxied CNAMEs to <tunnel-id>.cfargotunnel.com
  3. Access          one self-hosted app over all 8 hostnames, allow = your email

Safe to re-run: it updates what exists and leaves unrelated tunnel routes,
DNS records and Access apps alone. Shows the plan and asks before changing
anything. Use --dry-run to only show the plan.

Token (create at dash.cloudflare.com -> My Profile -> API Tokens -> Custom):
  Account  Cloudflare Tunnel           Edit
  Account  Access: Apps and Policies   Edit
  Zone     DNS                         Edit   (your domain)
  Zone     Zone                        Read   (your domain)
The token is read from a hidden prompt (or CF_API_TOKEN). Revoke it after.

Usage:
  python3 cloudflare-setup.py [--domain example.com] [--email you@example.com]
                              [--tunnel <id>] [--prefix sec-] [--dry-run]
"""
import argparse
import getpass
import json
import os
import sys
import urllib.error
import urllib.request

API = os.environ.get("CF_API_BASE", "https://api.cloudflare.com/client/v4")
APPS = ["home", "auth", "kasm", "wazuh", "dojo", "pwndoc", "ai", "traefik"]
SERVICE = "https://traefik:443"
DEFAULT_TUNNEL = "636643f8-44fa-447d-a39e-81654751c4ad"
APP_NAME = "sec-suite"
POLICY_NAME = "sec-suite owner"


class CF:
    def __init__(self, token):
        self.token = token

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(API + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + self.token)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                out = json.load(r)
        except urllib.error.HTTPError as e:
            try:
                out = json.load(e)
            except Exception:
                sys.exit(f"{method} {path}: HTTP {e.code}")
        if not out.get("success", False):
            errs = "; ".join(f"{x.get('code')}: {x.get('message')}" for x in out.get("errors", []))
            sys.exit(f"{method} {path} failed: {errs or out}")
        return out.get("result")

    def get(self, p):
        return self.call("GET", p)


def pick(label, items, key):
    if len(items) == 1:
        return items[0]
    print(f"\n{label}:")
    for i, it in enumerate(items, 1):
        print(f"  {i}. {key(it)}")
    while True:
        s = input("Choose number: ").strip()
        if s.isdigit() and 1 <= int(s) <= len(items):
            return items[int(s) - 1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain")
    ap.add_argument("--email")
    ap.add_argument("--tunnel", default=DEFAULT_TUNNEL)
    ap.add_argument("--prefix", default="sec-")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    token = os.environ.get("CF_API_TOKEN") or getpass.getpass("Cloudflare API token (hidden): ").strip()
    cf = CF(token)
    if cf.get("/user/tokens/verify").get("status") != "active":
        sys.exit("Token is not active.")

    # Zone + account (the zone tells us which account owns it)
    zones = cf.get("/zones?per_page=50&status=active")
    if not zones:
        sys.exit("Token can't see any active zones — add Zone:Read + DNS:Edit for your domain.")
    zone = next((z for z in zones if z["name"] == a.domain), None) if a.domain else None
    if a.domain and not zone:
        sys.exit(f"{a.domain} not visible to this token. Visible: {', '.join(z['name'] for z in zones)}")
    zone = zone or pick("Domains", zones, lambda z: z["name"])
    domain, zone_id, acct = zone["name"], zone["id"], zone["account"]["id"]

    tunnel = cf.get(f"/accounts/{acct}/cfd_tunnel/{a.tunnel}")
    target = f"{tunnel['id']}.cfargotunnel.com"

    email = a.email or input("Email allowed through Cloudflare Access: ").strip()
    if "@" not in email:
        sys.exit("Need an email address for the Access policy.")

    hosts = [f"{a.prefix}{n}.{domain}" for n in APPS]
    print(f"""
Plan
  Account : {zone['account'].get('name', acct)}
  Tunnel  : {tunnel['name']} ({tunnel['id']}), status {tunnel.get('status')}
  Domain  : {domain}
  Routes  : {', '.join(hosts)}
            -> {SERVICE} (No TLS Verify)
  DNS     : proxied CNAME each -> {target}
  Access  : app "{APP_NAME}" on all 8, allow only {email}, 24 h session
""")
    if a.dry_run:
        return
    if input("Apply? [y/N] ").strip().lower() != "y":
        sys.exit("Nothing changed.")

    # 1. Tunnel ingress: keep unrelated rules, replace ours, 404 catch-all last
    cfg = cf.get(f"/accounts/{acct}/cfd_tunnel/{tunnel['id']}/configurations") or {}
    ingress = (cfg.get("config") or {}).get("ingress") or []
    keep = [r for r in ingress if r.get("hostname") and r["hostname"] not in hosts]
    ours = [{"hostname": h, "service": SERVICE, "originRequest": {"noTLSVerify": True}} for h in hosts]
    new_cfg = dict(cfg.get("config") or {})
    new_cfg["ingress"] = keep + ours + [{"service": "http_status:404"}]
    cf.call("PUT", f"/accounts/{acct}/cfd_tunnel/{tunnel['id']}/configurations", {"config": new_cfg})
    print(f"✓ tunnel routes ({len(ours)} sec-suite, {len(keep)} existing kept)")

    # 2. DNS
    for h in hosts:
        recs = cf.get(f"/zones/{zone_id}/dns_records?name={h}")
        body = {"type": "CNAME", "name": h, "content": target, "proxied": True,
                "comment": "sec-suite tunnel"}
        if not recs:
            cf.call("POST", f"/zones/{zone_id}/dns_records", body)
            print(f"✓ DNS created  {h}")
        elif len(recs) == 1 and recs[0]["type"] == "CNAME":
            cf.call("PATCH", f"/zones/{zone_id}/dns_records/{recs[0]['id']}", body)
            print(f"✓ DNS updated  {h}")
        else:
            print(f"! DNS skipped  {h}: existing {recs[0]['type']} record — fix by hand")

    # 3. Access: reusable policy + app
    pol_body = {"name": POLICY_NAME, "decision": "allow",
                "include": [{"email": {"email": email}}], "session_duration": "24h"}
    pols = cf.get(f"/accounts/{acct}/access/policies?per_page=100") or []
    pol = next((p for p in pols if p.get("name") == POLICY_NAME), None)
    if pol:
        pol = cf.call("PUT", f"/accounts/{acct}/access/policies/{pol['id']}", pol_body)
    else:
        pol = cf.call("POST", f"/accounts/{acct}/access/policies", pol_body)
    print(f"✓ Access policy \"{POLICY_NAME}\" (allow {email})")

    app_body = {
        "name": APP_NAME,
        "type": "self_hosted",
        "domain": hosts[0],
        "destinations": [{"type": "public", "uri": h} for h in hosts],
        "session_duration": "24h",
        "app_launcher_visible": True,
        "policies": [{"id": pol["id"], "precedence": 1}],
    }
    apps = cf.get(f"/accounts/{acct}/access/apps?per_page=100") or []
    app = next((x for x in apps if x.get("name") == APP_NAME), None)
    if app:
        cf.call("PUT", f"/accounts/{acct}/access/apps/{app['id']}", app_body)
        print(f"✓ Access app \"{APP_NAME}\" updated")
    else:
        cf.call("POST", f"/accounts/{acct}/access/apps", app_body)
        print(f"✓ Access app \"{APP_NAME}\" created")

    print(f"""
Done. Install sec-suite with:
  Portal domain            {domain}
  Cloudflare tunnel token  (Networking → Tunnels → {tunnel['name']})
Hub: https://{a.prefix}home.{domain}
Now revoke this API token (My Profile → API Tokens).""")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nCancelled.")
