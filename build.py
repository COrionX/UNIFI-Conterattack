#!/usr/bin/env python3
"""Build combined spyware IOC feeds for UniFi from Amnesty Tech and MVT indicator repos.
Usage: python3 build.py <amnesty_repo_dir> <mvt_indicators_dir> <out_dir> [vetted_domains_file]

UniFi blocks a listed domain by blocking the IP addresses it resolves to, so a domain hosted on
shared infrastructure (Cloudflare, Google, AWS, Meta, Wix, parking services, shared web hosts)
blocks unrelated legitimate sites. domains.txt therefore only carries domains that have been
checked by DNS to point at dedicated servers (vetted_domains_file). The full indicator set is
written to domains-all.txt for reference; UniFi must not load it."""
import sys, os, re, ipaddress, datetime
amnesty, mvt, out = sys.argv[1:4]
vetted_file = sys.argv[4] if len(sys.argv) > 4 else None
DOM = re.compile(r'^[a-z0-9.-]+\.[a-z]{2,}$')
# Known-invalid entries UniFi rejects, and shared Google/Cloudflare IPs that would break normal browsing
BAD_DOMAINS = {"amazing.lab", "peticaonline.comv", "xn--mxamya0a.ccn"}
SHARED_IPS = {"104.21.64.137","142.251.183.138","173.194.193.138","173.194.194.94",
              "173.194.206.106","192.178.209.95","74.125.132.95","74.125.202.103"}
domains, ips = set(), set()
for root in (amnesty, mvt):
    for d, _, files in os.walk(root):
        if "/.git" in d: continue
        for f in files:
            low = f.lower()
            if not low.endswith(".txt"): continue
            path = os.path.join(d, f)
            for line in open(path, errors="ignore"):
                v = line.strip().lower().strip(".")
                if not v or v.startswith("#"): continue
                v = v.replace("[.]", ".")
                if "domain" not in low and "ip" not in low: continue
                try:
                    ip = ipaddress.ip_address(v)
                    if ip.version == 4 and ip.is_global and v not in SHARED_IPS: ips.add(v)
                    continue
                except ValueError: pass
                if "domain" in low and DOM.match(v) and v not in BAD_DOMAINS: domains.add(v)
os.makedirs(out, exist_ok=True)
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
open(os.path.join(out, "domains-all.txt"), "w").write("\n".join(sorted(domains)) + "\n")
vetted = set()
if vetted_file:
    vetted = {l.strip().lower() for l in open(vetted_file) if l.strip() and not l.startswith("#")}
published = sorted(domains & vetted)
open(os.path.join(out, "domains.txt"), "w").write("\n".join(published) + "\n")
open(os.path.join(out, "ips.txt"), "w").write("\n".join(sorted(ips, key=lambda x: tuple(map(int, x.split("."))))) + "\n")
open(os.path.join(out, "LAST_BUILD.txt"), "w").write(f"{stamp}\ndomains_published={len(published)}\ndomains_all={len(domains)}\nips={len(ips)}\n")
print(f"domains_published={len(published)} domains_all={len(domains)} ips={len(ips)}")
