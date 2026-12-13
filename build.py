#!/usr/bin/env python3
"""Build combined spyware IOC feeds for UniFi from Amnesty Tech and MVT indicator repos.
Usage: python3 build.py <amnesty_repo_dir> <mvt_indicators_dir> <out_dir>"""
import sys, os, re, ipaddress, datetime
amnesty, mvt, out = sys.argv[1:4]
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
open(os.path.join(out, "domains.txt"), "w").write("\n".join(sorted(domains)) + "\n")
open(os.path.join(out, "ips.txt"), "w").write("\n".join(sorted(ips, key=lambda x: tuple(map(int, x.split("."))))) + "\n")
open(os.path.join(out, "LAST_BUILD.txt"), "w").write(f"{stamp}\ndomains={len(domains)}\nips={len(ips)}\n")
print(f"domains={len(domains)} ips={len(ips)}")
