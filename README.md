# Spyware IOC feeds for UniFi

Indicators of compromise from [AmnestyTech/investigations](https://github.com/AmnestyTech/investigations) and [mvt-project/mvt-indicators](https://github.com/mvt-project/mvt-indicators) (NSO/Pegasus, Predator/Intellexa, Quadream, Candiru, Operation Triangulation and others), prepared for UniFi firewall lists.

| File | Use |
|---|---|
| `ips.txt` | IPv4 indicators. UniFi IP list, Dynamic source. Shared Google/Cloudflare addresses removed. |
| `domains.txt` | Vetted domains only. UniFi domain list, Dynamic source. |
| `vetted-domains.txt` | Domains checked by DNS to resolve to dedicated (non-shared) servers. Maintained by hand. |
| `domains-all.txt` | Full domain indicator set, for reference. **Do not load into UniFi.** |
| `build.py` | Rebuilds the files from the two source repositories. |

## Why domains.txt is short

UniFi enforces a domain rule by blocking the IP addresses the domain resolves to. On 14 Dec 2026, of 5,349 indicator domains, 4,968 no longer resolved and 340 resolved to shared infrastructure (Cloudflare, Google, AWS CloudFront/Global Accelerator/EC2, Meta, Microsoft, Wix, Squarespace, Namecheap, Hostinger, IONOS, domain-parking and redirect services). Loading those blocked unrelated legitimate sites, including a Facebook edge server. Only the 41 domains on dedicated servers are published.

New indicator domains appear in `domains-all.txt` but are not published until they are DNS-checked and added to `vetted-domains.txt`.
