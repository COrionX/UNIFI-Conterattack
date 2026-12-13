# Spyware IOC feeds for UniFi

Combined indicators of compromise from [AmnestyTech/investigations](https://github.com/AmnestyTech/investigations) and [mvt-project/mvt-indicators](https://github.com/mvt-project/mvt-indicators), covering NSO/Pegasus, Predator/Intellexa, Quadream, Candiru, Operation Triangulation and others.

- `domains.txt` – one domain per line (UniFi Firewall domain list, Dynamic source)
- `ips.txt` – one IPv4 address per line (UniFi Firewall IP list, Dynamic source)
- `LAST_BUILD.txt` – build time and counts

Rebuilt every 48 hours by `build.py`. Invalid domains UniFi rejects and shared Google/Cloudflare IPs are excluded so normal browsing is not broken.
