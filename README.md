# portcullis

**A WAF, proven to block web attacks and pass legitimate traffic — in CI.**

`portcullis` puts an [OWASP Core Rule Set](https://coreruleset.org/) /
ModSecurity WAF in front of a dummy origin and proves it does the one thing a WAF
is for: **drop attacks before they reach the app, and let real traffic through.**

A WAF that blocks everything breaks the app; one that blocks nothing is theatre.
CI sends both kinds of traffic on every push and asserts the split:

```
                         through the WAF
attack payloads   ─────►  403 Forbidden  (blocked before the origin)
benign requests   ─────►  200 OK         (served by the origin)
```

## What it proves

| Request | CRS category | Expected |
|---|---|---|
| `?id=1' OR '1'='1 --` | SQL injection | 403 |
| `?q=<script>alert(1)</script>` | XSS | 403 |
| `?file=../../../../etc/passwd` | path traversal | 403 |
| `?cmd=1;cat /etc/passwd` | command injection | 403 |
| `?x=<?php system('id')?>` | PHP injection | 403 |
| `?x=${jndi:ldap://…}` | Log4Shell | 403 |
| `User-Agent: nikto` | scanner fingerprint | 403 |
| `/`, `/?q=hello world`, `/?page=2&sort=name`, `/?search=blue+widgets` | normal browsing | 200 |

## How it runs

[`docker-compose.yml`](docker-compose.yml) brings up two services on a private
network — the WAF (`owasp/modsecurity-crs`, pinned by digest, rule engine **On**,
paranoia level 2) proxying to an `nginx` origin. No host port is published: the
test client runs as a container on the same network and reaches the WAF by
service name, so the proof never collides with whatever is on the host and runs
identically in CI.

```bash
bash tests/run_waf.sh
```

Expected tail:

```
 portcullis WAF: 11 passed, 0 failed
```

The runner waits until the WAF is genuinely **enforcing** — a benign request
returns 200 *and* a known SQLi returns 403 — before asserting, so it never races
ModSecurity's rule-loading at startup.

## Layout

```
backend/index.html    the origin page ("the request reached the backend")
docker-compose.yml    WAF (CRS/ModSecurity) + origin, pinned by digest
tests/run_waf.sh      the two-way proof (attacks 403, benign 200)
.github/workflows/    CI: the WAF proof + shellcheck
```

## Limits (what this does and does not prove)

- **It proves CRS enforcement and traffic separation, not evasion resistance.**
  The payloads are canonical representatives of each attack class; a determined
  attacker tunes payloads to bypass signatures, and defeating CRS at higher
  paranoia is its own discipline. This shows the WAF is on, enforcing, and
  telling obvious attacks from normal traffic.
- **The origin is a placeholder.** portcullis is about the gateway, not the app
  behind it; there is no vulnerable application to actually exploit.
- **Paranoia level 2 is a deliberate midpoint.** Higher levels catch more and
  raise false positives; the benign set here is simple enough to pass cleanly,
  which is the point of the two-way check, not a tuning guide for production.
- **Results track the pinned CRS version.** Rule coverage changes between CRS
  releases; the image is pinned by digest so this repo's outcome is stable.

## License

MIT — see [LICENSE](LICENSE).
