# portcullis

A web application firewall in front of a test site, using ModSecurity and the [OWASP Core Rule Set](https://coreruleset.org/).

The tests check that attacks are blocked and normal requests get through.

| Request | Type | Expected |
|---|---|---|
| `?id=1' OR '1'='1 --` | SQL injection | 403 |
| `?q=<script>alert(1)</script>` | XSS | 403 |
| `?file=../../../../etc/passwd` | Path traversal | 403 |
| `?cmd=1;cat /etc/passwd` | Command injection | 403 |
| `?x=<?php system('id')?>` | PHP injection | 403 |
| `?x=${jndi:ldap://...}` | Log4Shell | 403 |
| `User-Agent: nikto` | Scanner | 403 |
| `/`, `/?q=hello world`, `/?page=2&sort=name`, `/?search=blue+widgets` | Normal | 200 |

## Run

Requires Docker with Compose.

```bash
bash tests/run_waf.sh
```

The firewall runs at paranoia level 2. No host port is opened, because the test client runs on the same Docker network.

## Limits

- The payloads are common examples. Bypass techniques are not tested.
- The site behind the firewall is a static page, not a vulnerable app.
- Results depend on the pinned rule set version.

## License

[MIT](LICENSE)
