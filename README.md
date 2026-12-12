# 🚨 log-sentinel

**Your logs already know who is attacking you. This tool makes them say it.**

`log-sentinel` scans authentication and access logs for brute-force
patterns — the same IP failing again and again — and raises a clear alert.

## Quick start

```bash
python log_sentinel.py samples/auth.log
python log_sentinel.py /var/log/auth.log --threshold 10 --json
```

```text
Lines: 7  Failed attempts: 6
[ALERT] 203.0.113.7 - 6 failed attempts
```

Exit code `1` when a suspect is found, so it drops straight into cron,
CI or a SIEM pre-check. Python stdlib only, zero dependencies.

## Tests

```bash
python -m unittest discover -s tests -v
```

Built by [Sujith Kumar Navva](https://github.com/sujithnavva) — Cybersecurity Engineer | Securing systems at scale.
