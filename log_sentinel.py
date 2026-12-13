"""Spot brute-force patterns in auth/access logs. Stdlib only."""
import argparse, collections, json, re, sys
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FAIL = re.compile(r"failed|failure|invalid|denied|401|403", re.I)

def analyze(lines, threshold=5):
    failures = collections.Counter()
    total = 0
    for line in lines:
        total += 1
        if FAIL.search(line):
            m = IP.search(line)
            if m and all(int(o) <= 255 for o in m.group(0).split(".")):
                failures[m.group(0)] += 1
    suspects = [{"ip": ip, "failures": n} for ip, n in failures.most_common() if n >= threshold]
    return {"lines": total, "failed_attempts": sum(failures.values()),
            "threshold": threshold, "suspects": suspects}

def main(argv=None):
    p = argparse.ArgumentParser(description="Detect brute-force patterns in a log file")
    p.add_argument("logfile")
    p.add_argument("--threshold", type=lambda t: int(t) if int(t) >= 1 else (_ for _ in ()).throw(argparse.ArgumentTypeError("threshold must be >= 1")), default=5)
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    with open(a.logfile, encoding="utf-8", errors="ignore") as f:
        report = analyze(f, a.threshold)
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Lines: {report['lines']}  Failed attempts: {report['failed_attempts']}")
        for s in report["suspects"]:
            print(f"[ALERT] {s['ip']} - {s['failures']} failed attempts")
        if not report["suspects"]:
            print("No brute-force patterns above threshold.")
    return 1 if report["suspects"] else 0

if __name__ == "__main__":
    sys.exit(main())
