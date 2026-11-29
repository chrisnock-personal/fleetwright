#!/bin/bash
# Runs inside each distro container (see run.sh). Installs python3 if the image lacks it,
# runs pkgops facts and scan (read-only), and prints one RESULT line. Non-zero on failure.
set -u
if ! command -v python3 >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -q >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3 >/dev/null 2>&1
    else
        dnf -y -q install python3 >/dev/null 2>&1
    fi
fi
python3 -I /opt/fw/pkgops.py facts > /tmp/facts.out 2>&1; frc=$?
python3 -I /opt/fw/pkgops.py scan > /tmp/scan.out 2>&1; src=$?
python3 -I - /tmp/facts.out /tmp/scan.out "$frc" "$src" <<'PY'
import json
import sys

def result(path):
    for line in open(path, encoding="utf-8", errors="replace"):
        if line.startswith("FWRESULT "):
            return json.loads(line[len("FWRESULT "):])
    raise SystemExit(f"no FWRESULT line in {path}")

facts_path, scan_path, frc, src = sys.argv[1:5]
f = result(facts_path)
s = result(scan_path)
ok = frc == "0" and src == "0" and f.get("ok") and s.get("ok")
pending = s.get("pending", [])
security = sum(1 for p in pending if p["is_security"] and p["current"] is not None)
severities = sorted({p["severity"] for p in pending if p["severity"]})
facts = f.get("facts", {})
print("RESULT " + json.dumps({
    "ok": bool(ok), "os": f"{facts.get('os_id')} {facts.get('os_version')}",
    "family": facts.get("family"), "pending": len(pending), "security": security,
    "severities": severities, "reboot_required": s.get("reboot_required"),
}))
sys.exit(0 if ok else 1)
PY
