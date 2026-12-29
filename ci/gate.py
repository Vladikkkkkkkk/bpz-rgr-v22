#!/usr/bin/env python3
"""Критерій проходження конвеєра (quality gate), варіант 22.

Оцінюється СТАН ПІСЛЯ ВИПРАВЛЕНЬ відносно базової лінії (вихідний код цілі):
  * SAST: кількість знахідок власних правил рівня HIGH (error) у виправленому коді,
    яких не було в базовій лінії (reports/baseline.sarif), не перевищує MAX_HIGH;
  * секрети: gitleaks запускається з базовою лінією ci/baseline/gitleaks-baseline.json
    (триаж 7 відомих знахідок навчального застосунку); нових секретів понад MAX_SECRETS немає;
  * SCA (osv-scanner / Dependency-Check): лише інформує, поріг FAIL_ON_VULNS (0 = не валити).
Код виходу != 0 блокує конвеєр.
"""
import argparse
import json
import os
import sys
from pathlib import Path

MAX_HIGH = int(os.getenv("MAX_HIGH", "0"))
MAX_SECRETS = int(os.getenv("MAX_SECRETS", "0"))


def sarif(path: Path):
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for run in data.get("runs", []):
        levels = {r["id"]: r.get("defaultConfiguration", {}).get("level", "warning")
                  for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rid = res.get("ruleId", "?")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            uri = loc.get("artifactLocation", {}).get("uri", "")
            line = loc.get("region", {}).get("startLine", 0)
            short = rid[rid.index("rgr."):] if "rgr." in rid else rid
            out.append((short, res.get("level") or levels.get(rid, "warning"), uri.split("/")[-1], line))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default="reports")
    rep = Path(ap.parse_args().reports)

    base, after, leaks = sarif(rep / "baseline.sarif"), sarif(rep / "after.sarif"), sarif(rep / "gitleaks.sarif")
    for name, val in (("baseline.sarif", base), ("after.sarif", after), ("gitleaks.sarif", leaks)):
        if val is None:
            print(f"  ✗ ПРОВАЛ: немає {name}")
            return 2

    high_before = [f for f in base if f[1] == "error"]
    high_after = [f for f in after if f[1] == "error"]
    known = {(f[0], f[2]) for f in high_before}
    new_high = [f for f in high_after if (f[0], f[2]) not in known]

    print("── Quality gate (варіант 22) ──────────────────────────────")
    print(f"  SAST HIGH до виправлень:       {len(high_before)}")
    print(f"  SAST HIGH після виправлень:    {len(high_after)}")
    print(f"  SAST HIGH нових (порт. з базою): {len(new_high)}  (поріг MAX_HIGH={MAX_HIGH})")
    print(f"  Нові секрети (gitleaks):       {len(leaks)}  (поріг MAX_SECRETS={MAX_SECRETS})")

    failed = False
    if len(new_high) > MAX_HIGH:
        failed = True
        for f in new_high:
            print(f"    - нова знахідка {f[0]} {f[2]}:{f[3]}")
    if len(leaks) > MAX_SECRETS:
        failed = True
        for f in leaks:
            print(f"    - секрет {f[0]} {f[2]}:{f[3]}")
    print("  Результат:", "КОНВЕЄР ЗАБЛОКОВАНО" if failed else "OK – критерій проходження виконано")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
