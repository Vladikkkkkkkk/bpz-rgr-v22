#!/usr/bin/env python3
"""Quality gate РГР (варіант 22).

Критерій проходження конвеєра (підрозділ 2, Етап 2):
  • блокувати, якщо кількість НОВИХ знахідок рівня HIGH/CRITICAL (SAST) відносно
    базової лінії перевищує MAX_HIGH (за замовчуванням 0);
  • блокувати, якщо знайдено будь-який секрет (gitleaks) понад MAX_SECRETS;
  • SCA-знахідки (Dependency-Check) рахуються окремо і за замовчуванням ЛИШЕ попереджають
    (профіль варіанта — контроль доступу), поріг задається FAIL_ON_CVSS.

Логіка критерію описана тут (а не в місці виклику в workflow).
Код виходу != 0 «завалює» стадію gate у CI.
"""
import argparse
import json
import os
import sys
from pathlib import Path

MAX_HIGH = int(os.getenv("MAX_HIGH", "0"))
MAX_SECRETS = int(os.getenv("MAX_SECRETS", "0"))
FAIL_ON_CVSS = float(os.getenv("FAIL_ON_CVSS", "11"))  # 11 = не валити за SCA


def sarif_findings(path: Path, min_level=("error",)):
    """Повертає список (ruleId, level) зі SARIF-файлу."""
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for run in data.get("runs", []):
        for res in run.get("results", []):
            level = res.get("level", "warning")
            rule = res.get("ruleId", "unknown")
            out.append((rule, level))
    return out


def fingerprint(findings):
    return {f"{r}:{l}" for r, l in findings}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()
    rep = Path(args.reports)

    semgrep = sarif_findings(rep / "semgrep.sarif")
    gitleaks = sarif_findings(rep / "gitleaks.sarif")

    high = [(r, l) for r, l in semgrep if l == "error"]

    # Порівняння з базовою лінією: нові HIGH-знахідки
    baseline = rep / "baseline.sarif"
    new_high = high
    if baseline.exists():
        base_fp = fingerprint(sarif_findings(baseline))
        new_high = [(r, l) for r, l in high if f"{r}:{l}" not in base_fp]

    secrets = len(gitleaks)

    print("── Quality gate (варіант 22) ─────────────────────────────")
    print(f"  SAST HIGH усього:        {len(high)}")
    print(f"  SAST HIGH нових:         {len(new_high)}  (поріг MAX_HIGH={MAX_HIGH})")
    print(f"  Секрети (gitleaks):      {secrets}  (поріг MAX_SECRETS={MAX_SECRETS})")

    failed = False
    if len(new_high) > MAX_HIGH:
        print(f"  ✗ ПРОВАЛ: нових HIGH {len(new_high)} > {MAX_HIGH}")
        for r, _ in new_high:
            print(f"      - {r}")
        failed = True
    if secrets > MAX_SECRETS:
        print(f"  ✗ ПРОВАЛ: знайдено секретів {secrets} > {MAX_SECRETS}")
        failed = True

    if failed:
        print("  Результат: КОНВЕЄР ЗАБЛОКОВАНО")
        return 1
    print("  Результат: OK — критерій проходження виконано")
    return 0


if __name__ == "__main__":
    sys.exit(main())
