#!/bin/sh
# Виконується всередині ізольованої мережі: перевірка ізоляції, очікування стендів, регресія до/після.
set -u
OUT=/out; mkdir -p "$OUT"
{
  echo "== Перевірка ізоляції: вихід в Інтернет з контейнера =="
  if python3 - <<'PY'
import urllib.request, sys
try:
    urllib.request.urlopen("https://example.com", timeout=5); print("ДОСТУПНО (ізоляції немає)"); sys.exit(0)
except Exception as e:
    print("недоступно, як і очікується:", type(e).__name__); sys.exit(1)
PY
  then echo "РЕЗУЛЬТАТ ІЗОЛЯЦІЇ: FAIL"; else echo "РЕЗУЛЬТАТ ІЗОЛЯЦІЇ: OK (виходу назовні немає)"; fi
} | tee "$OUT/isolation-check.txt"

wait_up() {
  for _ in $(seq 1 100); do
    python3 - "$1" <<'PY' && return 0
import sys, urllib.request
try:
    sys.exit(0 if urllib.request.urlopen(sys.argv[1] + "/WebGoat/login", timeout=5).status == 200 else 1)
except Exception:
    sys.exit(1)
PY
    sleep 3
  done
  echo "Стенд $1 не піднявся"; return 1
}
wait_up http://webgoat-vuln:8080 && wait_up http://webgoat-fixed:8080 || exit 2
rc=0
python3 regression_live.py http://webgoat-vuln:8080 vulnerable | tee "$OUT/regression-before.txt" || rc=1
python3 regression_live.py http://webgoat-fixed:8080 fixed     | tee "$OUT/regression-after.txt"  || rc=1
exit $rc
