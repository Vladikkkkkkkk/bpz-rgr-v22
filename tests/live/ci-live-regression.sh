#!/usr/bin/env bash
# Живий регресійний тест у CI: вихідна збірка (release jar) проти збірки з виправленнями.
# Очікується: вихідна – усі 6 атак успішні; виправлена – усі 6 заблоковані.
set -euo pipefail
VULN_JAR="${1:?шлях до вихідного jar}"
FIXED_JAR="${2:?шлях до jar з виправленнями}"
mkdir -p reports

start() {  # jar, webgoat_port, webwolf_port, home_dir, log
  mkdir -p "$4"
  WEBGOAT_PORT=$2 WEBWOLF_PORT=$3 WEBGOAT_HOST=127.0.0.1 WEBWOLF_HOST=127.0.0.1 \
    nohup java -Duser.home="$4" -jar "$1" > "$5" 2>&1 &
  echo $!
}
wait_up() {  # port
  for _ in $(seq 1 90); do
    code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/WebGoat/login" || true)
    [ "$code" = "200" ] && return 0
    sleep 3
  done
  echo "Стенд на порту $1 не піднявся"; return 1
}

P1=$(start "$VULN_JAR" 18080 19090 /tmp/h-vuln /tmp/vuln.log)
P2=$(start "$FIXED_JAR" 28080 29090 /tmp/h-fixed /tmp/fixed.log)
trap 'kill $P1 $P2 2>/dev/null || true' EXIT
wait_up 18080; wait_up 28080

rc=0
python3 tests/live/regression_live.py http://127.0.0.1:18080 vulnerable | tee reports/regression-before.txt || rc=1
python3 tests/live/regression_live.py http://127.0.0.1:28080 fixed      | tee reports/regression-after.txt  || rc=1
exit $rc
