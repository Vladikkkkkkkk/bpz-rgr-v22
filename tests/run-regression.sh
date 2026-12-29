#!/usr/bin/env bash
# Прогін регресійних тестів виправлень проти дерева цілі.
# Копіює захищені еталонні класи та тести у target/WebGoat і запускає Maven Surefire.
set -euo pipefail

TARGET="${TARGET:-target/WebGoat}"
PKG_MAIN="$TARGET/src/main/java/org/owasp/webgoat/secure"
PKG_TEST="$TARGET/src/test/java/org/owasp/webgoat/secure"

if [ ! -d "$TARGET" ]; then
  echo "✗ Немає дерева цілі ($TARGET). Спершу: git clone --branch v2023.8 ... $TARGET"
  exit 2
fi

echo "→ Копіюю захищені еталони та регресійні тести у дерево цілі…"
mkdir -p "$PKG_MAIN" "$PKG_TEST"
cp fixes/secure-reference/*.java "$PKG_MAIN"/
cp tests/java/*.java "$PKG_TEST"/

echo "→ Запускаю регресійні тести (Surefire)…"
cd "$TARGET"
mvn -q -Dtest='*RegressionTest' -DfailIfNoTests=false test

echo "✓ Регресійні тести завершено. Звіти: $TARGET/target/surefire-reports/"
