# Етап 4. Усунення: різниця «до/після»

Виправлення: `fixes/rgr-v22-all-fixes.patch` (застосовується `patch -p1` до WebGoat v2023.8).

## 4.1 Зведення

| Знахідка | Виправлений клас | Живий регресійний тест | SAST-правило |
|----------|------------------|------------------------|--------------|
| F1 | `IDORViewOtherProfile` | `regression_live.py` (F1) | `rgr.idor.pathvariable-no-authz` (FP після виправлення) |
| F2 | `IDOREditOtherProfile` | `regression_live.py` (F2) | `rgr.idor.pathvariable-no-authz` (FP після виправлення) |
| F3 | `MissingFunctionACUsers` | `regression_live.py` (F3) | – (логічна вада) |
| F4 | `MissingFunctionACHiddenMenus` | `regression_live.py` (F4) | – (логічна вада) |
| F5 | `DisplayUser` | `regression_live.py` (F5) | `rgr.weak-hash-static-salt` (1 → 0) |
| F6 | `HijackSessionAuthenticationProvider` | `regression_live.py` (F6) | – (ентропійна) |

## 4.2 Фактичні результати

| Метрика | До | Після |
|---------|----|-------|
| Semgrep `rgr.*` | 3 | 2 (обидві – хибнопозитивні, пояснено у звіті, розд. 4.2) |
| Живий регресійний тест `regression_live.py` | 6 з 6 атак успішні | 6 з 6 заблоковані |
| JUnit (`tests/java`) | не запускались у середовищі без Maven Central | запускає CI (`make test`) |

Докази: `reports/regression-before.txt`, `reports/regression-after.txt`,
`evidence/after/regression-before-after.png`, `evidence/after/semgrep-before-after.png`.
