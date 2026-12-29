# Етап 2. Автоматизований аналіз і тріаж знахідок

Інструменти конвеєра (`.github/workflows/security.yml`):

| Клас | Інструмент | Призначення | Артефакт |
|------|-----------|-------------|----------|
| SAST | Semgrep (+ власні правила `ci/semgrep/access-control.yml`) | аналіз забрудненого вводу, відсутні перевірки авторизації | `reports/semgrep.sarif` |
| SCA | OWASP Dependency-Check | відомі вразливі залежності (CVE) | `reports/dependency-check/` |
| Secrets | gitleaks | захардкоджені секрети/ключі | `reports/gitleaks.sarif` |
| SBOM | CycloneDX Maven | склад ПЗ | `sbom/sbom.json` |

> **Тріаж є обов'язковим.** Нижче кожну «сиру» знахідку інструмента класифіковано як
> **істинну (TP)** чи **хибнопозитивну (FP)** з обґрунтуванням. Перелік без аналізу не
> зараховується.

## Зведена таблиця тріажу (фактичний прогін)

| # | Джерело | Правило | Файл:рядок | Вердикт | Обґрунтування | Прив'язка |
|---|---------|---------|------------|---------|---------------|-----------|
| 1 | Semgrep | `rgr.idor.pathvariable-no-authz` | `IDORViewOtherProfile.java:53` | TP | `userId` зі шляху без перевірки прав | F1 |
| 2 | Semgrep | `rgr.idor.pathvariable-no-authz` | `IDOREditOtherProfile.java:53` | TP | запис чужого профілю, `role` від клієнта | F2 |
| 3 | Semgrep | `rgr.weak-hash-static-salt` | `DisplayUser.java:55` | TP | SHA-256 + статична сіль | F5 |
| 4 | Ручний аналіз | – | `MissingFunctionACUsers` | TP | немає перевірки ролі | F3 |
| 5 | Ручний аналіз | – | `MissingFunctionACHiddenMenus` | TP | контроль лише в UI | F4 |
| 6 | Ручний аналіз | – | `HijackSessionAuthenticationProvider` | TP | лічильник + час | F6 |
| 7 | detect-secrets | Secret Keyword | `MissingFunctionAC.java:32–33` | TP | константи статичної солі | F5 |
| 8 | detect-secrets | JWT / Private Key / High Entropy / Secret Keyword | 59 з 61 знахідок (уроки, тести, `*.adoc`, `*.properties`) | FP | навчальний вміст WebGoat, не реальні секрети | – |
| 9 | detect-secrets | Secret Keyword | `application-webgoat.properties:14,72` | FP | заглушки конфігурації | – |

Сире: 61 знахідка в 44 файлах (`reports/secrets/detect-secrets.json`).

## Примітки

- SCA (OWASP Dependency-Check) потребує доступу до NVD; виконується в GitHub Actions
  (`.github/workflows/security.yml`). SBOM сформовано: `reports/sbom/sbom.json` (157 компонентів).
  Номери CVE не наводяться без фактичного звіту.
- Semgrep: після виправлення F1/F2 правило `rgr.idor.pathvariable-no-authz` спрацьовує хибно
  (очікує виклик `hasPermission`, а виправлення використовує `userId.equals(authUserId)`).
