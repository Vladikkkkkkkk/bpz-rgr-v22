# РГР – Аудит захищеності OWASP WebGoat (варіант 22)

**Дисципліна:** Безпека програмного забезпечення
**Профіль аудиту:** контроль доступу (Broken Access Control, OWASP Top 10:2021 A01)
**Ціль:** OWASP WebGoat `v2023.8` (Java 17+, Spring Boot 3.1.5)
**Середовище:** власний ізольований контейнер без маршруту до зовнішньої мережі (стенд на `127.0.0.1`)

---

## Склад репозиторію

```
bpz-rgr-v22/
├── README.md                     ← цей файл (розгортання + огляд)
├── .env.example                  ← шаблон змінних середовища
├── docker-compose.yml            ← ізольований стенд WebGoat (Docker, internal-мережа)
├── Makefile                      ← типові команди (up / scan / test / sbom / gate)
├── docs/
│   ├── 01-threat-model/          ← DFD, STRIDE, реєстр ризиків (Етап 1)
│   ├── 02-automated-analysis/    ← тріаж знахідок SAST/SCA/секретів (Етап 2)
│   ├── 03-findings/              ← F1…F6: ручне підтвердження вразливостей (Етап 3)
│   └── 04-remediation/           ← таблиця «до/після» (Етап 4)
├── ci/
│   ├── semgrep/access-control.yml← власні правила SAST під контроль доступу
│   ├── gitleaks.toml             ← конфігурація сканера секретів
│   └── gate.py                   ← quality gate (критерій проходження конвеєра)
├── .github/workflows/security.yml← конвеєр CI/CD: SAST + SCA + секрети + gate
├── sbom/                         ← генерація та зберігання CycloneDX SBOM
├── fixes/                        ← виправлення: патчі + захищені еталонні контролери (Етап 4)
├── tests/live/regression_live.py ← живий регресійний тест F1–F6 (до/після)
├── reports/                      ← Semgrep до/після, SBOM, вивід регресії
└── evidence/                     ← вивід команд (докази F1…F6) та до/після
```

## Швидкий старт

```bash
# 1. Клонувати ЦЕЙ репозиторій
git clone https://github.com/Vladikkkkkkkk/bpz-rgr-v22.git bpz-rgr-v22
cd bpz-rgr-v22
cp .env.example .env

# 2. Розгорнути ізольований стенд (Docker, мережа internal: без виходу назовні)
make up           # вразлива (webgoat-vuln) і виправлена (webgoat-fixed) збірки
make docker-test  # перевірка ізоляції + регресія F1–F6 до/після; вивід у reports/docker/

# 3. Отримати код цілі для статичного аналізу (Етап 2)
git clone --depth 1 --branch v2023.8 https://github.com/WebGoat/WebGoat.git target/WebGoat

# 4. Запустити конвеєр аудиту локально
make scan      # SAST (Semgrep) + SCA (Dependency-Check) + секрети (gitleaks)
make sbom      # згенерувати CycloneDX SBOM
make test      # живий регресійний тест (вихідна збірка проти виправленої)
make gate      # критерій проходження (quality gate)
```

## Як це відповідає п'яти етапам РГР

| Етап | Де в репозиторії |
|------|------------------|
| 1. Опис системи та модель загроз | `docs/01-threat-model/` |
| 2. Автоматизований аналіз + тріаж | `.github/workflows/security.yml`, `ci/`, `docs/02-automated-analysis/`, `sbom/` |
| 3. Ручна перевірка ≥5 вразливостей | `docs/03-findings/F1…F6`, `evidence/` |
| 4. Усунення + регресійні тести | `fixes/`, `tests/live/`, `docs/04-remediation/` |
| 5. Звіт і рекомендації | `РГР_Звіт_Варіант22.pdf` (здається окремо) |

## Відповідність коміту

Коміт, що відповідає зданій роботі, має бути позначений тегом:

```bash
git tag -a rgr-v22-final -m "РГР варіант 22 – фінальна версія, здано"
git push origin rgr-v22-final
```

У звіті (розділ «Вступ») вкажіть короткий хеш цього коміту.


## Живий регресійний тест (виконано)

```bash
# вихідна збірка (очікується: усі шість атак успішні)
python3 tests/live/regression_live.py http://127.0.0.1:18080 vulnerable
# збірка з виправленнями (очікується: усі шість заблоковані)
python3 tests/live/regression_live.py http://127.0.0.1:28080 fixed
```
Результати: `reports/regression-before.txt`, `reports/regression-after.txt`.
Тест працює лише проти власного локального стенда.
