# F5 – Передбачувана статична сіль і швидкий хеш (підробка адмін-хешу)

| Параметр | Значення |
|----------|----------|
| Клас цілі | `org.owasp.webgoat.lessons.missingac.DisplayUser#genUserHash` |
| Маршрут експлуатації | `POST /WebGoat/access-control/user-hash-fix` |
| CWE | **CWE-760** Use of a One-Way Hash with a Predictable Salt + **CWE-916** Insufficient Computational Effort |
| OWASP | A02:2021 Cryptographic Failures (підтримує ескалацію A01) |
| CVSS 3.1 | `AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N` = **5.3 (Medium)** |
| STRIDE | Spoofing / Elevation of Privilege |

## Суть вразливості

«Хеш користувача», який у цілі слугує доказом адмін-прав, обчислюється одноразовим SHA-256
зі **статичною, короткою, передбачуваною** сіллю:

```java
MessageDigest md = MessageDigest.getInstance("SHA-256");
// salting is good, but static & too predictable ... short too for a salt
String salted = password + passwordSalt + username;   // passwordSalt – константа
```

Оскільки сіль – константа рівня класу (`PASSWORD_SALT_ADMIN`), а хеш детермінований,
зловмисник, знаючи алгоритм і сіль, **відтворює адмін-хеш офлайн** і надсилає його на
перевірку. Детермінованість підтверджується наявним тестом цілі, де очікується фіксоване
значення `cplTjehjI/e5ajqTxWaXhU5NW9UotJfXj+gcbPvfWWc=` для `user1/password1`.

## Відтворення

```bash
# Відтворити адмін-хеш локально (той самий алгоритм і статична сіль), потім:
curl -s -b jar.txt -X POST \
     -d "userHash=<відтворений_хеш>" \
     http://127.0.0.1:8080/WebGoat/access-control/user-hash-fix
```

**Ознака успіху:** `access-control.hash.success` – сервер визнав підроблений адмін-хеш.

## Докази

> 🖼️ **Слот Д2 (обчислення + відповідь).** Скрипт відтворення хешу та успішна відповідь.
> Файл: `evidence/F5/F5-hash-forge.png`.

## Усунення

1. Використати **випадкову сіль на кожного користувача** (зберігати разом із записом).
2. Застосувати **повільну** функцію формування ключа – bcrypt/Argon2id (у проєкті вже є
   `spring-boot-starter-security` з `PasswordEncoder`), а не одноразовий SHA-256.
3. Хеші/похідні паролів **не повертати** неадміністративним ролям (пов'язано з F3).

Див. `fixes/rgr-v22-all-fixes.patch`, еталон `SecureUserHash.java`.

**Регресійний тест:** `tests/live/regression_live.py` (сценарій F5) – дві генерації для
однакового пароля дають РІЗНІ хеші (випадкова сіль); перевірка через `matches()`.
