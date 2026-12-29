# F3 – Відсутній контроль доступу рівня функції (перелік користувачів)

| Параметр | Значення |
|----------|----------|
| Маршрут | `GET /WebGoat/access-control/users` (сервіс JSON) + `POST .../users` |
| Клас цілі | `org.owasp.webgoat.lessons.missingac.MissingFunctionACUsers` |
| CWE | **CWE-862** Missing Authorization + **CWE-306** Missing Authentication for Critical Function |
| OWASP | A01:2021 Broken Access Control |
| CVSS 3.1 | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N` = **7.1 (High)** |
| STRIDE | Information Disclosure / Elevation of Privilege |

## Суть вразливості

Адміністративний сервіс переліку користувачів не перевіряє роль викликача і повертає **усіх**
користувачів разом із ознакою `admin` та хешем (`DisplayUser`). У коді цілі видно, що
«виправлена» версія існує окремо (`users-admin-fix` перевіряє `currentUser.isAdmin()`), а
основний маршрут – ні:

```java
@GetMapping(path = {"access-control/users"}, consumes = "application/json")
public ResponseEntity<List<DisplayUser>> usersService() {
    return ResponseEntity.ok(                      // ← жодної перевірки ролі
        userRepository.findAllUsers().stream()
            .map(user -> new DisplayUser(user, PASSWORD_SALT_SIMPLE))
            .collect(Collectors.toList()));
}
```

`POST access-control/users` дозволяє створити користувача без авторизації (`// TODO
implement ... authorization`).

## Відтворення

```bash
# Звичайний автентифікований USER (не адмін) звертається до адмін-сервісу:
curl -s -b jar.txt -H "Content-Type: application/json" \
     http://127.0.0.1:8080/WebGoat/access-control/users
#   ← JSON-масив усіх користувачів з полями "admin": true/false та "userHash"

# Створення користувача без прав адміністратора:
curl -s -b jar.txt -X POST -H "Content-Type: application/json" \
     -d '{"username":"mallory","password":"p","admin":true}' \
     http://127.0.0.1:8080/WebGoat/access-control/users
```

**Ознака успіху:** повертається повний перелік облікових записів (у т.ч. адмінських) або
HTTP 200 на створення користувача від імені не-адміна.

## Докази

> 🖼️ **Слот Д1.** Відповідь сервісу `access-control/users` з переліком і `admin:true`.
> Файл: `evidence/F3/F3-users-dump.png`.

## Усунення

Застосувати **вертикальний контроль доступу** на рівні маршруту:
- декларативно: `@PreAuthorize("hasRole('ADMIN')")` над методом, або
- централізовано у `SecurityFilterChain`:
  `.requestMatchers("/access-control/**").hasRole("ADMIN")`.

Еталонний патерн уже є в цілі (`usersFixed()` з перевіркою `isAdmin()`), застосовуємо його
до всіх маршрутів `access-control/*`. Див. `fixes/0003-missing-fac.patch`.

**Регресійний тест:** `tests/java/MissingFunctionACRegressionTest.java` – USER → `403`,
ADMIN → `200`.
