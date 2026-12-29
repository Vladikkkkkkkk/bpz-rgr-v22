# Виправлення (Етап 4)

`rgr-v22-all-fixes.patch` – реальний патч проти WebGoat `v2023.8` (створений `diff -ruN`
і перевірений на чистому клоні). Застосування:

```bash
git clone --depth 1 --branch v2023.8 https://github.com/WebGoat/WebGoat.git target/WebGoat
cd target/WebGoat && patch -p1 < ../../fixes/rgr-v22-all-fixes.patch
```

| Клас | Усуває | Виправлення |
|------|--------|-------------|
| `idor/IDORViewOtherProfile` | F1 | userId == ід. принципала, інакше відмова |
| `idor/IDOREditOtherProfile` | F2 | лише власний профіль; поле `role` від клієнта ігнорується |
| `missingac/MissingFunctionACUsers` | F3 | `@PreAuthorize("hasRole('ADMIN')")` + перевірка `isAdmin()`, 403 |
| `missingac/MissingFunctionACHiddenMenus` | F4 | серверна перевірка `isAdmin()`, 403 |
| `missingac/DisplayUser` | F5 | BCrypt (work factor 12) замість SHA-256 зі статичною сіллю |
| `hijacksession/cas/HijackSessionAuthenticationProvider` | F6 | `SecureRandom`, 128 біт |

`secure-reference/` – додаткові еталонні класи (SecurityConfig тощо) для довідки.
