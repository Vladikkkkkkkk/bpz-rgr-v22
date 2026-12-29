# Діаграма потоків даних (DFD) та межі довіри

Ціль: OWASP WebGoat `v2023.8`. Нижче наведено DFD рівня 1 з позначеними межами довіри
(trust boundaries). Профіль аудиту – **контроль доступу**, тому у фокусі ті потоки, де
рішення про авторизацію ухвалюється (або помилково НЕ ухвалюється) на боці сервера.

```mermaid
flowchart LR
    subgraph CLIENT["Зона клієнта (недовірена)"]
        U([Автентифікований користувач<br/>роль USER])
        A([Зловмисник<br/>валідний обліковий запис])
    end

    TB1{{"── Межа довіри 1: HTTP/мережа ──"}}

    subgraph APP["Зона застосунку (Spring Boot, JVM)"]
        direction TB
        FW[Spring Security<br/>фільтр автентифікації]
        C1[/IDOR-контролери<br/>IDORViewOtherProfile<br/>IDOREditOtherProfile/]
        C2[/MissingFunctionAC-контролери<br/>access-control/users/]
        C3[/HijackSession<br/>провайдер сесій/]
        SESS[(UserSessionData<br/>стан сесії у пам'яті)]
    end

    TB2{{"── Межа довіри 2: доступ до даних ──"}}

    subgraph DATA["Зона даних"]
        DB[(HSQLDB<br/>профілі, користувачі,<br/>хеші паролів)]
    end

    U -->|"1. HTTPS-запит + cookie сесії"| TB1 --> FW
    A -->|"1'. запит зі зміненим userId"| TB1
    FW -->|"2. автентифіковано (але БЕЗ авторизації ресурсу)"| C1
    FW --> C2
    FW --> C3
    C1 <-->|"3. читання/запис профілю за userId з URL"| SESS
    C2 -->|"4. SELECT усіх користувачів"| TB2 --> DB
    C1 --> TB2
    C3 <-->|"5. видача/перевірка ідентифікатора сесії"| SESS

    classDef attacker fill:#f8d7da,stroke:#c00;
    classDef control fill:#fff3cd,stroke:#b8860b;
    class A attacker;
    class C1,C2,C3 control;
```

## Активи

| # | Актив | Властивість під загрозою |
|---|-------|--------------------------|
| A1 | Персональні профілі користувачів (колір, роль) | Конфіденційність, Цілісність |
| A2 | Перелік облікових записів + ознака `admin` + хеші паролів | Конфіденційність |
| A3 | Адміністративні функції (`access-control/*`, приховані меню) | Авторизованість |
| A4 | Ідентифікатор сесії | Автентичність |

## Межі довіри

- **МД-1 (мережа/HTTP).** Усе, що приходить від клієнта (шлях `{userId}`, тіло JSON,
  cookie, заголовки), є **недовіреним вводом**. Ключова помилка цілі – довіра до
  `userId`, який користувач повністю контролює.
- **МД-2 (доступ до даних).** Рівень застосунку звертається до HSQLDB. Авторизація
  **має** відбуватися до перетину цієї межі; у цілі вона відсутня для низки маршрутів.

## Елементи, на яких зосереджено аудит

| Елемент DFD | Контролер / клас у `v2023.8` | Очікуваний контроль доступу |
|-------------|------------------------------|------------------------------|
| Перегляд профілю | `lessons.idor.IDORViewOtherProfile` → `GET /IDOR/profile/{userId}` | горизонтальний: `userId == principal` |
| Редагування профілю | `lessons.idor.IDOREditOtherProfile` → `PUT /IDOR/profile/{userId}` | горизонтальний + заборона зміни ролі |
| Перелік користувачів | `lessons.missingac.MissingFunctionACUsers` → `GET /access-control/users` | вертикальний: `hasRole('ADMIN')` |
| Приховане меню | `lessons.missingac.MissingFunctionACHiddenMenus` → `POST /access-control/hidden-menu` | серверна перевірка ролі |
| Хеш користувача | `lessons.missingac.DisplayUser#genUserHash` | випадкова сіль на користувача |
| Сесія | `lessons.hijacksession.cas.HijackSessionAuthenticationProvider` | CSPRNG-ідентифікатор |
