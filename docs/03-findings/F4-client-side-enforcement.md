# F4 – Контроль доступу лише на клієнті (приховане адмін-меню)

| Параметр | Значення |
|----------|----------|
| Маршрут | `POST /WebGoat/access-control/hidden-menu` (+ приховані пункти меню в UI) |
| Клас цілі | `org.owasp.webgoat.lessons.missingac.MissingFunctionACHiddenMenus` |
| CWE | **CWE-602** Client-Side Enforcement of Server-Side Security |
| OWASP | A01:2021 Broken Access Control |
| CVSS 3.1 | `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` = **4.3 (Medium)** |
| STRIDE | Elevation of Privilege |

## Суть вразливості

Адміністративні пункти (`Users`, `Config`) лише **приховані у клієнтському інтерфейсі**
(CSS/JS), але відповідні серверні маршрути лишаються доступними будь-якому автентифікованому
користувачу. Виявлення прихованих пунктів (через перегляд HTML/DOM) і звернення до них дає
доступ до функцій, не призначених для ролі USER.

## Відтворення

```bash
# 1. знайти приховані пункти меню у розмітці (grep по відповіді/DevTools)
curl -s -b jar.txt http://127.0.0.1:8080/WebGoat/service/lessonmenu.mvc | grep -i hidden

# 2. звернутися до прихованої адмін-функції
curl -s -b jar.txt -X POST \
     -d "hiddenMenu1=Users&hiddenMenu2=Config" \
     http://127.0.0.1:8080/WebGoat/access-control/hidden-menu
```

**Ознака успіху:** сервер приймає звернення до функції, прихованої лише в UI
(`lessonCompleted: true`).

## Докази

> 🖼️ **Слот Д3 (фрагмент коду/DOM).** Виявлені приховані пункти у розмітці + відповідь
> сервера. Файл: `evidence/F4/F4-hidden-menu.png`.

## Усунення

Авторизацію адмін-функцій виконувати **на сервері** незалежно від того, показано пункт у
меню чи ні. Приховування в UI – лише зручність, а не контроль безпеки. Застосувати ту саму
політику, що й для F3 (`hasRole('ADMIN')` на `access-control/**`).

**Регресійний тест:** покривається `MissingFunctionACRegressionTest` (USER на
`hidden-menu` → `403`).
