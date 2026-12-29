# F6 – Передбачуваний ідентифікатор сесії (викрадення сесії)

| Параметр | Значення |
|----------|----------|
| Маршрут | `/WebGoat/HijackSession/*` |
| Клас цілі | `org.owasp.webgoat.lessons.hijacksession.cas.HijackSessionAuthenticationProvider` |
| CWE | **CWE-330** Use of Insufficiently Random Values + **CWE-384** Session Fixation |
| OWASP | A01:2021 Broken Access Control (через захоплення сесії) |
| CVSS 3.1 | `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` = **7.4 (High)** |
| STRIDE | Spoofing / Elevation of Privilege |

## Суть вразливості

Ідентифікатор сесії, що видається провайдером уроку, формується за передбачуваною схемою
(послідовні/часові значення), тож, зібравши кілька зразків, зловмисник **екстраполює**
дійсний ідентифікатор іншого користувача і видає себе за нього без автентифікації.

## Відтворення

```bash
# 1. зібрати кілька cookie-ідентифікаторів сесії (повторні запити)
for i in 1 2 3 4 5; do
  curl -s -i http://127.0.0.1:8080/WebGoat/HijackSession/login \
       -d "username=&password=" | grep -i "set-cookie"
done
# 2. проаналізувати закономірність, екстраполювати валідний id сусіднього сеансу
# 3. надіслати запит із підробленим cookie
curl -s --cookie "hijack_cookie=<екстрапольований_id>" \
     http://127.0.0.1:8080/WebGoat/HijackSession/
```

**Ознака успіху:** доступ до сеансу іншого користувача (`lessonCompleted: true`).

## Докази

> 🖼️ **Слот Д1.** Послідовність зібраних ідентифікаторів + успішний запит із підробленим
> cookie. Файл: `evidence/F6/F6-session-hijack.png`.

## Усунення

1. Генерувати ідентифікатор сесії виключно **CSPRNG** (`SecureRandom`), довжина ≥128 біт;
   краще – делегувати контейнеру (`HttpSession`), не вигадувати власний.
2. Видавати **новий** ідентифікатор після входу (захист від фіксації сесії).
3. Встановити атрибути cookie `HttpOnly`, `Secure`, `SameSite=Strict`.

Див. `fixes/0005-secure-session.patch`, еталон `SecureSessionIdGenerator.java`.

**Регресійний тест:** `tests/java/SecureSessionRegressionTest.java` – перевіряє достатню
ентропію/унікальність послідовно згенерованих ідентифікаторів.
