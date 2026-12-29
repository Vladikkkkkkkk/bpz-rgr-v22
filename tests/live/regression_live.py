#!/usr/bin/env python3
"""Живий регресійний тест F1-F6 проти запущеного WebGoat 2023.8.
Використання:  python3 regression_live.py http://127.0.0.1:18080 vulnerable
               python3 regression_live.py http://127.0.0.1:28080 fixed
Код виходу 0 - усі перевірки відповідають очікуваному режиму; 1 - ні.
Працює лише проти власного локально розгорнутого стенда."""
import sys, json, hashlib, base64, urllib.request, urllib.parse, urllib.error, http.cookiejar

base, mode = sys.argv[1].rstrip('/'), sys.argv[2]
assert mode in ('vulnerable', 'fixed')
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

def call(method, path, data=None, js=False):
    body, hdr = None, {}
    if data is not None:
        if js:
            body, hdr = json.dumps(data).encode(), {'Content-Type': 'application/json'}
        else:
            body = urllib.parse.urlencode(data).encode()
    if method == 'GET' and path.startswith('/WebGoat/access-control/users'):
        hdr['Content-Type'] = 'application/json'   # маршрут має consumes=application/json
    r = urllib.request.Request(base + path, data=body, headers=hdr, method=method)
    try:
        with op.open(r) as x:
            return x.status, x.read().decode('utf8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf8', 'replace')

USER, PWD = 'student22', 'Passw0rd22'
call('POST', '/WebGoat/register.mvc', {'username': USER, 'password': PWD, 'matchingPassword': PWD, 'agree': 'agree'})
call('POST', '/WebGoat/login', {'username': USER, 'password': PWD})

res = {}
def done(code, body):
    try: return json.loads(body).get('lessonCompleted')
    except Exception: return None

# F1
call('GET', '/WebGoat/IDOR.lesson')
call('POST', '/WebGoat/IDOR/login', {'username': 'tom', 'password': 'cat'})
c, b = call('GET', '/WebGoat/IDOR/profile/2342388')
res['F1'] = (done(c, b) is True)                      # True = вразливо
# F2
c, b = call('PUT', '/WebGoat/IDOR/profile/2342388', {'role': 1, 'color': 'red', 'userId': '2342388'}, js=True)
res['F2'] = (done(c, b) is True)
# F3
call('GET', '/WebGoat/MissingFunctionAC.lesson')
c, b = call('GET', '/WebGoat/access-control/users')
res['F3'] = (c == 200 and 'admin' in b)
# F4
c, b = call('POST', '/WebGoat/access-control/hidden-menu', {'hiddenMenu1': 'Users', 'hiddenMenu2': 'Config'})
res['F4'] = (c == 200 and done(c, b) is True)
# F5 (офлайн-відтворення хешу зі статичною сіллю)
h = base64.b64encode(hashlib.sha256(b'doesnotreallymatter' + b'DeliberatelyInsecure1235' + b'Jerry').digest()).decode()
c, b = call('POST', '/WebGoat/access-control/user-hash-fix', {'userHash': h})
res['F5'] = (done(c, b) is True)
# F6 (передбачуваність: лічильник + мітка часу)
call('GET', '/WebGoat/HijackSession.lesson')
ids = []
for _ in range(5):
    call('POST', '/WebGoat/HijackSession/login', {'username': '', 'password': ''})
    ids += [c.value for c in cj if c.name == 'hijack_cookie'][-1:]
def predictable(v):
    try:
        a, b2 = v.split('-'); int(a); int(b2); return True
    except Exception: return False
res['F6'] = all(predictable(i) for i in ids) and len(ids) == 5

want = (mode == 'vulnerable')
ok = True
for k in sorted(res):
    good = (res[k] == want)
    ok &= good
    print(f"{k}: {'ВРАЗЛИВО' if res[k] else 'захищено':9} очікувалось {'ВРАЗЛИВО' if want else 'захищено':9} -> {'PASS' if good else 'FAIL'}")
print('РЕЗУЛЬТАТ:', 'PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
