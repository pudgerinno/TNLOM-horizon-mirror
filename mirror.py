#!/usr/bin/env python3
"""Зеркало сборок Horizon в релизы этого репозитория. Запускается из GitHub Actions.
Берёт подписанный список dl.playhorizon.dev, проверяет подпись и SHA-256, докладывает недостающее.
Старые релизы не удаляет, поэтому версии копятся."""
import base64, hashlib, json, os, re, subprocess, sys, tempfile, urllib.request
from urllib.parse import quote

BASE = "https://dl.playhorizon.dev"
NAME = re.compile(r"[A-Za-z0-9@+_-][A-Za-z0-9._@+-]*")
NOTES = ("Неофициальное зеркало сборки Horizon, файлы не изменены.\n"
         "Исходный код: https://github.com/horizon-rust/horizon (коммит указан в теге).\n"
         "Лицензия LGPL-3.0: https://github.com/horizon-rust/horizon/blob/main/LICENSE")
RELEASE_KEYS = ["m++JJAsVOqwwVfOArWR4yvwctB7mxJbeapvFs2ZcUfw="]
_P25519 = 2 ** 255 - 19
_Q25519 = 2 ** 252 + 27742317777372353535851937790883648493
_D25519 = -121665 * pow(121666, _P25519 - 2, _P25519) % _P25519


def _ed_x(y, sign):
    if y >= _P25519:
        return None
    x2 = (y * y - 1) * pow(_D25519 * y * y + 1, _P25519 - 2, _P25519) % _P25519
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P25519 + 3) // 8, _P25519)
    if (x * x - x2) % _P25519:
        x = x * pow(2, (_P25519 - 1) // 4, _P25519) % _P25519
    if (x * x - x2) % _P25519:
        return None
    return _P25519 - x if (x & 1) != sign else x


def _ed_add(a, b):
    p = _P25519
    A, B = (a[1] - a[0]) * (b[1] - b[0]) % p, (a[1] + a[0]) * (b[1] + b[0]) % p
    C, D = 2 * a[3] * b[3] * _D25519 % p, 2 * a[2] * b[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _ed_mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _ed_add(q, pt)
        pt = _ed_add(pt, pt)
        s >>= 1
    return q


def _ed_point(s):
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _ed_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P25519)


def ed25519_verify(public, message, signature):
    """Ed25519 по RFC 8032 без внешних библиотек (проверено на векторе RFC и против `cryptography`)."""
    try:
        if len(public) != 32 or len(signature) != 64:
            return False
        a, r = _ed_point(public), _ed_point(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if a is None or r is None or s >= _Q25519:
            return False
        h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _Q25519
        l, rt = _ed_mul(s, _ED_G), _ed_add(r, _ed_mul(h, a))
        p = _P25519
        return (l[0] * rt[2] - rt[0] * l[2]) % p == 0 and (l[1] * rt[2] - rt[1] * l[2]) % p == 0
    except Exception:
        return False


_ED_GY = 4 * pow(5, _P25519 - 2, _P25519) % _P25519
_ED_GX = _ed_x(_ED_GY, 0)
_ED_G = (_ED_GX, _ED_GY, 1, _ED_GX * _ED_GY % _P25519)




def get(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "horizon-mirror"}), timeout=120)


def signed_list():
    env = json.load(get(BASE + "/dist/releases.json"))
    payload = base64.b64decode(env["payload"])
    msg = b"horizon dist v2 releases\n" + payload
    if not any(ed25519_verify(base64.b64decode(k), msg, base64.b64decode(s))
               for k in RELEASE_KEYS for s in env["signatures"]):
        sys.exit("Подпись списка не сошлась, ничего не загружаю")
    return json.loads(payload)


def wanted(name):
    n = name.lower()
    return (NAME.fullmatch(name) and any(o in n for o in ("linux", "windows", "macos"))
            and not any(w in n for w in ("launcher", "server", "sdk", "source", "smoke", "sha256sums"))
            and not n.endswith((".sig", ".sha256", ".txt", ".json", ".pdb")))


def gh(*args, check=True):
    return subprocess.run(["gh", *args], check=check, capture_output=True, text=True)


def main():
    body = signed_list()
    day = lambda t: (re.findall(r"\d{4}-\d{2}-\d{2}", t["tag"]) or [""])[0]
    failed = 0
    for t in sorted(body["tags"], key=day):                    # старые первыми, чтобы свежие были сверху
        tag = t["tag"]
        if not NAME.fullmatch(tag) or tag == "nightly" or tag.startswith("sdk-"):
            continue
        r = gh("release", "view", tag, "--json", "assets", check=False)
        have = {a["name"] for a in json.loads(r.stdout)["assets"]} if r.returncode == 0 else None
        todo = [f for f in t["files"] if wanted(f["name"]) and f["name"] not in (have or ())]
        if not todo:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for f in todo:
                path, h = os.path.join(tmp, f["name"]), hashlib.sha256()
                for base in body["bases"]:
                    try:
                        url = base.replace("{tag}", quote(tag, safe="-_.@+")).replace("{file}", quote(f["name"], safe="-_.@+"))
                        h = hashlib.sha256()
                        with get(url) as src, open(path, "wb") as out:
                            while chunk := src.read(1 << 20):
                                h.update(chunk)
                                out.write(chunk)
                        if h.hexdigest() == f["sha256"]:
                            paths.append(path)
                            break
                    except OSError as e:
                        print(f"{url}: {e}")
                else:
                    print(f"::error::не удалось скачать {tag}/{f['name']}")
                    failed += 1
            if paths:
                if have is None:
                    gh("release", "create", tag, "--title", t.get("title") or tag, "--notes", NOTES,
                       *(["--prerelease"] if "nightly" in tag else []))
                gh("release", "upload", tag, *paths, "--clobber")
                print(f"{tag}: добавлено файлов: {len(paths)}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
