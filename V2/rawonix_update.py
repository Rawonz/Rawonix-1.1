# -*- coding: utf-8 -*-
"""
Rawonix güncelleme denetimi. Yalnızca bir JSON dosyası ister (GET); kullanıcı verisi göndermez.
JSON: {"version": "2.1.0", "url": "https://.../Rawonix-Kurulum-2.1.0.exe", "sha256": "<isteğe bağlı>", "notes": "..."}
"""
import json, hashlib, os, re, tempfile, urllib.request, urllib.parse


def parse_ver(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:4]) or (0,)


def _ok_url(u):
    p = urllib.parse.urlparse(u)
    return p.scheme == "https" or (p.scheme == "http" and p.hostname in ("127.0.0.1", "localhost"))


def check(url, current, timeout=8):
    """Yeni sürüm varsa bilgi sözlüğü, yoksa None. Hata durumunda istisna."""
    if not url or not _ok_url(url):
        return None
    req = urllib.request.Request(url, headers={"User-Agent": "Rawonix-Update/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        info = json.loads(r.read(200000).decode("utf-8"))
    if not isinstance(info, dict) or parse_ver(info.get("version", "0")) <= parse_ver(current):
        return None
    if not _ok_url(str(info.get("url", ""))):
        return None
    return info


def download(info, cb=None, cancel=lambda: False):
    """Kurulum dosyasını geçici klasöre indirir; sha256 verilmişse doğrular. Dönüş: yol."""
    dest = os.path.join(tempfile.gettempdir(), "Rawonix-Kurulum-%s.exe" % re.sub(r"[^0-9.]", "", str(info["version"])))
    h = hashlib.sha256()
    req = urllib.request.Request(info["url"], headers={"User-Agent": "Rawonix-Update/2.0"})
    with urllib.request.urlopen(req, timeout=15) as r, open(dest, "wb") as fh:
        total = int(r.headers.get("Content-Length") or 0)
        got = 0
        while not cancel():
            b = r.read(65536)
            if not b:
                break
            fh.write(b)
            h.update(b)
            got += len(b)
            if cb and total:
                cb(got / total)
    if cancel():
        raise OSError("cancelled")
    want = str(info.get("sha256") or "").lower()
    if want and h.hexdigest() != want:
        os.remove(dest)
        raise OSError("sha256 mismatch")
    return dest
