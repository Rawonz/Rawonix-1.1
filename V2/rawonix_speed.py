# -*- coding: utf-8 -*-
"""
Rawonix internet hız testi (yalnızca kullanıcı başlatınca çalışır).
Ping/jitter, indirme ve yükleme ölçer. Varsayılan sunucu: Cloudflare speed.cloudflare.com
(RAWONIX_SPEED_BASE ortam değişkeniyle değiştirilebilir). Gizli veri gönderilmez; yükleme sıfır doldurulmuş sahte veridir.
"""
import os, time, threading, urllib.request

BASE = os.environ.get("RAWONIX_SPEED_BASE", "https://speed.cloudflare.com")
UA = "Rawonix-SpeedTest/2.0"


def _open(url, data=None, timeout=8):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA})
    return urllib.request.urlopen(req, timeout=timeout)


def measure_ping(n=6, cancel=lambda: False, base=None):
    base = base or BASE
    ts = []
    for _ in range(n):
        if cancel():
            break
        t = time.perf_counter()
        try:
            with _open(base + "/__down?bytes=0") as r:
                r.read()
            ts.append((time.perf_counter() - t) * 1000.0)
        except Exception:
            pass
        time.sleep(0.05)
    if not ts:
        raise OSError("ping")
    s = sorted(ts)
    med = s[len(s) // 2]
    jit = sum(abs(a - b) for a, b in zip(ts, ts[1:])) / max(1, len(ts) - 1)
    return med, jit


def _transfer(worker, seconds, threads, cb, cancel):
    """Ortak ölçüm döngüsü. worker(add, stop_at, cancel, errs) bayt sayar. Dönüş: Mbit/s (ilk 1 sn ısınma atılır)."""
    lock = threading.Lock()
    total = [0]
    errs = []

    def add(n):
        with lock:
            total[0] += n
    t0 = time.perf_counter()
    end = t0 + seconds
    ths = [threading.Thread(target=worker, args=(add, end, cancel, errs), daemon=True) for _ in range(threads)]
    for t in ths:
        t.start()
    warm_b, warm_t = None, None
    hist = []
    while time.perf_counter() < end and not cancel():
        time.sleep(0.25)
        now = time.perf_counter()
        with lock:
            b = total[0]
        hist.append((now, b))
        hist = [h for h in hist if now - h[0] <= 1.0]
        if len(hist) >= 2 and cb:
            dt = hist[-1][0] - hist[0][0]
            if dt > 0:
                cb((hist[-1][1] - hist[0][1]) * 8 / dt / 1e6, min(1.0, (now - t0) / seconds))
        if warm_b is None and now - t0 >= 1.0:
            warm_b, warm_t = b, now
    for t in ths:
        t.join(timeout=2)
    with lock:
        b = total[0]
    now = time.perf_counter()
    if warm_b is None or now - warm_t < 0.5:
        warm_b, warm_t = 0, t0
    if b - warm_b <= 0:
        raise OSError(errs[0] if errs else "no data")
    return (b - warm_b) * 8 / (now - warm_t) / 1e6


def measure_download(seconds=8, threads=4, cb=None, cancel=lambda: False, base=None):
    base = base or BASE

    def worker(add, end, cancel, errs):
        while time.perf_counter() < end and not cancel():
            try:
                with _open(base + "/__down?bytes=25000000") as r:
                    while time.perf_counter() < end and not cancel():
                        b = r.read(65536)
                        if not b:
                            break
                        add(len(b))
            except Exception as e:
                errs.append(repr(e))
                time.sleep(0.3)
    return _transfer(worker, seconds, threads, cb, cancel)


def measure_upload(seconds=6, threads=3, cb=None, cancel=lambda: False, base=None):
    base = base or BASE
    chunk = b"0" * 1_000_000

    def worker(add, end, cancel, errs):
        while time.perf_counter() < end and not cancel():
            try:
                with _open(base + "/__up", data=chunk) as r:
                    r.read()
                add(len(chunk))
            except Exception as e:
                errs.append(repr(e))
                time.sleep(0.3)
    return _transfer(worker, seconds, threads, cb, cancel)


def run(cb, cancel=lambda: False, base=None, dl_s=8, ul_s=6):
    """cb(phase, value, frac). Dönüş: {'ping','jitter','down','up','ts'} (ölçülemeyen alan None)."""
    res = {"ping": None, "jitter": None, "down": None, "up": None, "ts": time.strftime("%Y-%m-%d %H:%M"), "err": None}
    try:
        res["ping"], res["jitter"] = measure_ping(cancel=cancel, base=base)
        cb("ping", res["ping"], 1.0)
        if cancel():
            return res
        res["down"] = measure_download(dl_s, 4, lambda v, f: cb("down", v, f), cancel, base)
        cb("down", res["down"], 1.0)
        if cancel():
            return res
        res["up"] = measure_upload(ul_s, 3, lambda v, f: cb("up", v, f), cancel, base)
        cb("up", res["up"], 1.0)
    except Exception as e:
        res["err"] = repr(e)
    return res
