# -*- coding: utf-8 -*-
"""
Rawonix Koruma Motoru  —  by RawonzExE
=====================================
Qt'ye bağımlı olmayan tarama motoru. Yöntem: sezgisel (heuristic) puanlama + kalıcılık (persistence)
analizi + süreç analizi + USB/fidye/madenci kuralları + (Windows'ta) Microsoft Defender ile doğrulama.

DÜRÜST SINIRLAR: Bu bir imza veritabanlı klasik antivirüs değildir; "tüm virüsleri bulurum" iddiası yoktur.
Şüpheli bulguları puanlar, siz karar verirsiniz; kesin doğrulama için Windows Defender'a sorulabilir.
"""
import os, sys, re, time, json, zlib, struct, base64, hashlib, subprocess, difflib, threading, zipfile
from collections import defaultdict

WIN = sys.platform.startswith("win")
SUSPICIOUS, MALICIOUS = 50, 80   # temkinli: yanlış alarm, kaçırmaktan daha pahalıdır
CACHE_VER = 4


# ---------------------------------------------------------------- metinler (TR/EN)
def _b(s):  # kaynak kodda düz imza dizisi bulunmasın (kendini işaretlemesin)
    return base64.b64decode(s).decode("latin-1")


R = {  # code: (tr, en)
    "eicar": ("EICAR test virüsü (zararsız test dosyası)", "EICAR test file (harmless antivirus test)"),
    "hash": ("Bilinen zararlı karma (kullanıcı listesi)", "Known-bad hash (user list)"),
    "packed": ("Yüksek entropi: paketlenmiş/şifrelenmiş gövde", "High entropy: packed / encrypted body"),
    "fewimp": ("Çok az import: gerçek API'ler gizleniyor olabilir", "Very few imports: real APIs may be hidden"),
    "wx": ("Hem yazılabilir hem çalıştırılabilir bölüm (W+X)", "Writable + executable section (W+X)"),
    "secname": ("Paketleyici/şüpheli bölüm adı: {0}", "Packer / odd section name: {0}"),
    "ep": ("Giriş noktası olağandışı bölümde: {0}", "Entry point in unusual section: {0}"),
    "overlay": ("Büyük ek veri (overlay) {0}", "Large appended data (overlay) {0}"),
    "inject": ("Süreç enjeksiyonu API'leri (başka sürece kod yazma)", "Process-injection APIs"),
    "hook": ("Klavye dinleme API'leri", "Keylogging APIs"),
    "dl": ("İndirici API'si (URLDownloadToFile vb.)", "Downloader API"),
    "crypt": ("Dosya şifreleme + toplu dosya API'leri (fidye benzeri)", "Crypto + bulk file APIs (ransomware-like)"),
    "dbg": ("Hata ayıklayıcı/sanal makine kaçınma API'leri", "Anti-debug / anti-VM APIs"),
    "pyi": ("PyInstaller ile paketlenmiş (meşru ama kötü amaçlılar da kullanır)", "Built with PyInstaller (legit, but malware uses it too)"),
    "dblext": ("Çift uzantı / uzantı aldatmacası: {0}", "Double extension / spoofed type: {0}"),
    "rtlo": ("Ters yönlü karakter ile uzantı gizleme (RTLO)", "Right-to-left override hides the real extension"),
    "magic": ("Uzantısı '{0}' ama gerçekte çalıştırılabilir dosya", "Extension is '{0}' but file is really an executable"),
    "loc": ("Riskli konumda çalıştırılabilir: {0}", "Executable in a risky location: {0}"),
    "hidden": ("Gizli+sistem öznitelikli çalıştırılabilir dosya", "Hidden+system attribute executable"),
    "ads": ("NTFS alternatif veri akışında çalıştırılabilir içerik", "Executable content in an NTFS alternate data stream"),
    "pat": ("Şüpheli komut/ifade: {0}", "Suspicious command/string: {0}"),
    "lnkcmd": ("Kısayol komut yorumlayıcısını çalıştırıyor", "Shortcut launches a command interpreter"),
    "lnkarg": ("Kısayol gizli/şifreli/uzak komut çalıştırıyor", "Shortcut runs a hidden / encoded / remote command"),
    "macro": ("Makro içeriyor", "Contains macros"),
    "tmpl": ("Uzak şablon enjeksiyonu (dış bağlantı)", "Remote template injection (external link)"),
    "pdfjs": ("PDF içinde JavaScript + otomatik eylem", "PDF with JavaScript + auto action"),
    "pdfl": ("PDF içinde program başlatma (/Launch)", "PDF launches a program (/Launch)"),
    "pdfe": ("PDF içine gömülü dosya", "PDF with embedded file"),
    "arch": ("Arşiv içinde çalıştırılabilir/betik: {0}", "Archive contains executable/script: {0}"),
    "ransom": ("Fidye notu dosya adı", "Ransom-note file name"),
    "ransomext": ("Toplu şifrelenmiş uzantı: .{0} ({1} dosya)", "Mass-encrypted extension: .{0} ({1} files)"),
    "usbhid": ("Gizlenmiş klasör + aynı adlı kısayol (USB kısayol virüsü)", "Hidden folder + same-name shortcut (USB shortcut virus)"),
    "autorun": ("autorun.inf programı otomatik çalıştırıyor", "autorun.inf auto-launches a program"),
    "run": ("Başlangıç girdisi: {0}", "Startup entry: {0}"),
    "winlogon": ("Winlogon/Userinit/Shell değiştirilmiş", "Winlogon/Userinit/Shell altered"),
    "ifeo": ("Image File Execution Options hata ayıklayıcı yönlendirmesi", "IFEO debugger hijack"),
    "appinit": ("AppInit_DLLs ile DLL yükleme", "AppInit_DLLs injection"),
    "svc": ("Şüpheli servis yolu: {0}", "Suspicious service path: {0}"),
    "task": ("Zamanlanmış görev: {0}", "Scheduled task: {0}"),
    "dexcl": ("Defender'a istisna eklenmiş: {0}", "Defender exclusion added: {0}"),
    "doff": ("Windows Defender ilkeyle kapatılmış", "Windows Defender disabled by policy"),
    "hosts": ("hosts dosyası güvenlik sitelerini engelliyor: {0}", "hosts file blocks security sites: {0}"),
    "masq": ("Sistem sürecini taklit ediyor / yanlış konumda: {0}", "Impersonates a system process / wrong path: {0}"),
    "typo": ("Sistem süreç adına benzer sahte ad: {0}", "Look-alike of a system process name: {0}"),
    "svcnok": ("svchost.exe normal parametresiz çalışıyor", "svchost.exe running without -k"),
    "deleted": ("Çalışan süreç, diskteki dosyası silinmiş", "Running process whose file was deleted"),
    "parent": ("{0}, {1} başlattı (makro/açık istismarı kalıbı)", "{0} launched {1} (macro / exploit pattern)"),
    "net": ("Madenci/arka kapı portlarına bağlantı: {0}", "Connection to miner / backdoor ports: {0}"),
    "ploc": ("Süreç riskli konumdan çalışıyor", "Process runs from a risky location"),
    "sigvalid": ("Geçerli dijital imza (güven sinyali; kesin kanıt değildir)", "Valid digital signature (trust signal, not proof)"),
    "sigbad": ("Dijital imza var ama dosya imzadan sonra DEĞİŞTİRİLMİŞ (özet uyuşmuyor)", "Digital signature present but the file was MODIFIED after signing (digest mismatch)"),
    "claim": ("Bilinen yayıncı adı + güvenilir klasör (beyan; kanıt değildir, zayıf sinyaller yok sayıldı)", "Known publisher name + trusted folder (claimed, not proof; weak signals ignored)"),
}
MODE_NAMES = {"quick": ("Hızlı", "Quick"), "deep": ("Derin", "Deep"), "full": ("Genel", "Full"),
              "custom": ("Klasör", "Folder"), "guard": ("Koruma", "Guard")}


def reason_text(code, detail, lang):
    tr, en = R.get(code, (code, code))
    t = tr if lang == "tr" else en
    try:
        return t.format(*detail) if isinstance(detail, tuple) else t.format(detail)
    except Exception:
        return t


# Sinyal aileleri: aynı kaynaktan gelen sinyaller TEK aile sayılır (ör. tüm API'ler = import tablosu).
CLASS = {"run": "context", "net": "context", "task": "context", "svc": "context", "deleted": "context", "inject": "api", "hook": "api", "dl": "api", "crypt": "api", "dbg": "api",
         "packed": "structure", "wx": "structure", "secname": "structure", "ep": "structure",
         "overlay": "structure", "fewimp": "structure", "loc": "location", "ploc": "location",
         "pyi": "info", "sigvalid": "info", "macro": "content", "pdfe": "content", "arch": "content",
         "lnkcmd": "content", "pat": "content"}
# Tek başına yeterli (güçlü) sayılan kodlar; 'pat' yalnızca ağırlığı >= 40 ise güçlüdür.
STRONG = {"eicar", "hash", "rtlo", "dblext", "magic", "ransom", "ransomext", "usbhid", "autorun", "masq", "typo",
          "winlogon", "ifeo", "appinit", "dexcl", "doff", "hosts", "ads", "parent", "sigbad", "tmpl",
          "pdfl", "pdfjs", "svcnok", "hidden", "lnkarg"}
CAPS = {"api": 20, "structure": 40, "content": 45, "location": 8, "context": 25}
UNCORROBORATED_MAX = 30  # tek bağımsız sinyal ailesi asla "şüpheli" eşiğine (40) ulaşamaz


def _is_strong(code, w):
    return code in STRONG or (code == "pat" and w >= 40)


WEAK_FAMILIES = ("api", "structure", "location", "context")
# güçlü sayılan ama imzalı/güvenilir bölgede anlamını yitiren sinyaller
SOFT_STRONG = {"typo", "hidden", "parent", "svcnok", "magic"}


class Finding:
    __slots__ = ("path", "reasons", "kind", "pid", "pids", "extra", "ts", "sig", "trusted", "zone", "claim")

    def __init__(self, path, kind="file", pid=None, extra=None):
        self.path, self.kind, self.pid, self.extra = path, kind, pid, extra
        self.reasons, self.ts, self.sig, self.pids, self.trusted = [], time.time(), "", [], False
        self.claim = ""
        self.zone = zone_of(path) if kind in ("file", "process", "startup") and path else "risky"

    def add(self, code, w, detail=""):
        for c, _, d in self.reasons:
            if c == code and d == detail:
                return
        self.reasons.append((code, w, detail))

    @property
    def score(self):
        """Çok sinyalli puan. Temel ilke: yanlış alarm, kaçırmaktan pahalıdır.
        - tek API / tek konum / tek yapı sinyali kanıt değildir (aileler, UNCORROBORATED_MAX);
        - geçerli imza, güvenilir/sistem klasörü veya bilinen yayıncı beyanı: zayıf aileler yok sayılır;
        - 'neutral' bölge (Program Files dışı kurulu/ortak klasörler, ör. D:\\Oyunlar): yalnızca PE sezgileri kanıt değildir;
        - güçlü kanıt (EICAR, karma, fidye/betik kalıpları, USB kısayol virüsü...) her zaman sayılır."""
        calm = self.sig == "valid" or self.zone in ("safe", "trusted") or bool(self.claim)
        strong, cls, ncodes = 0, defaultdict(int), defaultdict(set)
        for c, w, _ in self.reasons:
            if w <= 0:
                continue
            if _is_strong(c, w):
                if calm and c in SOFT_STRONG:
                    continue
                strong += w
                continue
            k = CLASS.get(c, "content")
            if k == "info":
                continue
            cls[k] += w
            ncodes[k].add(c)
        drop = set(WEAK_FAMILIES) if calm else ({"api", "structure", "context"} if self.zone == "neutral" else set())
        for k in drop:
            cls.pop(k, None)
        sums = {k: min(v, CAPS[k]) for k, v in cls.items()}
        active = {k for k in ("api", "structure", "content") if sums.get(k)}
        if strong:
            active.add("strong")
        npat = len({d for c, w, d in self.reasons if c == "pat" and w > 0})
        corroborated = len(active) >= 2 or len(ncodes.get("structure", ())) >= 3 or npat >= 3
        total = strong + sum(sums.values())
        if not corroborated and strong < 40:
            total = min(total, UNCORROBORATED_MAX + (4 if sums.get("location") else 0))
        return min(100, total)

    @property
    def level(self):
        sc = self.score
        if any(c in ("eicar", "hash") for c, _, _ in self.reasons):
            return "known"
        if sc >= MALICIOUS:
            return "high"
        if sc >= SUSPICIOUS:
            return "sus"
        return "trusted" if (self.sig == "valid" or self.trusted) else "ok"

    def text(self, lang="tr"):
        return [reason_text(c, d, lang) + (f"  (+{w})" if w else "") for c, w, d in sorted(self.reasons, key=lambda r: -r[1])]

    def key(self):
        return f"{self.kind}|{self.path}|{self.pid or ''}|{','.join(sorted(c for c, _, _ in self.reasons))}"

    def report_text(self, lang="tr"):
        """Yanlış alarm/geri bildirim için panoya kopyalanacak, kişisel veri içermeyen özet."""
        return (f"Rawonix finding\nfile: {os.path.basename(self.path or '')}\npath: {self.path}\nkind: {self.kind}  zone: {self.zone}  "
                f"signature: {self.sig or '-'}  score: {self.score}  level: {self.level}\nreasons:\n- " + "\n- ".join(self.text(lang)))


# ---------------------------------------------------------------- yol/konum
def norm(p):
    return (p or "").replace("\\", "/").lower()


RISKY = ("/appdata/local/temp/", "/windows/temp/", "/temp/", "/tmp/", "/downloads/", "/users/public/",
         "/appdata/roaming/", "/programdata/", "/$recycle.bin/", "/recycler/", "/desktop/", "/appdata/local/")


def _safe_prefixes():
    out = []
    for k in ("SystemRoot", "windir"):
        v = os.environ.get(k)
        if v:
            r = norm(v.rstrip("\\/")) + "/"
            out += [r + x for x in ("system32/", "syswow64/", "winsxs/", "microsoft.net/", "servicing/", "assembly/", "systemapps/",
                                    "immersivecontrolpanel/", "diagnostics/", "boot/", "fonts/")]
    for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        v = os.environ.get(k)
        if v:
            out.append(norm(v.rstrip("\\/")) + "/")
    if WIN:
        out += ["c:/windows/system32/", "c:/windows/syswow64/", "c:/windows/winsxs/", "c:/program files/", "c:/program files (x86)/",
                "c:/windows/microsoft.net/"]
    return tuple(dict.fromkeys(out))


SAFE_PREFIX = _safe_prefixes()
# Meşru ama sık yanlış alarm veren, kullanıcı-yazılabilir kurulum yerleri. UYARI: kötü amaçlı yazılım da buraları taklit edebilir;
# bu yüzden yalnızca ZAYIF sinyaller (API/yapı/konum/bağlam) yok sayılır, güçlü kanıt her zaman sayılır.
TRUST_HINTS = ("/steamapps/", "/steam/", "/epic games/", "/gog galaxy/", "/gog games/", "/riot games/", "/battle.net/",
               "/ubisoft game launcher/", "/origin games/", "/ea games/", "/ea app/", "/xboxgames/", "/windowsapps/",
               "/site-packages/", "/.vscode/extensions/", "/.cargo/", "/.rustup/", "/.nuget/", "/.gradle/", "/.m2/",
               "/anaconda3/", "/miniconda3/", "/appdata/local/programs/", "/appdata/local/packages/", "/appdata/local/microsoft/",
               "/appdata/local/google/", "/appdata/local/mozilla/", "/appdata/roaming/mozilla/", "/appdata/local/jetbrains/",
               "/appdata/roaming/jetbrains/", "/appdata/local/discord/", "/appdata/roaming/discord/",
               "/appdata/roaming/spotify/", "/appdata/local/spotify/", "/appdata/local/slack/", "/appdata/roaming/zoom/",
               "/appdata/local/zoom/", "/appdata/roaming/telegram desktop/", "/appdata/local/nvidia/", "/programdata/nvidia",
               "/programdata/microsoft/", "/programdata/package cache/", "/programdata/chocolatey/", "/programdata/scoop/",
               "/appdata/local/temp/is-", "/appdata/local/temp/nsis", "/appdata/local/pip/", "/appdata/roaming/npm/",
               "/appdata/local/squirrel", "/appdata/roaming/obs-studio/", "/appdata/local/github", "/appdata/local/docker",
               "/appdata/local/1password/", "/appdata/local/whatsapp/", "/appdata/local/microsoft/teams/")


def trusted_dir(n):
    if "/start menu/programs/startup/" in n:
        return False
    return any(h in n for h in TRUST_HINTS)


def zone_of(path):
    """'safe' (Windows/Program Files) | 'trusted' (bilinen kurulum klasörleri) | 'risky' (Temp, İndirilenler, AppData, profil...) |
    'neutral' (diğer: ör. D:\\Oyunlar, C:\\Araçlar)."""
    n = norm(path)
    if SAFE_PREFIX and n.startswith(SAFE_PREFIX):
        return "safe"
    if trusted_dir(n):
        return "trusted"
    for r in RISKY:
        if r in n:
            return "risky"
    if "/users/" in n:
        return "risky"
    return "neutral"


def risky_location(p):
    if zone_of(p) != "risky":
        return None
    n = norm(p)
    for r in RISKY:
        if r in n:
            return r.strip("/").split("/")[-1]
    return "users"


SELF = [os.path.dirname(os.path.abspath(__file__)).lower(), os.path.abspath(sys.executable).lower()]
OWN_FILES = {"rawonzexe.py", "rawonix_av.py"}


def is_self(p):
    pl = os.path.abspath(p).lower()
    return pl == SELF[1] or (os.path.dirname(pl) == SELF[0] and os.path.basename(pl) in OWN_FILES)


# ---------------------------------------------------------------- desenler
# (regex, ağırlık, ad) — küçük harfe çevrilmiş, NUL'ları atılmış metinde aranır. Düz metin olarak saklanmaz.
_PATS_ENC = [
    (r"-e(?:nc|ncodedcommand)?\s+[a-za-z0-9+/=]{40,}", 45, "powershell -enc"),
    (r"frombase64string", 8, "FromBase64String"),
    (r"invoke-expression|\biex\s*[\(\$]|\biex\b\s+\(", 10, "Invoke-Expression"),
    (r"downloadstring|downloadfile|net\.webclient|invoke-webrequest|start-bitstransfer", 12, "download cradle"),
    (r"-w(?:indowstyle)?\s+hidden", 10, "hidden window"),
    (r"-ep\s+bypass|-executionpolicy\s+bypass", 5, "ExecutionPolicy Bypass"),
    (r"amsiutils|amsiinitfailed|amsicontext", 55, "AMSI bypass"),
    (r"set-mppreference\s+-disable|add-mppreference\s+-exclusion", 55, "Defender tamper"),
    (r"certutil[^\n]{0,60}-(?:urlcache|decode)", 35, "certutil abuse"),
    (r"mshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)", 40, "mshta remote"),
    (r"regsvr32[^\n]{0,60}/i:https?:|scrobj\.dll", 45, "regsvr32 remote scriptlet"),
    (r"vssadmin[^\n]{0,30}delete\s+shadows|shadowcopy[^\n]{0,30}delete|recoveryenabled\s+no|wbadmin\s+delete", 75,
     "shadow copy deletion"),
    (r"wevtutil\s+cl\b|clear-eventlog", 25, "event log wipe"),
    (r"schtasks[^\n]{0,40}/create", 8, "schtasks /create"),
    (r"reg\s+add[^\n]{0,80}\\run", 15, "reg add Run"),
    (r"taskkill[^\n]{0,60}(?:msmpeng|mbam|avast|avp|egui|mcshield)|sc\s+(?:stop|config)\s+(?:windefend|wscsvc|sense)",
     45, "AV kill"),
    (r"netsh\s+(?:advfirewall[^\n]{0,40}state\s+off|firewall\s+set\s+opmode\s+disable)", 30, "firewall off"),
    (r"attrib\s+\+h\s+\+s|attrib\s+\+s\s+\+h", 8, "attrib +h +s"),
    (r"stratum\+tcp://|stratum\+ssl://|xmrig|--donate-level|cryptonight|minexmr|nanopool\.org", 50, "crypto-miner"),
    (r"your\s+files\s+(?:have\s+been|are)\s+encrypted|decrypt\s+your\s+files|pay\s+(?:the\s+)?ransom|"
     r"restore\s+your\s+files.{0,40}bitcoin", 55, "ransom text"),
    (r"createobject\(\s*[\"']wscript\.shell|new\s+activexobject\([\"']wscript\.shell", 6, "WScript.Shell"),
    (r"adodb\.stream|msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest", 15, "VBS downloader"),
    (r"chr\(\d+\)\s*&\s*chr\(\d+\)\s*&\s*chr", 30, "chr() obfuscation"),
    (r"(?:unescape|fromcharcode|eval)\s*\(", 4, "JS obfuscation"),
    (r"cmd(?:\.exe)?\s+/c\s+start\s+/b|cmd\s+/c\s+powershell", 8, "cmd chain"),
    (r"bitsadmin[^\n]{0,40}/transfer", 30, "bitsadmin download"),
    (r"rundll32[^\n]{0,60}(?:javascript:|shell32\.dll,\s*control_rundll\s+\S+\.(?:cpl|dll))", 30, "rundll32 abuse"),
    (r"wmic[^\n]{0,40}process\s+call\s+create", 20, "wmic exec"),
    (r"nc(?:\.exe)?\s+-e\s+(?:cmd|/bin/(?:ba)?sh)|bash\s+-i\s+>&\s*/dev/tcp", 55, "reverse shell"),
    (r"sekurlsa|mimikatz|lsass\.dmp|procdump[^\n]{0,30}lsass", 60, "credential dumping"),
]
PATS = [(re.compile(p), w, n) for p, w, n in _PATS_ENC]
RANSOM_NAMES = re.compile(r"(?:how[_ -]?to[_ -]?(?:decrypt|recover|restore)[^/\\]*|decrypt[_ -]?(?:your[_ -]?)?(?:files|instructions)[^/\\]*|"
                          r"restore[_ -]?(?:your[_ -]?)?files[^/\\]*|recover[_ -]?(?:your[_ -]?)?files[^/\\]*|"
                          r"read[_ -]?me[_ -]?(?:to|for)[_ -]?(?:decrypt|restore|recover)[^/\\]*|_readme_|!!!+\s?read[^/\\]*|"
                          r"files[_ -]?(?:are[_ -]?)?encrypted[^/\\]*)\.(?:txt|html|hta)$|"
                          r"^(?:@please_read_me@|_help_instructions|hello_world\.txt)", re.I)
RANSOM_EXT = {"lockbit", "ryuk", "conti", "wncry", "wnry", "cerber", "locky", "zepto", "aesir", "zzzzz", "djvu", "akira", "blackcat"}
RANSOM_EXT_GENERIC = {"locked", "encrypted", "crypt", "crypted", "enc", "odin", "thor", "stop", "royal"}  # meşru araçlar da kullanır
SECNAMES = {".upx0", ".upx1", "upx0", "upx1", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida", ".petite", ".mpress1",
            ".mpress2", ".enigma1", ".nsp0", ".nsp1", "pec1", "pec2", ".packed", ".rmnet", ".boom", ".yp"}
EICAR = _b("WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=")

EXEC_EXT = {"exe", "dll", "sys", "scr", "com", "pif", "cpl", "ocx", "drv", "msi", "msp", "efi"}
SCRIPT_EXT = {"ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd", "sct", "reg", "jar",
              "inf"}
LINK_EXT = {"lnk", "url"}
DOC_EXT = {"doc", "docm", "dot", "dotm", "xls", "xlsm", "xlsb", "xlam", "ppt", "pptm", "rtf", "pdf", "docx", "xlsx"}
ARCH_EXT = {"zip", "jar"}
LOOKALIKE_MEDIA = {"jpg", "jpeg", "png", "gif", "bmp", "txt", "pdf", "doc", "docx", "xls", "xlsx", "mp3", "mp4",
                   "avi", "mkv", "zip", "rar", "ppt", "pptx", "dat", "tmp", "db", "log", "bin", "ico"}
MAGIC_EXT = {"jpg", "jpeg", "png", "gif", "bmp", "txt", "pdf", "doc", "docx", "xls", "xlsx", "mp3", "mp4", "avi", "mkv",
             "ppt", "pptx", "zip", "rar"}   # .tmp/.dat/.bin/.log/.ico... PE dosyaları meşru yaygındır (ör. Inno Setup *.tmp)
DANGER_EXT = EXEC_EXT | SCRIPT_EXT | LINK_EXT
SYS_NAMES = ["svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "explorer.exe",
             "taskhost.exe", "taskhostw.exe", "conhost.exe", "dllhost.exe", "spoolsv.exe", "wininit.exe",
             "searchindexer.exe", "runtimebroker.exe", "audiodg.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe",
             "ctfmon.exe", "msmpeng.exe"]
SYS_ONLY = set(SYS_NAMES) - {"explorer.exe", "msmpeng.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrobat.exe", "onenote.exe",
          "foxitreader.exe", "msaccess.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
          "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
PROTECTED_PROC = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
                  "lsass.exe", "svchost.exe", "dwm.exe", "explorer.exe", "msmpeng.exe", "memory compression",
                  "system idle process", "fontdrvhost.exe", "sihost.exe"}

# ---------------------------------------------------------------- hız sınırlayıcı
PROFILES = {"low": (3.0, 0.004), "balanced": (1.0, 0.001), "fast": (0.2, 0.0)}


class Throttle:
    """İş süresinin `ratio` katı kadar uyur → 'low' ≈ tek çekirdeğin ~%25'i. Sistem yoğunsa ek bekler."""

    def __init__(self, profile="low"):
        self.profile = profile
        self.last = time.perf_counter()
        self.last_chk = 0.0
        self.busy = False
        self.ncpu = max(1, os.cpu_count() or 1)

    def set(self, profile):
        self.profile = profile if profile in PROFILES else "low"

    def pace(self, ctl=None):
        ratio, floor = PROFILES.get(self.profile, PROFILES["low"])
        now = time.perf_counter()
        work = now - self.last
        nap = work * ratio + floor
        t = time.time()
        if self.profile != "fast" and t - self.last_chk > 2:
            self.last_chk = t
            try:
                import psutil
                self.busy = psutil.cpu_percent(interval=None) > (60 if self.profile == "low" else 80)
            except Exception:
                self.busy = False
        if self.busy:
            nap += 0.15
        end = time.perf_counter() + min(nap, 1.0)
        while time.perf_counter() < end:
            if ctl is not None and getattr(ctl, "cancel", False):
                break
            time.sleep(min(0.05, max(0.0, end - time.perf_counter())))
        self.last = time.perf_counter()


def wait_paused(ctl):
    while getattr(ctl, "paused", False) and not getattr(ctl, "cancel", False):
        time.sleep(0.15)


def set_low_priority(on=True):
    try:
        import psutil
        p = psutil.Process()
        if WIN:
            p.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS if on else psutil.NORMAL_PRIORITY_CLASS)
        else:
            p.nice(10 if on else 0)
    except Exception:
        pass


# ---------------------------------------------------------------- önbellek + yok sayma listesi
def data_dir():
    base = os.environ.get("RAWONIX_AV_DIR") or (os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"),
                                                              "Rawonix") if WIN else os.path.expanduser("~/.rawonix"))
    os.makedirs(base, exist_ok=True)
    return base


class Cache:
    """(yol|boyut|mtime) → son puan. Temiz dosyalar yeniden okunmaz: tekrar taramalar çok hafif olur."""

    def __init__(self):
        self.f = os.path.join(data_dir(), "av_cache.json")
        self.d, self.dirty = {}, 0
        try:
            with open(self.f, "r", encoding="utf-8") as fh:
                j = json.load(fh)
            if j.get("v") == CACHE_VER:
                self.d = j.get("d", {})
        except Exception:
            pass

    @staticmethod
    def k(path, st):
        return f"{path.lower()}|{st.st_size}|{int(st.st_mtime)}"

    def get(self, path, st):
        return self.d.get(self.k(path, st))

    def put(self, path, st, score):
        self.d[self.k(path, st)] = score
        self.dirty += 1
        if self.dirty >= 500:
            self.save()

    def save(self):
        if not self.dirty and os.path.exists(self.f):
            return
        try:
            if len(self.d) > 400000:
                self.d = dict(list(self.d.items())[-200000:])
            tmp = self.f + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"v": CACHE_VER, "d": self.d}, fh)
            os.replace(tmp, self.f)
            self.dirty = 0
        except Exception:
            pass

    def clear(self):
        self.d = {}
        self.dirty = 1
        self.save()


class Ignore:
    """Kullanıcının elle 'güvenli' dediği dosyalar: yol + SHA-256 (+boyut/mtime). Dosya değişirse karar otomatik geçersiz olur."""

    def __init__(self):
        self.f = os.path.join(data_dir(), "av_ignore.json")
        try:
            with open(self.f, "r", encoding="utf-8") as fh:
                self.d = json.load(fh)
        except Exception:
            self.d = {}
        self.d = {k: v for k, v in self.d.items() if isinstance(v, dict)}  # eski biçim (yalnızca boyut) geçersiz sayılır

    def has(self, path):
        e = self.d.get(path.lower())
        if e is None:
            return False
        try:
            st = os.stat(path)
        except OSError:
            return False
        if st.st_size == e.get("size") and int(st.st_mtime) == e.get("mtime"):
            return True
        try:
            same = e.get("sha256") and sha256_file(path) == e["sha256"]
        except OSError:
            same = False
        if same:
            e["mtime"] = int(st.st_mtime)
            self._save()
            return True
        self.d.pop(path.lower(), None)
        self._save()
        log_event("trust_revoked", path=path, reason="file changed")
        return False

    def add(self, path):
        try:
            st = os.stat(path)
            self.d[path.lower()] = dict(size=st.st_size, mtime=int(st.st_mtime), ts=time.time(),
                                        sha256=sha256_file(path) if st.st_size < 400 * 1024 * 1024 else "")
        except OSError:
            return
        self._save()

    def remove(self, path):
        self.d.pop(path.lower(), None)
        self._save()

    def _save(self):
        try:
            with open(self.f, "w", encoding="utf-8") as fh:
                json.dump(self.d, fh)
        except Exception:
            pass


def load_hashes():
    """Kullanıcı kendi bilinen-kötü SHA-256 listesini data_dir()/rawonix_hashes.txt içine koyabilir."""
    out = set()
    try:
        with open(os.path.join(data_dir(), "rawonix_hashes.txt"), "r", encoding="utf-8") as fh:
            for ln in fh:
                ln = ln.split("#")[0].strip().lower()
                if re.fullmatch(r"[0-9a-f]{64}", ln):
                    out.add(ln)
    except Exception:
        pass
    return out


# ---------------------------------------------------------------- PE ayrıştırıcı (saf Python)
BADAPI = {
    "inject": ({"virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection",
                "queueuserapc", "setthreadcontext", "ntwritevirtualmemory", "rtlcreateuserthread"}, 3, 35),
    "hook": ({"setwindowshookexa", "setwindowshookexw", "getasynckeystate"}, 2, 25),
    "dl": ({"urldownloadtofilea", "urldownloadtofilew"}, 1, 12),
    "crypt": ({"cryptencrypt", "bcryptencrypt", "cryptgenkey", "cryptacquirecontexta", "cryptacquirecontextw",
               "cryptdestroykey", "cryptexportkey", "cryptimportkey"}, 3, 15),
    "dbg": ({"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "outputdebugstringa"}, 3, 12),
}


_SIG_CACHE = {}


def _sig_powershell(path):
    """Get-AuthenticodeSignature ile ikinci görüş. -> 'valid' | None (kanıt yoksa karar vermez; asla 'invalid' üretmez)."""
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "(Get-AuthenticodeSignature -LiteralPath $args[0]).Status", path], capture_output=True, timeout=10,
                           creationflags=0x08000000)
        return "valid" if r.stdout.decode("utf-8", "ignore").strip() == "Valid" else None
    except Exception:
        return None


def verify_signature(path):
    """Gömülü Authenticode imzasını WinVerifyTrust ile doğrular (ağ/iptal denetimi yapmaz).
    -> 'valid' | 'invalid' | 'unknown' (Windows dışı/çağrı başarısız). 'unknown' asla güven sayılmaz."""
    if not WIN:
        return "unknown"
    try:
        st = os.stat(path)
        k = (path.lower(), st.st_size, int(st.st_mtime))
        if k in _SIG_CACHE:
            return _SIG_CACHE[k]
        import ctypes
        from ctypes import wintypes as wt

        class GUID(ctypes.Structure):
            _fields_ = [("a", ctypes.c_ulong), ("b", ctypes.c_ushort), ("c", ctypes.c_ushort), ("d", ctypes.c_ubyte * 8)]

        class FILEINFO(ctypes.Structure):
            _fields_ = [("cb", wt.DWORD), ("path", wt.LPCWSTR), ("hfile", wt.HANDLE), ("subj", ctypes.c_void_p)]

        class WTD(ctypes.Structure):
            _fields_ = [("cb", wt.DWORD), ("pol", ctypes.c_void_p), ("sip", ctypes.c_void_p), ("ui", wt.DWORD),
                        ("rev", wt.DWORD), ("choice", wt.DWORD), ("pfile", ctypes.c_void_p), ("action", wt.DWORD),
                        ("state", wt.HANDLE), ("url", wt.LPCWSTR), ("flags", wt.DWORD), ("uictx", wt.DWORD),
                        ("sigset", ctypes.c_void_p)]
        g = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xD4, 0x30, 0xC7))
        fi = FILEINFO(ctypes.sizeof(FILEINFO), path, None, None)
        d = WTD(ctypes.sizeof(WTD), None, None, 2, 0, 1, ctypes.cast(ctypes.pointer(fi), ctypes.c_void_p), 1, None,
                None, 0x1000 | 0x10, 0, None)
        fn = ctypes.windll.wintrust.WinVerifyTrust
        fn.argtypes = [wt.HANDLE, ctypes.POINTER(GUID), ctypes.c_void_p]
        fn.restype = ctypes.c_long
        r = fn(None, ctypes.byref(g), ctypes.byref(d))
        d.action = 2
        fn(None, ctypes.byref(g), ctypes.byref(d))
        code = r & 0xFFFFFFFF
        # 0: geçerli | 0x80096010 TRUST_E_BAD_DIGEST: imzadan sonra değiştirilmiş | diğerleri (süresi dolmuş, kök güvenilmez,
        # zincir kurulamadı...) 'untrusted': dosyanın bozulduğu anlamına GELMEZ, imzasız gibi ele alınır
        res = "valid" if code == 0 else ("invalid" if code == 0x80096010 else "untrusted")
        if res != "valid":   # ctypes yolu yanlış negatif verebilir: PowerShell ile ikinci görüş
            res = _sig_powershell(path) or res
        _SIG_CACHE[k] = res
        return res
    except Exception:
        return _sig_powershell(path) or "unknown"


def parse_pe(fh, size):
    fh.seek(0)
    head = fh.read(64)
    if len(head) < 0x40 or head[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", head, 0x3C)[0]
    if pe + 24 > size or pe > 65536:
        return None
    fh.seek(0)
    h = fh.read(pe + 4400)
    off = pe
    if h[off:off + 4] != b"PE\0\0":
        return None
    nsec, ts, _, _, optsz, chars = struct.unpack_from("<HIIIHH", h, off + 6)
    opt = off + 24
    if opt + optsz > len(h) or nsec > 96 or nsec == 0:
        return None
    magic = struct.unpack_from("<H", h, opt)[0]
    ep = struct.unpack_from("<I", h, opt + 16)[0]
    dd = opt + (96 if magic == 0x10B else 112)
    imp_rva = struct.unpack_from("<I", h, dd + 8)[0] if dd + 16 <= len(h) else 0
    sec_off = struct.unpack_from("<I", h, dd + 4 * 8)[0] if dd + 40 <= len(h) else 0
    secs, st = [], opt + optsz
    for i in range(nsec):
        o = st + i * 40
        if o + 40 > len(h):
            break
        nm = h[o:o + 8].rstrip(b"\0").decode("latin-1", "replace")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", h, o + 8)
        fl = struct.unpack_from("<I", h, o + 36)[0]
        secs.append(dict(name=nm, vsz=vsz, va=va, rsz=rsz, rptr=rptr, fl=fl))
    info = dict(secs=secs, ep=ep, magic=magic, signed=sec_off != 0, is_dll=bool(chars & 0x2000), imports=0,
                apis=set(), dlls=[], ts=ts)

    def r2o(rva):
        for s in secs:
            if s["va"] <= rva < s["va"] + max(s["vsz"], s["rsz"]):
                return rva - s["va"] + s["rptr"]
        return None

    info["r2o"] = r2o
    io = r2o(imp_rva) if imp_rva else None
    if io:
        try:
            fh.seek(io)
            raw = fh.read(20 * 120)
            for i in range(0, len(raw) - 19, 20):
                oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", raw, i)
                if name_rva == 0 and ft == 0:
                    break
                no = r2o(name_rva)
                if no:
                    fh.seek(no)
                    info["dlls"].append(fh.read(48).split(b"\0")[0].decode("latin-1", "replace").lower())
                tho = r2o(oft or ft)
                if tho:
                    w = 8 if magic == 0x20B else 4
                    fh.seek(tho)
                    th = fh.read(w * 300)
                    for j in range(0, len(th) - w + 1, w):
                        v = int.from_bytes(th[j:j + w], "little")
                        if v == 0:
                            break
                        info["imports"] += 1
                        if v >> (w * 8 - 1):
                            continue
                        no2 = r2o(v & 0x7FFFFFFF)
                        if no2 and len(info["apis"]) < 700:
                            fh.seek(no2 + 2)
                            info["apis"].add(fh.read(40).split(b"\0")[0].decode("latin-1", "replace").lower())
        except Exception:
            pass
    return info


def entropy_ratio(b):
    if len(b) < 2048:
        return 0.0
    return len(zlib.compress(b, 1)) / len(b)


# ---------------------------------------------------------------- dosya analizi
def _text_for_patterns(data):
    t = data.replace(b"\x00", b"").lower().decode("latin-1", "replace")
    return t


def apply_patterns(f, text, cap=70):
    tot, hit = 0, set()
    for rx, w, name in PATS:
        if rx.search(text):
            hit.add(name)
            if tot + w > cap:
                w = max(0, cap - tot)
            if w:
                f.add("pat", w, name)
                tot += w
    # 'indir + çalıştır' tek başına meşru kurulum betiklerinde de görülür (irm | iex); gizleme/şifreleme ile birleşince anlamlıdır
    if {"download cradle", "Invoke-Expression"} <= hit and hit & {"hidden window", "powershell -enc", "ExecutionPolicy Bypass"}:
        f.add("pat", 25, "download & execute chain")


def _scan_eicar(data):
    return EICAR.encode("latin-1") in data[:1024]


KNOWN_VENDORS = {"spotify": "spotify", "discord": "discord", "google": "google", "microsoft": "microsoft", "mozilla": "mozilla",
                 "valve": "steam", "epic games": "epic", "riot games": "riot", "nvidia": "nvidia", "advanced micro devices": "amd",
                 "intel": "intel", "realtek": "realtek", "logitech": "logi", "razer": "razer", "steelseries": "steelseries",
                 "corsair": "corsair", "adobe": "adobe", "zoom": "zoom", "slack": "slack", "dropbox": "dropbox",
                 "telegram": "telegram", "brave": "brave", "opera": "opera", "jetbrains": "jetbrains", "github": "github",
                 "python software foundation": "python", "oracle": "java", "autodesk": "autodesk", "vmware": "vmware",
                 "blizzard": "battle", "ubisoft": "ubisoft", "electronic arts": "ea", "videolan": "vlc", "igor pavlov": "7-zip",
                 "don ho": "notepad", "malwarebytes": "malwarebytes", "kaspersky": "kaspersky", "avast": "avast",
                 "bitdefender": "bitdefender", "obs project": "obs", "docker": "docker", "whatsapp": "whatsapp",
                 "anydesk": "anydesk", "teamviewer": "teamviewer", "wargaming": "wargaming", "mojang": "minecraft",
                 "openvpn": "openvpn", "nordvpn": "nord", "cloudflare": "cloudflare", "node.js": "node", "openjs": "node"}


def _apply_claim(f, path):
    """İmza doğrulanamadıysa (ör. ctypes çağrısı Windows'ta başarısız): dosya sürüm bilgisindeki yayıncı adı bilinen bir
    firma + yol o firmanın adını taşıyorsa zayıf sinyaller yok sayılır. UYARI: sürüm bilgisi taklit edilebilir; bu yüzden
    yalnızca zayıf sinyalleri susturur, güçlü kanıtı değil. Yalnızca Windows'ta çalışır."""
    try:
        comp = (company_name(path) or "").lower()
        if not comp:
            return
        n = norm(path)
        for v, tok in KNOWN_VENDORS.items():
            if v in comp and tok in n:
                f.claim = comp[:40]
                f.add("claim", 0, comp[:40])
                return
    except Exception:
        pass


def analyze_file(path, st=None, deep=False, hashes=None):
    """Tek dosyayı değerlendirir. -> Finding (score 0 ise temiz)."""
    f = Finding(path)
    name = os.path.basename(path)
    low = name.lower()
    ext = low.rsplit(".", 1)[-1] if "." in low else ""
    try:
        st = st or os.stat(path)
    except OSError:
        return f
    size = st.st_size
    if size == 0:
        return f
    attrs = getattr(st, "st_file_attributes", 0)

    # --- ad tabanlı
    if "\u202e" in name:
        f.add("rtlo", 55)
    stem = low.rsplit(".", 1)[0] if "." in low else low
    if ext in DANGER_EXT and "." in stem:
        pre = stem.rsplit(".", 1)[-1]
        if pre in MAGIC_EXT and ext in {"exe", "scr", "com", "pif", "bat", "cmd", "vbs", "js", "hta", "ps1"}:
            f.add("dblext", 45, f".{pre}.{ext}")   # .lnk burada YOK: Windows 'Son kullanılanlar' rapor.docx.lnk üretir
    if RANSOM_NAMES.search(low):
        f.add("ransom", 30)   # tek başına kanıt değil; ransom_ext_check ile birleşince anlamlı

    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
            is_pe = head[:2] == b"MZ"
            is_ole = head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
            is_zip = head[:4] == b"PK\x03\x04"
            is_pdf = head[:5] == b"%PDF-"
            is_lnk = head[:4] == b"L\x00\x00\x00" and ext == "lnk"
            if ext in ("lnk", "url") and any(k in norm(path) for k in ("/windows/recent/", "/office/recent/", "/automaticdestinations/",
                                                                          "/customdestinations/")):
                return f   # Windows'un kendi 'son kullanılanlar' kısayolları
            is_elf = head[:4] == b"\x7fELF"

            if _scan_eicar(head):
                f.add("eicar", 100)
                return f
            interesting = (ext in EXEC_EXT or ext in SCRIPT_EXT or ext in LINK_EXT or ext in DOC_EXT or is_pe
                           or is_elf)
            if not interesting:
                return f
            if hashes is not None and (is_pe or ext in SCRIPT_EXT) and size < 80 * 1024 * 1024:
                pass  # karma yalnızca aşağıda, şüphe varsa hesaplanır (CPU tasarrufu)

            loc = risky_location(path)
            if is_pe:
                if ext not in EXEC_EXT:
                    if ext in MAGIC_EXT:
                        f.add("magic", 45, ext)
                if loc and not (ext == "dll"):
                    f.add("loc", 10, loc)
                if (attrs & 2) and (attrs & 4):
                    f.add("hidden", 30)
                fh.seek(0)
                info = parse_pe(fh, size)
                if info:
                    _score_pe(f, fh, info, size, path)
            elif is_elf or is_pe:
                pass

            # --- içerik desenleri (betik / belge / ikili metin kalıntıları)
            body = head
            if size <= 2 * 1024 * 1024:
                fh.seek(0)
                body = fh.read(2 * 1024 * 1024)
            else:
                fh.seek(0)
                body = fh.read(1024 * 1024)
                fh.seek(max(0, size - 512 * 1024))
                body += fh.read(512 * 1024)
            if is_zip and ext in ARCH_EXT | DOC_EXT:
                _zip_checks(f, path, ext, size)
            elif is_ole and ext in DOC_EXT:
                lo = body.lower()
                hits = [k for k in (b"autoopen", b"auto_open", b"document_open", b"workbook_open", b"autoexec")
                        if k in lo]
                if b"vba" in lo and (hits or b"macros" in lo or b"_vba_project" in lo):
                    f.add("macro", 12)
                    if hits:
                        f.add("macro", 8, "auto")
                apply_patterns(f, _text_for_patterns(body), cap=60)
                if any(k in lo for k in (b"urldownloadtofile", b"wscript.shell", b"powershell")) and hits:
                    f.add("pat", 45, "macro + shell/download")
            elif is_pdf:
                lo = body.lower()
                js = b"/javascript" in lo or b"/js" in lo
                if js and (b"/openaction" in lo or b"/aa" in lo):
                    f.add("pdfjs", 35)
                if b"/launch" in lo:
                    f.add("pdfl", 40)
                if b"/embeddedfile" in lo:
                    f.add("pdfe", 15)
            elif is_lnk or ext == "url":
                t = _text_for_patterns(body)
                if re.search(r"(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)(?:\.exe)?", t) and \
                        re.search(r"-e(?:nc|ncodedcommand)\b|-w(?:indowstyle)?\s+hidden|-nop\b|-ep\s+bypass|/c\s+(?:start|powershell|echo|curl|http)|"
                                  r"https?://|\.(?:vbs|hta|ps1|bat|js)\b", t):
                    f.add("lnkcmd", 30)
                    if "-enc" in t or "hidden" in t or "http" in t:
                        f.add("lnkarg", 35)
                    stem2 = low.rsplit(".", 1)[0]
                    if "." in stem2 and stem2.rsplit(".", 1)[-1] in MAGIC_EXT:
                        f.add("dblext", 45, "." + stem2.rsplit(".", 1)[-1] + ".lnk")   # belge simgeli + komut çalıştıran kısayol
                apply_patterns(f, t, cap=60)
            elif ext in SCRIPT_EXT or (not is_pe and ext in {"js", "hta"}):
                apply_patterns(f, _text_for_patterns(body), cap=75)
                lines = body.count(b"\n") + 1
                if len(body) > 20000 and lines < 6 and ext in {"js", "vbs", "ps1", "bat", "cmd"}:
                    f.add("pat", 12, "tek satır / yoğun gizleme")
                if ext in {"ps1", "vbs", "js", "bat", "cmd", "hta", "wsf", "sct"} and loc:
                    f.add("loc", 8, loc)
            elif is_pe:
                t = _text_for_patterns(body)
                apply_patterns(f, t, cap=60)
                # stealer: birden çok tarayıcı/cüzdan/discord verisi dizesi
                st_hits = sum(1 for k in ("login data", "wallet.dat", "leveldb", "cookies.sqlite", "local state",
                                          "discord", "telegram") if k in t)
                if st_hits >= 4 and loc:
                    f.add("pat", 30, "stealer strings")
            if is_pe and f.score >= SUSPICIOUS and f.sig != "valid":
                _apply_claim(f, path)
            # karma listesi
            if hashes and f.score >= 20:
                h = hashlib.sha256(body if size <= len(body) else open(path, "rb").read()).hexdigest()
                if h in hashes:
                    f.add("hash", 100)
    except (PermissionError, FileNotFoundError, OSError):
        return f
    except Exception:
        return f
    return f


def _score_pe(f, fh, info, size, path):
    secs = info["secs"]
    body = b""
    if info["signed"]:
        f.sig = verify_signature(path)
        if f.sig == "valid":
            f.add("sigvalid", 0)
        elif f.sig == "invalid" and f.zone != "safe":
            f.add("sigbad", 50)
    else:
        f.sig = "unsigned"
    if f.zone != "risky":
        return   # kurulu/güvenilir/ortak klasörlerde yapı-API sezgileri puana girmez (bkz. Finding.score) → boşuna okuma
    pyi = False
    try:
        fh.seek(max(0, size - 65536))
        tail = fh.read(65536)
        pyi = b"pyi-runtime" in tail or b"MEIPASS" in tail or b"pyiboot" in tail.lower() or b"PyInstaller" in tail
        if not pyi and size < 60 * 1024 * 1024:
            fh.seek(0)
            pyi = b"pyi-windows-manifest" in fh.read(min(size, 1024 * 1024)) or b"PyInstaller" in tail
    except Exception:
        pass
    packed = False
    wx = False
    odd = []
    for s in secs:
        nm = s["name"].lower()
        if nm in SECNAMES:
            odd.append(s["name"])
        if (s["fl"] & 0x20000000) and (s["fl"] & 0x80000000):
            wx = True
        if s["rsz"] > 8192 and not (s["fl"] & 0x20000000 == 0 and nm in (".rsrc", ".rdata", ".data")):
            try:
                fh.seek(s["rptr"])
                chunk = fh.read(min(s["rsz"], 65536))
                if (s["fl"] & 0x20000000) and entropy_ratio(chunk) > 0.93:
                    packed = True
            except Exception:
                pass
    if odd:
        f.add("secname", 35, ", ".join(odd[:3]))
    if wx and not pyi:
        f.add("wx", 20)
    # giriş noktası
    ep_sec = None
    for s in secs:
        if s["va"] <= info["ep"] < s["va"] + max(s["vsz"], s["rsz"]):
            ep_sec = s
            break
    if ep_sec and secs and ep_sec is secs[-1] and len(secs) > 2 and not pyi and not info["is_dll"]:
        f.add("ep", 18, ep_sec["name"])
    elif ep_sec and ep_sec["name"].lower() not in (".text", "code", ".code", ".itext", "text", ".textbss", "init") \
            and not pyi and not odd:
        f.add("ep", 8, ep_sec["name"])
    # overlay
    if secs:
        end = max(s["rptr"] + s["rsz"] for s in secs)
        ov = size - end
        if ov > 256 * 1024 and ov > size * 0.55 and not info["signed"] and not pyi:
            try:
                fh.seek(end)
                if entropy_ratio(fh.read(65536)) > 0.95:
                    f.add("overlay", 14, f"{ov // 1024} KB")
            except Exception:
                pass
    if pyi:
        f.add("pyi", 6)
        return
    if packed:
        f.add("packed", 22)
    if info["imports"] and info["imports"] < 12 and len(info["dlls"]) <= 3 and not info["is_dll"] and size > 60000:
        f.add("fewimp", 14)
    for code, (names, need, w) in BADAPI.items():
        if code == "hook":   # gerçek klavye dinleme: kanca kurma + tuş durumu sorgulama birlikte
            if info["apis"] & {"setwindowshookexa", "setwindowshookexw"} and "getasynckeystate" in info["apis"]:
                f.add(code, w)
            continue
        if len(names & info["apis"]) >= need:
            f.add(code, w)


def _zip_checks(f, path, ext, size):
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()[:3000]
            low = [n.lower() for n in names]
            if ext in DOC_EXT:
                vb = [n for n in names if n.lower().endswith("vbaproject.bin")]
                if vb:
                    f.add("macro", 12)
                    try:
                        data = z.read(vb[0])[:1024 * 1024].lower()
                        hits = [k for k in (b"autoopen", b"auto_open", b"document_open", b"workbook_open") if k in data]
                        if hits:
                            f.add("macro", 8, "auto")
                        if hits and any(k in data for k in (b"shell", b"urldownloadtofile", b"powershell", b"wscript")):
                            f.add("pat", 45, "macro + shell/download")
                    except Exception:
                        pass
                for n in names:
                    if n.lower().endswith(".rels") and z.getinfo(n).file_size < 200000:
                        t = z.read(n).decode("utf-8", "ignore").lower()
                        if "attachedtemplate" in t and 'targetmode="external"' in t and "http" in t:
                            m = re.search(r'target="(https?://[^"/]+)', t)
                            host = (m.group(1).split("//", 1)[-1] if m else "").lower()
                            known = host.endswith((".sharepoint.com", ".office.com", ".microsoft.com", ".live.com", ".office365.com",
                                                   ".onedrive.com", ".microsoftonline.com"))
                            f.add("tmpl", 15 if known else 50, host[:60])
                            break
            else:
                bad = [n for n in low if n.rsplit(".", 1)[-1] in {"exe", "scr", "bat", "cmd", "vbs", "js", "ps1", "lnk",
                                                                  "hta", "wsf"}]
                dbl = [n for n in bad if re.search(r"\.(?:pdf|docx?|xlsx?|jpe?g|png|txt)\s*\.(?:exe|scr|bat|cmd|vbs|js|lnk)$", n)]
                if dbl:
                    f.add("dblext", 40, os.path.basename(dbl[0]))
                elif bad and ext == "zip" and risky_location(path):
                    f.add("arch", 12, os.path.basename(bad[0]))
    except Exception:
        pass


# ---------------------------------------------------------------- Windows: ADS
def list_streams(path):
    """NTFS alternatif veri akışları (Zone.Identifier hariç). Yalnızca Windows."""
    if not WIN:
        return []
    try:
        import ctypes
        from ctypes import wintypes
        class WIN32_FIND_STREAM_DATA(ctypes.Structure):
            _fields_ = [("StreamSize", ctypes.c_longlong), ("cStreamName", ctypes.c_wchar * 296)]
        k = ctypes.windll.kernel32
        k.FindFirstStreamW.restype = wintypes.HANDLE
        d = WIN32_FIND_STREAM_DATA()
        h = k.FindFirstStreamW(ctypes.c_wchar_p("\\\\?\\" + os.path.abspath(path)), 0, ctypes.byref(d), 0)
        if h in (None, wintypes.HANDLE(-1).value, -1):
            return []
        out = []
        while True:
            if d.cStreamName != "::$DATA" and "zone.identifier" not in d.cStreamName.lower():
                out.append((d.cStreamName, d.StreamSize))
            if not k.FindNextStreamW(h, ctypes.byref(d)):
                break
        k.FindClose(h)
        return out
    except Exception:
        return []


def check_ads(f, path):
    for nm, sz in list_streams(path):
        if sz > 1024:
            try:
                with open(path + nm.replace(":$DATA", ""), "rb") as fh:
                    h = fh.read(4)
                if h[:2] == b"MZ" or h[:2] == b"#!" or h[:4] == b"<scr":
                    f.add("ads", 50)
                    return
            except OSError:
                pass


# ---------------------------------------------------------------- komut satırı değerlendirme
def analyze_command(cmd, f):
    low = (cmd or "").lower()
    apply_patterns(f, low, cap=70)
    m = re.match(r'\s*"?([a-z]:\\[^"]+?\.(?:exe|bat|cmd|vbs|js|ps1|scr|com|dll|lnk))', cmd or "", re.I)
    target = m.group(1) if m else None
    if target:
        loc = risky_location(target)
        if loc:
            f.add("loc", 10, loc)
        if os.path.isfile(target):
            sub = analyze_file(target)
            for c, w, d in sub.reasons:
                f.add(c, w, d)
        else:
            if re.search(r"(?:powershell|mshta|wscript|cscript|rundll32|regsvr32|cmd)", low):
                pass
    return target


def extract_target(cmd):
    m = re.match(r'\s*"?([a-z]:\\[^"]+?\.(?:exe|bat|cmd|vbs|js|ps1|scr|com|dll|lnk|msi))', cmd or "", re.I)
    return m.group(1) if m else None


# ---------------------------------------------------------------- kalıcılık: saf karar işlevleri (platformdan bağımsız, test edilebilir)
IFEO_HIJACK_TARGETS = {"sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe",
                       "msmpeng.exe", "mpcmdrun.exe", "msascui.exe", "mbam.exe", "mbamservice.exe", "avp.exe", "avastui.exe",
                       "avastsvc.exe", "egui.exe", "ekrn.exe", "regedit.exe", "cmd.exe", "powershell.exe"}
AV_DOMAIN_RX = re.compile(r"(?:defender|kaspersky|avast|avg\.|eset|malwarebytes|bitdefender|norton|mcafee|sophos|virustotal|trendmicro|"
                          r"windowsupdate\.com)")


def ifeo_flag(target, debugger):
    """IFEO 'Debugger' yönlendirmesi: Sysinternals gibi meşru görev yöneticisi değiştirmeleri DEĞİL; erişilebilirlik arka kapısı
    (sethc/utilman...), güvenlik ürünü engelleme veya riskli konumdaki/komut yorumlayıcı hata ayıklayıcı."""
    t, d = (target or "").lower(), (debugger or "").lower()
    if not d.strip():
        return False
    if re.search(r"(?:^|[\\/\s\"])(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)(?:\.exe)?(?:$|[\s\"])", d):
        return True
    if zone_of(d.strip('"').split(" /")[0].split(" -")[0]) == "risky":
        return True
    return t in IFEO_HIJACK_TARGETS and zone_of(d.strip('"').split(" /")[0]) not in ("safe",)


def dexcl_weight(kind, name):
    """Defender dışlaması: oyun/geliştirici klasörü dışlamak yaygın ve zararsızdır → eşik altı. Yalnızca çok geniş/riskli
    dışlamalar (sürücü kökü, Temp/İndirilenler/AppData, çalıştırılabilir uzantılar) şüpheli sayılır."""
    n = norm(name).strip("/ ")
    if kind == "Extensions":
        return 50 if n.strip(".") in {"exe", "dll", "ps1", "bat", "scr", "vbs", "js"} else 10
    if kind == "Paths":
        if len(n) <= 3 or n in ("c:/users", "c:/windows", "c:/programdata") or zone_of(n + "/") == "risky" and any(
                k in n for k in ("/temp", "/tmp", "/downloads", "/appdata", "/public")):
            return 50
        return 12
    return 50 if zone_of(n) == "risky" and any(k in n for k in ("/temp", "/appdata", "/downloads", "/public")) else 10


def hosts_blocked_av(text):
    """hosts içinde güvenlik/güncelleme alan adları. Gizlilik/reklam engelleme listeleri telemetri alan adlarını engeller;
    bu yüzden 'microsoft' tek başına sayılmaz. İki ve daha fazla güvenlik satıcısı engelleniyorsa anlamlıdır."""
    bad = []
    for ln in (text or "").splitlines():
        ln = ln.split("#")[0].strip().lower()
        if ln and AV_DOMAIN_RX.search(ln):
            bad.append(ln.split()[-1])
    return bad


def winlogon_ok(name, val, sysroot=None):
    root = norm(sysroot or os.environ.get("SystemRoot", r"C:\Windows")).rstrip("/").replace("/", "\\")
    v = (val or "").lower().replace(" ", "").rstrip(",")
    if name == "Shell":
        return v == "explorer.exe"
    if name == "Userinit":
        return v == (root + "\\system32\\userinit.exe").replace(" ", "")
    return True


# ---------------------------------------------------------------- kalıcılık (Windows)
def _reg_values(hive, path, view=0):
    import winreg
    out = []
    try:
        k = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view)
    except OSError:
        return out
    try:
        i = 0
        while True:
            try:
                n, v, t = winreg.EnumValue(k, i)
                out.append((n, v))
                i += 1
            except OSError:
                break
    finally:
        winreg.CloseKey(k)
    return out


def _reg_subkeys(hive, path, view=0):
    import winreg
    out = []
    try:
        k = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view)
    except OSError:
        return out
    try:
        i = 0
        while True:
            try:
                out.append(winreg.EnumKey(k, i))
                i += 1
            except OSError:
                break
    finally:
        winreg.CloseKey(k)
    return out


def startup_folders():
    out = []
    ap = os.environ.get("APPDATA")
    pd = os.environ.get("PROGRAMDATA")
    if ap:
        out.append(os.path.join(ap, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    if pd:
        out.append(os.path.join(pd, r"Microsoft\Windows\Start Menu\Programs\StartUp"))
    return out


def scan_persistence(report, lang="tr", ctl=None, th=None):
    """Windows başlangıç/kalıcılık noktalarını tarar. report(Finding). Windows dışında hiçbir şey yapmaz."""
    if not WIN:
        return 0
    import winreg
    n = 0

    def emit(f, thr=SUSPICIOUS):
        nonlocal n
        n += 1
        if f.score >= thr:
            report(f)

    HK = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    runkeys = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
               r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
               r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"]
    for hn, hive in HK.items():
        for rk in runkeys:
            for name, val in _reg_values(hive, rk):
                if getattr(ctl, "cancel", False):
                    return n
                if not isinstance(val, str):
                    continue
                f = Finding(extract_target(val) or val[:260], "startup", extra=f"{hn}\\{rk}\\{name}")
                analyze_command(val, f)
                if f.reasons:
                    f.add("run", 0, f"{name} = {val[:90]}")
                emit(f)
                if th:
                    th.pace(ctl)
    # Winlogon
    wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    for name, val in _reg_values(winreg.HKEY_LOCAL_MACHINE, wl):
        if isinstance(val, str) and name in ("Shell", "Userinit") and not winlogon_ok(name, val):
            f = Finding(val[:260], "startup", extra=f"HKLM\\{wl}\\{name}")
            f.add("winlogon", 60, f"{name} = {val[:80]}")
            emit(f)
    # AppInit_DLLs yalnızca LoadAppInit_DLLs=1 iken etkindir
    for hn, hive in HK.items():
        vals = dict(_reg_values(hive, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"))
        v = vals.get("AppInit_DLLs")
        if isinstance(v, str) and v.strip() and vals.get("LoadAppInit_DLLs") == 1:
            f = Finding(v[:260], "startup", extra=f"{hn}\\...\\Windows\\AppInit_DLLs")
            f.add("appinit", 55, f"AppInit_DLLs = {v[:80]}")
            emit(f)
    # IFEO: yalnızca erişilebilirlik arka kapısı / güvenlik ürünü engelleme / riskli hata ayıklayıcı
    for sk in _reg_subkeys(winreg.HKEY_LOCAL_MACHINE,
                           r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")[:2000]:
        for name, val in _reg_values(winreg.HKEY_LOCAL_MACHINE,
                                     r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\\" + sk):
            if name.lower() == "debugger" and isinstance(val, str) and ifeo_flag(sk, val):
                f = Finding(val[:260], "startup", extra="IFEO\\" + sk)
                f.add("ifeo", 60, f"{sk} → {val[:70]}")
                emit(f)
    # başlangıç klasörleri
    for d in startup_folders():
        try:
            for e in os.scandir(d):
                if e.is_file():
                    f = analyze_file(e.path)
                    f.kind = "startup"
                    ext = e.name.lower().rsplit(".", 1)[-1]
                    if ext in DANGER_EXT:
                        f.add("run", 0, e.name)
                    emit(f)
        except OSError:
            pass
    # servisler
    base = r"SYSTEM\CurrentControlSet\Services"
    for sk in _reg_subkeys(winreg.HKEY_LOCAL_MACHINE, base):
        if getattr(ctl, "cancel", False):
            return n
        vals = dict(_reg_values(winreg.HKEY_LOCAL_MACHINE, base + "\\" + sk))
        ip = vals.get("ImagePath")
        if not isinstance(ip, str) or vals.get("Start", 4) not in (0, 1, 2):
            continue
        ipx = os.path.expandvars(ip.replace("\\SystemRoot", os.environ.get("SystemRoot", r"C:\Windows")))
        ipx = ipx.replace("\\??\\", "")
        low = ipx.lower()
        if low.startswith(('"c:\\windows\\', "c:\\windows\\")) or zone_of(extract_target(ipx) or ipx) in ("safe", "trusted"):
            continue
        f = Finding(extract_target(ipx) or ipx[:260], "startup", extra="Service\\" + sk)
        analyze_command(ipx, f)
        loc = risky_location(extract_target(ipx) or ipx)
        if loc:
            f.add("svc", 20, ipx[:90])
        emit(f, thr=SUSPICIOUS)
        if th:
            th.pace(ctl)
    # zamanlanmış görevler
    root = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Tasks")
    for dp, dn, fn in os.walk(root):
        for name in fn:
            if getattr(ctl, "cancel", False):
                return n
            p = os.path.join(dp, name)
            try:
                with open(p, "rb") as fh:
                    raw = fh.read(60000)
                txt = raw.decode("utf-16", "ignore") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "ignore")
                for cm in re.finditer(r"<Command>(.*?)</Command>\s*(?:<Arguments>(.*?)</Arguments>)?", txt, re.S):
                    cmd = (cm.group(1) + " " + (cm.group(2) or "")).strip()
                    f = Finding(extract_target(os.path.expandvars(cmd)) or cmd[:260], "startup",
                                extra="Task\\" + os.path.relpath(p, root))
                    analyze_command(os.path.expandvars(cmd), f)
                    if f.reasons:
                        f.add("task", 0, os.path.relpath(p, root))
                    emit(f)
            except OSError:
                pass
        if th:
            th.pace(ctl)
    # Defender dışlamaları (yalnızca çok geniş/riskli olanlar şüpheli sayılır; bkz. dexcl_weight)
    for base2 in (r"SOFTWARE\Microsoft\Windows Defender\Exclusions", r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"):
        for kind in ("Paths", "Extensions", "Processes"):
            for name, _ in _reg_values(winreg.HKEY_LOCAL_MACHINE, base2 + "\\" + kind):
                w = dexcl_weight(kind, name)
                if w >= SUSPICIOUS:
                    f = Finding(name, "system", extra="DefenderExclusion")
                    f.add("dexcl", w, name)
                    emit(f)
    # Defender ilkeyle kapatılmış: bilgi amaçlı (panelde zaten 'Defender durumu' görünür); başka AV kurulumları da bunu yapar
    for name, val in _reg_values(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender"):
        if name == "DisableAntiSpyware" and val == 1:
            log_event("info_defender_policy_off")
    # hosts
    try:
        hp = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\drivers\etc\hosts")
        with open(hp, "r", encoding="utf-8", errors="ignore") as fh:
            bad = hosts_blocked_av(fh.read(400000))
        if len(set(bad)) >= 2:
            f = Finding(hp, "system", extra="hosts")
            f.add("hosts", 55, ", ".join(sorted(set(bad))[:3]))
            emit(f)
    except OSError:
        pass
    return n


# ---------------------------------------------------------------- süreçler
_PROC_CACHE = {}


def _cached_analyze(exe):
    """Aynı exe her 15 sn yeniden okunmasın (boyut+mtime anahtarlı)."""
    try:
        st = os.stat(exe)
        k = (exe.lower(), st.st_size, int(st.st_mtime))
    except OSError:
        return analyze_file(exe)
    r = _PROC_CACHE.get(k)
    if r is None:
        if len(_PROC_CACHE) > 3000:
            _PROC_CACHE.clear()
        r = _PROC_CACHE[k] = analyze_file(exe, st)
    return r


def scan_processes(report, lang="tr", ctl=None, th=None, only_new=None):
    try:
        import psutil
    except Exception:
        return 0
    names = {}
    procs = []
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "ppid"]):
        procs.append(p.info)
        names[p.info["pid"]] = (p.info.get("name") or "").lower()
    ports = defaultdict(set)
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid and c.raddr and c.status == "ESTABLISHED":
                ports[c.pid].add(c.raddr.port)
    except Exception:
        pass
    me = os.getpid()
    sysdirs = (norm(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "system32")) + "/",
               norm(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "syswow64")) + "/")
    n = 0
    groups = {}          # aynı exe'nin birden çok PID'si TEK bulgu olur (çoklu süreç şüpheli değildir)
    for i in procs:
        if getattr(ctl, "cancel", False):
            break
        pid = i["pid"]
        if pid in (0, 4, me):
            continue
        name = (i.get("name") or "").lower()
        exe = i.get("exe") or ""
        cmd = " ".join(i.get("cmdline") or [])
        gk = (exe or name).lower()
        f = groups.get(gk)
        first = f is None
        if first:
            f = Finding(exe or name, "process", pid=pid)
            f.extra = name
            groups[gk] = f
        f.pids.append(pid)
        if first:
            if WIN and name in SYS_ONLY and exe and not norm(exe).startswith(sysdirs):
                f.add("masq", 70, exe)
            elif name not in SYS_NAMES and name.endswith(".exe") and exe and zone_of(exe) == "risky":
                close = difflib.get_close_matches(name, SYS_NAMES, n=1, cutoff=0.9)
                if close and close[0] != name:
                    f.add("typo", 55, f"{name} ≈ {close[0]}")
            if exe and not exe.startswith("\\") and not os.path.exists(exe):
                f.add("deleted", 15)
            loc = risky_location(exe) if exe else None
            if loc and WIN:
                f.add("ploc", 8, loc)
            if exe and os.path.isfile(exe) and not is_self(exe) and (loc or f.reasons):
                sub = _cached_analyze(exe)
                f.sig = sub.sig or f.sig
                f.claim = sub.claim or f.claim
                for c, w, d in sub.reasons:
                    f.add(c, w, d)
        if name == "svchost.exe" and cmd and "-k" not in cmd.lower():
            f.add("svcnok", 40)
        if cmd:
            apply_patterns(f, cmd.lower(), cap=70)
        par = names.get(i.get("ppid"), "")
        if par in OFFICE and name in SHELLS:
            f.add("parent", 45, (par, name))   # tek başına eşiğin altında; komut satırı kalıplarıyla birleşince şüpheli
        pr = ports.get(pid, set())
        bad = sorted(pr & {3333, 4444, 5555, 7777, 14444, 14433, 45560, 31337, 1337})
        if bad and (risky_location(exe) or f.reasons):
            f.add("net", 25, ",".join(map(str, bad)))
        n += 1
        if th and n % 25 == 0:
            th.pace(ctl)
    for f in groups.values():
        if f.score >= SUSPICIOUS:
            report(f)
    return n


# ---------------------------------------------------------------- tarama kökleri
def _env(k):
    return os.environ.get(k) or ""


def user_dirs():
    h = os.path.expanduser("~")
    return dict(home=h, dl=os.path.join(h, "Downloads"), desk=os.path.join(h, "Desktop"),
                docs=os.path.join(h, "Documents"), ap=_env("APPDATA") or os.path.join(h, "AppData", "Roaming"),
                lap=_env("LOCALAPPDATA") or os.path.join(h, "AppData", "Local"), tmp=_env("TEMP") or "/tmp",
                pub=os.path.join(_env("PUBLIC") or "C:\\Users\\Public"), pd=_env("PROGRAMDATA") or "C:\\ProgramData",
                win=_env("SystemRoot") or "C:\\Windows")


def removable_roots():
    out = []
    try:
        import psutil
        for p in psutil.disk_partitions(all=False):
            o = (p.opts or "").lower()
            if "removable" in o or (WIN and "cdrom" in o):
                out.append(p.mountpoint)
    except Exception:
        pass
    return out


def fixed_roots():
    out = []
    try:
        import psutil
        for p in psutil.disk_partitions(all=False):
            o = (p.opts or "").lower()
            if "cdrom" in o or "removable" in o:
                continue
            if not WIN and (p.fstype in ("squashfs", "tmpfs", "overlay") or p.mountpoint.startswith(("/snap", "/boot"))):
                continue
            out.append(p.mountpoint)
    except Exception:
        pass
    return out or ([os.path.abspath(os.sep)])


# (kök, azami derinlik, yalnızca-tehlikeli-uzantı mı)
def plan_for(mode, custom=None):
    u = user_dirs()
    if mode == "custom":
        return [(custom, 99, False)]
    quick = [(u["dl"], 4, True), (u["desk"], 3, True), (u["tmp"], 4, True), (os.path.join(u["lap"], "Temp"), 4, True),
             (u["ap"], 4, True), (u["lap"], 3, True), (u["pub"], 4, True), (u["pd"], 3, True),
             (os.path.join(u["win"], "Temp"), 3, True)] + [(d, 3, True) for d in startup_folders()] \
        + [(r, 3, False) for r in removable_roots()]
    if mode == "quick":
        return quick
    if mode == "deep":
        deep = [(u["home"], 99, False), (_env("ProgramFiles") or "C:\\Program Files", 5, True),
                (_env("ProgramFiles(x86)") or "C:\\Program Files (x86)", 5, True), (u["pd"], 99, False),
                (os.path.join(u["win"], "Temp"), 99, False), (os.path.join(u["win"], "System32", "drivers"), 1, True),
                (os.path.join(u["win"], "Tasks"), 3, False), (os.path.join(u["win"], "System32", "Tasks"), 4, False)] \
            + [(r, 99, False) for r in removable_roots()]
        if not WIN:
            deep = [(u["home"], 99, False), (u["tmp"], 99, False)]
        return deep
    return [(r, 99, False) for r in fixed_roots() + removable_roots()]


SKIP_DIRS = {".rawonix_yedek", "$windows.~bt", "$windows.~ws", "system volume information", "windows.old",
             "node_modules", ".git", "__pycache__", "proc", "sys", "dev"}
SKIP_FULL_WIN = {"winsxs", "servicing", "installer", "assembly", "softwaredistribution", "driverstore"}


def walk(root, maxdepth, ctl=None, skip_winnoise=False):
    stack = [(root, 0)]
    while stack:
        d, depth = stack.pop()
        if getattr(ctl, "cancel", False):
            return
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False):
                        nl = e.name.lower()
                        if nl in SKIP_DIRS or (skip_winnoise and nl in SKIP_FULL_WIN):
                            continue
                        st = e.stat(follow_symlinks=False)
                        if getattr(st, "st_file_attributes", 0) & 0x400:  # junction/reparse
                            continue
                        if depth < maxdepth:
                            stack.append((e.path, depth + 1))
                    elif e.is_file(follow_symlinks=False):
                        yield e
                except OSError:
                    continue


def autorun_suspicious(target, root=None):
    """Bilinen kurulum/taşınabilir uygulama kalıbı (kökteki bir .exe) normaldir; betik/kısayol/PIF/SCR, geri dönüşüm/gizli
    dizinler, cmd/powershell veya gizli hedef şüphelidir."""
    raw = (target or "").strip()
    tt = (raw.lstrip('"').split('"')[0] if raw.startswith('"') else raw.split(" ")[0]).lower()
    ext = tt.rsplit(".", 1)[-1] if "." in tt else ""
    if re.search(r"(?:cmd|powershell|wscript|cscript|mshta|rundll32)(?:\.exe)?\b", (target or "").lower()):
        return True
    if ext in {"bat", "cmd", "vbs", "js", "scr", "pif", "lnk", "hta", "ps1", "com"}:
        return True
    if any(k in tt for k in ("recycler", "$recycle", "system volume")):
        return True
    if root and tt and not os.path.isabs(tt):
        try:
            a = os.stat(os.path.join(root, tt)).st_file_attributes if WIN else 0
            if a & 2:
                return True
        except (OSError, AttributeError):
            pass
    return False


def folder_checks(root, report, lang="tr"):
    """USB kısayol virüsü ve autorun.inf (sürücü kökü)."""
    try:
        ents = list(os.scandir(root))
    except OSError:
        return
    lnks = {e.name.lower().rsplit(".", 1)[0] for e in ents if e.is_file() and e.name.lower().endswith(".lnk")}
    for e in ents:
        try:
            nl = e.name.lower()
            if e.is_dir(follow_symlinks=False):
                attrs = getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0)
                if (attrs & 2) and nl in lnks and nl not in ("system volume information", "$recycle.bin"):
                    f = Finding(e.path, "usb")
                    f.add("usbhid", 60)
                    report(f)
            elif nl == "autorun.inf":
                with open(e.path, "r", encoding="utf-8", errors="ignore") as fh:
                    t = fh.read(4000).lower()
                m = re.search(r"^\s*(?:open|shellexecute|shell\\\w+\\command)\s*=\s*\"?([^\r\n\"]+)", t, re.M)
                if m and autorun_suspicious(m.group(1), root):
                    f = Finding(e.path, "usb")
                    f.add("autorun", 55)
                    report(f)
        except OSError:
            continue


def ransom_ext_check(dirpath, names, report):
    cnt = defaultdict(int)
    for n in names:
        if "." in n:
            cnt[n.rsplit(".", 1)[-1].lower()] += 1
    note = any(RANSOM_NAMES.search(n.lower()) for n in names)
    for e, c in cnt.items():
        if (e in RANSOM_EXT and c >= 5) or (e in RANSOM_EXT_GENERIC and c >= 20 and note):
            f = Finding(dirpath, "dir")
            f.add("ransomext", 70, (e, c))
            report(f)


# ---------------------------------------------------------------- ana tarama
class Stats(dict):
    def __init__(self):
        super().__init__(scanned=0, cached=0, skipped=0, found=0, bytes=0, started=time.time(), where="")


def scan(mode, ctl, progress, report, th, lang="tr", custom=None, cache=None, ignore=None, use_cache=True):
    """mode: quick|deep|full|custom.  progress(stats_dict), report(Finding)."""
    st = Stats()
    cache = cache if cache is not None else Cache()
    ignore = ignore if ignore is not None else Ignore()
    hashes = load_hashes()
    set_low_priority(th.profile != "fast")
    last_prog = 0.0

    def rep(f):
        if ignore.has(f.path):
            return
        st["found"] += 1
        report(f)

    def tick(where):
        nonlocal last_prog
        st["where"] = where
        t = time.time()
        if t - last_prog > 0.25:
            last_prog = t
            progress(st)

    single = custom if (mode == "custom" and custom and os.path.isfile(custom)) else None
    if single:  # Gezgin sağ tık: yalnızca seçilen dosya taranır
        plan = [(os.path.dirname(os.path.abspath(single)), 1, False)]
    else:
        plan = [p for p in plan_for(mode, custom) if p[0] and os.path.isdir(p[0])]
    sys_steps = 2 if mode in ("quick", "deep", "full") else 0
    total, step = max(1, len(plan) + sys_steps), 0
    st["pct"], st["procs"] = 0, 0

    def adv():
        nonlocal step
        step += 1
        st["pct"] = min(99, int(100 * step / total))
    try:
        if mode in ("quick", "deep", "full"):
            tick("registry")
            if WIN:
                scan_persistence(rep, lang, ctl, th)
            adv()
            tick("processes")
            st["procs"] = scan_processes(rep, lang, ctl, th)
            adv()
        deeper = mode in ("deep", "full", "custom")
        for root, depth, dangerous_only in plan:
            if getattr(ctl, "cancel", False):
                continue
            if not single:
                folder_checks(root, rep, lang)
            winnoise = (mode == "full")
            cur_dir, names = None, []
            if single:
                try:
                    it = [x for x in os.scandir(root) if x.name == os.path.basename(single)]
                except OSError:
                    it = []
            else:
                it = walk(root, depth, ctl, winnoise)
            for e in it:
                wait_paused(ctl)
                if getattr(ctl, "cancel", False):
                    break
                p = e.path
                try:
                    stt = e.stat(follow_symlinks=False)
                except OSError:
                    st["skipped"] += 1
                    continue
                d = os.path.dirname(p)
                if d != cur_dir:
                    if cur_dir and len(names) >= 5:
                        ransom_ext_check(cur_dir, names, rep)
                    cur_dir, names = d, []
                names.append(e.name)
                nl = e.name.lower()
                ext = nl.rsplit(".", 1)[-1] if "." in nl else ""
                if stt.st_size == 0 or stt.st_size > 400 * 1024 * 1024:
                    st["skipped"] += 1
                    continue
                known = ext in DANGER_EXT or ext in DOC_EXT or bool(single)
                if not known:
                    hdr_ok = (not dangerous_only and mode in ("deep", "full", "custom") and 4096 <= stt.st_size <= 80 * 1024 * 1024
                              and ext in MAGIC_EXT
                              and ext not in ("zip", "rar", "7z", "mp4", "mkv", "iso"))
                    if not hdr_ok and not RANSOM_NAMES.search(nl):
                        st["skipped"] += 1
                        continue
                if is_self(p):
                    st["skipped"] += 1
                    continue
                if mode == "deep" and p.lower().startswith(norm(user_dirs()["win"]).replace("/", "\\")) and \
                        time.time() - stt.st_mtime > 60 * 86400 and "temp" not in norm(p):
                    st["skipped"] += 1
                    continue
                tick(p)
                if use_cache:
                    c = cache.get(p, stt)
                    if c is not None and c < SUSPICIOUS:
                        st["cached"] += 1
                        continue
                f = analyze_file(p, stt, deeper, hashes)
                if deeper and f.score < MALICIOUS and ext in EXEC_EXT | SCRIPT_EXT and WIN:
                    check_ads(f, p)
                st["scanned"] += 1
                st["bytes"] += stt.st_size
                cache.put(p, stt, f.score)
                if f.score >= SUSPICIOUS:
                    rep(f)
                th.pace(ctl)
            if cur_dir and len(names) >= 5:
                ransom_ext_check(cur_dir, names, rep)
            adv()
        st["pct"] = 100
        progress(st)
    finally:
        cache.save()
        set_low_priority(False)
    st["elapsed"] = time.time() - st["started"]
    return st


# ---------------------------------------------------------------- sürekli koruma
class Guardian:
    """Hafif, sürekli izleme. step() her ~15 sn çağrılır; ağır işler seyrek yapılır."""

    def __init__(self, lang="tr"):
        self.lang = lang
        self.n = 0
        self.seen = set()
        self.last_t = time.time()
        self.base = None
        self.drives = set(removable_roots())
        self.cache = Cache()
        self.ignore = Ignore()
        self.hashes = load_hashes()

    def watch_dirs(self):
        u = user_dirs()
        out = [(u["dl"], 3), (u["desk"], 2), (u["tmp"], 3), (os.path.join(u["lap"], "Temp"), 3), (u["ap"], 3),
               (u["pub"], 3), (os.path.join(u["win"], "Temp"), 2)] + [(d, 2) for d in startup_folders()]
        return out

    def step(self, report, th, ctl=None):
        """-> yeni bulgu sayısı"""
        self.n += 1
        new = [0]

        def rep(f):
            if self.ignore.has(f.path):
                return
            k = f.key()
            if k in self.seen:
                return
            self.seen.add(k)
            new[0] += 1
            report(f)

        # 1) süreçler — her adım
        scan_processes(rep, self.lang, ctl, th)
        # 2) yeni/değişen dosyalar — her adım (yalnızca son aralıkta değişenler → çok ucuz)
        since = self.last_t - 5
        self.last_t = time.time()
        cnt = 0
        for root, depth in self.watch_dirs():
            if not os.path.isdir(root) or getattr(ctl, "cancel", False):
                continue
            for e in walk(root, depth, ctl):
                try:
                    stt = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stt.st_mtime < since and stt.st_ctime < since:
                    continue
                nl = e.name.lower()
                ext = nl.rsplit(".", 1)[-1] if "." in nl else ""
                if ext not in DANGER_EXT | DOC_EXT and not RANSOM_NAMES.search(nl):
                    continue
                if stt.st_size == 0 or stt.st_size > 200 * 1024 * 1024 or is_self(e.path):
                    continue
                f = analyze_file(e.path, stt, False, self.hashes)
                self.cache.put(e.path, stt, f.score)
                if f.score >= SUSPICIOUS:
                    rep(f)
                cnt += 1
                if cnt % 20 == 0:
                    th.pace(ctl)
        # 3) takılan sürücüler
        cur = set(removable_roots())
        for r in ((cur - self.drives) if getattr(self, "usb_auto", True) else ()):
            folder_checks(r, rep, self.lang)
            for e in walk(r, 3, ctl):
                try:
                    stt = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                nl = e.name.lower()
                ext = nl.rsplit(".", 1)[-1] if "." in nl else ""
                if ext in DANGER_EXT | DOC_EXT:
                    f = analyze_file(e.path, stt, False, self.hashes)
                    if f.score >= SUSPICIOUS:
                        rep(f)
                    th.pace(ctl)
        self.drives = cur
        # 4) kalıcılık — ~5 dakikada bir (20 adım)
        if WIN and self.n % 20 == 1:
            scan_persistence(rep, self.lang, ctl, th)
        if self.n % 40 == 0:
            self.cache.save()
        return new[0]


# ---------------------------------------------------------------- eylemler
def kill_process(pid):
    """-> (ok, mesaj). Kritik sistem süreçlerine dokunmaz."""
    try:
        import psutil
        p = psutil.Process(pid)
        if p.name().lower() in PROTECTED_PROC or pid <= 4:
            return False, "protected"
        for c in p.children(recursive=True):
            try:
                c.terminate()
            except Exception:
                pass
        p.terminate()
        try:
            p.wait(3)
        except Exception:
            p.kill()
        return True, ""
    except Exception as e:  # noqa
        return False, str(e)


def kill_pids(pids):
    ok, last = 0, ""
    for p in pids:
        r, m = kill_process(p)
        ok += bool(r)
        last = m or last
    return ok > 0, last


def make_visible(path):
    """Gizli+sistem özniteliklerini kaldırır (USB kısayol virüsü sonrası klasörleri geri getirir)."""
    try:
        if WIN:
            import ctypes
            ctypes.windll.kernel32.SetFileAttributesW(ctypes.c_wchar_p(path), 0x80)
        return True
    except Exception:
        return False


def restore_hidden_folders(root):
    n = 0
    try:
        for e in os.scandir(root):
            if e.is_dir(follow_symlinks=False) and e.name.lower() not in ("system volume information", "$recycle.bin"):
                a = getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0)
                if a & 6:
                    if make_visible(e.path):
                        n += 1
    except OSError:
        pass
    return n


def defender_path():
    if not WIN:
        return None
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    p = os.path.join(pf, "Windows Defender", "MpCmdRun.exe")
    if os.path.exists(p):
        return p
    base = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), r"Microsoft\Windows Defender\Platform")
    try:
        vers = sorted(os.listdir(base), reverse=True)
        for v in vers:
            q = os.path.join(base, v, "MpCmdRun.exe")
            if os.path.exists(q):
                return q
    except OSError:
        pass
    return None


def defender_check(path, timeout=120):
    """Dosyayı Defender ile tarat (kaldırma yapmaz). -> 'clean' | 'threat' | 'unavailable' | 'error'."""
    mp = defender_path()
    if not mp:
        return "unavailable"
    try:
        flags = 0x08000000 if WIN else 0
        r = subprocess.run([mp, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"],
                           capture_output=True, timeout=timeout, creationflags=flags)
        out = (r.stdout or b"").decode("utf-8", "ignore").lower() + (r.stderr or b"").decode("utf-8", "ignore").lower()
        if r.returncode == 0 and "found no threats" in out:
            return "clean"
        if r.returncode == 2 or "found" in out and "threat" in out and "no threats" not in out:
            return "threat"
        return "clean" if r.returncode == 0 else "error"
    except Exception:
        return "error"


def defender_status():
    """-> dict(rt=bool|None, sig=str|None, on=bool|None). Yalnızca Windows."""
    if not WIN:
        return {}
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-MpComputerStatus | Select-Object AMServiceEnabled,RealTimeProtectionEnabled,"
                            "AntivirusSignatureLastUpdated | ConvertTo-Json -Compress"],
                           capture_output=True, timeout=25, creationflags=0x08000000)
        j = json.loads(r.stdout.decode("utf-8", "ignore") or "{}")
        return dict(on=j.get("AMServiceEnabled"), rt=j.get("RealTimeProtectionEnabled"),
                    sig=str(j.get("AntivirusSignatureLastUpdated") or ""))
    except Exception:
        return {}


def autostart_set(on, exe_cmd):
    """Windows ile başlat. Yönetici (UAC) gerektiren exe için Görev Zamanlayıcı, değilse HKCU Run."""
    if not WIN:
        return False
    try:
        import ctypes, winreg
        admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        kp = r"Software\Microsoft\Windows\CurrentVersion\Run"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, kp, 0, winreg.KEY_SET_VALUE) as k:
            try:
                winreg.DeleteValue(k, "Rawonix")
            except OSError:
                pass
        subprocess.run(["schtasks", "/delete", "/tn", "Rawonix", "/f"], capture_output=True, creationflags=0x08000000)
        if not on:
            return True
        if admin:
            r = subprocess.run(["schtasks", "/create", "/tn", "Rawonix", "/tr", exe_cmd, "/sc", "onlogon", "/rl",
                                "highest", "/f"], capture_output=True, creationflags=0x08000000)
            return r.returncode == 0
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, kp, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "Rawonix", 0, winreg.REG_SZ, exe_cmd)
        return True
    except Exception:
        return False


def autostart_get():
    if not WIN:
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            winreg.QueryValueEx(k, "Rawonix")
            return True
    except OSError:
        pass
    try:
        r = subprocess.run(["schtasks", "/query", "/tn", "Rawonix"], capture_output=True, creationflags=0x08000000)
        return r.returncode == 0
    except Exception:
        return False


def log_event(ev, **kw):
    """Denetlenebilir işlem geçmişi: data_dir()/av_history.jsonl (satır başına bir JSON)."""
    try:
        kw.update(ts=time.strftime("%Y-%m-%d %H:%M:%S"), ev=ev)
        with open(os.path.join(data_dir(), "av_history.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(kw, ensure_ascii=False) + "\n")
    except Exception:
        pass


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


# ================================================================ Windows ve tarayıcı yardımcıları (Faz: sayfalar)
def company_name(path):
    """Dosya sürüm bilgisindeki CompanyName. UYARI: dosya sahibi tarafından yazılır, DOĞRULANMIŞ yayıncı değildir."""
    if not WIN:
        return ""
    try:
        import ctypes
        from ctypes import wintypes as wt
        v = ctypes.windll.version
        v.GetFileVersionInfoSizeW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.DWORD)]
        v.GetFileVersionInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p]
        v.VerQueryValueW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.UINT)]
        sz = v.GetFileVersionInfoSizeW(path, None)
        if not sz:
            return ""
        buf = ctypes.create_string_buffer(sz)
        if not v.GetFileVersionInfoW(path, 0, sz, buf):
            return ""
        lp, ln = ctypes.c_void_p(), wt.UINT()
        if not v.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(lp), ctypes.byref(ln)) or ln.value < 4:
            return ""
        lang, cp = struct.unpack("<HH", ctypes.string_at(lp.value, 4))
        if v.VerQueryValueW(buf, f"\\StringFileInfo\\{lang:04x}{cp:04x}\\CompanyName", ctypes.byref(lp), ctypes.byref(ln)) and ln.value:
            return ctypes.wstring_at(lp.value, ln.value - 1)
    except Exception:
        pass
    return ""


def is_private_ip(ip):
    try:
        import ipaddress
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified
    except Exception:
        return True


# ---- başlangıç yöneticisi
APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"


def approved_enabled(raw):
    """StartupApproved ikili değeri: ilk bayt çift = etkin, tek = devre dışı. Kayıt yoksa etkin sayılır."""
    return True if not raw else (raw[0] % 2 == 0)


def startup_entries():
    """Windows başlangıç girdileri (Run anahtarları + Başlangıç klasörleri). Windows dışında [] döner."""
    if not WIN:
        return []
    import winreg
    out = []
    for hn, hive in (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)):
        for sub, sub_ap in ((r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run"),
                            (r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32")):
            if hn == "HKCU" and "Wow6432" in sub:
                continue
            ap = {n: v for n, v in _reg_values(hive, APPROVED + "\\" + ("Run" if sub_ap == "Run" else "Run32"))}
            for name, val in _reg_values(hive, sub):
                if isinstance(val, str):
                    raw = ap.get(name)
                    out.append(dict(name=name, cmd=val, target=extract_target(os.path.expandvars(val)) or "",
                                    loc=f"{hn}\\Run", hive=hn, ap_key="Run" if sub_ap == "Run" else "Run32",
                                    enabled=approved_enabled(raw if isinstance(raw, (bytes, bytearray)) else None)))
    for hn, hive, d in (("HKCU", winreg.HKEY_CURRENT_USER, startup_folders()[0:1]), ("HKLM", winreg.HKEY_LOCAL_MACHINE, startup_folders()[1:2])):
        ap = {n: v for n, v in _reg_values(hive, APPROVED + r"\StartupFolder")}
        for folder in d:
            try:
                for e in os.scandir(folder):
                    if e.is_file() and e.name.lower() != "desktop.ini":
                        raw = ap.get(e.name)
                        out.append(dict(name=e.name, cmd=e.path, target=e.path, loc="Startup folder", hive=hn,
                                        ap_key="StartupFolder",
                                        enabled=approved_enabled(raw if isinstance(raw, (bytes, bytearray)) else None)))
            except OSError:
                pass
    return out


def set_startup_enabled(entry, enabled):
    """StartupApproved değerini değiştirir (kayıt SİLİNMEZ, geri alınabilir). HKLM için yönetici gerekir. -> bool"""
    if not WIN:
        return False
    try:
        import winreg
        hive = winreg.HKEY_CURRENT_USER if entry["hive"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        with winreg.CreateKeyEx(hive, APPROVED + "\\" + entry["ap_key"], 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, entry["name"], 0, winreg.REG_BINARY, (b"\x02" if enabled else b"\x03") + b"\x00" * 11)
        return True
    except OSError:
        return False


# ---- tarayıcı koruması
RISK_PERMS = {"webrequest": 6, "webrequestblocking": 8, "cookies": 8, "history": 6, "nativemessaging": 15, "debugger": 20,
              "management": 10, "proxy": 20, "browsingdata": 6, "clipboardread": 8, "downloads": 4, "scripting": 4,
              "declarativenetrequest": 3, "tabs": 3}
ALL_URLS = ("<all_urls>", "*://*/*", "http://*/*", "https://*/*", "file:///*")
STORE_UPDATE = ("clients2.google.com", "edge.microsoft.com", "microsoftedge.microsoft.com", "update.googleapis.com")


def _chromium_roots():
    la, ap = os.environ.get("LOCALAPPDATA", ""), os.environ.get("APPDATA", "")
    cand = [("Chrome", os.path.join(la, "Google", "Chrome", "User Data")),
            ("Edge", os.path.join(la, "Microsoft", "Edge", "User Data")),
            ("Brave", os.path.join(la, "BraveSoftware", "Brave-Browser", "User Data")),
            ("Opera", os.path.join(ap, "Opera Software", "Opera Stable"))]
    if not WIN:
        h = os.path.expanduser("~")
        cand = [("Chrome", h + "/.config/google-chrome"), ("Chromium", h + "/.config/chromium")]
    return [(n, p) for n, p in cand if p and os.path.isdir(p)]


def _msg(ext_dir, name, locale):
    try:
        if not name.startswith("__MSG_"):
            return name
        key = name[6:-2].lower()
        for loc in (locale, "en", "en_US", "tr"):
            fp = os.path.join(ext_dir, "_locales", loc or "en", "messages.json")
            if os.path.isfile(fp):
                with open(fp, encoding="utf-8-sig") as fh:
                    j = {k.lower(): v for k, v in json.load(fh).items()}
                if key in j:
                    return j[key].get("message", name)
    except Exception:
        pass
    return name


def browser_extensions(roots=None):
    """Chromium tabanlı tarayıcı eklentilerini izin sinyalleriyle değerlendirir. Tehdit akışı YOKTUR:
    sonuç yalnızca izin/kaynak sezgisidir (kötü amaçlı olduğu kanıtı değildir)."""
    out = []
    for br, root in (roots or _chromium_roots()):
        try:
            profiles = [d for d in os.listdir(root) if d == "Default" or d.startswith("Profile ")]
        except OSError:
            continue
        for pf in profiles:
            ed = os.path.join(root, pf, "Extensions")
            try:
                ids = os.listdir(ed)
            except OSError:
                continue
            for eid in ids:
                try:
                    vers = sorted(os.listdir(os.path.join(ed, eid)))
                    vd = os.path.join(ed, eid, vers[-1])
                    with open(os.path.join(vd, "manifest.json"), encoding="utf-8-sig") as fh:
                        mf = json.load(fh)
                except Exception:
                    continue
                perms = [str(p) for p in mf.get("permissions", []) if isinstance(p, str)]
                hosts = [str(p) for p in mf.get("host_permissions", []) if isinstance(p, str)]
                cs = [m for c in mf.get("content_scripts", []) if isinstance(c, dict) for m in c.get("matches", [])]
                allp = perms + hosts + cs
                reasons, score = [], 0
                if any(p in ALL_URLS for p in allp):
                    reasons.append(("Tüm sitelerde çalışabilir", "Can run on all websites", 15))
                for p in perms:
                    w = RISK_PERMS.get(p.lower().split(".")[0])
                    if w:
                        reasons.append((f"İzin: {p}", f"Permission: {p}", w))
                upd = str(mf.get("update_url", ""))
                if not any(s in upd for s in STORE_UPDATE):
                    reasons.append(("Resmi mağaza güncelleme adresi yok (elle yüklenmiş olabilir)",
                                    "No official store update URL (may be sideloaded)", 15))
                score = min(100, sum(r[2] for r in reasons))
                name = _msg(vd, str(mf.get("name", eid)), mf.get("default_locale", "en"))
                out.append(dict(browser=br, profile=pf, id=eid, name=name, version=str(mf.get("version", "")), score=score,
                                level="high" if score >= 45 else ("review" if score >= 25 else "low"), reasons=reasons, path=vd))
    out.sort(key=lambda e: -e["score"])
    return out


def browser_settings():
    """Riskli tarayıcı/sistem ayarları: Windows proxy ve otomatik yapılandırma betiği (PAC)."""
    out = []
    if WIN:
        try:
            import winreg
            vals = dict(_reg_values(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
            if vals.get("ProxyEnable") == 1 and vals.get("ProxyServer"):
                out.append(("Windows proxy açık", "Windows proxy enabled", str(vals["ProxyServer"])))
            if vals.get("AutoConfigURL"):
                out.append(("Otomatik proxy betiği (PAC) ayarlı", "Auto-proxy script (PAC) set", str(vals["AutoConfigURL"])))
        except Exception:
            pass
    return out
