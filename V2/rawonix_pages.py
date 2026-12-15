# -*- coding: utf-8 -*-
"""
Rawonix arayüz sayfaları (Quarantine, System Monitor, Process Explorer, Network Monitor, Startup Manager,
USB Scanner, Browser Protection, Security History, Settings) + bildirim/zamanlama mantığı.

Mimari notu: Bu modül yalnızca ARAYÜZ katmanıdır. Güvenlik kararları rawonix_av.py (motor) içindedir.
rawonzexe.py ile döngüsel içe aktarmayı önlemek için ana modüle `X` vekili üzerinden geç (lazy) erişir.
"""
import os, sys, csv, json, time, subprocess, shutil
from datetime import datetime
from PyQt6.QtCore import Qt, QTimer, QTime
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (QSizePolicy, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QPushButton, QFrame, QTableWidget,
                             QTableWidgetItem, QHeaderView, QAbstractItemView, QLineEdit, QCheckBox, QComboBox,
                             QMessageBox, QFileDialog, QTimeEdit, QPlainTextEdit, QToolButton, QScrollArea,
                             QSystemTrayIcon, QApplication)
import rawonix_av as AV
import rawonix_speed as SP
import psutil

WIN = sys.platform.startswith("win")


class _X:
    """rawonzexe (veya __main__) modülüne gecikmeli erişim."""

    def __getattr__(self, n):
        return getattr(sys.modules.get("rawonzexe") or sys.modules["__main__"], n)


X = _X()


def T(k, *a):
    return X.T(k, *a)


class NumItem(QTableWidgetItem):
    def __init__(self, text, num):
        super().__init__(text)
        self.num = num

    def __lt__(self, o):
        return self.num < getattr(o, "num", 0)


def mktable(cols, stretch=None, widths=None, multi=False):
    t = QTableWidget(0, len(cols))
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setAlternatingRowColors(True)
    t.verticalHeader().setVisible(False)
    t.setShowGrid(False)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection if multi else QAbstractItemView.SelectionMode.SingleSelection)
    h = t.horizontalHeader()
    h.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    for i, w in enumerate(widths or []):
        t.setColumnWidth(i, w)
    if stretch is not None:
        h.setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    return t


def mktile(self, title_key=None):
    f = QFrame()
    f.setObjectName("tile")
    v = QVBoxLayout(f)
    v.setContentsMargins(18, 14, 18, 16)
    v.setSpacing(8)
    lb = None
    if title_key:
        lb = QLabel()
        lb.setObjectName("sech")
        lb.setProperty("tk", title_key)
        v.addWidget(lb)
        self._tile_titles.append(lb)
    return f, v


def page_frame(self):
    w = QWidget()
    v = QVBoxLayout(w)
    v.setContentsMargins(26, 18, 26, 18)
    v.setSpacing(12)
    return w, v


def risk_color(level):
    return X.PAL["danger"] if level in ("known", "high") else (X.PAL["warn"] if level in ("sus", "review") else X.PAL["ok"])


# ------------------------------------------------------------------ metinler
P_TR = {
    "st_accent": "Vurgu rengi",
    "st_upd": "Güncelleme", "st_upd_auto": "Açılışta yeni sürümü denetle", "st_upd_now": "Şimdi Denetle", "st_upd_note": "Yalnızca yukarıdaki adresten küçük bir sürüm dosyası (JSON) indirilir; kullanıcı verisi gönderilmez. Kurulum dosyası indirilince (varsa) SHA-256 ile doğrulanır; kurulumu siz onaylarsınız.",
    "tab_speed": "Hız Testi", "sp_start": "Testi Başlat", "sp_cancel": "İptal", "sp_ping": "Ping", "sp_jit": "Titreşim (jitter)",
    "sp_down": "İndirme", "sp_up": "Yükleme", "sp_idle": "Hazır", "sp_p_ping": "Gecikme ölçülüyor…", "sp_p_down": "İndirme ölçülüyor…",
    "sp_p_up": "Yükleme ölçülüyor…", "sp_done": "Tamamlandı", "sp_fail": "Sunucuya ulaşılamadı. İnternet bağlantınızı/güvenlik duvarını kontrol edin.",
    "sp_note": "Test yalnızca siz başlatınca çalışır, speed.cloudflare.com sunucusuna bağlanır ve yaklaşık 100–300 MB veri harcayabilir (kotalı hatlarda dikkat). Kişisel veri gönderilmez; yükleme sıfırlarla dolu sahte veridir. Sonuç, bu sunucuya olan bağlantınızı yansıtır; operatör ölçümünden farklı olabilir.",
    "sp_hist": "Önceki testler", "sp_time": "Zaman", "sp_none": "Henüz test yok.", "sp_clear": "Geçmişi Temizle", "sp_live": "Canlı hız",
    "tab_protect": "Tehdit Tarayıcı", "tab_sc": "Güvenlik Merkezi", "tab_realtime": "Gerçek Zamanlı Koruma",
    "sc_head_ok": "Güvenlik Merkezi", "sc_open": "Açık bulgu", "sc_quar": "Karantinada", "sc_state": "Sürekli izleme", "sc_def": "Defender",
    "sc_on": "Çalışıyor", "sc_off": "Kapalı",
    "sc_d_protect": "Hızlı, derin ve genel tarama", "sc_d_realtime": "Sürekli izleme ve sistem yükü", "sc_d_quarantine": "Karantinadaki dosyalar",
    "sc_d_procs": "Süreçleri incele", "sc_d_network": "Bağlantıları izle", "sc_d_startup": "Açılışta çalışanlar", "sc_d_usb": "Takılı sürücüleri tara",
    "sc_d_browser": "Eklenti ve ayar kontrolü", "sc_d_history": "Tespit ve işlem kayıtları", "sc_d_backups": "Yedekler ve geri alma",
    "rt_mon": "İzlenenler", "rt_mon_l": "Çalışan süreçler • yeni/değişen dosyalar (kritik klasörler) • takılan USB sürücüler • başlangıç girdileri",
    "rt_open": "Açık bulgulara git", "rt_cfg": "Ayarlar",
    "tab_quarantine": "Karantina", "tab_sysmon": "Sistem İzleyici", "tab_procs": "Süreç Gezgini", "tab_network": "Ağ İzleyici",
    "tab_startup": "Başlangıç Yöneticisi", "tab_usb": "USB Tarayıcı", "tab_browser": "Tarayıcı Koruması",
    "tab_history": "Güvenlik Geçmişi", "tab_settings": "Ayarlar", "m_system": "Sistem", "m_app": "Uygulama",
    "q_file": "Dosya", "q_orig": "Orijinal konum", "q_hash": "SHA-256", "q_why": "Tespit nedeni", "q_date": "Karantina tarihi", "q_state": "Durum",
    "q_ok": "Sağlam", "q_miss": "Dosya yok", "q_restore": "Geri Yükle", "q_delete": "Kalıcı Sil…", "q_verify": "Bütünlüğü Doğrula", "q_open": "Kasa Klasörünü Aç",
    "q_empty": "Karantinada dosya yok.", "q_pick": "Önce bir satır seçin.",
    "q_rest_confirm": "'{0}' orijinal konumuna geri yüklenecek.\n\nDosya zararlı olabilir. Devam edilsin mi?",
    "q_rest_ok": "Geri yüklendi: {0}", "q_rest_fail": "Geri yüklenemedi:\n{0}",
    "q_del_confirm": "'{0}' KALICI olarak silinecek. Bu işlem geri alınamaz.\n\nSilinsin mi?", "q_del_ok": "Kalıcı olarak silindi.",
    "q_ver_ok": "Bütünlük doğrulandı: SHA-256 kayıtla aynı.", "q_ver_bad": "UYARI: Dosya kayıttaki SHA-256 ile uyuşmuyor!", "q_ver_na": "Bu kayıtta SHA-256 yok.",
    "sm_cpu": "İşlemci", "sm_ram": "Bellek", "sm_io": "Disk G/Ç", "sm_net": "Ağ", "sm_sens": "Sensörler ve GPU", "sm_top": "En çok kaynak kullanan süreçler",
    "sm_temp_na": "Sıcaklık: bu sistemde okunamıyor (Windows'ta çoğu sensör üretici sürücüsü gerektirir).",
    "sm_gpu_na": "GPU: bilgi alınamadı (NVIDIA için nvidia-smi gerekir).", "sm_gpu": "GPU: {0} — %{1} kullanım, {2}°C",
    "pr_name": "Süreç", "pr_pid": "PID", "pr_pub": "Yayıncı (beyan)", "pr_path": "Dosya yolu", "pr_cpu": "CPU", "pr_ram": "RAM", "pr_risk": "Risk", "pr_why": "Neden",
    "pr_search": "Süreç ara…", "pr_only": "Yalnızca riskliler", "pr_checking": "Kontrol ediliyor…", "pr_low": "Düşük", "pr_trusted": "Güvenilir (imza)",
    "pr_kill": "Süreci Sonlandır", "pr_open": "Konumu Aç", "pr_trust": "Güvenli Say", "pr_q": "Karantinaya Al", "pr_hash": "SHA-256 Hesapla",
    "pr_tech": "Teknik ayrıntılar", "pr_pick": "Ayrıntı için bir süreç seçin.", "pr_pubnote": "Yayıncı adı dosya sürüm bilgisinden gelir (beyan); doğrulanmış imza ayrı gösterilir.",
    "pr_det": "Üst süreç: {0}\nKullanıcı: {1}\nBaşlangıç: {2}\nİş parçacığı: {3}\nBağlantı: {4}\nKomut satırı: {5}\nİmza: {6}\nSHA-256: {7}",
    "nw_proc": "Süreç", "nw_proto": "Protokol", "nw_local": "Yerel", "nw_remote": "Uzak", "nw_state": "Durum", "nw_note": "Not",
    "nw_down": "İndirme", "nw_up": "Yükleme", "nw_conns": "Bağlantı", "nw_est": "Kurulu", "nw_flag": "İncelenecek",
    "nw_port": "Madenci/arka kapı portu", "nw_risky": "Riskli konumdaki süreç dış IP'ye bağlı", "nw_limited": "Yönetici olmadan bazı bağlantılar görünmeyebilir.",
    "su_name": "Ad", "su_cmd": "Komut", "su_loc": "Konum", "su_state": "Durum", "su_on": "Etkin", "su_off": "Devre dışı",
    "su_enable": "Etkinleştir", "su_disable": "Devre Dışı Bırak", "su_note": "Devre dışı bırakma kaydı silmez; Windows'un StartupApproved değerini değiştirir ve geri alınabilir.",
    "su_win": "Başlangıç Yöneticisi yalnızca Windows'ta çalışır.", "su_fail": "Değiştirilemedi (HKLM için yönetici gerekir).",
    "su_confirm": "'{0}' için başlangıç durumu değiştirilecek.\n\nDevam?",
    "us_drive": "Sürücü", "us_dev": "Aygıt", "us_fs": "Dosya sistemi", "us_size": "Boyut", "us_scan": "Seçili Sürücüyü Tara", "us_unhide": "Gizli Klasörleri Göster",
    "us_auto": "Takılan USB sürücüleri otomatik tara", "us_none": "Takılı çıkarılabilir sürücü yok.", "us_refresh": "Yenile",
    "br_browser": "Tarayıcı", "br_name": "Eklenti", "br_ver": "Sürüm", "br_risk": "Değerlendirme", "br_why": "Sinyaller", "br_open": "Klasörü Aç",
    "br_low": "Düşük", "br_review": "İncelenmeli", "br_high": "Yüksek", "br_none": "Chromium tabanlı tarayıcı eklentisi bulunamadı.",
    "br_note": "Tehdit akışı yoktur; değerlendirme yalnızca izin ve kaynak sezgisidir, eklentinin zararlı olduğu anlamına gelmez.",
    "br_set": "Riskli ayarlar", "br_set_none": "Riskli proxy/ayar bulunmadı.", "br_scan": "Taramayı Yenile",
    "hi_time": "Zaman", "hi_ev": "Olay", "hi_detail": "Ayrıntı", "hi_all": "Tümü", "hi_det": "Tespitler", "hi_act": "İşlemler", "hi_scan": "Taramalar", "hi_export": "CSV Dışa Aktar",
    "hi_none": "Kayıt yok.",
    "st_general": "Genel", "st_window": "Pencere ve arka plan", "st_notif": "Bildirimler", "st_sched": "Zamanlanmış tarama", "st_trust": "Güvenilir dosyalar", "st_maint": "Bakım",
    "st_lang": "Dil / Language", "st_theme": "Tema değiştir", "st_close": "X ile kapatınca tepsiye küçül (kapalıysa uygulama kapanır)",
    "st_quiet": "Sessiz saatler (kritik uyarılar yine gösterilir)", "st_from": "Başlangıç", "st_to": "Bitiş",
    "st_sched_on": "Zamanlanmış taramayı etkinleştir (yalnızca Rawonix çalışırken)", "st_mode": "Tür", "st_at": "Saat", "st_sched_note": "Her gün seçilen saatte, uygulama çalışıyorsa (tepside de) başlar.",
    "st_untrust": "Seçileni Kaldır", "st_trust_none": "Güvenilir olarak işaretlenmiş dosya yok.", "st_cache": "Tarama önbelleğini temizle", "st_cache_ok": "Önbellek temizlendi.",
    "ev_sched": "Zamanlanmış tarama başladı ({0})",
}
P_EN = {
    "st_accent": "Accent color",
    "st_upd": "Updates", "st_upd_auto": "Check for a new version at startup", "st_upd_now": "Check Now", "st_upd_note": "Only a small version file (JSON) is downloaded from the address above; no user data is sent. The installer is verified with SHA-256 (if provided) and you confirm the installation.",
    "tab_speed": "Speed Test", "sp_start": "Start Test", "sp_cancel": "Cancel", "sp_ping": "Ping", "sp_jit": "Jitter",
    "sp_down": "Download", "sp_up": "Upload", "sp_idle": "Ready", "sp_p_ping": "Measuring latency…", "sp_p_down": "Measuring download…",
    "sp_p_up": "Measuring upload…", "sp_done": "Completed", "sp_fail": "Could not reach the server. Check your connection/firewall.",
    "sp_note": "The test only runs when you start it, connects to speed.cloudflare.com and may use roughly 100–300 MB of data (careful on metered connections). No personal data is sent; the upload is dummy zero-filled data. The result reflects your connection to this server and may differ from your ISP's own measurement.",
    "sp_hist": "Previous tests", "sp_time": "Time", "sp_none": "No tests yet.", "sp_clear": "Clear History", "sp_live": "Live speed",
    "tab_protect": "Threat Scanner", "tab_sc": "Security Center", "tab_realtime": "Real-Time Protection",
    "sc_head_ok": "Security Center", "sc_open": "Open findings", "sc_quar": "In quarantine", "sc_state": "Continuous monitoring", "sc_def": "Defender",
    "sc_on": "Running", "sc_off": "Off",
    "sc_d_protect": "Quick, deep and full scans", "sc_d_realtime": "Continuous monitoring and system load", "sc_d_quarantine": "Quarantined files",
    "sc_d_procs": "Inspect processes", "sc_d_network": "Watch connections", "sc_d_startup": "What runs at startup", "sc_d_usb": "Scan attached drives",
    "sc_d_browser": "Extension and settings check", "sc_d_history": "Detection and action logs", "sc_d_backups": "Backups and undo",
    "rt_mon": "Monitored", "rt_mon_l": "Running processes • new/changed files (critical folders) • attached USB drives • startup entries",
    "rt_open": "Go to open findings", "rt_cfg": "Settings",
    "tab_quarantine": "Quarantine", "tab_sysmon": "System Monitor", "tab_procs": "Process Explorer", "tab_network": "Network Monitor",
    "tab_startup": "Startup Manager", "tab_usb": "USB Scanner", "tab_browser": "Browser Protection",
    "tab_history": "Security History", "tab_settings": "Settings", "m_system": "System", "m_app": "Application",
    "q_file": "File", "q_orig": "Original location", "q_hash": "SHA-256", "q_why": "Detection reason", "q_date": "Quarantined on", "q_state": "State",
    "q_ok": "Intact", "q_miss": "File missing", "q_restore": "Restore", "q_delete": "Delete Permanently…", "q_verify": "Verify Integrity", "q_open": "Open Vault Folder",
    "q_empty": "Nothing in quarantine.", "q_pick": "Select a row first.",
    "q_rest_confirm": "'{0}' will be restored to its original location.\n\nThe file may be malicious. Continue?",
    "q_rest_ok": "Restored: {0}", "q_rest_fail": "Could not restore:\n{0}",
    "q_del_confirm": "'{0}' will be PERMANENTLY deleted. This cannot be undone.\n\nDelete it?", "q_del_ok": "Permanently deleted.",
    "q_ver_ok": "Integrity verified: SHA-256 matches the record.", "q_ver_bad": "WARNING: file does not match the recorded SHA-256!", "q_ver_na": "This record has no SHA-256.",
    "sm_cpu": "Processor", "sm_ram": "Memory", "sm_io": "Disk I/O", "sm_net": "Network", "sm_sens": "Sensors and GPU", "sm_top": "Top resource-using processes",
    "sm_temp_na": "Temperature: not readable on this system (on Windows most sensors need vendor drivers).",
    "sm_gpu_na": "GPU: no data (NVIDIA needs nvidia-smi).", "sm_gpu": "GPU: {0} — {1}% usage, {2}°C",
    "pr_name": "Process", "pr_pid": "PID", "pr_pub": "Publisher (claimed)", "pr_path": "File path", "pr_cpu": "CPU", "pr_ram": "RAM", "pr_risk": "Risk", "pr_why": "Reason",
    "pr_search": "Search processes…", "pr_only": "Risky only", "pr_checking": "Checking…", "pr_low": "Low", "pr_trusted": "Trusted (signature)",
    "pr_kill": "Terminate Process", "pr_open": "Open Location", "pr_trust": "Mark Safe", "pr_q": "Quarantine", "pr_hash": "Compute SHA-256",
    "pr_tech": "Technical details", "pr_pick": "Select a process for details.", "pr_pubnote": "Publisher comes from the file's version info (claimed); the verified signature is shown separately.",
    "pr_det": "Parent: {0}\nUser: {1}\nStarted: {2}\nThreads: {3}\nConnections: {4}\nCommand line: {5}\nSignature: {6}\nSHA-256: {7}",
    "nw_proc": "Process", "nw_proto": "Protocol", "nw_local": "Local", "nw_remote": "Remote", "nw_state": "State", "nw_note": "Note",
    "nw_down": "Download", "nw_up": "Upload", "nw_conns": "Connections", "nw_est": "Established", "nw_flag": "To review",
    "nw_port": "Miner/backdoor port", "nw_risky": "Process from a risky location talking to an external IP", "nw_limited": "Without admin rights some connections may be hidden.",
    "su_name": "Name", "su_cmd": "Command", "su_loc": "Location", "su_state": "State", "su_on": "Enabled", "su_off": "Disabled",
    "su_enable": "Enable", "su_disable": "Disable", "su_note": "Disabling does not delete the entry; it changes Windows' StartupApproved value and is reversible.",
    "su_win": "Startup Manager only works on Windows.", "su_fail": "Could not change it (HKLM needs administrator).",
    "su_confirm": "The startup state of '{0}' will be changed.\n\nContinue?",
    "us_drive": "Drive", "us_dev": "Device", "us_fs": "File system", "us_size": "Size", "us_scan": "Scan Selected Drive", "us_unhide": "Unhide Folders",
    "us_auto": "Automatically scan newly inserted USB drives", "us_none": "No removable drives connected.", "us_refresh": "Refresh",
    "br_browser": "Browser", "br_name": "Extension", "br_ver": "Version", "br_risk": "Assessment", "br_why": "Signals", "br_open": "Open Folder",
    "br_low": "Low", "br_review": "Review", "br_high": "High", "br_none": "No Chromium-based browser extensions found.",
    "br_note": "No threat feed is bundled; the assessment is a permission/source heuristic only and does not mean an extension is malicious.",
    "br_set": "Risky settings", "br_set_none": "No risky proxy/settings found.", "br_scan": "Rescan",
    "hi_time": "Time", "hi_ev": "Event", "hi_detail": "Detail", "hi_all": "All", "hi_det": "Detections", "hi_act": "Actions", "hi_scan": "Scans", "hi_export": "Export CSV",
    "hi_none": "No records.",
    "st_general": "General", "st_window": "Window and background", "st_notif": "Notifications", "st_sched": "Scheduled scan", "st_trust": "Trusted files", "st_maint": "Maintenance",
    "st_lang": "Language / Dil", "st_theme": "Toggle theme", "st_close": "Minimise to tray when closed with X (if off, the app exits)",
    "st_quiet": "Quiet hours (critical alerts are still shown)", "st_from": "From", "st_to": "To",
    "st_sched_on": "Enable scheduled scan (only while Rawonix is running)", "st_mode": "Type", "st_at": "Time", "st_sched_note": "Starts every day at the chosen time while the app is running (tray included).",
    "st_untrust": "Remove Selected", "st_trust_none": "No files marked as trusted.", "st_cache": "Clear scan cache", "st_cache_ok": "Cache cleared.",
    "ev_sched": "Scheduled scan started ({0})",
}

HIST_GROUPS = {"det": ("finding", "trust_revoked", "guard_error"), "act": ("quarantine", "quarantine_delete", "quarantine_restore", "kill", "ignore",
                                                                          "unhide", "startup_toggle", "defender_check", "app_quit", "guard", "autostart"),
               "scan": ("scan_start", "scan_end", "scan_error", "scheduled_scan")}


class PagesMixin:
    # ---------------------------------------------------------------- yardımcı
    def _add_page(self, w):
        self.tabs.addTab(w, "")
        return w

    def _pages_init(self):
        self._tile_titles = []

    def retranslate_pages(self):
        for lb in self._tile_titles:
            lb.setText(X.up(T(lb.property("tk"))))
        self._retr_quarantine()
        self._retr_procs()
        self._retr_network()
        self._retr_startup()
        self._retr_usb()
        self._retr_browser()
        self._retr_history()
        self._retr_settings()
        self._retr_sysmon()
        self._retr_sc()
        self._retr_speed()

    def _visible(self, w):
        return self.isVisible() and self.tabs.currentWidget() is w

    def on_page_shown(self, key):
        {"tab_quarantine": self.q_refresh, "tab_procs": self.pr_refresh, "tab_network": self.nw_refresh,
         "tab_startup": self.su_refresh, "tab_usb": self.us_refresh, "tab_browser": self.br_refresh,
         "tab_history": self.hi_refresh, "tab_sc": self.sc_refresh, "tab_speed": self.sp_show, "tab_realtime": self.rt_refresh, "tab_settings": self.st_refresh, "tab_sysmon": self.sm_refresh}.get(key, lambda: None)()

    def build_pages(self):
        self._pages_init()
        for b in (self._build_quarantine, self._build_sysmon, self._build_procs, self._build_network, self._build_startup,
                  self._build_usb, self._build_browser, self._build_history, self._build_settings, self._build_sc,
                  self._build_realtime, self._build_speed):
            b()
        self.page_timer = QTimer(self)
        self.page_timer.timeout.connect(self._page_tick)
        self.page_timer.start(1000)
        self._pt = 0

    def _page_tick(self):
        self._pt += 1
        try:
            if self._visible(self.pg_sysmon):
                self.sm_refresh()
            if self._pt % 3 == 0:
                if self._visible(self.pg_procs):
                    self.pr_refresh()
                if self._visible(self.pg_network):
                    self.nw_refresh()
            if self._pt % 30 == 0:
                self.sched_check()
        except Exception as e:  # arayüz zamanlayıcısı asla çökmemeli
            AV.log_event("ui_error", err=repr(e))

    # ---------------------------------------------------------------- Güvenlik Merkezi (hub)
    SC_CARDS = (("protect", "scan", "tab_protect"), ("realtime", "pulse", "tab_realtime"), ("quarantine", "archive", "tab_quarantine"),
                ("procs", "sort", "tab_procs"), ("network", "wifi", "tab_network"), ("startup", "rocket", "tab_startup"),
                ("usb", "usb", "tab_usb"), ("browser", "globe", "tab_browser"), ("history", "history", "tab_history"),
                ("backups", "undo", "tab_backups"))

    def _build_sc(self):
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        sc.setFrameShape(QFrame.Shape.NoFrame)
        sc.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        sc.setWidget(body)
        v = QVBoxLayout(body)
        v.setContentsMargins(26, 8, 26, 26)
        v.setSpacing(14)
        f = QFrame()
        f.setObjectName("tile")
        fl = QHBoxLayout(f)
        fl.setContentsMargins(20, 16, 20, 16)
        fl.setSpacing(30)
        self.sc_stats = {}
        for k in ("open", "quar", "state", "def"):
            col = QVBoxLayout()
            col.setSpacing(0)
            a, b = QLabel(), QLabel("—")
            a.setObjectName("cap")
            b.setObjectName("kpi")
            col.addWidget(a)
            col.addWidget(b)
            self.sc_stats[k] = (a, b)
            fl.addLayout(col)
        fl.addStretch()
        v.addWidget(f)
        g = QGridLayout()
        g.setSpacing(12)
        self.sc_cards = []
        for n, (key, ic, tab) in enumerate(self.SC_CARDS):
            b = QPushButton()
            b.setObjectName("scancard")
            b.setMinimumHeight(78)
            b.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            b.clicked.connect(lambda _=False, t=tab: self.go_key(t))
            self.ibtn(b, ic)
            self.sc_cards.append((key, tab, b))
            g.addWidget(b, n // 3, n % 3)
        v.addLayout(g)
        v.addStretch()
        self.pg_sc = sc
        self._add_page(sc)

    def go_key(self, key):
        self.tabs.setCurrentIndex([k for _, k in X.NAV].index(key))

    def _retr_sc(self):
        for k, tk in (("open", "sc_open"), ("quar", "sc_quar"), ("state", "sc_state"), ("def", "sc_def")):
            self.sc_stats[k][0].setText(T(tk))
        for key, tab, b in self.sc_cards:
            b.setText(f"{T(tab)}\n{T('sc_d_' + key)}")
        self.rt_title.setText(X.up(T("rt_mon")))
        self.rt_mon.setText(T("rt_mon_l"))
        self.rt_goto.setText(T("rt_open"))
        self.rt_refresh()
        self.sc_refresh()

    def sc_refresh(self):
        n = sum(1 for f in self.p_find if f.level in ("known", "high", "sus"))
        on = self.p_guard.isChecked()
        q = 0
        try:
            q = sum(len(m.get("entries", [])) for m in X.list_backups() if m.get("kind") == "virus")
        except Exception:
            pass
        ds = getattr(self, "def_status", None)
        dtxt = "—" if not ds else (T("sc_on") if ds.get("rt") else T("sc_off"))
        self.sc_stats["open"][1].setText(str(n))
        self.sc_stats["quar"][1].setText(str(q))
        self.sc_stats["state"][1].setText(T("sc_on") if on else T("sc_off"))
        self.sc_stats["def"][1].setText(dtxt)

    # ---------------------------------------------------------------- Gerçek Zamanlı Koruma
    def _build_realtime(self):
        w, v = page_frame(self)
        self.pg_rt = w
        f = QFrame()
        f.setObjectName("tile")
        fl = QVBoxLayout(f)
        fl.setContentsMargins(20, 16, 20, 16)
        fl.setSpacing(6)
        for lb in (self.p_status, self.p_sub):
            lb.setParent(None)
            fl.addWidget(lb)
        self.rt_desc = QLabel()
        self.rt_desc.setObjectName("muted")
        self.rt_desc.setWordWrap(True)
        fl.addWidget(self.rt_desc)
        self.rt_def = QLabel()
        self.rt_def.setObjectName("muted")
        fl.addWidget(self.rt_def)
        v.addWidget(f)
        f2, f2v = mktile(self, "rt_cfg")
        self.p_guard.setParent(None)
        f2v.addWidget(self.p_guard)
        r = QHBoxLayout()
        self.p_prof_lbl.setParent(None)
        self.p_prof.setParent(None)
        r.addWidget(self.p_prof_lbl)
        r.addWidget(self.p_prof)
        r.addStretch()
        f2v.addLayout(r)
        v.addWidget(f2)
        f3 = QFrame()
        f3.setObjectName("tile")
        f3l = QVBoxLayout(f3)
        f3l.setContentsMargins(20, 14, 20, 14)
        self.rt_title = QLabel()
        self.rt_title.setObjectName("sech")
        self.rt_mon = QLabel()
        self.rt_mon.setWordWrap(True)
        self.rt_goto = QPushButton()
        self.rt_goto.clicked.connect(lambda: self.go_key("tab_protect"))
        f3l.addWidget(self.rt_title)
        f3l.addWidget(self.rt_mon)
        f3l.addWidget(self.rt_goto, 0, Qt.AlignmentFlag.AlignLeft)
        v.addWidget(f3)
        v.addStretch()
        self._add_page(w)

    def rt_refresh(self):
        if not hasattr(self, "rt_desc"):
            return
        self.rt_desc.setText(T("rt_desc"))
        ds = getattr(self, "def_status", None)
        dtxt = T("def_checking") if ds is None else (T("def_unknown") if not ds else (T("def_on") if ds.get("rt") else T("def_off")))
        self.rt_def.setText(T("def_line", dtxt))

    # ---------------------------------------------------------------- Hız Testi
    def _build_speed(self):
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        sc.setFrameShape(QFrame.Shape.NoFrame)
        sc.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        sc.setWidget(body)
        self.pg_speed = sc
        v = QVBoxLayout(body)
        v.setContentsMargins(26, 8, 26, 26)
        v.setSpacing(14)
        top = QHBoxLayout()
        top.setSpacing(14)
        f = QFrame()
        f.setObjectName("tile")
        fl = QVBoxLayout(f)
        fl.setContentsMargins(20, 16, 20, 16)
        self.sp_gauge = X.Gauge()
        fl.addWidget(self.sp_gauge, 1)
        br = QHBoxLayout()
        self.sp_btn = QPushButton()
        self.sp_btn.setObjectName("primary")
        self.sp_btn.setMinimumHeight(40)
        self.sp_btn.clicked.connect(self.sp_toggle)
        self.ibtn(self.sp_btn, "bolt", "white")
        br.addStretch()
        br.addWidget(self.sp_btn)
        br.addStretch()
        fl.addLayout(br)
        top.addWidget(f, 5)
        rg = QVBoxLayout()
        rg.setSpacing(14)
        g = QGridLayout()
        g.setSpacing(14)
        self.sp_val = {}
        for n, (k, ic) in enumerate((("ping", "pulse"), ("jit", "history"), ("down", "export"), ("up", "export"))):
            t = QFrame()
            t.setObjectName("tile")
            tl = QVBoxLayout(t)
            tl.setContentsMargins(18, 14, 18, 14)
            tl.setSpacing(0)
            a, b = QLabel(), QLabel("—")
            a.setObjectName("sech")
            b.setObjectName("kpi")
            tl.addWidget(a)
            tl.addWidget(b)
            self.sp_val[k] = (a, b)
            g.addWidget(t, n // 2, n % 2)
        rg.addLayout(g)
        tf = QFrame()
        tf.setObjectName("tile")
        tfl = QVBoxLayout(tf)
        tfl.setContentsMargins(18, 12, 18, 12)
        self.sp_live_t = QLabel()
        self.sp_live_t.setObjectName("sech")
        self.sp_trend = X.Trend()
        self.sp_trend.setMinimumHeight(90)
        tfl.addWidget(self.sp_live_t)
        tfl.addWidget(self.sp_trend, 1)
        rg.addWidget(tf, 1)
        top.addLayout(rg, 6)
        v.addLayout(top)
        self.sp_note = QLabel()
        self.sp_note.setObjectName("muted")
        self.sp_note.setWordWrap(True)
        v.addWidget(self.sp_note)
        hf, hv = mktile(self, "sp_hist")
        self.sp_tbl = mktable([""] * 4, stretch=0, widths=[0, 130, 130, 130])
        self.sp_tbl.setMinimumHeight(190)
        hv.addWidget(self.sp_tbl)
        self.sp_clear = QPushButton()
        self.sp_clear.clicked.connect(self.sp_clear_hist)
        hv.addWidget(self.sp_clear, 0, Qt.AlignmentFlag.AlignLeft)
        v.addWidget(hf)
        self.sp_worker = None
        self._add_page(sc)

    def _retr_speed(self):
        for k, tk in (("ping", "sp_ping"), ("jit", "sp_jit"), ("down", "sp_down"), ("up", "sp_up")):
            self.sp_val[k][0].setText(X.up(T(tk)))
        self.sp_live_t.setText(X.up(T("sp_live")))
        self.sp_btn.setText(T("sp_cancel") if self.sp_worker else T("sp_start"))
        self.sp_note.setText(T("sp_note"))
        self.sp_clear.setText(T("sp_clear"))
        self.sp_tbl.setHorizontalHeaderLabels([T("sp_time"), T("sp_ping"), T("sp_down") + " (Mbps)", T("sp_up") + " (Mbps)"])
        if not self.sp_worker:
            self.sp_gauge.set(self.sp_gauge.val, T("sp_idle"))
        self.sp_fill_hist()

    def sp_show(self):
        pass

    def sp_hist(self):
        try:
            h = json.loads(str(self.settings.value("speed_hist", "[]")))
            return h if isinstance(h, list) else []
        except Exception:
            return []

    def sp_fill_hist(self):
        h = self.sp_hist()[::-1]
        self.sp_tbl.setRowCount(0)
        for r in h:
            i = self.sp_tbl.rowCount()
            self.sp_tbl.insertRow(i)
            vals = [r.get("ts", ""), "—" if r.get("ping") is None else f"{r['ping']:.0f} ms",
                    "—" if r.get("down") is None else f"{r['down']:.1f}", "—" if r.get("up") is None else f"{r['up']:.1f}"]
            for c, t in enumerate(vals):
                self.sp_tbl.setItem(i, c, QTableWidgetItem(t))
        if not h:
            self.sp_tbl.setRowCount(1)
            self.sp_tbl.setItem(0, 0, QTableWidgetItem(T("sp_none")))

    def sp_clear_hist(self):
        self.settings.setValue("speed_hist", "[]")
        self.sp_fill_hist()

    def sp_toggle(self):
        if self.sp_worker:
            self.sp_worker.cancel = True
            return
        for k in self.sp_val:
            self.sp_val[k][1].setText("—")
        self.sp_gauge.shown = 0.0
        self.sp_gauge.set(0, T("sp_p_ping"))

        def fn(ctl):
            return SP.run(lambda p, v_, f_: ctl.prog.emit(f"{p}|{v_:.3f}|{f_:.3f}"), lambda: ctl.cancel)
        self.sp_worker = self.run_bg(fn, self.sp_done, self.sp_prog)
        self.sp_btn.setText(T("sp_cancel"))

    def sp_prog(self, s):
        try:
            ph, v_, fr = s.split("|")
            v_, fr = float(v_), float(fr)
        except ValueError:
            return
        if ph == "ping":
            self.sp_val["ping"][1].setText(f"{v_:.0f} ms")
            self.sp_gauge.set(0, T("sp_p_down"))
        else:
            self.sp_gauge.set(v_, T("sp_p_down") if ph == "down" else T("sp_p_up"))
            self.sp_trend.push(v_, 0)
            if fr >= 1.0:
                self.sp_val[ph][1].setText(f"{v_:.1f} Mbps")
                if ph == "down":
                    self.sp_gauge.set(0, T("sp_p_up"))

    def sp_done(self, r):
        cancelled = bool(self.sp_worker and self.sp_worker.cancel)
        self.sp_worker = None
        self.sp_btn.setText(T("sp_start"))
        if isinstance(r, Exception):
            r = {"err": repr(r)}
        if r.get("ping") is not None:
            self.sp_val["jit"][1].setText(f"{r['jitter']:.1f} ms")
        for k in ("down", "up"):
            if r.get(k) is not None:
                self.sp_val[k][1].setText(f"{r[k]:.1f} Mbps")
        if r.get("down") is None and r.get("up") is None and r.get("ping") is None:
            self.sp_gauge.set(0, T("sp_fail") if not cancelled else T("sp_idle"))
            if not cancelled:
                QMessageBox.warning(self, X.APP, T("sp_fail"))
            return
        self.sp_gauge.set(r.get("down") or 0, T("sp_done") if not cancelled else T("sp_idle"))
        if not cancelled:
            h = self.sp_hist()
            h.append({k: r.get(k) for k in ("ts", "ping", "jitter", "down", "up")})
            self.settings.setValue("speed_hist", json.dumps(h[-20:]))
            AV.log_event("speedtest", down=r.get("down"), up=r.get("up"), ping=r.get("ping"))
            self.sp_fill_hist()

    # ---------------------------------------------------------------- Karantina
    def _build_quarantine(self):
        w, v = page_frame(self)
        self.pg_quar = w
        self.q_tbl = mktable([""] * 6, stretch=3, widths=[190, 280, 150, 0, 140, 90])
        self.q_empty = QLabel()
        self.q_empty.setObjectName("cap")
        v.addWidget(self.q_tbl, 1)
        v.addWidget(self.q_empty)
        self.q_det = QLabel()
        self.q_det.setObjectName("cap")
        self.q_det.setWordWrap(True)
        v.addWidget(self.q_det)
        row = QHBoxLayout()
        self.q_btn = {}
        for k, ic, fn in (("restore", "undo", self.q_restore), ("delete", "trash", self.q_delete), ("verify", "check", self.q_verify),
                          ("open", "folder", self.q_open_vault)):
            b = QPushButton()
            b.setObjectName("danger" if k == "delete" else "")
            b.clicked.connect(fn)
            self.ibtn(b, ic, "white" if k == "delete" else "text")
            self.q_btn[k] = b
            row.addWidget(b)
        row.addStretch()
        v.addLayout(row)
        self.q_tbl.itemSelectionChanged.connect(self.q_sel)
        self.q_rows = []
        self._add_page(w)

    def _retr_quarantine(self):
        self.q_tbl.setHorizontalHeaderLabels([T("q_file"), T("q_orig"), T("q_hash"), T("q_why"), T("q_date"), T("q_state")])
        for k in self.q_btn:
            self.q_btn[k].setText(T("q_" + k))
        self.q_refresh()

    def q_refresh(self):
        rows = []
        for m in X.list_backups():
            if m.get("kind") != "virus":
                continue
            for e in m.get("entries", []):
                rows.append((m, e))
        self.q_rows = rows
        self.q_tbl.setRowCount(0)
        for m, e in rows:
            r = self.q_tbl.rowCount()
            self.q_tbl.insertRow(r)
            stored = os.path.join(m["dir"], "data", e["stored"])
            present = os.path.lexists(stored)
            why = "; ".join(((e.get("meta") or {}).get("reasons") or [])[:2]) or "—"
            vals = [os.path.basename(e["orig"]), e["orig"], (e.get("sha256") or "—")[:16] + ("…" if e.get("sha256") else ""), why,
                    datetime.fromtimestamp(m.get("created", 0)).strftime("%Y-%m-%d %H:%M"), T("q_ok") if present else T("q_miss")]
            for c, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c == 2 and e.get("sha256"):
                    it.setToolTip(e["sha256"])
                if c == 5:
                    it.setForeground(QColor(X.PAL["ok"] if present else X.PAL["danger"]))
                self.q_tbl.setItem(r, c, it)
        self.q_empty.setText("" if rows else T("q_empty"))
        self.q_sel()

    def _q_cur(self):
        r = self.q_tbl.currentRow()
        return self.q_rows[r] if 0 <= r < len(self.q_rows) else None

    def q_sel(self):
        cur = self._q_cur()
        for k in ("restore", "delete", "verify"):
            self.q_btn[k].setEnabled(bool(cur))
        if cur:
            m, e = cur
            self.q_det.setText(f"{e['orig']}\nSHA-256: {e.get('sha256') or '—'}\n" + "\n".join((e.get("meta") or {}).get("reasons", [])))
        else:
            self.q_det.setText(T("q_pick"))

    def q_restore(self):
        cur = self._q_cur()
        if not cur:
            return
        m, e = cur
        if QMessageBox.question(self, X.APP, T("q_rest_confirm", os.path.basename(e["orig"]))) != QMessageBox.StandardButton.Yes:
            return
        try:
            done, errs = self.run_blocking(lambda ctl: X.restore_backup(m["dir"], ctl, only=e["stored"]))
        except Exception as ex:
            done, errs = 0, [str(ex)]
        AV.log_event("quarantine_restore", path=e["orig"], ok=bool(done))
        self.q_refresh()
        self.refresh_backups()
        QMessageBox.information(self, X.APP, T("q_rest_ok", e["orig"]) if done else T("q_rest_fail", "\n".join(errs)))

    def q_delete(self):
        cur = self._q_cur()
        if not cur:
            return
        m, e = cur
        if QMessageBox.warning(self, X.APP, T("q_del_confirm", os.path.basename(e["orig"])),
                               QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                               QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        X.quarantine_delete(m["dir"], e["stored"])
        AV.log_event("quarantine_delete", path=e["orig"], sha256=e.get("sha256"))
        self.q_refresh()
        self.refresh_backups()
        QMessageBox.information(self, X.APP, T("q_del_ok"))

    def q_verify(self):
        cur = self._q_cur()
        if not cur:
            return
        m, e = cur
        if not e.get("sha256"):
            QMessageBox.information(self, X.APP, T("q_ver_na"))
            return
        p = os.path.join(m["dir"], "data", e["stored"])
        try:
            ok = AV.sha256_file(p) == e["sha256"]
        except OSError:
            ok = False
        QMessageBox.information(self, X.APP, T("q_ver_ok") if ok else T("q_ver_bad"))

    def q_open_vault(self):
        cur = self._q_cur()
        if cur:
            X.open_location(os.path.join(cur[0]["dir"], "data", cur[1]["stored"]))

    # ---------------------------------------------------------------- Sistem İzleyici
    def _build_sysmon(self):
        w, v = page_frame(self)
        self.pg_sysmon = w
        g = QGridLayout()
        g.setSpacing(14)
        self.sm = {}
        for i, (k, tk) in enumerate((("cpu", "sm_cpu"), ("ram", "sm_ram"), ("io", "sm_io"), ("net", "sm_net"))):
            f, fv = mktile(self, tk)
            val = QLabel()
            val.setObjectName("kpi")
            sub = QLabel()
            sub.setObjectName("cap")
            sub.setTextFormat(Qt.TextFormat.RichText)
            ch = X.Trend()
            ch.setMinimumHeight(90)
            fv.addWidget(val)
            fv.addWidget(sub)
            fv.addWidget(ch, 1)
            self.sm[k] = (val, sub, ch)
            g.addWidget(f, i // 2, i % 2)
        v.addLayout(g)
        f, fv = mktile(self, "sm_sens")
        self.sm_sens = QLabel()
        self.sm_sens.setObjectName("cap")
        self.sm_sens.setWordWrap(True)
        fv.addWidget(self.sm_sens)
        v.addWidget(f)
        f, fv = mktile(self, "sm_top")
        self.sm_top = mktable(["", "", "", ""], stretch=0, widths=[0, 80, 90, 110])
        self.sm_top.setMaximumHeight(210)
        fv.addWidget(self.sm_top)
        v.addWidget(f)
        v.addStretch()
        self._sm_io = None
        self._sm_net = None
        self._sm_gpu = None
        self._sm_t = 0
        self._add_page(w)

    def _retr_sysmon(self):
        self.sm_top.setHorizontalHeaderLabels([T("pr_name"), T("pr_pid"), T("pr_cpu"), T("pr_ram")])

    def sm_refresh(self):
        self._sm_t += 1
        now = time.time()
        cpu = psutil.cpu_percent(None)
        vm = psutil.virtual_memory()
        val, sub, ch = self.sm["cpu"]
        val.setText(f"{cpu:.0f}%")
        sub.setText(T("d_cores", psutil.cpu_count(logical=True) or 0))
        ch.push(cpu, 0)
        val, sub, ch = self.sm["ram"]
        val.setText(f"{vm.percent:.0f}%")
        sub.setText(f"{X.human(vm.used)} / {X.human(vm.total)}")
        ch.push(vm.percent, 0)
        try:
            c = psutil.disk_io_counters()
            if self._sm_io:
                dt = max(0.001, now - self._sm_io[0])
                rs, ws = (c.read_bytes - self._sm_io[1]) / dt, (c.write_bytes - self._sm_io[2]) / dt
                val, sub, ch = self.sm["io"]
                val.setText(f"{X.human(rs + ws)}/s")
                sub.setText(f"<span style='color:{X.PAL['cyan']}'>R</span> {X.human(rs)}/s &nbsp; <span style='color:{X.PAL['accent']}'>W</span> {X.human(ws)}/s")
                ch.push(rs, ws)
            self._sm_io = (now, c.read_bytes, c.write_bytes)
        except Exception:
            pass
        try:
            n = psutil.net_io_counters()
            if self._sm_net:
                dt = max(0.001, now - self._sm_net[0])
                dn, up = (n.bytes_recv - self._sm_net[1]) / dt, (n.bytes_sent - self._sm_net[2]) / dt
                val, sub, ch = self.sm["net"]
                val.setText(f"{X.human(dn)}/s")
                sub.setText(f"<span style='color:{X.PAL['cyan']}'>↓</span> {X.human(dn)}/s &nbsp; <span style='color:{X.PAL['accent']}'>↑</span> {X.human(up)}/s")
                ch.push(dn, up)
            self._sm_net = (now, n.bytes_recv, n.bytes_sent)
        except Exception:
            pass
        if self._sm_t % 4 == 1:
            self._sm_top()
        if self._sm_t % 5 == 1:
            self._sm_sensors()

    def _sm_top(self):
        procs = []
        for p in psutil.process_iter(["name", "pid", "memory_info"]):
            try:
                procs.append((p.cpu_percent(None), p.info["memory_info"].rss if p.info["memory_info"] else 0, p.info["pid"], p.info["name"] or "?"))
            except Exception:
                pass
        procs.sort(key=lambda t: (-t[0], -t[1]))
        self.sm_top.setRowCount(0)
        for cpu, rss, pid, name in procs[:8]:
            r = self.sm_top.rowCount()
            self.sm_top.insertRow(r)
            for c, val in enumerate((name, str(pid), f"{cpu:.0f}%", X.human(rss))):
                self.sm_top.setItem(r, c, QTableWidgetItem(val))

    def _sm_sensors(self):
        lines = []
        try:
            temps = psutil.sensors_temperatures() if hasattr(psutil, "sensors_temperatures") else {}
            flat = [(k, t.current) for k, v in temps.items() for t in v if t.current]
            lines.append("  ".join(f"{k}: {c:.0f}°C" for k, c in flat[:4]) if flat else T("sm_temp_na"))
        except Exception:
            lines.append(T("sm_temp_na"))
        lines.append(self._sm_gpu or T("sm_gpu_na"))
        self.sm_sens.setText("\n".join(lines))
        if self._sm_t % 15 == 1 and shutil.which("nvidia-smi"):
            def q(ctl):
                r = subprocess.run(["nvidia-smi", "--query-gpu=name,utilization.gpu,temperature.gpu", "--format=csv,noheader,nounits"],
                                   capture_output=True, timeout=5, creationflags=0x08000000 if WIN else 0)
                return r.stdout.decode("utf-8", "ignore").strip().splitlines()[0].split(", ")
            self.run_bg(q, lambda r: setattr(self, "_sm_gpu", T("sm_gpu", *r) if isinstance(r, list) and len(r) == 3 else None))

    # ---------------------------------------------------------------- Süreç Gezgini
    def _build_procs(self):
        w, v = page_frame(self)
        self.pg_procs = w
        bar = QHBoxLayout()
        self.pr_search = QLineEdit()
        self.pr_search.textChanged.connect(lambda _=None: self.pr_refresh(True))
        self.pr_only = QCheckBox()
        self.pr_only.toggled.connect(lambda _=None: self.pr_refresh(True))
        bar.addWidget(self.pr_search, 1)
        bar.addWidget(self.pr_only)
        v.addLayout(bar)
        self.pr_tbl = mktable([""] * 8, stretch=3, widths=[170, 60, 170, 0, 62, 80, 110, 220])
        self.pr_tbl.setSortingEnabled(True)
        self.pr_tbl.itemSelectionChanged.connect(self.pr_sel)
        v.addWidget(self.pr_tbl, 1)
        f, fv = mktile(self, None)
        self.pr_sum = QLabel()
        self.pr_sum.setWordWrap(True)
        self.pr_sum.setTextFormat(Qt.TextFormat.RichText)
        fv.addWidget(self.pr_sum)
        self.pr_tech_btn = QToolButton()
        self.pr_tech_btn.setCheckable(True)
        self.pr_tech_btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.pr_tech_btn.setArrowType(Qt.ArrowType.RightArrow)
        self.pr_tech = QPlainTextEdit()
        self.pr_tech.setReadOnly(True)
        self.pr_tech.setMaximumHeight(150)
        self.pr_tech.setVisible(False)
        self.pr_tech_btn.toggled.connect(lambda c: (self.pr_tech.setVisible(c), self.pr_tech_btn.setArrowType(Qt.ArrowType.DownArrow if c else Qt.ArrowType.RightArrow)))
        fv.addWidget(self.pr_tech_btn)
        fv.addWidget(self.pr_tech)
        row = QHBoxLayout()
        self.pr_btn = {}
        for k, ic, fn in (("kill", "trash", self.pr_kill), ("open", "folder", self.pr_open), ("trust", "check", self.pr_trust),
                          ("q", "shield", self.pr_quar), ("hash", "search", self.pr_hash)):
            b = QPushButton()
            b.clicked.connect(fn)
            self.ibtn(b, ic)
            self.pr_btn[k] = b
            row.addWidget(b)
        row.addStretch()
        fv.addLayout(row)
        v.addWidget(f)
        self.pr_proc = {}
        self.pr_risk = {}
        self.pr_pub = {}
        self.pr_busy = False
        self.pr_hash_v = {}
        self.pr_cur = None
        self._add_page(w)

    def _retr_procs(self):
        self.pr_tbl.setHorizontalHeaderLabels([T("pr_name"), T("pr_pid"), T("pr_pub"), T("pr_path"), T("pr_cpu"), T("pr_ram"), T("pr_risk"), T("pr_why")])
        self.pr_search.setPlaceholderText(T("pr_search"))
        self.pr_only.setText(T("pr_only"))
        self.pr_tech_btn.setText(" " + T("pr_tech"))
        for k in self.pr_btn:
            self.pr_btn[k].setText(T("pr_" + k))
        self.pr_sel()

    def _risk_text(self, exe):
        f = self.pr_risk.get(exe)
        if exe not in self.pr_risk or f is None:
            return T("pr_checking"), "ok", ""
        lv = f.level
        why = "; ".join(t.split("  (+")[0] for t in f.text(X.LANG)[:1])
        if lv == "known":
            return X.T("risk_known"), lv, why
        if lv == "high":
            return X.T("risk_mal"), lv, why
        if lv == "sus":
            return X.T("risk_sus"), lv, why
        return (T("pr_trusted") if lv == "trusted" else T("pr_low")), lv, why

    def pr_refresh(self, force=False):
        if not force and self.pr_busy:
            return
        q = self.pr_search.text().strip().lower()
        only = self.pr_only.isChecked()
        sel_pid = self.pr_cur
        rows, todo = [], []
        for p in psutil.process_iter(["pid", "name", "exe", "memory_info"]):
            try:
                pid = p.info["pid"]
                if pid not in self.pr_proc:
                    self.pr_proc[pid] = p
                    p.cpu_percent(None)
                    cpu = 0.0
                else:
                    cpu = self.pr_proc[pid].cpu_percent(None)
                exe = p.info.get("exe") or ""
                name = p.info.get("name") or "?"
                rss = p.info["memory_info"].rss if p.info.get("memory_info") else 0
                if q and q not in name.lower() and q not in exe.lower() and q != str(pid):
                    continue
                txt, lv, why = self._risk_text(exe) if exe else (T("pr_low"), "ok", "")
                if only and lv not in ("known", "high", "sus"):
                    continue
                if exe and exe not in self.pr_risk and len(todo) < 8 and os.path.isfile(exe):
                    todo.append(exe)
                rows.append((name, pid, self.pr_pub.get(exe, "—"), exe, cpu, rss, txt, lv, why))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self.pr_proc = {k: v for k, v in self.pr_proc.items() if psutil.pid_exists(k)}
        self.pr_tbl.setSortingEnabled(False)
        self.pr_tbl.setRowCount(len(rows))
        for r, (name, pid, pub, exe, cpu, rss, txt, lv, why) in enumerate(rows):
            self.pr_tbl.setItem(r, 0, QTableWidgetItem(name))
            self.pr_tbl.setItem(r, 1, NumItem(str(pid), pid))
            self.pr_tbl.setItem(r, 2, QTableWidgetItem(pub))
            it = QTableWidgetItem(exe)
            it.setToolTip(exe)
            self.pr_tbl.setItem(r, 3, it)
            self.pr_tbl.setItem(r, 4, NumItem(f"{cpu:.0f}%", cpu))
            self.pr_tbl.setItem(r, 5, NumItem(X.human(rss), rss))
            ri = QTableWidgetItem(txt)
            ri.setForeground(QColor(risk_color(lv)))
            self.pr_tbl.setItem(r, 6, ri)
            self.pr_tbl.setItem(r, 7, QTableWidgetItem(why))
            if pid == sel_pid:
                self.pr_tbl.selectRow(r)
        self.pr_tbl.setSortingEnabled(True)
        if todo and not self.pr_busy:
            self.pr_busy = True

            def work(ctl):
                out = {}
                th = AV.Throttle("low")
                for exe in todo:
                    f = AV.analyze_file(exe)
                    if f.sig == "":
                        f.sig = "unsigned" if not f.reasons else f.sig
                    out[exe] = (f, AV.company_name(exe))
                    th.pace(ctl)
                return out

            def done(r):
                self.pr_busy = False
                if isinstance(r, dict):
                    for exe, (f, comp) in r.items():
                        self.pr_risk[exe] = f
                        self.pr_pub[exe] = comp or "—"
            self.run_bg(work, done)

    def pr_selected(self):
        r = self.pr_tbl.currentRow()
        if r < 0 or self.pr_tbl.item(r, 1) is None:
            return None
        return int(self.pr_tbl.item(r, 1).text()), self.pr_tbl.item(r, 3).text(), self.pr_tbl.item(r, 0).text()

    def pr_sel(self):
        s = self.pr_selected()
        for k in self.pr_btn:
            self.pr_btn[k].setEnabled(bool(s))
        if not s:
            self.pr_cur = None
            self.pr_sum.setText(f"<span style='color:{X.PAL['muted']}'>{T('pr_pick')}</span>")
            self.pr_tech.setPlainText("")
            return
        pid, exe, name = s
        self.pr_cur = pid
        f = self.pr_risk.get(exe)
        sig = (f.sig if f else "") or "—"
        txt, lv, why = self._risk_text(exe) if exe else (T("pr_low"), "ok", "")
        reasons = "<br>".join("• " + t for t in f.text(X.LANG)) if f and f.reasons else ""
        self.pr_sum.setText(f"<b>{name}</b> &nbsp; PID {pid} &nbsp; <span style='color:{risk_color(lv)}'>{txt}</span><br>"
                            f"<span style='color:{X.PAL['muted']}'>{exe}<br>{T('pr_pubnote')}</span><br>{reasons}")
        try:
            p = psutil.Process(pid)
            par = p.parent().name() if p.parent() else "—"
            try:
                nconn = len(p.net_connections()) if hasattr(p, "net_connections") else len(p.connections())
            except Exception:
                nconn = "?"
            self.pr_tech.setPlainText(T("pr_det", par, p.username() if True else "", datetime.fromtimestamp(p.create_time()).strftime("%Y-%m-%d %H:%M:%S"),
                                        p.num_threads(), nconn, " ".join(p.cmdline())[:400], sig, self.pr_hash_v.get(exe, "—")))
        except Exception:
            self.pr_tech.setPlainText("—")

    def pr_kill(self):
        s = self.pr_selected()
        if not s:
            return
        if QMessageBox.question(self, X.APP, T("p_kill_confirm", f"{s[2]} (PID {s[0]})")) != QMessageBox.StandardButton.Yes:
            return
        ok, msg = AV.kill_pids([s[0]])
        AV.log_event("kill", pid=s[0], path=s[1], ok=ok)
        QMessageBox.information(self, X.APP, T("p_kill_ok") if ok else T("p_kill_fail", msg))
        self.pr_refresh(True)

    def pr_open(self):
        s = self.pr_selected()
        if s and s[1] and os.path.exists(s[1]):
            X.open_location(s[1])

    def pr_trust(self):
        s = self.pr_selected()
        if s and s[1]:
            self.av_ign.add(s[1])
            AV.log_event("ignore", path=s[1])
            self.pr_risk.pop(s[1], None)
            QMessageBox.information(self, X.APP, T("p_ign_ok"))

    def pr_quar(self):
        s = self.pr_selected()
        if s and s[1] and os.path.isfile(s[1]):
            f = self.pr_risk.get(s[1]) or AV.Finding(s[1], "process", pid=s[0])
            f.kind, f.pid, f.pids = "process", s[0], [s[0]]
            self._quarantine([f])

    def pr_hash(self):
        s = self.pr_selected()
        if s and s[1] and os.path.isfile(s[1]):
            self.run_bg(lambda ctl: AV.sha256_file(s[1]), lambda r: (self.pr_hash_v.__setitem__(s[1], r if isinstance(r, str) else "—"), self.pr_sel()))

    # ---------------------------------------------------------------- Ağ İzleyici
    def _build_network(self):
        w, v = page_frame(self)
        self.pg_network = w
        top = QHBoxLayout()
        self.nw_stats = {}
        for k in ("down", "up", "conns", "est", "flag"):
            f, fv = mktile(self, None)
            kk = QLabel()
            kk.setObjectName("cap")
            vv = QLabel()
            vv.setObjectName("tt")
            fv.addWidget(kk)
            fv.addWidget(vv)
            self.nw_stats[k] = (kk, vv)
            top.addWidget(f)
        v.addLayout(top)
        self.nw_chart = X.Trend()
        self.nw_chart.setFixedHeight(70)
        v.addWidget(self.nw_chart)
        self.nw_tbl = mktable([""] * 7, stretch=6, widths=[160, 60, 80, 200, 220, 110, 0])
        v.addWidget(self.nw_tbl, 1)
        self.nw_lim = QLabel()
        self.nw_lim.setObjectName("cap")
        v.addWidget(self.nw_lim)
        self._nw_prev = None
        self._nw_names = {}
        self._add_page(w)

    def _retr_network(self):
        self.nw_tbl.setHorizontalHeaderLabels([T("nw_proc"), T("pr_pid"), T("nw_proto"), T("nw_local"), T("nw_remote"), T("nw_state"), T("nw_note")])
        for k, key in (("down", "nw_down"), ("up", "nw_up"), ("conns", "nw_conns"), ("est", "nw_est"), ("flag", "nw_flag")):
            self.nw_stats[k][0].setText(T(key))
        self.nw_lim.setText(T("nw_limited"))

    def nw_refresh(self):
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            conns = []
        n = psutil.net_io_counters()
        now = time.time()
        if self._nw_prev:
            dt = max(0.001, now - self._nw_prev[0])
            dn, up = (n.bytes_recv - self._nw_prev[1]) / dt, (n.bytes_sent - self._nw_prev[2]) / dt
            self.nw_chart.push(dn, up)
            self.nw_stats["down"][1].setText(f"{X.human(dn)}/s")
            self.nw_stats["up"][1].setText(f"{X.human(up)}/s")
        self._nw_prev = (now, n.bytes_recv, n.bytes_sent)
        rows, flagged = [], 0
        for c in conns:
            if not c.raddr and c.status != "LISTEN":
                continue
            pid = c.pid or 0
            if pid and pid not in self._nw_names:
                try:
                    p = psutil.Process(pid)
                    self._nw_names[pid] = (p.name(), p.exe())
                except Exception:
                    self._nw_names[pid] = ("?", "")
            name, exe = self._nw_names.get(pid, ("—", ""))
            note = ""
            if c.raddr and c.status == "ESTABLISHED":
                if c.raddr.port in (3333, 4444, 5555, 7777, 14444, 14433, 45560, 31337, 1337):
                    note = T("nw_port")
                elif exe and AV.risky_location(exe) and not AV.is_private_ip(c.raddr.ip):
                    f = self.pr_risk.get(exe)
                    note = T("nw_risky") if (f is None or f.level != "trusted") else ""
            flagged += bool(note)
            rows.append((name, pid, "TCP" if c.type == 1 else "UDP", f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                         f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "—", c.status, note))
        rows.sort(key=lambda r: (not r[6], r[5] != "ESTABLISHED", r[0].lower()))
        self.nw_tbl.setRowCount(len(rows[:400]))
        for r, row in enumerate(rows[:400]):
            for ci, val in enumerate(row):
                it = QTableWidgetItem(str(val))
                if ci == 6 and val:
                    it.setForeground(QColor(X.PAL["warn"]))
                self.nw_tbl.setItem(r, ci, it)
        self.nw_stats["conns"][1].setText(str(len(rows)))
        self.nw_stats["est"][1].setText(str(sum(1 for r in rows if r[5] == "ESTABLISHED")))
        self.nw_stats["flag"][1].setText(str(flagged))

    # ---------------------------------------------------------------- Başlangıç Yöneticisi
    def _build_startup(self):
        w, v = page_frame(self)
        self.pg_startup = w
        self.su_info = QLabel()
        self.su_info.setObjectName("cap")
        self.su_info.setWordWrap(True)
        v.addWidget(self.su_info)
        self.su_tbl = mktable([""] * 6, stretch=1, widths=[190, 0, 130, 90, 150, 110])
        self.su_tbl.itemSelectionChanged.connect(self.su_sel)
        v.addWidget(self.su_tbl, 1)
        row = QHBoxLayout()
        self.su_btn = {}
        for k, ic, fn in (("enable", "check", lambda: self.su_toggle(True)), ("disable", "stop", lambda: self.su_toggle(False)),
                          ("open", "folder", self.su_open), ("q", "shield", self.su_quar)):
            b = QPushButton()
            b.clicked.connect(fn)
            self.ibtn(b, ic)
            self.su_btn[k] = b
            row.addWidget(b)
        row.addStretch()
        v.addLayout(row)
        self.su_rows = []
        self.su_risk = {}
        self._add_page(w)

    def _retr_startup(self):
        self.su_tbl.setHorizontalHeaderLabels([T("su_name"), T("su_cmd"), T("su_loc"), T("su_state"), T("pr_pub"), T("pr_risk")])
        for k, tk in (("enable", "su_enable"), ("disable", "su_disable"), ("open", "pr_open"), ("q", "pr_q")):
            self.su_btn[k].setText(T(tk))
        self.su_info.setText(T("su_note") if WIN else T("su_win"))

    def su_refresh(self):
        if not WIN:
            self.su_rows = []
            self.su_tbl.setRowCount(0)
            return

        def work(ctl):
            ents = AV.startup_entries()
            for e in ents:
                t = e.get("target")
                f = AV.analyze_file(t) if t and os.path.isfile(t) else None
                e["f"], e["pub"] = f, (AV.company_name(t) if t and os.path.isfile(t) else "")
            return ents
        self.run_bg(work, lambda r: self._su_fill(r) if isinstance(r, list) else None)

    def _su_fill(self, ents):
        self.su_rows = ents
        self.su_tbl.setRowCount(len(ents))
        for r, e in enumerate(ents):
            f = e.get("f")
            lv = f.level if f else "ok"
            txt = (X.T("risk_known") if lv == "known" else X.T("risk_mal") if lv == "high" else X.T("risk_sus") if lv == "sus"
                   else (T("pr_trusted") if lv == "trusted" else T("pr_low")))
            vals = [e["name"], e["cmd"], e["loc"], T("su_on") if e["enabled"] else T("su_off"), e.get("pub") or "—", txt]
            for c, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c == 3:
                    it.setForeground(QColor(X.PAL["ok"] if e["enabled"] else X.PAL["muted"]))
                if c == 5:
                    it.setForeground(QColor(risk_color(lv)))
                if c == 1:
                    it.setToolTip(val)
                self.su_tbl.setItem(r, c, it)
        self.su_sel()

    def _su_cur(self):
        r = self.su_tbl.currentRow()
        return self.su_rows[r] if 0 <= r < len(self.su_rows) else None

    def su_sel(self):
        e = self._su_cur()
        for k in self.su_btn:
            self.su_btn[k].setEnabled(bool(e))
        if e:
            self.su_btn["enable"].setEnabled(not e["enabled"])
            self.su_btn["disable"].setEnabled(e["enabled"])

    def su_toggle(self, on):
        e = self._su_cur()
        if not e:
            return
        if QMessageBox.question(self, X.APP, T("su_confirm", e["name"])) != QMessageBox.StandardButton.Yes:
            return
        ok = AV.set_startup_enabled(e, on)
        AV.log_event("startup_toggle", name=e["name"], enabled=on, ok=ok)
        if not ok:
            QMessageBox.warning(self, X.APP, T("su_fail"))
        self.su_refresh()

    def su_open(self):
        e = self._su_cur()
        if e and e.get("target") and os.path.exists(e["target"]):
            X.open_location(e["target"])

    def su_quar(self):
        e = self._su_cur()
        if e and e.get("target") and os.path.isfile(e["target"]):
            f = e.get("f") or AV.Finding(e["target"], "startup")
            f.kind = "startup"
            self._quarantine([f])

    # ---------------------------------------------------------------- USB
    def _build_usb(self):
        w, v = page_frame(self)
        self.pg_usb = w
        self.us_auto = QCheckBox()
        self.us_auto.setChecked(self.settings.value("usb_auto", "true") in (True, "true", "True"))
        self.us_auto.toggled.connect(self._us_auto_changed)
        v.addWidget(self.us_auto)
        self.us_tbl = mktable([""] * 4, stretch=0, widths=[0, 200, 120, 130])
        self.us_tbl.itemSelectionChanged.connect(self.us_sel)
        self.us_empty = QLabel()
        self.us_empty.setObjectName("cap")
        v.addWidget(self.us_tbl, 1)
        v.addWidget(self.us_empty)
        row = QHBoxLayout()
        self.us_btn = {}
        for k, ic, fn in (("scan", "search", self.us_scan), ("unhide", "folder", self.us_unhide), ("refresh", "refresh", self.us_refresh)):
            b = QPushButton()
            b.clicked.connect(fn)
            self.ibtn(b, ic)
            self.us_btn[k] = b
            row.addWidget(b)
        row.addStretch()
        v.addLayout(row)
        self.us_rows = []
        self._add_page(w)

    def _us_auto_changed(self, c):
        self.settings.setValue("usb_auto", bool(c))
        if getattr(self, "guard", None):
            self.guard.usb_auto = bool(c)

    def _retr_usb(self):
        self.us_tbl.setHorizontalHeaderLabels([T("us_drive"), T("us_dev"), T("us_fs"), T("us_size")])
        self.us_auto.setText(T("us_auto"))
        for k in self.us_btn:
            self.us_btn[k].setText(T("us_" + k))

    def us_refresh(self):
        rows = []
        try:
            for p in psutil.disk_partitions(all=False):
                if "removable" in (p.opts or "").lower() or (WIN and "cdrom" in (p.opts or "").lower()):
                    try:
                        size = X.human(psutil.disk_usage(p.mountpoint).total)
                    except Exception:
                        size = "—"
                    rows.append((p.mountpoint, p.device, p.fstype, size))
        except Exception:
            pass
        self.us_rows = rows
        self.us_tbl.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, val in enumerate(row):
                self.us_tbl.setItem(r, c, QTableWidgetItem(val))
        self.us_empty.setText("" if rows else T("us_none"))
        self.us_sel()

    def us_sel(self):
        on = 0 <= self.us_tbl.currentRow() < len(self.us_rows)
        self.us_btn["scan"].setEnabled(on)
        self.us_btn["unhide"].setEnabled(on)

    def us_scan(self):
        r = self.us_tbl.currentRow()
        if 0 <= r < len(self.us_rows):
            self.av_start("custom", self.us_rows[r][0])

    def us_unhide(self):
        r = self.us_tbl.currentRow()
        if 0 <= r < len(self.us_rows):
            n = AV.restore_hidden_folders(self.us_rows[r][0])
            AV.log_event("unhide", count=n)
            QMessageBox.information(self, X.APP, T("p_vis_ok", n))

    # ---------------------------------------------------------------- Tarayıcı Koruması
    def _build_browser(self):
        w, v = page_frame(self)
        self.pg_browser = w
        self.br_note = QLabel()
        self.br_note.setObjectName("cap")
        self.br_note.setWordWrap(True)
        v.addWidget(self.br_note)
        self.br_tbl = mktable([""] * 5, stretch=4, widths=[110, 220, 80, 110, 0])
        self.br_tbl.itemSelectionChanged.connect(self.br_sel)
        v.addWidget(self.br_tbl, 1)
        self.br_set = QLabel()
        self.br_set.setWordWrap(True)
        self.br_set.setTextFormat(Qt.TextFormat.RichText)
        v.addWidget(self.br_set)
        row = QHBoxLayout()
        self.br_btn = {}
        for k, ic, fn in (("open", "folder", self.br_open), ("scan", "refresh", self.br_refresh)):
            b = QPushButton()
            b.clicked.connect(fn)
            self.ibtn(b, ic)
            self.br_btn[k] = b
            row.addWidget(b)
        row.addStretch()
        v.addLayout(row)
        self.br_rows = []
        self.br_roots = None
        self._add_page(w)

    def _retr_browser(self):
        self.br_tbl.setHorizontalHeaderLabels([T("br_browser"), T("br_name"), T("br_ver"), T("br_risk"), T("br_why")])
        self.br_note.setText(T("br_note"))
        self.br_btn["open"].setText(T("br_open"))
        self.br_btn["scan"].setText(T("br_scan"))

    def br_refresh(self):
        def work(ctl):
            return AV.browser_extensions(self.br_roots), AV.browser_settings()
        self.run_bg(work, lambda r: self._br_fill(*r) if isinstance(r, tuple) else None)

    def _br_fill(self, exts, sets):
        self.br_rows = exts
        self.br_tbl.setRowCount(len(exts))
        lg = 0 if X.LANG == "tr" else 1
        for r, e in enumerate(exts):
            why = "; ".join(x[lg] for x in e["reasons"][:3])
            vals = [f"{e['browser']} / {e['profile']}", e["name"], e["version"], T("br_" + e["level"]), why]
            for c, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c == 3:
                    it.setForeground(QColor(risk_color("sus" if e["level"] == "review" else ("high" if e["level"] == "high" else "ok"))))
                if c == 4:
                    it.setToolTip("\n".join(x[lg] for x in e["reasons"]))
                self.br_tbl.setItem(r, c, it)
        txt = "<br>".join(f"<span style='color:{X.PAL['warn']}'>●</span> {a[lg]}: {a[2]}" for a in sets) or \
              f"<span style='color:{X.PAL['muted']}'>{T('br_set_none')}</span>"
        self.br_set.setText(f"<b>{T('br_set')}</b><br>{txt}" + ("" if exts else f"<br><span style='color:{X.PAL['muted']}'>{T('br_none')}</span>"))
        self.br_sel()

    def br_sel(self):
        self.br_btn["open"].setEnabled(0 <= self.br_tbl.currentRow() < len(self.br_rows))

    def br_open(self):
        r = self.br_tbl.currentRow()
        if 0 <= r < len(self.br_rows):
            X.open_location(self.br_rows[r]["path"])

    # ---------------------------------------------------------------- Güvenlik Geçmişi
    def _build_history(self):
        w, v = page_frame(self)
        self.pg_history = w
        bar = QHBoxLayout()
        self.hi_filter = QComboBox()
        for k in ("all", "det", "act", "scan"):
            self.hi_filter.addItem("", k)
        self.hi_filter.currentIndexChanged.connect(lambda _=None: self.hi_refresh())
        bar.addWidget(self.hi_filter)
        bar.addStretch()
        self.hi_exp = QPushButton()
        self.hi_exp.clicked.connect(self.hi_export)
        self.ibtn(self.hi_exp, "export")
        bar.addWidget(self.hi_exp)
        v.addLayout(bar)
        self.hi_tbl = mktable([""] * 3, stretch=2, widths=[150, 150, 0])
        v.addWidget(self.hi_tbl, 1)
        self.hi_empty = QLabel()
        self.hi_empty.setObjectName("cap")
        v.addWidget(self.hi_empty)
        self._add_page(w)

    def _retr_history(self):
        self.hi_tbl.setHorizontalHeaderLabels([T("hi_time"), T("hi_ev"), T("hi_detail")])
        for i, k in enumerate(("hi_all", "hi_det", "hi_act", "hi_scan")):
            self.hi_filter.setItemText(i, T(k))
        self.hi_exp.setText(T("hi_export"))

    def hi_refresh(self):
        grp = self.hi_filter.currentData()
        ev = [e for e in self.history(2000) if grp in (None, "all") or e.get("ev") in HIST_GROUPS.get(grp, ())][::-1][:1000]
        self.hi_tbl.setRowCount(len(ev))
        for r, e in enumerate(ev):
            for c, val in enumerate((str(e.get("ts", "")), str(e.get("ev", "")), self.ev_text(e) + (f"  ({e['path']})" if e.get("path") else ""))):
                self.hi_tbl.setItem(r, c, QTableWidgetItem(val))
        self.hi_empty.setText("" if ev else T("hi_none"))

    def hi_export(self):
        p, _ = QFileDialog.getSaveFileName(self, T("hi_export"), "rawonix_history.csv", "CSV (*.csv)")
        if not p:
            return
        with open(p, "w", newline="", encoding="utf-8-sig") as fh:
            wr = csv.writer(fh, delimiter=";")
            for r in range(self.hi_tbl.rowCount()):
                wr.writerow([self.hi_tbl.item(r, c).text() for c in range(3)])

    # ---------------------------------------------------------------- Ayarlar
    def _build_settings(self):
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        sc.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        sc.setWidget(body)
        v = QVBoxLayout(body)
        v.setContentsMargins(26, 18, 26, 26)
        v.setSpacing(14)
        self.pg_settings = sc

        f, fv = mktile(self, "st_general")
        row = QHBoxLayout()
        self.st_lang = QPushButton()
        self.st_lang.clicked.connect(self.toggle_lang)
        self.st_theme = QPushButton()
        self.st_theme.clicked.connect(self.toggle_theme)
        row.addWidget(self.st_lang)
        row.addWidget(self.st_theme)
        row.addStretch()
        fv.addLayout(row)
        self.st_acc_l = QLabel()
        fv.addWidget(self.st_acc_l)
        ar = QHBoxLayout()
        self.st_acc = []
        for c_ in X.ACCENTS:
            b_ = QPushButton()
            b_.setFixedSize(30, 30)
            b_.clicked.connect(lambda _=False, c=c_: self.set_accent(c))
            self.st_acc.append((c_, b_))
            ar.addWidget(b_)
        ar.addStretch()
        fv.addLayout(ar)
        v.addWidget(f)

        f, fv = mktile(self, "st_upd")
        self.st_upd_auto = QCheckBox()
        self.st_upd_auto.setChecked(self.settings.value("update_auto", "true") in (True, "true", "True"))
        self.st_upd_auto.toggled.connect(lambda c: self.settings.setValue("update_auto", bool(c)))
        self.st_upd_url = QLineEdit(str(self.settings.value("update_url", "") or ""))
        self.st_upd_url.setPlaceholderText("https://…/rawonix-version.json")
        self.st_upd_url.editingFinished.connect(lambda: self.settings.setValue("update_url", self.st_upd_url.text().strip()))
        self.st_upd_btn = QPushButton()
        self.st_upd_btn.clicked.connect(lambda: self.upd_check(True))
        self.st_upd_note = QLabel()
        self.st_upd_note.setObjectName("muted")
        self.st_upd_note.setWordWrap(True)
        for w_ in (self.st_upd_auto, self.st_upd_url, self.st_upd_note):
            fv.addWidget(w_)
        fv.addWidget(self.st_upd_btn, 0, Qt.AlignmentFlag.AlignLeft)
        v.addWidget(f)

        f, fv = mktile(self, "st_window")
        self.p_tray.setParent(None)
        fv.addWidget(self.p_tray)
        if WIN:
            self.p_auto.setParent(None)
            fv.addWidget(self.p_auto)
        v.addWidget(f)

        f, fv = mktile(self, "st_notif")
        self.st_quiet = QCheckBox()
        self.st_quiet.setChecked(self.settings.value("quiet_on", "false") in (True, "true", "True"))
        self.st_quiet.toggled.connect(lambda c: self.settings.setValue("quiet_on", bool(c)))
        r = QHBoxLayout()
        self.st_q_from, self.st_q_to = QTimeEdit(), QTimeEdit()
        self.st_q_from.setDisplayFormat("HH:mm")
        self.st_q_to.setDisplayFormat("HH:mm")
        self.st_q_from.setTime(QTime.fromString(str(self.settings.value("quiet_from", "23:00")), "HH:mm"))
        self.st_q_to.setTime(QTime.fromString(str(self.settings.value("quiet_to", "07:00")), "HH:mm"))
        self.st_q_from.timeChanged.connect(lambda t: self.settings.setValue("quiet_from", t.toString("HH:mm")))
        self.st_q_to.timeChanged.connect(lambda t: self.settings.setValue("quiet_to", t.toString("HH:mm")))
        self.st_qf_l, self.st_qt_l = QLabel(), QLabel()
        for w_ in (self.st_qf_l, self.st_q_from, self.st_qt_l, self.st_q_to):
            r.addWidget(w_)
        r.addStretch()
        fv.addWidget(self.st_quiet)
        fv.addLayout(r)
        v.addWidget(f)

        f, fv = mktile(self, "st_sched")
        self.st_sch = QCheckBox()
        self.st_sch.setChecked(self.settings.value("sched_on", "false") in (True, "true", "True"))
        self.st_sch.toggled.connect(lambda c: self.settings.setValue("sched_on", bool(c)))
        r = QHBoxLayout()
        self.st_sch_mode = QComboBox()
        for k in ("quick", "deep", "full"):
            self.st_sch_mode.addItem("", k)
        self.st_sch_mode.setCurrentIndex(max(0, self.st_sch_mode.findData(self.settings.value("sched_mode", "quick"))))
        self.st_sch_mode.currentIndexChanged.connect(lambda _=None: self.settings.setValue("sched_mode", self.st_sch_mode.currentData()))
        self.st_sch_time = QTimeEdit()
        self.st_sch_time.setDisplayFormat("HH:mm")
        self.st_sch_time.setTime(QTime.fromString(str(self.settings.value("sched_time", "13:00")), "HH:mm"))
        self.st_sch_time.timeChanged.connect(lambda t: self.settings.setValue("sched_time", t.toString("HH:mm")))
        self.st_sm_l, self.st_sa_l = QLabel(), QLabel()
        for w_ in (self.st_sm_l, self.st_sch_mode, self.st_sa_l, self.st_sch_time):
            r.addWidget(w_)
        r.addStretch()
        self.st_sch_note = QLabel()
        self.st_sch_note.setObjectName("cap")
        fv.addWidget(self.st_sch)
        fv.addLayout(r)
        fv.addWidget(self.st_sch_note)
        v.addWidget(f)

        f, fv = mktile(self, "st_trust")
        self.st_tl = mktable([""] * 2, stretch=0, widths=[0, 150])
        self.st_tl.setMaximumHeight(160)
        self.st_un = QPushButton()
        self.st_un.clicked.connect(self.st_untrust)
        self.st_none = QLabel()
        self.st_none.setObjectName("cap")
        fv.addWidget(self.st_tl)
        fv.addWidget(self.st_none)
        fv.addWidget(self.st_un)
        v.addWidget(f)

        f, fv = mktile(self, "st_maint")
        self.st_cache = QPushButton()
        self.st_cache.clicked.connect(lambda: (self.av_cache.clear(), QMessageBox.information(self, X.APP, T("st_cache_ok"))))
        fv.addWidget(self.st_cache)
        v.addWidget(f)
        v.addStretch()
        self._add_page(sc)

    def _retr_settings(self):
        self.st_lang.setText(T("st_lang"))
        self.st_theme.setText(T("st_theme"))
        self.p_tray.setText(T("st_close"))
        self.st_acc_l.setText(T("st_accent"))
        cur = str(self.settings.value("accent", "") or X.ACCENTS[0]).lower()
        for c_, b_ in self.st_acc:
            b_.setStyleSheet(f"QPushButton{{background:{c_};border-radius:15px;border:3px solid {X.PAL['text'] if c_.lower() == cur else 'transparent'};padding:0;}}")
        self.st_upd_auto.setText(T("st_upd_auto"))
        self.st_upd_btn.setText(T("st_upd_now"))
        self.st_upd_note.setText(T("st_upd_note"))
        self.st_quiet.setText(T("st_quiet"))
        self.st_qf_l.setText(T("st_from"))
        self.st_qt_l.setText(T("st_to"))
        self.st_sch.setText(T("st_sched_on"))
        self.st_sm_l.setText(T("st_mode"))
        self.st_sa_l.setText(T("st_at"))
        for i, k in enumerate(("p_quick", "p_deep", "p_full")):
            self.st_sch_mode.setItemText(i, T(k))
        self.st_sch_note.setText(T("st_sched_note"))
        self.st_tl.setHorizontalHeaderLabels([T("q_orig"), T("q_date")])
        self.st_un.setText(T("st_untrust"))
        self.st_cache.setText(T("st_cache"))
        self.st_refresh()

    def st_refresh(self):
        items = sorted(self.av_ign.d.items())
        self.st_tl.setRowCount(len(items))
        for r, (p, e) in enumerate(items):
            self.st_tl.setItem(r, 0, QTableWidgetItem(p))
            self.st_tl.setItem(r, 1, QTableWidgetItem(datetime.fromtimestamp(e.get("ts", 0)).strftime("%Y-%m-%d %H:%M") if e.get("ts") else "—"))
        self.st_none.setText("" if items else T("st_trust_none"))

    def st_untrust(self):
        r = self.st_tl.currentRow()
        if r >= 0 and self.st_tl.item(r, 0):
            self.av_ign.remove(self.st_tl.item(r, 0).text())
            AV.log_event("trust_removed", path=self.st_tl.item(r, 0).text())
            self.st_refresh()

    # ---------------------------------------------------------------- bildirim + zamanlama
    def quiet_now(self, now=None):
        """Sessiz saat aralığında mıyız? (gece yarısını aşan aralıklar desteklenir)"""
        if self.settings.value("quiet_on", "false") not in (True, "true", "True"):
            return False
        t = (now or datetime.now()).strftime("%H:%M")
        a, b = str(self.settings.value("quiet_from", "23:00")), str(self.settings.value("quiet_to", "07:00"))
        return (a <= t < b) if a <= b else (t >= a or t < b)

    def notify(self, title, msg, critical=False, icon=None):
        """Kritik bildirimler asla bastırılmaz; diğerleri sessiz saatlerde yalnızca geçmişe yazılır."""
        if self.tray is None:
            return False
        if not critical and self.quiet_now():
            AV.log_event("notification_suppressed", msg=msg)
            return False
        self.tray.showMessage(title, msg, icon or (QSystemTrayIcon.MessageIcon.Critical if critical else QSystemTrayIcon.MessageIcon.Information),
                              8000)
        return True

    def sched_due(self, now=None):
        if self.settings.value("sched_on", "false") not in (True, "true", "True"):
            return False
        now = now or datetime.now()
        if str(self.settings.value("sched_last", "")) == now.strftime("%Y-%m-%d"):
            return False
        return now.strftime("%H:%M") >= str(self.settings.value("sched_time", "13:00"))

    def sched_check(self):
        if self.av_worker is None and self.sched_due():
            mode = str(self.settings.value("sched_mode", "quick"))
            self.settings.setValue("sched_last", datetime.now().strftime("%Y-%m-%d"))
            AV.log_event("scheduled_scan", mode=mode)
            self.av_start(mode)
