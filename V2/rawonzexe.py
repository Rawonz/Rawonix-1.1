# -*- coding: utf-8 -*-
"""
Rawonix  -  Disk Analizörü & Temizleyici / Disk Analyzer & Cleaner
Yapımcı / by RawonzExE
Gereksinimler: PyQt6, psutil, send2trash
"""
import sys, os, time, math, heapq, hashlib, csv, json, subprocess, shutil, stat, fnmatch, re, errno
from collections import defaultdict, deque
from datetime import datetime

import psutil
import rawonix_av as AV
import rawonix_update as UPD
from PyQt6.QtCore import (Qt, QThread, pyqtSignal, QTimer, QRectF, QPointF, QElapsedTimer, QSettings, QSize,
                          QEventLoop)
from PyQt6.QtGui import (QPainter, QColor, QFont, QFontMetrics, QLinearGradient, QPainterPath, QPen, QBrush,
                         QIcon, QPixmap, QAction, QKeySequence, QGuiApplication, QPolygonF)
from PyQt6.QtWidgets import (QSizePolicy, QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel,
                             QPushButton, QListWidget, QListWidgetItem, QTabWidget, QTreeWidget, QTreeWidgetItem,
                             QTableWidget, QTableWidgetItem, QHeaderView, QFrame, QProgressBar, QFileDialog,
                             QMessageBox, QLineEdit, QComboBox, QCheckBox, QMenu, QStyledItemDelegate, QStyle,
                             QStyleOptionViewItem, QAbstractItemView, QToolTip, QSystemTrayIcon, QScrollArea, QTabBar, QGraphicsDropShadowEffect)
from PyQt6.QtNetwork import QLocalServer, QLocalSocket

try:
    from send2trash import send2trash
except Exception:  # pragma: no cover
    send2trash = None

WIN = sys.platform.startswith("win")
APP = "Rawonix"
AUTHOR = "RawonzExE"
VERSION = "2.0.0"
# Güncelleme bilgisi dosyasının adresi (JSON). Boşsa denetim kapalıdır; adres Ayarlar'dan da girilebilir.
UPDATE_URL = ""
VAULT_NAME = ".rawonix_yedek"

R_OBJ, R_PCT, R_SORT, R_LOADED, R_STATE = 256, 257, 258, 259, 260

# =========================================================================== i18n
LANG = "tr"
STR = {
    "tr": {
        "sub": "Disk Analizörü & Temizleyici", "by": "YAPIMCI",
        "drives": "DİSKLER", "refresh": "Yenile", "scan": "Diski Tara", "scan_folder": "Klasör Tara",
        "stop": "Durdur",
        "tab_overview": "Genel Bakış", "tab_explorer": "Klasör Gezgini", "tab_treemap": "Harita",
        "tab_types": "Dosya Türleri", "tab_largest": "En Büyük Dosyalar", "tab_search": "Arama",
        "tab_dups": "Kopya Dosyalar", "tab_clean": "Temizlik", "tab_backups": "Yedekler",
        "total": "Toplam Boyut", "used": "Kullanılan", "free": "Boş", "fs": "Dosya Sistemi", "type": "Tür",
        "label": "Disk Adı", "serial": "Seri No", "mount": "Bağlama Noktası", "device": "Aygıt",
        "readonly": "Salt Okunur", "yes": "Evet", "no": "Hayır",
        "dt_fixed": "Sabit Disk", "dt_removable": "Çıkarılabilir Disk", "dt_network": "Ağ Sürücüsü",
        "dt_cdrom": "CD/DVD", "dt_ram": "RAM Disk", "dt_unknown": "Bilinmiyor",
        "phys": "Fiziksel Diskler", "model": "Model", "media": "Ortam", "bus": "Arayüz", "health": "Sağlık",
        "psize": "Boyut", "pserial": "Seri No", "loading": "Yükleniyor…",
        "nophys": "Bilgi alınamadı (Windows PowerShell gerekir).",
        "io": "Disk Etkinliği (canlı)", "read": "Okuma", "write": "Yazma", "totalread": "Toplam okunan",
        "totalwrite": "Toplam yazılan", "scanned_info": "Taranan içerik", "details": "Disk Ayrıntıları",
        "c_name": "Ad", "c_size": "Boyut", "c_pct": "Yüzde", "c_files": "Dosya", "c_dirs": "Klasör",
        "c_mod": "Değiştirilme", "c_path": "Yol", "c_type": "Tür", "c_count": "Adet", "c_ext": "Uzantı",
        "c_state": "Durum",
        "file": "Dosya", "folder": "Klasör", "scanning": "Taranıyor…",
        "scan_done": "Tarama bitti: {0} dosya, {1} klasör, {2} • {3} sn • {4} erişilemeyen",
        "scan_stopped": "Tarama durduruldu (kısmi sonuç).",
        "need_scan": "Önce soldan bir disk seçip taramayı başlatın.",
        "del_backup": "Yedekle ve Sil (önerilen)", "del_bin": "Geri Dönüşüm Kutusu", "del_perm": "Kalıcı Olarak Sil",
        "cancel": "Vazgeç", "delete": "Sil", "delete_perm": "Kalıcı Sil", "confirm_title": "Silme Onayı",
        "confirm_text": "{0} öğe silinecek (toplam {1}).", "more": "… ve {0} öğe daha",
        "mode_hint": "Önerilen seçenek öğeleri silmez, yedek klasörüne taşır; Yedekler sekmesinden geri alabilirsin.",
        "sys_warn": "⚠ Bu öğeler Windows sistem klasörlerinde! Silmek sistemi bozabilir.",
        "del_ok": "{0} öğe silindi, {1} yer açıldı.", "del_err": "Silinemeyen öğeler:",
        "protected": "Bu konum korumalı, silinemez:\n{0}",
        "protected_vault": "Yedek klasörü buradan silinemez. Yedekler sekmesini kullan.",
        "open_loc": "Konumu Aç", "copy_path": "Yolu Kopyala", "props": "Özellikler",
        "show_map": "Haritada Göster", "export": "CSV'ye Aktar", "exported": "Dışa aktarıldı:\n{0}",
        "export_dirs": "Tüm klasör listesini CSV'ye aktar…",
        "search_ph": "Ad ara (joker: *.mp4, rapor*)", "ext_ph": "Uzantı (örn: mp4)", "min_size": "En az",
        "any": "Hepsi", "search_btn": "Ara", "results": "{0} sonuç", "incl_dirs": "Klasörler dahil",
        "dup_btn": "Kopyaları Bul", "dup_min": "En az", "dup_all": "Tüm Kopyaları Sil",
        "dup_sel": "Seçili Kopyaları Sil", "dup_chk": "Tümünü seç", "dup_none": "Seçimi kaldır",
        "dup_hint": "Orijinal dosyalara dokunulmaz; silme işlemi yalnızca KOPYA işaretli dosyalar için çalışır. Silinenler önce yedeğe alınır.",
        "dup_sum": "{0} grup • {1} kopya • kazanılacak alan: {2}",
        "dup_prog": "Karşılaştırılıyor… {0}",
        "dup_confirm": "{0} KOPYA dosya silinecek ({1}).\n{2} orijinal dosyaya dokunulmayacak.",
        "dup_skip": "{0} grup atlandı (orijinal bulunamadı ya da dosya değişmiş).",
        "dup_nothing": "Silinecek kopya bulunamadı.",
        "grp": "{0} kopya × {1}   —   kazanılacak {2}",
        "orig": "ORİJİNAL", "copy": "KOPYA", "sysfile": "SİSTEM",
        "leg_orig": "korunur", "leg_copy": "silinebilir", "leg_sys": "dokunulmaz",
        "make_orig": "Bunu orijinal yap",
        "back": "Üst Klasör", "other": "Diğer küçük öğeler",
        "cat_images": "Görseller", "cat_video": "Videolar", "cat_audio": "Müzik / Ses", "cat_docs": "Belgeler",
        "cat_archives": "Arşiv / Disk İmajı", "cat_code": "Kod / Betik", "cat_apps": "Program / Sistem",
        "cat_other": "Diğer", "cats": "Kategoriler", "exts": "Uzantılar",
        "clean_info": "Güvenle temizlenebilen konumlar. İşaretle ve temizle; her şey önce yedeğe alınır.",
        "calc": "Boyutları Hesapla", "clean_sel": "Seçilenleri Temizle",
        "clean_ok": "Temizlendi: {0} öğe yedeğe alındı ({1}).",
        "clean_confirm": "Seçili konumlardaki içerik temizlenecek.\nÖnce yedek alınacak, istersen Yedekler sekmesinden geri yükleyebilirsin.",
        "clean_busy": "Kullanımda olan {0} öğe atlandı.", "clean_run": "Yedekleniyor ve temizleniyor…",
        "junk_temp": "Kullanıcı geçici dosyaları", "junk_wintemp": "Windows geçici dosyaları",
        "junk_inet": "İnternet önbelleği", "junk_chrome": "Chrome önbelleği", "junk_edge": "Edge önbelleği",
        "junk_wu": "Windows Update indirmeleri", "junk_crash": "Çökme dökümleri", "junk_prefetch": "Prefetch",
        "junk_recycle": "Geri Dönüşüm Kutusu (geri alınamaz!)", "junk_tmp": "Geçici dosyalar (/tmp)",
        "junk_cache": "Kullanıcı önbelleği", "junk_trash": "Çöp kutusu",
        "rb_warn": "Geri Dönüşüm Kutusu boşaltılırsa o içerik geri alınamaz.",
        "bk_info": "Silinen ve temizlenen her şey önce buraya taşınır. Beğenmezsen geri yükleyebilirsin. Yedekler aynı diskte tutulur; bu yüzden yer, yedek silinince tamamen boşalır.",
        "bk_date": "Tarih", "bk_kind": "Tür", "bk_items": "Öğe", "bk_loc": "Konum",
        "bk_restore": "Geri Yükle", "bk_delete": "Yedeği Sil", "bk_open": "Klasörü Aç",
        "bk_sysrestore": "Sistem Geri Yükleme", "bk_retention": "Yedekleri otomatik sil:",
        "bk_never": "Hiçbir zaman", "bk_days": "{0} gün sonra",
        "bk_restored": "{0} öğe geri yüklendi. Güncel görünüm için diski yeniden tara.",
        "bk_restore_err": "Geri yüklenemeyenler:",
        "bk_confirm_restore": "Bu yedekteki {0} öğe özgün konumlarına geri yüklenecek. Devam edilsin mi?",
        "bk_confirm_del": "Bu yedek kalıcı olarak silinecek ve geri getirilemez. Devam edilsin mi?",
        "bk_none": "Henüz yedek yok.", "bk_saved": "Yedeğe taşındı: {0} öğe ({1}). Geri almak için Yedekler sekmesine bak.",
        "kind_manual": "Elle silme", "kind_dups": "Kopya dosyalar", "kind_clean": "Temizlik",
        "bk_sel": "Önce listeden bir yedek seç.", "restored_suffix": " (geri yüklendi)",
        "rp_opt": "Temizlikten ve sistem klasörlerinden silmeden önce Windows geri yükleme noktası oluştur",
        "rp_making": "Sistem geri yükleme noktası oluşturuluyor…",
        "rp_ok": "Geri yükleme noktası oluşturuldu.", "rp_exists": "Bugün zaten bir geri yükleme noktası var.",
        "rp_fail": "Geri yükleme noktası oluşturulamadı (yönetici izni gerekir veya Sistem Koruması kapalı). Dosya yedeği yine de alındı.",
        "m_file": "Dosya", "m_view": "Görünüm", "m_help": "Yardım", "m_exit": "Çıkış", "m_theme": "Tema Değiştir",
        "m_lang": "Dili Değiştir (TR/EN)", "m_about": "Hakkında", "m_admin": "Yönetici olarak yeniden başlat",
        "about_txt": "{0} v{1}\nYapımcı: {2}\n\nDisk analizörü ve temizleyici.\nTüm klasörleri tarar, boyutları gösterir, dosyaları güvenle silmenizi sağlar.",
        "admin_tip": "İpucu: Tüm klasörleri görmek için yönetici olarak çalıştırın.",
        "size_props": "Boyut", "created": "Oluşturulma", "accessed": "Son erişim", "modified": "Değiştirilme",
        "contains": "İçerik", "filesn": "{0} dosya, {1} klasör", "readonly_lbl": "Salt okunur",
        "pu": "Kullanım", "free_of": "{0} boş / {1}", "tip_theme": "Tema", "tip_lang": "Dil",
    },
    "en": {
        "sub": "Disk Analyzer & Cleaner", "by": "CREATED BY",
        "drives": "DRIVES", "refresh": "Refresh", "scan": "Scan Drive", "scan_folder": "Scan Folder",
        "stop": "Stop",
        "tab_overview": "Overview", "tab_explorer": "Folder Explorer", "tab_treemap": "Map",
        "tab_types": "File Types", "tab_largest": "Largest Files", "tab_search": "Search",
        "tab_dups": "Duplicates", "tab_clean": "Cleanup", "tab_backups": "Backups",
        "total": "Total Size", "used": "Used", "free": "Free", "fs": "File System", "type": "Type",
        "label": "Volume Label", "serial": "Serial No", "mount": "Mount Point", "device": "Device",
        "readonly": "Read-only", "yes": "Yes", "no": "No",
        "dt_fixed": "Fixed Disk", "dt_removable": "Removable Disk", "dt_network": "Network Drive",
        "dt_cdrom": "CD/DVD", "dt_ram": "RAM Disk", "dt_unknown": "Unknown",
        "phys": "Physical Disks", "model": "Model", "media": "Media", "bus": "Interface", "health": "Health",
        "psize": "Size", "pserial": "Serial", "loading": "Loading…",
        "nophys": "Unavailable (needs Windows PowerShell).",
        "io": "Disk Activity (live)", "read": "Read", "write": "Write", "totalread": "Total read",
        "totalwrite": "Total written", "scanned_info": "Scanned content", "details": "Drive Details",
        "c_name": "Name", "c_size": "Size", "c_pct": "Percent", "c_files": "Files", "c_dirs": "Folders",
        "c_mod": "Modified", "c_path": "Path", "c_type": "Type", "c_count": "Count", "c_ext": "Extension",
        "c_state": "Status",
        "file": "File", "folder": "Folder", "scanning": "Scanning…",
        "scan_done": "Scan finished: {0} files, {1} folders, {2} • {3} s • {4} inaccessible",
        "scan_stopped": "Scan stopped (partial result).",
        "need_scan": "Pick a drive on the left and start a scan first.",
        "del_backup": "Back Up & Delete (recommended)", "del_bin": "Recycle Bin", "del_perm": "Delete Permanently",
        "cancel": "Cancel", "delete": "Delete", "delete_perm": "Delete Permanently", "confirm_title": "Confirm Deletion",
        "confirm_text": "{0} item(s) will be deleted ({1} total).", "more": "… and {0} more",
        "mode_hint": "The recommended option does not erase anything: items move to the backup folder and can be restored from the Backups tab.",
        "sys_warn": "⚠ These items are inside Windows system folders! Deleting may break the system.",
        "del_ok": "{0} item(s) deleted, {1} freed.", "del_err": "Could not delete:",
        "protected": "This location is protected and cannot be deleted:\n{0}",
        "protected_vault": "The backup folder cannot be deleted from here. Use the Backups tab.",
        "open_loc": "Open Location", "copy_path": "Copy Path", "props": "Properties",
        "show_map": "Show in Map", "export": "Export CSV", "exported": "Exported:\n{0}",
        "export_dirs": "Export full folder list to CSV…",
        "search_ph": "Search name (wildcards: *.mp4, report*)", "ext_ph": "Extension (e.g. mp4)", "min_size": "At least",
        "any": "Any", "search_btn": "Search", "results": "{0} results", "incl_dirs": "Include folders",
        "dup_btn": "Find Duplicates", "dup_min": "At least", "dup_all": "Delete All Copies",
        "dup_sel": "Delete Selected Copies", "dup_chk": "Select all", "dup_none": "Clear selection",
        "dup_hint": "Originals are never touched; deleting only works on files marked COPY. Deleted files are backed up first.",
        "dup_sum": "{0} groups • {1} copies • reclaimable: {2}",
        "dup_prog": "Comparing… {0}",
        "dup_confirm": "{0} COPY file(s) will be deleted ({1}).\n{2} original file(s) stay untouched.",
        "dup_skip": "{0} group(s) skipped (original missing or file changed).",
        "dup_nothing": "No copies to delete.",
        "grp": "{0} copies × {1}   —   reclaimable {2}",
        "orig": "ORIGINAL", "copy": "COPY", "sysfile": "SYSTEM",
        "leg_orig": "kept", "leg_copy": "deletable", "leg_sys": "untouchable",
        "make_orig": "Make this the original",
        "back": "Up", "other": "Other small items",
        "cat_images": "Images", "cat_video": "Videos", "cat_audio": "Music / Audio", "cat_docs": "Documents",
        "cat_archives": "Archives / Disk Images", "cat_code": "Code / Scripts", "cat_apps": "Programs / System",
        "cat_other": "Other", "cats": "Categories", "exts": "Extensions",
        "clean_info": "Locations that are generally safe to clean. Tick and clean; everything is backed up first.",
        "calc": "Calculate Sizes", "clean_sel": "Clean Selected",
        "clean_ok": "Cleaned: {0} item(s) backed up ({1}).",
        "clean_confirm": "The contents of the selected locations will be cleaned.\nA backup is made first; you can restore it from the Backups tab.",
        "clean_busy": "{0} item(s) in use were skipped.", "clean_run": "Backing up and cleaning…",
        "junk_temp": "User temp files", "junk_wintemp": "Windows temp files",
        "junk_inet": "Internet cache", "junk_chrome": "Chrome cache", "junk_edge": "Edge cache",
        "junk_wu": "Windows Update downloads", "junk_crash": "Crash dumps", "junk_prefetch": "Prefetch",
        "junk_recycle": "Recycle Bin (cannot be undone!)", "junk_tmp": "Temp files (/tmp)",
        "junk_cache": "User cache", "junk_trash": "Trash",
        "rb_warn": "Emptying the Recycle Bin cannot be undone.",
        "bk_info": "Everything you delete or clean moves here first. If you change your mind, restore it. Backups stay on the same drive, so space is only fully freed once a backup is deleted.",
        "bk_date": "Date", "bk_kind": "Kind", "bk_items": "Items", "bk_loc": "Location",
        "bk_restore": "Restore", "bk_delete": "Delete Backup", "bk_open": "Open Folder",
        "bk_sysrestore": "System Restore", "bk_retention": "Auto-delete backups:",
        "bk_never": "Never", "bk_days": "after {0} days",
        "bk_restored": "{0} item(s) restored. Rescan the drive to refresh the view.",
        "bk_restore_err": "Could not restore:",
        "bk_confirm_restore": "{0} item(s) in this backup will be restored to their original locations. Continue?",
        "bk_confirm_del": "This backup will be deleted permanently and cannot be recovered. Continue?",
        "bk_none": "No backups yet.", "bk_saved": "Moved to backup: {0} item(s) ({1}). See the Backups tab to undo.",
        "kind_manual": "Manual delete", "kind_dups": "Duplicates", "kind_clean": "Cleanup",
        "bk_sel": "Select a backup from the list first.", "restored_suffix": " (restored)",
        "rp_opt": "Create a Windows restore point before cleanup and before deleting from system folders",
        "rp_making": "Creating system restore point…",
        "rp_ok": "Restore point created.", "rp_exists": "A restore point already exists for today.",
        "rp_fail": "Could not create a restore point (needs administrator rights, or System Protection is off). The file backup was still made.",
        "m_file": "File", "m_view": "View", "m_help": "Help", "m_exit": "Exit", "m_theme": "Toggle Theme",
        "m_lang": "Switch Language (TR/EN)", "m_about": "About", "m_admin": "Restart as Administrator",
        "about_txt": "{0} v{1}\nCreated by {2}\n\nDisk analyzer & cleaner.\nScans folders, shows sizes and lets you delete files safely.",
        "admin_tip": "Tip: run as administrator to see every folder.",
        "size_props": "Size", "created": "Created", "accessed": "Last access", "modified": "Modified",
        "contains": "Contains", "filesn": "{0} files, {1} folders", "readonly_lbl": "Read-only",
        "pu": "Usage", "free_of": "{0} free / {1}", "tip_theme": "Theme", "tip_lang": "Language",
    },
}


STR["tr"].update({'tab_protect': 'Koruma', 'kind_virus': 'Karantina (zararlı şüphesi)', 'p_title_ok': 'Koruma aktif', 'p_title_off': 'Sürekli izleme kapalı', 'p_sub_on': 'Periyodik izleme açık (her ~15 sn: süreçler, yeni dosyalar, USB, başlangıç girdileri). Son kontrol: {0}', 'p_sub_off': 'Otomatik izleme kapalı. Tarama başlatabilirsiniz.', 'p_note': "Not: Rawonix sezgisel bir ek katmandır; Windows Defender'ın yerine geçmez ve her zararlıyı bulacağını garanti etmez. Şüpheli bulguları siz onaylarsınız; hiçbir şey otomatik silinmez.", 'p_guard': 'Sürekli izleme (bilgisayar kapanana kadar)', 'p_tray': 'X ile kapatınca tepsiye küçül (arka planda çalış)', 'p_auto': 'Windows ile birlikte başlat (tepside)', 'p_prof': 'Sistem yükü:', 'p_prof_low': 'Düşük (önerilen)', 'p_prof_bal': 'Dengeli', 'p_prof_fast': 'Hızlı', 'p_quick': 'Hızlı Tarama', 'p_deep': 'Derin Tarama', 'p_full': 'Genel Tarama', 'p_custom': 'Klasör Tara…', 'p_quick_d': 'Kritik yerler + süreçler + başlangıç', 'p_deep_d': 'Kullanıcı profili, programlar, gizli/yeniden adlandırılmış dosyalar', 'p_full_d': 'Tüm sürücüler, tüm dosyalar', 'p_pause': 'Duraklat', 'p_resume': 'Sürdür', 'p_cancel': 'İptal', 'p_idle': 'Hazır', 'p_run': 'Taranıyor…', 'p_done': 'Bitti: {0} dosya tarandı, {1} önbellekten atlandı, {2} bulgu, {3} sn', 'p_cnt': 'Taranan: {0}   Önbellek: {1}   Bulgu: {2}', 'p_col_risk': 'Risk', 'p_col_item': 'Öğe', 'p_col_type': 'Tür', 'p_col_why': 'Neden', 'risk_mal': 'Yüksek risk', 'risk_known': 'Bilinen zararlı', 'risk_sus': 'Şüpheli', 'pk_file': 'Dosya', 'pk_process': 'Süreç', 'pk_startup': 'Başlangıç', 'pk_system': 'Sistem', 'pk_usb': 'USB', 'pk_dir': 'Klasör', 'p_b_q': 'Karantinaya Al', 'p_b_qall': 'Yüksek Riskli Hepsini Al', 'p_b_kill': 'Süreci Sonlandır', 'p_b_open': 'Konumu Aç', 'p_b_def': 'Defender ile Doğrula', 'p_b_ign': 'Güvenli Say', 'p_b_vis': 'Gizli Klasörleri Göster', 'p_q_confirm': '{0} öğe karantinaya alınacak (silinmez; çalıştırılamaz hale getirilip Yedekler sekmesine taşınır, istediğinizde geri yüklenebilir).\n\nDevam?', 'p_q_done': '{0} öğe karantinaya alındı. Geri almak için Yedekler sekmesini kullanın.', 'p_q_skip': 'Sistem klasöründeki öğeler atlandı (güvenlik): {0}', 'p_kill_confirm': 'Bu süreç sonlandırılacak:\n{0}\n\nDevam?', 'p_kill_ok': 'Süreç sonlandırıldı.', 'p_kill_fail': 'Sonlandırılamadı: {0}', 'p_def_run': "Defender'a soruluyor…", 'p_def_clean': 'Defender: tehdit bulunamadı.', 'p_def_threat': 'Defender: TEHDİT bulundu.', 'p_def_na': 'Defender bulunamadı / kullanılamıyor.', 'p_def_err': 'Defender sonucu alınamadı.', 'p_ign_ok': 'Güvenli sayıldı; bir daha raporlanmayacak.', 'p_vis_ok': '{0} klasörün gizli özniteliği kaldırıldı.', 'p_pick': 'Taranacak klasör', 'p_new': '{0} yeni şüpheli öğe bulundu', 'p_new_crit': 'Yüksek riskli öğe bulundu!', 'p_none': 'Seçili öğe yok.', 'p_sig': 'İmza durumu', 'p_det_hdr': 'Gerekçeler:', 'p_hist': 'İşlem geçmişi: {0}', 'tray_title': 'Rawonix arka planda çalışıyor', 'tray_msg': "Koruma sürüyor. Tamamen kapatmak için bildirim alanındaki Rawonix simgesine sağ tıklayıp Çıkış'ı seçin.", 'tray_started': 'Rawonix arka planda başlatıldı.', 'tray_open': "Rawonix'i Aç", 'tray_quick': 'Hızlı Tarama', 'tray_guard': 'Sürekli izleme', 'tray_quit': 'Çıkış', 'tray_tip': 'Rawonix — çalışıyor', 'p_auto_fail': 'Başlangıç ayarı yapılamadı (yetki gerekebilir).'})
STR["en"].update({'tab_protect': 'Protection', 'kind_virus': 'Quarantine (suspected malware)', 'p_title_ok': 'Protection active', 'p_title_off': 'Continuous monitoring is off', 'p_sub_on': 'Periodic monitoring is on (every ~15 s: processes, new files, USB, startup entries). Last check: {0}', 'p_sub_off': 'Automatic monitoring is off. You can start a scan.', 'p_note': 'Note: Rawonix is a heuristic add-on layer; it does not replace Windows Defender and cannot guarantee finding every threat. You approve every finding; nothing is deleted automatically.', 'p_guard': 'Continuous monitoring (until the PC shuts down)', 'p_tray': 'Minimise to tray when closed with X (keep running)', 'p_auto': 'Start with Windows (in tray)', 'p_prof': 'System load:', 'p_prof_low': 'Low (recommended)', 'p_prof_bal': 'Balanced', 'p_prof_fast': 'Fast', 'p_quick': 'Quick Scan', 'p_deep': 'Deep Scan', 'p_full': 'Full Scan', 'p_custom': 'Scan Folder…', 'p_quick_d': 'Critical places + processes + startup', 'p_deep_d': 'User profile, programs, hidden/renamed files', 'p_full_d': 'All drives, all files', 'p_pause': 'Pause', 'p_resume': 'Resume', 'p_cancel': 'Cancel', 'p_idle': 'Ready', 'p_run': 'Scanning…', 'p_done': 'Done: {0} files scanned, {1} skipped (cache), {2} findings, {3} s', 'p_cnt': 'Scanned: {0}   Cached: {1}   Findings: {2}', 'p_col_risk': 'Risk', 'p_col_item': 'Item', 'p_col_type': 'Type', 'p_col_why': 'Why', 'risk_mal': 'High risk', 'risk_known': 'Known malicious', 'risk_sus': 'Suspicious', 'pk_file': 'File', 'pk_process': 'Process', 'pk_startup': 'Startup', 'pk_system': 'System', 'pk_usb': 'USB', 'pk_dir': 'Folder', 'p_b_q': 'Quarantine', 'p_b_qall': 'Quarantine All High-Risk', 'p_b_kill': 'Terminate Process', 'p_b_open': 'Open Location', 'p_b_def': 'Verify with Defender', 'p_b_ign': 'Mark Safe', 'p_b_vis': 'Unhide Folders', 'p_q_confirm': '{0} item(s) will be quarantined (not deleted; made non-executable and moved to the Backups tab, restorable any time).\n\nContinue?', 'p_q_done': '{0} item(s) quarantined. Use the Backups tab to undo.', 'p_q_skip': 'Items in system folders were skipped (safety): {0}', 'p_kill_confirm': 'This process will be terminated:\n{0}\n\nContinue?', 'p_kill_ok': 'Process terminated.', 'p_kill_fail': 'Could not terminate: {0}', 'p_def_run': 'Asking Defender…', 'p_def_clean': 'Defender: no threat found.', 'p_def_threat': 'Defender: THREAT found.', 'p_def_na': 'Defender not found / unavailable.', 'p_def_err': 'Could not get a Defender result.', 'p_ign_ok': 'Marked safe; it will not be reported again.', 'p_vis_ok': 'Unhid {0} folder(s).', 'p_pick': 'Folder to scan', 'p_new': '{0} new suspicious item(s) found', 'p_new_crit': 'High-risk item found!', 'p_none': 'Nothing selected.', 'p_sig': 'Signature', 'p_det_hdr': 'Reasons:', 'p_hist': 'Action history: {0}', 'tray_title': 'Rawonix is running in the background', 'tray_msg': 'Protection is still active. To quit completely, right-click the Rawonix icon in the notification area and choose Exit.', 'tray_started': 'Rawonix started in the background.', 'tray_open': 'Open Rawonix', 'tray_quick': 'Quick Scan', 'tray_guard': 'Continuous monitoring', 'tray_quit': 'Exit', 'tray_tip': 'Rawonix — running', 'p_auto_fail': 'Could not change the startup setting (may need privileges).'})

STR["tr"].update({'tab_dashboard': 'Panel', 'tab_overview': 'Disk Özeti', 'tab_backups': 'Geri Yükleme Merkezi', 'm_restore': 'Geri Yükleme Merkezi', 'm_main': 'Ana', 'm_sec': 'Güvenlik', 'm_disk': 'Disk Analizi', 'h_status': 'Güvenlik durumu', 'h_rt': 'Gerçek zamanlı koruma', 'h_health': 'Sistem sağlığı', 'h_threat': 'Tehdit tespiti', 'h_events': 'Son güvenlik olayları', 'h_actions': 'Hızlı işlemler', 'hd_ok': 'Açık sorun yok', 'hd_mid': 'Dikkat gerekiyor', 'hd_low': 'Koruma sınırlı', 'd_score': 'puan', 'd_checks_sub': '{0} / {1} kontrol başarılı. Yalnızca doğrulanabilen durumlar sayılır.', 'ck_guard': 'Sürekli izleme', 'ck_guard_ok': 'çalışıyor', 'ck_guard_no': 'çalışmıyor', 'ck_def': 'Windows Defender gerçek zamanlı', 'ck_def_ok': 'açık', 'ck_def_no': 'kapalı', 'ck_def_unk': 'doğrulanamadı', 'ck_open': 'Açık bulgular', 'ck_open_ok': 'yok', 'ck_open_n': '{0} öğe inceleme bekliyor', 'ck_scan': 'Son tarama', 'ck_scan_ok': '{0}', 'ago_h': '{0} sa önce', 'ago_d': '{0} gün önce', 'ck_scan_old': '7 günden eski', 'ck_scan_never': 'hiç yapılmadı', 'rt_active': 'Aktif', 'rt_off': 'Kapalı', 'rt_starting': 'Başlıyor…', 'rt_stalled': 'Durdu / yanıt yok', 'rt_desc': 'Süreçleri, yeni dosyaları, USB sürücüleri ve başlangıç girdilerini ~15 sn aralıkla denetler. Çekirdek düzeyinde sürücü koruması DEĞİLDİR.', 'rt_last': 'Son kontrol: {0}', 'def_line': 'Windows Defender: {0}', 'def_checking': 'kontrol ediliyor…', 'def_unknown': 'durum alınamadı', 'def_on': 'gerçek zamanlı koruma açık', 'def_off': 'gerçek zamanlı koruma KAPALI', 'd_cores': '{0} mantıksal çekirdek', 'd_disk': 'Sistem diski', 'd_net': 'Ağ', 'st_open': 'Açık bulgular', 'st_found': 'Toplam tespit (kayıt)', 'st_quar': 'Karantinaya alınan', 'st_scans': 'Tamamlanan tarama', 'qa_quick': 'Hızlı Tarama', 'qa_sc': 'Güvenlik Merkezi', 'qa_disk': 'Disk Analizi', 'qa_clean': 'Temizlik', 'ev_none': 'Henüz güvenlik olayı yok.', 'ev_scan_start': 'Tarama başladı ({0})', 'ev_scan_end': 'Tarama bitti: {0} dosya, {1} bulgu', 'ev_finding': 'Şüpheli bulundu: {0}', 'ev_quar': 'Karantinaya alındı: {0}', 'ev_kill': 'Süreç sonlandırıldı: {0}', 'ev_ign': 'Güvenli sayıldı: {0}', 'ev_trust': 'Güven kararı iptal (dosya değişti): {0}', 'ev_guard_on': 'Sürekli izleme açıldı', 'ev_guard_off': 'Sürekli izleme kapatıldı', 'ev_def': 'Defender doğrulaması: {0} → {1}', 'ev_auto_on': 'Windows ile başlatma açıldı', 'ev_auto_off': 'Windows ile başlatma kapatıldı', 'ev_unhide': '{0} klasör görünür yapıldı', 'ev_err': 'Tarama hatası', 'quit_confirm': 'Sürekli izleme açık. Çıkarsanız koruma durur ve bilgisayar izlenmez.\\n\\nYine de çıkılsın mı?', 'quit_msg': 'Rawonix kapatılıyor — izleme durdu.', 'tray_tip_on': 'Rawonix — izleme aktif', 'tray_tip_off': 'Rawonix — izleme kapalı'})
STR["en"].update({'tab_dashboard': 'Dashboard', 'tab_overview': 'Disk Overview', 'tab_backups': 'Restore Center', 'm_restore': 'Restore Center', 'm_main': 'Main', 'm_sec': 'Security', 'm_disk': 'Disk Analyzer', 'h_status': 'Security status', 'h_rt': 'Real-time protection', 'h_health': 'System health', 'h_threat': 'Threat detection', 'h_events': 'Recent security events', 'h_actions': 'Quick actions', 'hd_ok': 'No open issues', 'hd_mid': 'Attention recommended', 'hd_low': 'Protection is limited', 'd_score': 'score', 'd_checks_sub': '{0} of {1} checks passed. Only verifiable states are counted.', 'ck_guard': 'Continuous monitoring', 'ck_guard_ok': 'running', 'ck_guard_no': 'not running', 'ck_def': 'Windows Defender real-time', 'ck_def_ok': 'on', 'ck_def_no': 'off', 'ck_def_unk': 'could not verify', 'ck_open': 'Open findings', 'ck_open_ok': 'none', 'ck_open_n': '{0} item(s) awaiting review', 'ck_scan': 'Last scan', 'ck_scan_ok': '{0}', 'ago_h': '{0} h ago', 'ago_d': '{0} d ago', 'ck_scan_old': 'older than 7 days', 'ck_scan_never': 'never run', 'rt_active': 'Active', 'rt_off': 'Off', 'rt_starting': 'Starting…', 'rt_stalled': 'Stalled / not responding', 'rt_desc': 'Checks processes, new files, USB drives and startup entries every ~15 s. This is NOT a kernel-level driver.', 'rt_last': 'Last check: {0}', 'def_line': 'Windows Defender: {0}', 'def_checking': 'checking…', 'def_unknown': 'status unavailable', 'def_on': 'real-time protection on', 'def_off': 'real-time protection OFF', 'd_cores': '{0} logical cores', 'd_disk': 'System disk', 'd_net': 'Network', 'st_open': 'Open findings', 'st_found': 'Total detections (log)', 'st_quar': 'Quarantined', 'st_scans': 'Scans completed', 'qa_quick': 'Quick Scan', 'qa_sc': 'Security Center', 'qa_disk': 'Disk Analyzer', 'qa_clean': 'Cleanup', 'ev_none': 'No security events yet.', 'ev_scan_start': 'Scan started ({0})', 'ev_scan_end': 'Scan finished: {0} files, {1} findings', 'ev_finding': 'Suspicious item found: {0}', 'ev_quar': 'Quarantined: {0}', 'ev_kill': 'Process terminated: {0}', 'ev_ign': 'Marked safe: {0}', 'ev_trust': 'Trust revoked (file changed): {0}', 'ev_guard_on': 'Continuous monitoring enabled', 'ev_guard_off': 'Continuous monitoring disabled', 'ev_def': 'Defender check: {0} → {1}', 'ev_auto_on': 'Start with Windows enabled', 'ev_auto_off': 'Start with Windows disabled', 'ev_unhide': '{0} folder(s) unhidden', 'ev_err': 'Scan error', 'quit_confirm': 'Continuous monitoring is on. If you exit, protection stops and the PC is no longer monitored.\\n\\nExit anyway?', 'quit_msg': 'Rawonix is closing — monitoring stopped.', 'tray_tip_on': 'Rawonix — monitoring active', 'tray_tip_off': 'Rawonix — monitoring off'})
STR["tr"].update({'h_more': 'Daha fazla bilgi', 'view_details': 'Ayrıntılar', 'view_all': 'Tümünü Gör', 'search_ph': 'Rawonix içinde ara…', 'sc_last': 'Son tarama', 'sc_prot': 'Koruma durumu', 'qa_full': 'Genel Tarama', 'qs_full': 'Tüm sürücülerde derin tarama', 'qa_procs': 'Süreç Gezgini', 'qs_procs': 'Süreçleri yönet', 'qa_sysmon': 'Sistem İzleyici', 'qs_sysmon': 'Performansı kontrol et', 'qa_net': 'Ağ İzleyici', 'qs_net': 'Bağlantıları izle', 'qa_clean': 'Temizlik', 'qs_clean': 'Yer aç', 'qa_startup': 'Başlangıç Yöneticisi', 'qs_startup': 'Açılış uygulamaları', 'welcome': 'Tekrar hoş geldiniz,', 'welcome_sub': 'Durumunuz aşağıda; yalnızca doğrulanabilen kontroller gösterilir.', 'h_scanner': 'Tehdit Tarayıcı', 'p_custom_d': 'Seçtiğiniz klasör veya sürücü', 'sc_pct': 'İlerleme', 'sc_files': 'İncelenen dosya', 'sc_procs': 'İncelenen süreç', 'sc_threats': 'Bulgu', 'sc_elapsed': 'Geçen süre'})
STR["en"].update({'h_more': 'More Information', 'view_details': 'View Details', 'view_all': 'View All', 'search_ph': 'Search in Rawonix…', 'sc_last': 'Last scan', 'sc_prot': 'Protection status', 'qa_full': 'Full Scan', 'qs_full': 'Deep scan of all drives', 'qa_procs': 'Process Explorer', 'qs_procs': 'Manage processes', 'qa_sysmon': 'System Monitor', 'qs_sysmon': 'Check performance', 'qa_net': 'Network Monitor', 'qs_net': 'Monitor connections', 'qa_clean': 'Cleanup', 'qs_clean': 'Free up space', 'qa_startup': 'Startup Manager', 'qs_startup': 'Startup apps', 'welcome': 'Welcome back,', 'welcome_sub': 'Your status is below; only verifiable checks are shown.', 'h_scanner': 'Threat Scanner', 'p_custom_d': 'A folder or drive you choose', 'sc_pct': 'Progress', 'sc_files': 'Files examined', 'sc_procs': 'Processes examined', 'sc_threats': 'Findings', 'sc_elapsed': 'Elapsed'})
import rawonix_pages as RP
STR["tr"].update({'ago_now': 'şimdi', 'ago_m': '{0} dk önce', 'ev_app_start': 'Rawonix başlatıldı', 'ev_speed': 'Hız testi: ↓{0:.0f} ↑{1:.0f} Mbps', 'p_b_copy': 'Bulguyu Kopyala', 'p_copied': 'Bulgu panoya kopyalandı.', 'live': '● Canlı'})
STR["en"].update({'ago_now': 'just now', 'ago_m': '{0} min ago', 'ev_app_start': 'Rawonix started', 'ev_speed': 'Speed test: ↓{0:.0f} ↑{1:.0f} Mbps', 'p_b_copy': 'Copy Finding', 'p_copied': 'Finding copied to clipboard.', 'live': '● Live'})
STR["tr"].update({'upd_avail': 'Yeni sürüm hazır: Rawonix {0}', 'upd_go': 'İndir ve Kur', 'upd_later': 'Sonra', 'upd_skip': 'Bu sürümü atla', 'upd_none': 'Rawonix güncel ({0}).', 'upd_fail': 'Güncelleme denetlenemedi (adres/bağlantı).', 'upd_nourl': 'Güncelleme adresi ayarlanmamış (Ayarlar > Güncelleme).', 'upd_dl_fail': 'İndirme/doğrulama başarısız: {0}'})
STR["en"].update({'upd_avail': 'New version available: Rawonix {0}', 'upd_go': 'Download and Install', 'upd_later': 'Later', 'upd_skip': 'Skip this version', 'upd_none': 'Rawonix is up to date ({0}).', 'upd_fail': 'Could not check for updates (address/connection).', 'upd_nourl': 'No update address configured (Settings > Updates).', 'upd_dl_fail': 'Download/verification failed: {0}'})
STR["tr"].update({'bell_title': 'Bildirimler', 'bell_read': 'Okundu say', 'bell_empty': 'Bildirim yok.', 'bell_open': '{0} bulgu inceleme bekliyor', 'hash_menu': "Dosya Hash'i / VirusTotal…", 'hash_title': 'Dosya doğrulama', 'hash_copy': 'Hash Kopyala', 'hash_vt': "VirusTotal'da Ara", 'hash_note': "Dosya yüklenmez. \"VirusTotal'da Ara\" tarayıcınızı açar ve yalnızca bu hash değerini o siteye iletir.", 'hash_fail': 'Hash hesaplanamadı.', 'hash_btn': 'Hash / VirusTotal', 'ctx_busy': 'Bir tarama zaten sürüyor; bitince tekrar deneyin.'})
STR["en"].update({'bell_title': 'Notifications', 'bell_read': 'Mark all read', 'bell_empty': 'No notifications.', 'bell_open': '{0} finding(s) awaiting review', 'hash_menu': 'File Hash / VirusTotal…', 'hash_title': 'File check', 'hash_copy': 'Copy Hash', 'hash_vt': 'Search on VirusTotal', 'hash_note': 'The file is not uploaded. "Search on VirusTotal" opens your browser and sends only this hash value to that site.', 'hash_fail': 'Could not compute the hash.', 'hash_btn': 'Hash / VirusTotal', 'ctx_busy': 'A scan is already running; try again when it finishes.'})
STR["tr"].update(RP.P_TR)
STR["en"].update(RP.P_EN)


def up(t):
    return t.replace("i", "İ").replace("ı", "I").upper() if LANG == "tr" else t.upper()


def T(key, *a):
    s = STR.get(LANG, {}).get(key) or STR["en"].get(key, key)
    return s.format(*a) if a else s


# =========================================================================== theme
THEMES = {
    "dark": dict(bg="#080506", panel="#120b0d", panel2="#1d1013", alt="#0d0709", border="#3a1519", text="#f1eaea",
                 muted="#9a8a8c", accent="#e5262b", accent2="#ff4a4f", cyan="#5aa9e6", danger="#ff3b3b",
                 warn="#f5b73b", ok="#3fb97f", sel="#2a1114"),
    "light": dict(bg="#f5f4f2", panel="#ffffff", panel2="#f0eeeb", alt="#faf9f7", border="#dedbd6", text="#1c1d20",
                  muted="#6f737c", accent="#e8590c", accent2="#f06a1f", cyan="#2f80c9", danger="#d93a40",
                  warn="#d99100", ok="#2a9d68", sel="#fde6d8"),
}
_THEMES0 = {k: dict(v) for k, v in THEMES.items()}
PAL = dict(THEMES["dark"])
ACCENTS = ("#e5262b", "#f2711c", "#e8b923", "#22c55e", "#06b6d4", "#3b82f6", "#8b5cf6", "#ec4899")


def _mix(a, b, t):
    ca, cb = QColor(a), QColor(b)
    return QColor(int(ca.red() + (cb.red() - ca.red()) * t), int(ca.green() + (cb.green() - ca.green()) * t),
                  int(ca.blue() + (cb.blue() - ca.blue()) * t)).name()


def apply_accent(hexc):
    """Vurgu rengini temalara uygular. Varsayılan kırmızıda özgün paletler aynen korunur."""
    for k in ("dark", "light"):
        THEMES[k].update(_THEMES0[k])
    if hexc and hexc.lower() not in ("", ACCENTS[0]) and QColor(hexc).isValid():
        d, l = THEMES["dark"], THEMES["light"]
        d.update(accent=hexc, accent2=QColor(hexc).lighter(125).name(), bg=_mix("#070707", hexc, .03), panel=_mix("#0f0f10", hexc, .05),
                 panel2=_mix("#191a1b", hexc, .07), alt=_mix("#0b0b0c", hexc, .04), border=_mix("#262728", hexc, .24), sel=_mix("#101010", hexc, .24))
        l.update(accent=hexc, accent2=QColor(hexc).lighter(115).name(), sel=_mix("#ffffff", hexc, .14))


def is_light():
    return PAL["bg"] == THEMES["light"]["bg"]


def check_png():
    import tempfile
    path = os.path.join(tempfile.gettempdir(), "rawonix_check.png")
    try:
        icon_pm("check", "#ffffff", 14).save(path, "PNG")
    except Exception:
        pass
    return path.replace("\\", "/")


def qss():
    PAL["chk"] = check_png()
    s = """
QWidget{background:%(bg)s;color:%(text)s;font-family:"Segoe UI Variable Text","Segoe UI","Noto Sans",sans-serif;font-size:9.5pt;}
QLabel{background:transparent;}
QLabel#h1{font-size:17pt;font-weight:600;}
QLabel#h2{font-size:10.5pt;font-weight:600;}
QLabel#brand{font-size:14pt;font-weight:700;}
QLabel#muted{color:%(muted)s;}
QLabel#sect{color:%(muted)s;font-size:8pt;font-weight:600;letter-spacing:1px;}
QFrame#sidebar{background:%(panel)s;border-right:1px solid %(border)s;}
QFrame#toolbar{background:%(bg)s;border-bottom:1px solid %(border)s;}
QFrame#titlerow{background:%(bg)s;}
QFrame#hline{background:%(border)s;}
QLabel#live{color:%(ok)s;background:rgba(63,185,127,0.14);border-radius:10px;padding:2px 10px;font-size:8pt;font-weight:700;}
QLabel#badge{background:%(accent)s;color:#ffffff;border-radius:8px;font-size:7pt;font-weight:700;}
QPushButton#wbtn{background:transparent;border:none;border-radius:0;padding:0;}
QPushButton#wbtn:hover{background:%(panel2)s;}
QPushButton#wclose{background:transparent;border:none;border-radius:0;padding:0;}
QPushButton#wclose:hover{background:#d3202a;}
QLineEdit#gsearch{background:%(panel)s;border:1px solid %(border)s;border-radius:10px;padding:7px 12px;}
QLineEdit#gsearch:focus{border-color:%(accent)s;}
QTabBar#subbar{background:transparent;}
QTabBar#subbar::tab{background:transparent;color:%(muted)s;padding:9px 14px;border:none;border-bottom:2px solid transparent;margin-right:2px;}
QTabBar#subbar::tab:hover{color:%(text)s;}
QTabBar#subbar::tab:selected{color:%(text)s;border-bottom:2px solid %(accent)s;font-weight:600;}
QFrame#card{background:%(panel)s;border:1px solid %(border)s;border-radius:8px;}
QFrame#sep{background:%(border)s;max-width:1px;min-width:1px;}
QPushButton{background:%(panel2)s;border:1px solid %(border)s;border-radius:6px;padding:6px 12px;}
QPushButton:hover{background:%(border)s;}
QPushButton:pressed{background:%(sel)s;}
QPushButton:disabled{color:%(muted)s;background:%(panel)s;}
QPushButton#scancard{text-align:left;padding:14px 18px;border-radius:14px;background:%(panel)s;border:1px solid %(border)s;}
QPushButton#scancard:hover{border-color:%(accent)s;}
QPushButton#scancard:disabled{color:%(muted)s;}
QPushButton#primary{background:%(accent)s;border:1px solid %(accent)s;color:#ffffff;font-weight:600;}
QPushButton#primary:hover{background:%(accent2)s;border-color:%(accent2)s;}
QPushButton#primary:disabled{background:%(border)s;border-color:%(border)s;color:%(muted)s;}
QPushButton#danger{background:%(danger)s;border:1px solid %(danger)s;color:#ffffff;font-weight:600;}
QPushButton#danger:hover{background:#f06267;}
QPushButton#danger:disabled{background:%(border)s;border-color:%(border)s;color:%(muted)s;}
QPushButton#ghost{background:transparent;border:1px solid transparent;padding:4px;}
QPushButton#ghost:hover{background:%(panel2)s;}
QTabWidget::pane{border:none;}
QFrame#tile{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 %(panel)s,stop:1 %(alt)s);border:1px solid %(border)s;border-radius:14px;}
QFrame#tile:hover{border-color:%(accent)s;}
QLabel#welcome{font-size:26px;font-weight:700;}
QLabel#kpi{font-size:20pt;font-weight:700;}
QLabel#tt{font-size:11.5pt;font-weight:600;}
QLabel#cap{color:%(muted)s;font-size:9pt;}
QLabel#sech{color:%(muted)s;font-size:8pt;font-weight:700;letter-spacing:1.5px;}
QScrollArea{border:none;background:transparent;}
QScrollArea > QWidget > QWidget{background:transparent;}
QListWidget#nav{background:transparent;border:none;outline:0;}
QListWidget#nav::item{height:36px;margin:1px 10px;padding-left:8px;border-radius:6px;color:%(muted)s;border-left:3px solid transparent;}
QListWidget#nav::item:hover{background:%(panel2)s;color:%(text)s;}
QListWidget#nav::item:selected{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 %(accent)s,stop:1 %(sel)s);color:#ffffff;border-left:3px solid %(accent2)s;font-weight:600;}
QListWidget#drives{border:none;background:transparent;outline:0;}
QListWidget#drives::item{border-radius:8px;margin:2px 10px;}
QListWidget#drives::item:selected{background:%(panel2)s;border:1px solid %(border)s;}
QListWidget#drives::item:hover{background:%(panel2)s;}
QTreeWidget,QTableWidget{background:%(panel)s;border:1px solid %(border)s;border-radius:8px;alternate-background-color:%(alt)s;gridline-color:%(border)s;outline:0;}
QTreeWidget::item,QTableWidget::item{padding:3px;}
QTreeWidget::item:selected,QTableWidget::item:selected{background:%(sel)s;color:%(text)s;}
QTreeWidget::item:hover,QTableWidget::item:hover{background:%(panel2)s;}
QHeaderView::section{background:%(panel)s;color:%(muted)s;border:none;border-bottom:1px solid %(border)s;border-right:1px solid %(border)s;padding:6px 8px;font-weight:600;}
QLineEdit,QComboBox{background:%(panel2)s;border:1px solid %(border)s;border-radius:6px;padding:5px 9px;}
QLineEdit:focus,QComboBox:focus{border:1px solid %(accent)s;}
QComboBox QAbstractItemView{background:%(panel)s;selection-background-color:%(sel)s;border:1px solid %(border)s;outline:0;}
QComboBox::drop-down{border:none;width:22px;}
QCheckBox{spacing:8px;background:transparent;}
QCheckBox::indicator{width:15px;height:15px;border-radius:4px;border:1px solid %(muted)s;background:%(panel2)s;}
QCheckBox::indicator:checked{background:%(accent)s;border-color:%(accent)s;image:url(%(chk)s);}
QTreeView::indicator,QTableView::indicator{width:15px;height:15px;border-radius:4px;border:1px solid %(muted)s;background:%(panel2)s;}
QTreeView::indicator:checked,QTableView::indicator:checked{background:%(accent)s;border-color:%(accent)s;image:url(%(chk)s);}
QScrollBar:vertical{background:transparent;width:11px;margin:2px;}
QScrollBar::handle:vertical{background:%(border)s;border-radius:4px;min-height:30px;}
QScrollBar::handle:vertical:hover{background:%(muted)s;}
QScrollBar:horizontal{background:transparent;height:11px;margin:2px;}
QScrollBar::handle:horizontal{background:%(border)s;border-radius:4px;min-width:30px;}
QScrollBar::add-line,QScrollBar::sub-line{width:0;height:0;}
QScrollBar::add-page,QScrollBar::sub-page{background:transparent;}
QProgressBar{background:%(panel2)s;border:none;border-radius:3px;max-height:6px;text-align:center;}
QProgressBar::chunk{background:%(accent)s;border-radius:3px;}
QMenuBar{background:%(panel)s;color:%(text)s;border-bottom:1px solid %(border)s;}
QMenuBar::item{padding:5px 10px;background:transparent;}
QMenuBar::item:selected{background:%(panel2)s;}
QMenu{background:%(panel)s;border:1px solid %(border)s;padding:4px;}
QMenu::item{padding:6px 22px;border-radius:4px;}
QMenu::item:selected{background:%(sel)s;}
QMenu::separator{height:1px;background:%(border)s;margin:4px 8px;}
QToolTip{background:%(panel2)s;color:%(text)s;border:1px solid %(border)s;padding:5px;}
QStatusBar{background:%(panel)s;border-top:1px solid %(border)s;color:%(muted)s;}
QStatusBar QLabel{color:%(muted)s;}
QMessageBox{background:%(panel)s;}
"""
    return s % PAL


# =========================================================================== icons
def _pl(*pts):
    return QPolygonF([QPointF(x, y) for x, y in pts])


def draw_icon(p, name, x, y, s, col, w=1.7):
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.translate(x, y)
    p.scale(s / 24.0, s / 24.0)
    pen = QPen(QColor(col), w)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    R = QRectF
    if name == "overview":
        for (a, b) in ((3.5, 3.5), (13.5, 3.5), (3.5, 13.5), (13.5, 13.5)):
            p.drawRoundedRect(R(a, b, 7, 7), 1.8, 1.8)
    elif name == "folder":
        p.drawPolygon(_pl((3, 6.5), (9, 6.5), (11, 9), (21, 9), (21, 19), (3, 19)))
    elif name == "map":
        p.drawRoundedRect(R(3, 3, 18, 18), 2, 2)
        p.drawLine(QPointF(13, 3), QPointF(13, 21))
        p.drawLine(QPointF(13, 12), QPointF(21, 12))
    elif name == "pie":
        p.drawEllipse(R(3, 3, 18, 18))
        p.drawLine(QPointF(12, 12), QPointF(12, 3))
        p.drawLine(QPointF(12, 12), QPointF(19.5, 16.5))
    elif name == "file":
        p.drawPolygon(_pl((6, 3), (14, 3), (19, 8), (19, 21), (6, 21)))
        p.drawPolyline(_pl((14, 3), (14, 8), (19, 8)))
    elif name == "sort":
        p.drawLine(QPointF(4, 6), QPointF(20, 6))
        p.drawLine(QPointF(4, 12), QPointF(15, 12))
        p.drawLine(QPointF(4, 18), QPointF(10, 18))
    elif name == "search":
        p.drawEllipse(R(4, 4, 12, 12))
        p.drawLine(QPointF(14.5, 14.5), QPointF(20, 20))
    elif name == "copy":
        p.drawRoundedRect(R(8, 8, 12, 12), 2, 2)
        p.drawPolyline(_pl((15, 8), (15, 5), (5, 5), (5, 15), (8, 15)))
    elif name == "spark":
        p.drawPolygon(_pl((12, 3), (14, 10), (21, 12), (14, 14), (12, 21), (10, 14), (3, 12), (10, 10)))
    elif name == "archive":
        p.drawRoundedRect(R(3, 4, 18, 5), 1.5, 1.5)
        p.drawPolyline(_pl((5, 9), (5, 20), (19, 20), (19, 9)))
        p.drawLine(QPointF(10, 13), QPointF(14, 13))
    elif name == "trash":
        p.drawLine(QPointF(4, 7), QPointF(20, 7))
        p.drawPolyline(_pl((9, 7), (9, 4), (15, 4), (15, 7)))
        p.drawPolyline(_pl((6, 7), (7, 20), (17, 20), (18, 7)))
        p.drawLine(QPointF(10, 11), QPointF(10, 16))
        p.drawLine(QPointF(14, 11), QPointF(14, 16))
    elif name == "play":
        p.drawPolygon(_pl((7, 4.5), (19.5, 12), (7, 19.5)))
    elif name == "stop":
        p.drawRoundedRect(R(6, 6, 12, 12), 2, 2)
    elif name == "refresh":
        p.drawArc(R(4.5, 4.5, 15, 15), 40 * 16, 270 * 16)
        p.drawPolyline(_pl((19, 3.5), (19, 8.5), (14, 8.5)))
    elif name == "undo":
        path = QPainterPath()
        path.moveTo(5, 9)
        path.cubicTo(11, 5, 19, 8, 19, 14)
        path.cubicTo(19, 18, 15, 20, 12, 20)
        p.drawPath(path)
        p.drawPolyline(_pl((9.5, 4.5), (5, 9), (9.5, 12.5)))
    elif name == "export":
        p.drawLine(QPointF(12, 4), QPointF(12, 15))
        p.drawPolyline(_pl((8, 11), (12, 15), (16, 11)))
        p.drawPolyline(_pl((5, 16), (5, 20), (19, 20), (19, 16)))
    elif name == "theme":
        p.drawEllipse(R(4, 4, 16, 16))
        p.setBrush(QColor(col))
        p.drawPie(R(4, 4, 16, 16), 90 * 16, 180 * 16)
    elif name == "globe":
        p.drawEllipse(R(3, 3, 18, 18))
        p.drawEllipse(R(8, 3, 8, 18))
        p.drawLine(QPointF(3, 12), QPointF(21, 12))
    elif name == "drive":
        p.drawRoundedRect(R(3, 7, 18, 10), 2.5, 2.5)
        p.drawLine(QPointF(7, 12), QPointF(11, 12))
        p.setBrush(QColor(col))
        p.drawEllipse(QPointF(17, 12), 1.1, 1.1)
    elif name == "cd":
        p.drawEllipse(R(3.5, 3.5, 17, 17))
        p.drawEllipse(R(9.5, 9.5, 5, 5))
    elif name == "chip":
        p.drawRoundedRect(R(7, 7, 10, 10), 1.5, 1.5)
        for k in (10, 14):
            p.drawLine(QPointF(k, 3.5), QPointF(k, 7))
            p.drawLine(QPointF(k, 17), QPointF(k, 20.5))
            p.drawLine(QPointF(3.5, k), QPointF(7, k))
            p.drawLine(QPointF(17, k), QPointF(20.5, k))
    elif name == "back":
        p.drawPolyline(_pl((15, 5), (8, 12), (15, 19)))
    elif name == "pin":
        p.drawEllipse(R(7, 3.5, 10, 10))
        p.drawPolyline(_pl((8.5, 12), (12, 20.5), (15.5, 12)))
    elif name == "expand":
        p.drawLine(QPointF(5, 12), QPointF(19, 12))
        p.drawLine(QPointF(12, 5), QPointF(12, 19))
    elif name == "check":
        p.drawPolyline(_pl((5, 12.5), (10, 17.5), (19, 7)))
    elif name == "shield":
        p.drawPolygon(_pl((12, 3), (20, 6), (20, 12), (12, 21), (4, 12), (4, 6)))
        p.drawPolyline(_pl((8.5, 12), (11, 14.5), (15.5, 9.5)))
    elif name == "home":
        p.drawPolyline(_pl((3.5, 11), (12, 3.8), (20.5, 11)))
        p.drawPolyline(_pl((5.5, 9.5), (5.5, 20), (18.5, 20), (18.5, 9.5)))
    elif name == "bolt":
        p.drawPolygon(_pl((13.5, 3), (5.5, 13.5), (11.5, 13.5), (10.5, 21), (18.5, 10), (12.5, 10)))
    elif name == "pulse":
        p.drawPolyline(_pl((3, 12), (8, 12), (10.5, 5.5), (13.5, 18.5), (16, 12), (21, 12)))
    elif name == "gear":
        p.drawEllipse(R(9, 9, 6, 6))
        p.drawEllipse(R(6, 6, 12, 12))
        for k in range(8):
            a = math.radians(k * 45)
            p.drawLine(QPointF(12 + math.cos(a) * 6, 12 + math.sin(a) * 6), QPointF(12 + math.cos(a) * 9, 12 + math.sin(a) * 9))
    elif name == "wifi":
        for r_ in (4.5, 8.5, 12.5):
            p.drawArc(R(12 - r_, 18 - r_, 2 * r_, 2 * r_), 45 * 16, 90 * 16)
        p.setBrush(QColor(col))
        p.drawEllipse(QPointF(12, 18.5), 1.3, 1.3)
    elif name == "usb":
        p.drawLine(QPointF(12, 20), QPointF(12, 4.5))
        p.drawPolyline(_pl((9.5, 7), (12, 4), (14.5, 7)))
        p.drawPolyline(_pl((12, 14), (7, 11.5), (7, 9.5)))
        p.drawPolyline(_pl((12, 16.5), (17, 14), (17, 11.5)))
        p.drawEllipse(R(5.4, 6.6, 3.2, 3.2))
        p.drawRect(R(15.4, 8.6, 3.2, 3.2))
    elif name == "rocket":
        p.drawPolygon(_pl((12, 3), (16, 8), (16, 15), (8, 15), (8, 8)))
        p.drawPolyline(_pl((8, 12), (5, 16), (8, 15)))
        p.drawPolyline(_pl((16, 12), (19, 16), (16, 15)))
        p.drawLine(QPointF(12, 17), QPointF(12, 21))
    elif name == "history":
        p.drawEllipse(R(4, 4, 16, 16))
        p.drawPolyline(_pl((12, 8), (12, 12), (15, 14)))
    elif name == "broom":
        p.drawLine(QPointF(19, 4), QPointF(12.5, 11.5))
        p.drawPolygon(_pl((12.5, 11.5), (16, 14.5), (11, 21), (4, 21)))
        p.drawLine(QPointF(8, 15), QPointF(10, 18))
    elif name == "bell":
        path = QPainterPath()
        path.moveTo(5.5, 17.5)
        path.lineTo(18.5, 17.5)
        path.lineTo(17, 15.5)
        path.lineTo(17, 11)
        path.cubicTo(17, 7.5, 14.8, 5.5, 12, 5.5)
        path.cubicTo(9.2, 5.5, 7, 7.5, 7, 11)
        path.lineTo(7, 15.5)
        path.closeSubpath()
        p.drawPath(path)
        p.drawArc(R(10, 17.5, 4, 3.5), 180 * 16, 180 * 16)
    elif name == "dots":
        p.setBrush(QColor(col))
        for yy in (6, 12, 18):
            p.drawEllipse(QPointF(12, yy), 1.5, 1.5)
    elif name == "sun":
        p.drawEllipse(R(8, 8, 8, 8))
        for k in range(8):
            a = math.radians(k * 45)
            p.drawLine(QPointF(12 + math.cos(a) * 6, 12 + math.sin(a) * 6), QPointF(12 + math.cos(a) * 9, 12 + math.sin(a) * 9))
    elif name == "chev_r":
        p.drawPolyline(_pl((9, 5), (16, 12), (9, 19)))
    elif name == "chev_d":
        p.drawPolyline(_pl((5, 9), (12, 16), (19, 9)))
    elif name == "win_min":
        p.drawLine(QPointF(6, 12), QPointF(18, 12))
    elif name == "win_max":
        p.drawRect(R(6.5, 6.5, 11, 11))
    elif name == "win_res":
        p.drawRect(R(6.5, 9, 8.5, 8.5))
        p.drawPolyline(_pl((9, 9), (9, 6.5), (17.5, 6.5), (17.5, 15), (15, 15)))
    elif name == "win_close":
        p.drawLine(QPointF(6.5, 6.5), QPointF(17.5, 17.5))
        p.drawLine(QPointF(17.5, 6.5), QPointF(6.5, 17.5))
    elif name == "scan":
        p.drawPolyline(_pl((4, 9), (4, 4), (9, 4)))
        p.drawPolyline(_pl((15, 4), (20, 4), (20, 9)))
        p.drawPolyline(_pl((20, 15), (20, 20), (15, 20)))
        p.drawPolyline(_pl((9, 20), (4, 20), (4, 15)))
        p.drawLine(QPointF(4, 12), QPointF(20, 12))
    elif name == "lock":
        p.drawRoundedRect(R(5.5, 10.5, 13, 9.5), 2, 2)
        p.drawArc(R(8, 4, 8, 10), 0, 180 * 16)
    p.restore()


ICON_CACHE = {}


def role_color(role):
    return {"text": PAL["text"], "muted": PAL["muted"], "accent": PAL["accent"], "white": "#ffffff",
            "folder": "#e3b04b"}.get(role, role)


def icon_pm(name, color, size=18):
    pm = QPixmap(size * 2, size * 2)
    pm.setDevicePixelRatio(2)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    draw_icon(p, name, 0, 0, size, color)
    p.end()
    return pm


def get_icon(name, role="text", size=18):
    key = (name, role, size)
    ic = ICON_CACHE.get(key)
    if ic is None:
        ic = QIcon()
        ic.addPixmap(icon_pm(name, role_color(role), size), QIcon.Mode.Normal)
        ic.addPixmap(icon_pm(name, PAL["muted"], size), QIcon.Mode.Disabled)
        ICON_CACHE[key] = ic
    return ic


def nav_icon(name):
    ic = QIcon()
    ic.addPixmap(icon_pm(name, PAL["muted"], 20), QIcon.Mode.Normal)
    ic.addPixmap(icon_pm(name, PAL["text"], 20), QIcon.Mode.Active)
    ic.addPixmap(icon_pm(name, "#ffffff", 20), QIcon.Mode.Selected)
    return ic


def draw_logo(p, x, y, size, tile=True):
    """Rawonix logosu (vektör): kalkan + gümüş R + turuncu bıçak. Marka kesinleşince tek yerden değişir."""
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.translate(x, y)
    p.scale(size / 128.0, size / 128.0)
    if tile:
        bg = QPainterPath()
        bg.addRoundedRect(QRectF(3, 3, 122, 122), 28, 28)
        gr = QLinearGradient(0, 0, 0, 128)
        gr.setColorAt(0, QColor("#202328"))
        gr.setColorAt(1, QColor("#0d0e10"))
        p.fillPath(bg, QBrush(gr))
        p.setPen(QPen(QColor("#2d3138"), 1.4))
        p.drawPath(bg)
    org = QColor("#e5262b")
    pen = QPen(org, 6.5)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    sh = QPainterPath()
    sh.moveTo(20, 50)
    sh.lineTo(20, 30)
    sh.lineTo(64, 13)
    sh.lineTo(108, 30)
    sh.lineTo(108, 66)
    sh.quadTo(108, 92, 64, 116)
    p.drawPath(sh)
    sh2 = QPainterPath()
    sh2.moveTo(23, 80)
    sh2.quadTo(34, 98, 64, 116)
    p.drawPath(sh2)
    r = QPainterPath()
    r.setFillRule(Qt.FillRule.OddEvenFill)
    r.moveTo(37, 36)
    r.lineTo(88, 36)
    r.quadTo(107, 36, 107, 53)
    r.quadTo(107, 69, 90, 72)
    r.lineTo(109, 97)
    r.lineTo(87, 97)
    r.lineTo(71, 74)
    r.lineTo(57, 74)
    r.lineTo(57, 97)
    r.lineTo(37, 97)
    r.closeSubpath()
    r.moveTo(57, 50)
    r.lineTo(84, 50)
    r.quadTo(89, 50, 89, 55)
    r.quadTo(89, 60, 84, 60)
    r.lineTo(57, 60)
    r.closeSubpath()
    sg = QLinearGradient(37, 36, 109, 97)
    sg.setColorAt(0, QColor("#f4f5f7"))
    sg.setColorAt(1, QColor("#8f939b"))
    p.setPen(Qt.PenStyle.NoPen)
    p.fillPath(r, QBrush(sg))
    bl = QPainterPath()
    bl.moveTo(21, 104)
    bl.lineTo(95, 61)
    bl.lineTo(95, 68)
    bl.lineTo(62, 78)
    bl.closeSubpath()
    p.fillPath(bl, org)
    p.restore()


def logo_pm(size):
    pm = QPixmap(size * 2, size * 2)
    pm.setDevicePixelRatio(2)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    draw_logo(p, 0, 0, size)
    p.end()
    return pm


def app_icon():
    pm = QPixmap(256, 256)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    draw_logo(p, 0, 0, 256)
    p.end()
    return QIcon(pm)


# =========================================================================== helpers
def human(n):
    n = float(n)
    if n < 1024:
        return f"{int(n)} B"
    for u in ("KB", "MB", "GB", "TB", "PB"):
        n /= 1024
        if n < 1024 or u == "PB":
            return f"{n:.2f} {u}"


def num(n):
    return f"{int(n):,}".replace(",", ".")


def fmt_time(ts):
    try:
        return datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return ""


def lerp_color(c1, c2, t):
    a, b = QColor(c1), QColor(c2)
    return QColor(int(a.red() + (b.red() - a.red()) * t), int(a.green() + (b.green() - a.green()) * t),
                  int(a.blue() + (b.blue() - a.blue()) * t))


def bar_color(pct):
    if pct < 75:
        return QColor(PAL["cyan"])
    if pct < 90:
        return QColor(PAL["warn"])
    return QColor(PAL["danger"])


CATS = {
    "images": ("#d96aa7", "jpg jpeg png gif bmp webp tif tiff svg ico heic heif raw psd ai cr2 nef dng"),
    "video": ("#f0883e", "mp4 mkv avi mov wmv flv webm m4v mpg mpeg ts 3gp vob"),
    "audio": ("#3fb9a8", "mp3 wav flac aac ogg m4a wma opus aiff mid midi"),
    "docs": ("#5a9bd5", "pdf doc docx xls xlsx ppt pptx txt rtf odt ods odp csv md epub mobi json xml html htm log"),
    "archives": ("#9b7fd4", "zip rar 7z tar gz bz2 xz iso img vhd vhdx vmdk cab dmg wim esd"),
    "code": ("#8fbf4d", "py pyc js ts jsx tsx java c cpp h hpp cs go rs php rb swift kt sql sh bat ps1 css lua"),
    "apps": ("#e5535b", "exe dll sys msi msu apk com ocx drv cpl so lib"),
    "other": ("#7d8596", ""),
}
EXT2CAT = {}
for _c, (_col, _exts) in CATS.items():
    for _e in _exts.split():
        EXT2CAT[_e] = _c
DIR_COLORS = ["#4e79a7", "#59a14f", "#b07aa1", "#e15759", "#76b7b2", "#edc948", "#ff9da7", "#9c755f", "#f28e2b",
              "#86bcb6"]


def ext_of(name):
    i = name.rfind(".")
    return name[i + 1:].lower() if 0 < i < len(name) - 1 else ""


def cat_of(name):
    return EXT2CAT.get(ext_of(name), "other")


class Node:
    __slots__ = ("name", "path", "parent", "dirs", "files", "size", "nfiles", "ndirs", "mtime")
    isdir = True

    def __init__(self, name, path, parent, mtime=0):
        self.name, self.path, self.parent, self.mtime = name, path, parent, mtime
        self.dirs, self.files = [], []
        self.size = self.nfiles = self.ndirs = 0


class FileE:
    __slots__ = ("name", "parent", "size", "mtime")
    isdir = False
    nfiles = 0
    ndirs = 0

    def __init__(self, name, parent, size, mtime):
        self.name, self.parent, self.size, self.mtime = name, parent, size, mtime

    @property
    def path(self):
        return os.path.join(self.parent.path, self.name)


def iter_nodes(root, skip_vault=False):
    st = [root]
    while st:
        n = st.pop()
        yield n
        st.extend(d for d in n.dirs if not (skip_vault and d.name == VAULT_NAME))


def remove_from_model(o):
    p = o.parent
    if p is None:
        return
    if o.isdir:
        p.dirs.remove(o)
        size, nf, nd = o.size, o.nfiles, o.ndirs + 1
    else:
        p.files.remove(o)
        size, nf, nd = o.size, 1, 0
    a = p
    while a:
        a.size -= size
        a.nfiles -= nf
        a.ndirs -= nd
        a = a.parent


def _sys_prefixes():
    if not WIN:
        return []
    e = os.environ
    L = [e.get("SystemRoot", r"C:\Windows"), e.get("ProgramFiles", r"C:\Program Files"),
         e.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
    return [os.path.normcase(x).rstrip("\\/") + "\\" for x in L if x]


SYS_PREFIXES = _sys_prefixes()


def is_system_path(path):
    p = os.path.normcase(path) + "\\"
    return any(p.startswith(pre) for pre in SYS_PREFIXES)


def is_protected(path):
    p = os.path.normcase(os.path.abspath(path)).rstrip("\\/")
    if WIN:
        drive, rest = os.path.splitdrive(p)
        if not rest:
            return True
        win = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")).rstrip("\\/")
        prot = {win, win + r"\system32", win + r"\syswow64", win + r"\winsxs",
                os.path.normcase(os.environ.get("ProgramFiles", r"C:\Program Files")),
                os.path.normcase(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
                drive + r"\users", drive + r"\programdata", drive + r"\system volume information",
                drive + r"\$recycle.bin", os.path.normcase(os.environ.get("USERPROFILE", r"C:\Users"))}
        return p in prot
    return p in ("", "/", "/usr", "/bin", "/etc", "/home", "/var", "/boot", "/lib", "/sbin", os.path.expanduser("~"))


def in_vault(path):
    return VAULT_NAME in path.replace("\\", "/").split("/")


def rmtree_force(path):
    def h(func, p, *_):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except Exception:
            pass
    try:
        shutil.rmtree(path, onexc=h)
    except TypeError:
        shutil.rmtree(path, onerror=h)


def open_location(path, select=True):
    try:
        if WIN:
            if select:
                subprocess.Popen(f'explorer /select,"{os.path.normpath(path)}"')
            else:
                subprocess.Popen(f'explorer "{os.path.normpath(path)}"')
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-R", path] if select else ["open", path])
        else:
            subprocess.Popen(["xdg-open", (os.path.dirname(path) if select else path) or "/"])
    except Exception:
        pass


def sha256_file(path):
    return AV.sha256_file(path)


def hash_file(path, limit=None, ctl=None):
    h = hashlib.blake2b(digest_size=16)
    try:
        with open(path, "rb") as f:
            if limit:
                h.update(f.read(limit))
            else:
                while True:
                    if ctl is not None and ctl.cancel:
                        return None
                    b = f.read(1 << 20)
                    if not b:
                        break
                    h.update(b)
        return h.digest()
    except Exception:
        return None


_COPY_RE = re.compile(r"(\(\d+\)|[\s_\-]copy\b|\bcopy of\b|[\s_\-]kopya\b|\bkopyası\b|\bkopya\b)", re.I)
_JUNK_LOC = ("\\temp\\", "/tmp/", "\\downloads\\", "\\indirilenler\\", "/downloads/", "\\cache\\", "/cache/",
             "recycle", "\\appdata\\local\\temp")


def orig_key(f):
    p = f.path.lower()
    return (bool(_COPY_RE.search(f.name)), any(s in p for s in _JUNK_LOC), f.mtime, p.count(os.sep), len(p))


def pick_original(group):
    prot = [f for f in group if is_system_path(f.path)]
    if prot:
        return prot[0]
    return min(group, key=orig_key)


# =========================================================================== backup vault
def mount_of(path):
    p = os.path.abspath(path)
    while not os.path.ismount(p):
        n = os.path.dirname(p)
        if n == p:
            break
        p = n
    return p


def vault_root_for(path):
    ov = os.environ.get("RAWONIX_VAULT_DIR")
    if ov:
        os.makedirs(ov, exist_ok=True)
        return ov
    root = os.path.join(mount_of(path), VAULT_NAME)
    try:
        os.makedirs(root, exist_ok=True)
        if WIN:
            try:
                import ctypes
                ctypes.windll.kernel32.SetFileAttributesW(root, 0x2)
            except Exception:
                pass
        return root
    except OSError:
        fb = os.path.join(os.path.expanduser("~"), VAULT_NAME)
        os.makedirs(fb, exist_ok=True)
        return fb


def all_vault_roots():
    roots = set()
    ov = os.environ.get("RAWONIX_VAULT_DIR")
    if ov:
        if os.path.isdir(ov):
            roots.add(ov)
        return sorted(roots)
    try:
        for p in psutil.disk_partitions(all=False):
            r = os.path.join(p.mountpoint, VAULT_NAME)
            if os.path.isdir(r):
                roots.add(r)
    except Exception:
        pass
    fb = os.path.join(os.path.expanduser("~"), VAULT_NAME)
    if os.path.isdir(fb):
        roots.add(fb)
    return sorted(roots)


def _move_in(src, dst):
    """Aynı diskte yeniden adlandırma; farklı diskte kopyala+sil. (kopyalandı mı?, kalıntı var mı?)"""
    try:
        os.replace(src, dst)
        return False
    except OSError as e:
        if e.errno != errno.EXDEV:
            raise
    isd = os.path.isdir(src) and not os.path.islink(src)
    try:
        if isd:
            shutil.copytree(src, dst, symlinks=True)
        else:
            shutil.copy2(src, dst)
    except Exception:
        if os.path.exists(dst):
            rmtree_force(dst) if os.path.isdir(dst) else os.remove(dst)
        raise
    if isd:
        rmtree_force(src)
    else:
        os.remove(src)
    return True


def backup_move(items, kind, prog=None, defang=False, meta=None):
    """items: [(path,size,isdir)]. Dosyaları silmez; yedek kasasına taşır. -> (ok_paths, errs)"""
    sid = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + kind
    sessions, ok, errs = {}, [], []
    for n, (path, size, isdir) in enumerate(items):
        if prog and n % 4 == 0:
            prog(f"{n}/{len(items)}  {os.path.basename(path)}")
        try:
            root = vault_root_for(path)
            if root not in sessions:
                sdir = os.path.join(root, sid)
                os.makedirs(os.path.join(sdir, "data"), exist_ok=True)
                sessions[root] = (sdir, [])
            sdir, entries = sessions[root]
            stored = f"{len(entries):05d}_{os.path.basename(path)}" + (".rqx" if defang else "")
            digest = sha256_file(path) if (defang and not isdir) else None
            dst = os.path.join(sdir, "data", stored)
            try:
                mtime = os.lstat(path).st_mtime
            except OSError:
                mtime = 0
            _move_in(path, dst)
            entries.append(dict(orig=os.path.abspath(path), stored=stored, size=size, isdir=isdir, mtime=mtime,
                                sha256=digest, meta=(meta or {}).get(path)))
            ok.append(path)
            if os.path.lexists(path):
                errs.append(f"{path}\n   (tamamen taşınamadı / not fully moved)")
        except Exception as e:  # noqa
            errs.append(f"{path}\n   {e}")
    for root, (sdir, entries) in sessions.items():
        if entries:
            with open(os.path.join(sdir, "manifest.json"), "w", encoding="utf-8") as f:
                json.dump(dict(id=sid, kind=kind, created=time.time(), entries=entries), f, ensure_ascii=False)
        else:
            rmtree_force(sdir)
    return ok, errs


def list_backups(ctl=None):
    out = []
    for root in all_vault_roots():
        try:
            names = os.listdir(root)
        except OSError:
            continue
        for n in names:
            mf = os.path.join(root, n, "manifest.json")
            if os.path.isfile(mf):
                try:
                    with open(mf, encoding="utf-8") as f:
                        m = json.load(f)
                except Exception:
                    continue
                m["dir"] = os.path.join(root, n)
                m["root"] = root
                m["total"] = sum(e.get("size", 0) for e in m.get("entries", []))
                out.append(m)
    out.sort(key=lambda m: m.get("created", 0), reverse=True)
    return out


def restore_backup(sdir, ctl=None, only=None):
    mf = os.path.join(sdir, "manifest.json")
    with open(mf, encoding="utf-8") as f:
        m = json.load(f)
    left, errs, done = [], [], 0
    for i, e in enumerate(m.get("entries", [])):
        if only is not None and e["stored"] != only:
            left.append(e)
            continue
        src = os.path.join(sdir, "data", e["stored"])
        if not os.path.lexists(src):
            continue
        dst = e["orig"]
        if ctl is not None:
            ctl.prog.emit(f"{i}/{len(m['entries'])}  {os.path.basename(dst)}")
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.lexists(dst):
                base, ext = os.path.splitext(dst)
                k, cand = 1, base + T("restored_suffix") + ext
                while os.path.lexists(cand):
                    k += 1
                    cand = f"{base}{T('restored_suffix')} {k}{ext}"
                dst = cand
            if e.get("sha256") and not e.get("isdir") and sha256_file(src) != e["sha256"]:
                raise RuntimeError("bütünlük doğrulaması başarısız / integrity check failed (SHA-256)")
            _move_in(src, dst)
            done += 1
        except Exception as ex:  # noqa
            left.append(e)
            errs.append(f"{dst}\n   {ex}")
    if left:
        m["entries"] = left
        with open(mf, "w", encoding="utf-8") as f:
            json.dump(m, f, ensure_ascii=False)
    else:
        rmtree_force(sdir)
    return done, errs


def quarantine_delete(sdir, stored):
    """Karantinadaki TEK dosyayı kalıcı siler (çağıran onay almalıdır)."""
    mf = os.path.join(sdir, "manifest.json")
    with open(mf, encoding="utf-8") as f:
        m = json.load(f)
    keep = []
    for e in m.get("entries", []):
        if e["stored"] == stored:
            p = os.path.join(sdir, "data", stored)
            if os.path.lexists(p):
                rmtree_force(p) if os.path.isdir(p) else os.remove(p)
        else:
            keep.append(e)
    if keep:
        m["entries"] = keep
        with open(mf, "w", encoding="utf-8") as f:
            json.dump(m, f, ensure_ascii=False)
    else:
        rmtree_force(sdir)


def purge_old(days, ctl=None):
    if days <= 0:
        return 0
    n = 0
    lim = time.time() - days * 86400
    for m in list_backups():
        if m.get("kind") == "virus":  # karantina otomatik silinmez (yalnızca kullanıcı onayıyla)
            continue
        if m.get("created", 0) < lim:
            rmtree_force(m["dir"])
            n += 1
    return n


def create_restore_point(desc="Rawonix"):
    """Windows geri yükleme noktası. -> (ok, mesaj)"""
    if not WIN:
        return None, ""
    try:
        ps = f"Checkpoint-Computer -Description '{desc}' -RestorePointType MODIFY_SETTINGS"
        r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                           capture_output=True, text=True, timeout=180, creationflags=0x08000000)
        return r.returncode == 0, ((r.stdout or "") + (r.stderr or "")).strip()
    except Exception as e:  # noqa
        return False, str(e)


# =========================================================================== drives
def win_volume_info(root):
    import ctypes
    k = ctypes.windll.kernel32
    nb, fb = ctypes.create_unicode_buffer(261), ctypes.create_unicode_buffer(261)
    ser, ml, fl = ctypes.c_uint32(), ctypes.c_uint32(), ctypes.c_uint32()
    ok = k.GetVolumeInformationW(root, nb, 261, ctypes.byref(ser), ctypes.byref(ml), ctypes.byref(fl), fb, 261)
    typ = k.GetDriveTypeW(root)
    names = {2: "removable", 3: "fixed", 4: "network", 5: "cdrom", 6: "ram"}
    s = ser.value
    return (nb.value if ok else ""), (f"{s >> 16:04X}-{s & 0xFFFF:04X}" if ok else ""), names.get(typ, "unknown")


def get_drives(ctl=None):
    if WIN:
        try:
            import ctypes
            ctypes.windll.kernel32.SetErrorMode(1)
        except Exception:
            pass
    res = []
    for p in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(p.mountpoint)
        except Exception:
            continue
        d = dict(mount=p.mountpoint, device=p.device, fs=p.fstype, opts=p.opts, total=u.total, used=u.used,
                 free=u.free, percent=u.percent, label="", serial="", dtype="fixed")
        if WIN:
            try:
                d["label"], d["serial"], d["dtype"] = win_volume_info(p.mountpoint)
            except Exception:
                pass
        elif "loop" in p.device:
            continue
        res.append(d)
    return res


def get_physical_disks(ctl=None):
    out = []
    if WIN:
        try:
            cmd = ["powershell", "-NoProfile", "-Command",
                   "Get-PhysicalDisk | Select-Object FriendlyName,MediaType,BusType,Size,HealthStatus,SerialNumber | ConvertTo-Json -Compress"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, creationflags=0x08000000)
            data = json.loads(r.stdout)
            out = [data] if isinstance(data, dict) else data
        except Exception:
            out = []
    return out


# =========================================================================== threads
class Scanner(QThread):
    progress = pyqtSignal(int, int, str)
    done = pyqtSignal(object, float, int, bool)

    def __init__(self, path):
        super().__init__()
        self.path = path
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        t0 = time.time()
        root = Node(self.path, self.path, None)
        stack, order = [root], []
        nf = nb = errs = 0
        last = 0.0
        while stack and not self._stop:
            node = stack.pop()
            order.append(node)
            try:
                with os.scandir(node.path) as it:
                    for e in it:
                        try:
                            if e.is_symlink():
                                continue
                            st = e.stat(follow_symlinks=False)
                            if e.is_dir(follow_symlinks=False):
                                if WIN and getattr(st, "st_file_attributes", 0) & 0x400:
                                    continue
                                d = Node(e.name, e.path, node, st.st_mtime)
                                node.dirs.append(d)
                                stack.append(d)
                            else:
                                node.files.append(FileE(e.name, node, st.st_size, st.st_mtime))
                                nf += 1
                                nb += st.st_size
                        except OSError:
                            errs += 1
            except OSError:
                errs += 1
            now = time.time()
            if now - last > 0.12:
                last = now
                self.progress.emit(nf, nb, node.path)
        for n in reversed(order):
            s = 0
            for f in n.files:
                s += f.size
            nf_ = len(n.files)
            nd = len(n.dirs)
            for d in n.dirs:
                s += d.size
                nf_ += d.nfiles
                nd += d.ndirs
            n.size, n.nfiles, n.ndirs = s, nf_, nd
        self.done.emit(root, time.time() - t0, errs, self._stop)


class Worker(QThread):
    result = pyqtSignal(object)
    prog = pyqtSignal(str)

    def __init__(self, fn):
        super().__init__()
        self.fn = fn
        self.cancel = False

    def run(self):
        try:
            r = self.fn(self)
        except Exception as e:  # noqa
            r = e
        self.result.emit(r)


# =========================================================================== widgets
class Splash(QWidget):
    done = pyqtSignal()
    NAME = APP
    TOTAL = 4.0

    def __init__(self):
        super().__init__(None, Qt.WindowType.FramelessWindowHint | Qt.WindowType.WindowStaysOnTopHint |
                         Qt.WindowType.SplashScreen)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.resize(780, 440)
        scr = QGuiApplication.primaryScreen().availableGeometry()
        self.move(scr.center().x() - self.width() // 2, scr.center().y() - self.height() // 2)
        self.clock = QElapsedTimer()
        self.clock.start()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(16)
        self._t_override = None

    def tick(self):
        t = self.clock.elapsed() / 1000
        if t > self.TOTAL - 0.4:
            self.setWindowOpacity(max(0.0, (self.TOTAL - t) / 0.4))
        if t >= self.TOTAL:
            self.timer.stop()
            self.done.emit()
            return
        self.update()

    @staticmethod
    def ease(x):
        x = max(0.0, min(1.0, x))
        return 1 - (1 - x) ** 3

    def paintEvent(self, _):
        D = THEMES["dark"]
        t = self._t_override if self._t_override is not None else self.clock.elapsed() / 1000
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        W, H = self.width(), self.height()
        r = QRectF(20, 20, W - 40, H - 40)
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(8):
            p.setBrush(QColor(0, 0, 0, 9))
            p.drawRoundedRect(r.adjusted(-i * 1.5, -i * 1.5 + 4, i * 1.5, i * 1.5 + 4), 16 + i, 16 + i)
        path = QPainterPath()
        path.addRoundedRect(r, 14, 14)
        p.fillPath(path, QColor(D["bg"]))
        p.setClipPath(path)
        # nokta ızgarası
        fade = self.ease(t / 0.9)
        cx, cy = r.center().x(), r.center().y()
        maxd = math.hypot(r.width() / 2, r.height() / 2)
        p.setPen(Qt.PenStyle.NoPen)
        gx = int(r.x()) + 13
        while gx < r.right():
            gy = int(r.y()) + 13
            while gy < r.bottom():
                d = math.hypot(gx - cx, gy - cy) / maxd
                a = int(46 * max(0.0, 1 - d * 1.15) * fade)
                if a > 0:
                    p.setBrush(QColor(255, 255, 255, a))
                    p.drawEllipse(QPointF(gx, gy), 1.1, 1.1)
                gy += 26
            gx += 26
        p.setClipping(False)
        p.setPen(QPen(QColor(D["border"]), 1))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(r, 14, 14)
        p.setClipPath(path)

        # uygulama adı
        font = QFont()
        font.setFamilies(["Segoe UI Variable Display", "Segoe UI", "Inter", "Noto Sans"])
        font.setPointSize(68)
        font.setWeight(QFont.Weight.DemiBold)
        p.setFont(font)
        fm = QFontMetrics(font)
        name = self.NAME
        widths = [fm.horizontalAdvance(c) for c in name]
        total_w = sum(widths)
        x0 = (W - total_w) / 2
        base = H / 2 - 6
        x = x0
        for i, ch in enumerate(name):
            a = self.ease((t - (0.3 + i * 0.09)) / 0.35)
            if a > 0:
                col = QColor(D["accent"] if i == len(name) - 1 else "#f1f3f7")
                col.setAlphaF(a)
                p.setPen(col)
                p.drawText(QPointF(x, base + (1 - a) * 20), ch)
            x += widths[i]
        # çizgi
        lp = self.ease((t - 1.1) / 0.7)
        if lp > 0:
            pen = QPen(QColor(D["accent"]), 3)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            y = base + 16
            p.drawLine(QPointF(x0 + 4, y), QPointF(x0 + 4 + (total_w - 8) * lp, y))
        # yapımcı
        ca = self.ease((t - 1.8) / 0.6)
        if ca > 0:
            f1 = QFont()
            f1.setFamilies(["Segoe UI", "Noto Sans"])
            f1.setPointSize(9)
            f1.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 3)
            f2 = QFont()
            f2.setFamilies(["Segoe UI Variable Display", "Segoe UI", "Noto Sans"])
            f2.setPointSize(19)
            f2.setWeight(QFont.Weight.DemiBold)
            lab = T("by")
            w1 = QFontMetrics(f1).horizontalAdvance(lab)
            w2 = QFontMetrics(f2).horizontalAdvance(AUTHOR)
            gap = 16
            sx = (W - (w1 + gap + w2)) / 2
            y = base + 70 + (1 - ca) * 10
            c1 = QColor(D["muted"])
            c1.setAlphaF(ca)
            p.setFont(f1)
            p.setPen(c1)
            p.drawText(QPointF(sx, y - 2), lab)
            c2 = QColor("#ffffff")
            c2.setAlphaF(ca)
            p.setFont(f2)
            p.setPen(c2)
            p.drawText(QPointF(sx + w1 + gap, y), AUTHOR)
        # ilerleme
        pr = min(1.0, t / (self.TOTAL - 0.5))
        bx, bw, by = r.x() + 56, r.width() - 112, r.bottom() - 54
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(255, 255, 255, 22))
        p.drawRoundedRect(QRectF(bx, by, bw, 3), 1.5, 1.5)
        p.setBrush(QColor(D["accent"]))
        p.drawRoundedRect(QRectF(bx, by, bw * pr, 3), 1.5, 1.5)
        p.setPen(QColor(D["muted"]))
        f3 = QFont()
        f3.setFamilies(["Segoe UI", "Noto Sans"])
        f3.setPointSize(9)
        p.setFont(f3)
        p.drawText(QRectF(bx, by + 10, bw, 20), Qt.AlignmentFlag.AlignLeft,
                   f"{T('sub')}   ·   {T('loading')} {int(pr * 100)}%")
        p.drawText(QRectF(bx, by + 10, bw, 20), Qt.AlignmentFlag.AlignRight, f"v{VERSION}")
        p.end()


class BarDelegate(QStyledItemDelegate):
    def paint(self, p, opt, idx):
        pct = idx.data(R_PCT)
        if pct is None:
            return super().paint(p, opt, idx)
        o = QStyleOptionViewItem(opt)
        self.initStyleOption(o, idx)
        o.text = ""
        st = o.widget.style() if o.widget else QApplication.style()
        st.drawControl(QStyle.ControlElement.CE_ItemViewItem, o, p, o.widget)
        r = QRectF(opt.rect).adjusted(6, 7, -6, -7)
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(PAL["border"]))
        p.drawRoundedRect(r, 3, 3)
        w = r.width() * max(0.0, min(1.0, pct / 100))
        if pct > 0:
            c = QColor(PAL["cyan"])
            p.setBrush(c)
            p.drawRoundedRect(QRectF(r.x(), r.y(), max(w, 3), r.height()), 3, 3)
        p.setPen(QColor(PAL["text"]))
        f = p.font()
        f.setPointSizeF(max(7.0, f.pointSizeF() - 1.5))
        p.setFont(f)
        p.drawText(QRectF(opt.rect).adjusted(6, 0, -6, 0), Qt.AlignmentFlag.AlignCenter, f"{pct:.1f}%")
        p.restore()


class SItem(QTableWidgetItem):
    def __lt__(self, o):
        a, b = self.data(R_SORT), o.data(R_SORT)
        if a is None or b is None:
            return super().__lt__(o)
        return a < b


class TItem(QTreeWidgetItem):
    def __lt__(self, o):
        tw = self.treeWidget()
        c = tw.sortColumn() if tw else 0
        a, b = self.data(c, R_SORT), o.data(c, R_SORT)
        if a is None:
            a = "" if c == 0 else -1
        if b is None:
            b = "" if c == 0 else -1
        try:
            return a < b
        except TypeError:
            return False


class DriveCard(QWidget):
    def __init__(self, d):
        super().__init__()
        self.d = d
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setFixedHeight(76)
        self.setStyleSheet("background:transparent;")

    def paintEvent(self, _):
        d = self.d
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        icons = {"fixed": "drive", "removable": "drive", "network": "globe", "cdrom": "cd", "ram": "chip"}
        draw_icon(p, icons.get(d["dtype"], "drive"), 12, 11, 22, PAL["muted"])
        f = QFont()
        f.setPointSizeF(10.5)
        f.setWeight(QFont.Weight.DemiBold)
        p.setFont(f)
        p.setPen(QColor(PAL["text"]))
        name = d["mount"].rstrip("\\") if WIN else d["mount"]
        if d["label"]:
            name += f"  {d['label']}"
        fm = QFontMetrics(f)
        p.drawText(QRectF(42, 7, self.width() - 100, 22), Qt.AlignmentFlag.AlignVCenter,
                   fm.elidedText(name, Qt.TextElideMode.ElideRight, self.width() - 100))
        p.setPen(QColor(PAL["muted"]))
        f2 = QFont()
        f2.setPointSizeF(8.5)
        p.setFont(f2)
        p.drawText(QRectF(42, 28, self.width() - 52, 18), Qt.AlignmentFlag.AlignVCenter,
                   T("free_of", human(d["free"]), human(d["total"])))
        p.setPen(QColor(PAL["text"]))
        p.drawText(QRectF(0, 7, self.width() - 12, 22), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                   f"{d['percent']:.0f}%")
        r = QRectF(14, 56, self.width() - 28, 5)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(PAL["border"]))
        p.drawRoundedRect(r, 2.5, 2.5)
        p.setBrush(bar_color(d["percent"]))
        p.drawRoundedRect(QRectF(r.x(), r.y(), max(3, r.width() * d["percent"] / 100), r.height()), 2.5, 2.5)


class Donut(QWidget):
    def __init__(self):
        super().__init__()
        self.pct, self.text, self.sub = 0.0, "", ""
        self.setMinimumSize(200, 200)

    def set(self, pct, text, sub):
        self.pct, self.text, self.sub = pct, text, sub
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        s = min(self.width(), self.height()) - 28
        r = QRectF((self.width() - s) / 2, (self.height() - s) / 2, s, s)
        p.setPen(QPen(QColor(PAL["border"]), 14))
        p.drawArc(r, 0, 360 * 16)
        pen = QPen(bar_color(self.pct), 14)
        pen.setCapStyle(Qt.PenCapStyle.FlatCap)
        p.setPen(pen)
        p.drawArc(r, 90 * 16, -int(360 * 16 * self.pct / 100))
        p.setPen(QColor(PAL["text"]))
        f = QFont()
        f.setPointSize(26)
        f.setWeight(QFont.Weight.DemiBold)
        p.setFont(f)
        p.drawText(r.adjusted(0, -10, 0, -10), Qt.AlignmentFlag.AlignCenter, self.text)
        p.setPen(QColor(PAL["muted"]))
        p.setFont(QFont(p.font().family(), 9))
        p.drawText(r.adjusted(0, 38, 0, 38), Qt.AlignmentFlag.AlignCenter, self.sub)


class ShieldBadge(QWidget):
    """Kırmızı/yeşil parlayan kalkan rozeti (Güvenlik Durumu kartı)."""

    def __init__(self, size=200):
        super().__init__()
        self.col = "#e5262b"
        self.ok = True
        self.setFixedSize(size, size)

    def set(self, col, ok):
        self.col, self.ok = col, ok
        self.update()

    def paintEvent(self, _):
        from PyQt6.QtGui import QRadialGradient, QPolygonF
        from PyQt6.QtCore import QPointF
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        c = QColor(self.col)
        g = QRadialGradient(w / 2, h / 2, w / 2)
        gc = QColor(c)
        gc.setAlpha(110)
        g.setColorAt(0.55, gc)
        gc2 = QColor(c)
        gc2.setAlpha(0)
        g.setColorAt(1.0, gc2)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(g)
        p.drawEllipse(0, 0, w, h)
        pen = QPen(c, 9)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QRectF(w * 0.14, h * 0.14, w * 0.72, h * 0.72))
        # kalkan
        sh = QPolygonF([QPointF(w * .5, h * .27), QPointF(w * .67, h * .33), QPointF(w * .67, h * .53), QPointF(w * .5, h * .72),
                        QPointF(w * .33, h * .53), QPointF(w * .33, h * .33)])
        p.setPen(QPen(QColor(PAL["border"]), 2))
        p.setBrush(QColor("#1a1214"))
        p.drawPolygon(sh)
        p.setPen(QPen(QColor("#ffffff") if self.ok else c, 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        if self.ok:
            p.drawPolyline(QPolygonF([QPointF(w * .42, h * .48), QPointF(w * .48, h * .55), QPointF(w * .59, h * .40)]))
        else:
            p.drawLine(QPointF(w * .5, h * .40), QPointF(w * .5, h * .53))
            p.drawPoint(QPointF(w * .5, h * .60))


class Ring(QWidget):
    """İnce halka gösterge (CPU/RAM/Disk/Güvenlik puanı)."""

    def __init__(self, size=96, width=9):
        super().__init__()
        self.pct, self.text, self.sub, self.col, self.w = 0.0, "", "", None, width
        self.setFixedSize(size, size)

    def set(self, pct, text, sub="", col=None):
        self.pct, self.text, self.sub, self.col = max(0.0, min(100.0, pct)), text, sub, col
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        m = self.w / 2 + 2
        r = QRectF(m, m, self.width() - 2 * m, self.height() - 2 * m)
        pen = QPen(QColor(PAL["border"]), self.w)
        p.setPen(pen)
        p.drawArc(r, 0, 360 * 16)
        c = QColor(self.col) if self.col else bar_color(self.pct)
        pen = QPen(c, self.w)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        if self.pct > 0:
            p.drawArc(r, 90 * 16, -int(360 * 16 * self.pct / 100))
        p.setPen(QColor(PAL["text"]))
        f = QFont()
        f.setPixelSize(max(13, int(self.height() * (0.26 if self.sub else 0.24))))
        f.setWeight(QFont.Weight.DemiBold)
        p.setFont(f)
        off = -int(self.height() * 0.06) if self.sub else 0
        p.drawText(r.adjusted(0, off, 0, off), Qt.AlignmentFlag.AlignCenter, self.text)
        if self.sub:
            p.setPen(QColor(PAL["muted"]))
            f2 = QFont()
            f2.setPixelSize(max(9, int(self.height() * 0.085)))
            p.setFont(f2)
            p.drawText(r.adjusted(0, int(self.height() * 0.2), 0, int(self.height() * 0.2)), Qt.AlignmentFlag.AlignCenter, self.sub)


class Gauge(QWidget):
    """Büyük yay göstergesi (hız testi). Ölçek değere göre otomatik büyür."""
    STEPS = (10, 25, 50, 100, 250, 500, 1000, 2500, 10000)

    def __init__(self):
        super().__init__()
        self.val, self.unit, self.phase = 0.0, "Mbps", ""
        self.shown = 0.0
        self.setMinimumSize(300, 270)
        self.tm = QTimer(self)
        self.tm.timeout.connect(self._anim)
        self.tm.start(30)

    def set(self, val, phase="", unit="Mbps"):
        self.val, self.phase, self.unit = max(0.0, val), phase, unit

    def _anim(self):
        d = self.val - self.shown
        if abs(d) > 0.01:
            self.shown += d * 0.18
            if self.isVisible():
                self.update()

    def scale(self):
        for st in self.STEPS:
            if self.shown * 1.08 <= st:
                return st
        return self.STEPS[-1]

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        side = min(self.width(), self.height() - 10)
        r = QRectF((self.width() - side) / 2 + 24, 30, side - 48, side - 48)
        sc = self.scale()
        f = min(1.0, self.shown / sc)
        pen = QPen(QColor(PAL["border"]), 16, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.drawArc(r, 225 * 16, -270 * 16)
        if f > 0.002:
            g = QLinearGradient(r.left(), r.bottom(), r.right(), r.top())
            g.setColorAt(0, QColor(PAL["accent"]))
            g.setColorAt(1, QColor(PAL["accent2"]))
            p.setPen(QPen(QBrush(g), 16, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawArc(r, 225 * 16, int(-270 * 16 * f))
        p.setPen(QColor(PAL["muted"]))
        tf = QFont(self.font())
        tf.setPointSizeF(8)
        p.setFont(tf)
        for k in range(0, 5):
            a = math.radians(225 - 270 * k / 4)
            c = r.center()
            rad = r.width() / 2 + 20
            v = sc * k / 4
            p.drawText(QRectF(c.x() + math.cos(a) * rad - 22, c.y() - math.sin(a) * rad - 8, 44, 16),
                       Qt.AlignmentFlag.AlignCenter, f"{v:g}")
        big = QFont(self.font())
        big.setPointSizeF(34)
        big.setBold(True)
        p.setFont(big)
        p.setPen(QColor(PAL["text"]))
        c = r.center()
        p.drawText(QRectF(c.x() - 90, c.y() - 36, 180, 56), Qt.AlignmentFlag.AlignCenter, f"{self.shown:.1f}" if self.shown < 100 else f"{self.shown:.0f}")
        sm = QFont(self.font())
        sm.setPointSizeF(10)
        p.setFont(sm)
        p.setPen(QColor(PAL["muted"]))
        p.drawText(QRectF(c.x() - 90, c.y() + 20, 180, 20), Qt.AlignmentFlag.AlignCenter, self.unit)
        sm.setBold(True)
        p.setFont(sm)
        p.setPen(QColor(PAL["accent"]))
        p.drawText(QRectF(c.x() - 110, c.y() + 44, 220, 22), Qt.AlignmentFlag.AlignCenter, self.phase)


class Trend(QWidget):
    """İki serili küçük alan grafiği (ağ indirme/yükleme)."""

    def __init__(self):
        super().__init__()
        self.a, self.b = deque([0] * 60, maxlen=60), deque([0] * 60, maxlen=60)
        self.setMinimumHeight(56)

    def push(self, a, b):
        self.a.append(a)
        self.b.append(b)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        rc = QRectF(self.rect()).adjusted(0, 2, 0, -2)
        mx = max(max(self.a), max(self.b), 1)
        for data, col in ((self.a, PAL["cyan"]), (self.b, PAL["accent"])):
            pts = [QPointF(rc.x() + i * rc.width() / 59, rc.bottom() - (v / mx) * (rc.height() - 4)) for i, v in enumerate(data)]
            path = QPainterPath(QPointF(rc.x(), rc.bottom()))
            for pt in pts:
                path.lineTo(pt)
            path.lineTo(QPointF(rc.right(), rc.bottom()))
            c = QColor(col)
            c.setAlpha(40)
            p.fillPath(path, c)
            p.setPen(QPen(QColor(col), 1.5))
            for x, y in zip(pts, pts[1:]):
                p.drawLine(x, y)


class Sparkline(QWidget):
    def __init__(self):
        super().__init__()
        self.r, self.w = deque([0] * 60, maxlen=60), deque([0] * 60, maxlen=60)
        self.setMinimumHeight(90)

    def push(self, r, w):
        self.r.append(r)
        self.w.append(w)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        rc = QRectF(self.rect()).adjusted(1, 2, -1, -2)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(PAL["panel2"]))
        p.drawRoundedRect(rc, 6, 6)
        mx = max(max(self.r), max(self.w), 1)
        for data, col in ((self.r, PAL["cyan"]), (self.w, PAL["accent"])):
            pts = [QPointF(rc.x() + i * rc.width() / 59, rc.bottom() - 4 - (v / mx) * (rc.height() - 10))
                   for i, v in enumerate(data)]
            path = QPainterPath(QPointF(rc.x(), rc.bottom()))
            for pt in pts:
                path.lineTo(pt)
            path.lineTo(QPointF(rc.right(), rc.bottom()))
            c = QColor(col)
            c.setAlpha(34)
            p.fillPath(path, c)
            p.setPen(QPen(QColor(col), 1.6))
            for a, b in zip(pts, pts[1:]):
                p.drawLine(a, b)


class StackBar(QWidget):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.setFixedHeight(18)

    def set(self, parts):
        self.parts = parts
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        tot = sum(s for _, s in self.parts) or 1
        path = QPainterPath()
        path.addRoundedRect(QRectF(self.rect()), 5, 5)
        p.setClipPath(path)
        x = 0.0
        for col, s in self.parts:
            w = self.width() * s / tot
            p.fillRect(QRectF(x, 0, w + 1, self.height()), QColor(col))
            x += w


def squarify(areas, x, y, w, h):
    out, i = [], 0

    def worst(row, short):
        s = sum(row)
        return max(short * short * max(row) / (s * s), (s * s) / (short * short * min(row)))

    while i < len(areas):
        short = min(w, h)
        if short <= 0:
            out.extend([(x, y, 0, 0)] * (len(areas) - i))
            break
        row, j = [areas[i]], i + 1
        while j < len(areas) and worst(row + [areas[j]], short) <= worst(row, short):
            row.append(areas[j])
            j += 1
        s = sum(row)
        if w >= h:
            cw = s / h
            yy = y
            for a in row:
                ch = a / cw
                out.append((x, yy, cw, ch))
                yy += ch
            x += cw
            w -= cw
        else:
            rh = s / w
            xx = x
            for a in row:
                cw2 = a / rh
                out.append((xx, y, cw2, rh))
                xx += cw2
            y += rh
            h -= rh
        i = j
    return out


class Treemap(QWidget):
    navigated = pyqtSignal(object)

    def __init__(self):
        super().__init__()
        self.node = None
        self.rects = []
        self.hover = -1
        self._layout_key = None
        self.setMouseTracking(True)
        self.setMinimumHeight(300)

    def set_node(self, node):
        self.node = node
        self._layout_key = None
        self.update()

    def color_for(self, o):
        if o is None:
            return QColor(PAL["muted"])
        if o.isdir:
            return QColor(DIR_COLORS[sum(map(ord, o.name)) % len(DIR_COLORS)])
        return QColor(CATS[cat_of(o.name)][0])

    def relayout(self):
        key = (id(self.node), self.width(), self.height(), self.node.size if self.node else 0)
        if key == self._layout_key:
            return
        self._layout_key = key
        self.rects = []
        n = self.node
        if not n:
            return
        kids = [k for k in list(n.dirs) + list(n.files) if k.size > 0]
        kids.sort(key=lambda o: o.size, reverse=True)
        top, rest = kids[:350], kids[350:]
        items = [(k, k.size) for k in top]
        if rest:
            items.append((None, sum(k.size for k in rest)))
        tot = sum(s for _, s in items)
        if tot <= 0:
            return
        W, H = self.width() - 2, self.height() - 2
        areas = [s / tot * W * H for _, s in items]
        for (o, s), (x, y, w, h) in zip(items, squarify(areas, 1, 1, W, H)):
            self.rects.append((QRectF(x, y, w, h), o, s))

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor(PAL["panel"]))
        self.relayout()
        if not self.rects:
            p.setPen(QColor(PAL["muted"]))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, T("need_scan") if not self.node else "—")
            return
        small = QFont()
        small.setPointSizeF(8)
        for i, (r, o, s) in enumerate(self.rects):
            if r.width() < 1 or r.height() < 1:
                continue
            c = self.color_for(o)
            g = QLinearGradient(r.topLeft(), r.bottomRight())
            g.setColorAt(0, c.lighter(112 if i == self.hover else 100))
            g.setColorAt(1, c.darker(118))
            p.setPen(QPen(QColor(PAL["panel"]), 1.5))
            p.setBrush(g)
            p.drawRect(r)
            if r.width() > 54 and r.height() > 30:
                p.setPen(QColor("#ffffff"))
                p.setFont(small)
                name = T("other") if o is None else o.name
                fm = QFontMetrics(small)
                p.drawText(QRectF(r.x() + 6, r.y() + 4, r.width() - 10, 16), Qt.AlignmentFlag.AlignLeft,
                           fm.elidedText(name, Qt.TextElideMode.ElideRight, int(r.width() - 12)))
                if r.height() > 46:
                    p.setPen(QColor(255, 255, 255, 190))
                    p.drawText(QRectF(r.x() + 6, r.y() + 19, r.width() - 10, 16), Qt.AlignmentFlag.AlignLeft,
                               human(s))

    def idx_at(self, pos):
        for i, (r, o, s) in enumerate(self.rects):
            if r.contains(QPointF(pos)):
                return i
        return -1

    def mouseMoveEvent(self, e):
        i = self.idx_at(e.position())
        if i != self.hover:
            self.hover = i
            self.update()
        if i >= 0:
            r, o, s = self.rects[i]
            tot = self.node.size or 1
            name = T("other") if o is None else o.path
            QToolTip.showText(e.globalPosition().toPoint(), f"{name}\n{human(s)}  ({s / tot * 100:.1f}%)", self)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            i = self.idx_at(e.position())
            if i >= 0:
                o = self.rects[i][1]
                if o is not None and o.isdir and (o.dirs or o.files):
                    self.navigated.emit(o)
        elif e.button() in (Qt.MouseButton.RightButton, Qt.MouseButton.BackButton):
            if self.node and self.node.parent:
                self.navigated.emit(self.node.parent)

    def leaveEvent(self, _):
        self.hover = -1
        self.update()


# =========================================================================== junk
def junk_locations():
    L = []
    if WIN:
        e = os.environ
        la, sr = e.get("LOCALAPPDATA", ""), e.get("SystemRoot", r"C:\Windows")
        L = [("junk_temp", e.get("TEMP", "")), ("junk_wintemp", os.path.join(sr, "Temp")),
             ("junk_inet", os.path.join(la, r"Microsoft\Windows\INetCache")),
             ("junk_chrome", os.path.join(la, r"Google\Chrome\User Data\Default\Cache")),
             ("junk_edge", os.path.join(la, r"Microsoft\Edge\User Data\Default\Cache")),
             ("junk_wu", os.path.join(sr, r"SoftwareDistribution\Download")),
             ("junk_crash", os.path.join(la, "CrashDumps")), ("junk_prefetch", os.path.join(sr, "Prefetch")),
             ("junk_recycle", "$RECYCLE")]
    else:
        L = [("junk_tmp", "/tmp"), ("junk_cache", os.path.expanduser("~/.cache")),
             ("junk_trash", os.path.expanduser("~/.local/share/Trash"))]
    return [(k, p) for k, p in L if p and (p == "$RECYCLE" or os.path.isdir(p))]


def dir_size(path):
    t = 0
    for r, ds, fs in os.walk(path):
        for f in fs:
            try:
                t += os.lstat(os.path.join(r, f)).st_size
            except OSError:
                pass
    return t


def recycle_bin_size():
    if not WIN:
        return 0
    try:
        import ctypes

        class Q(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint32), ("i64Size", ctypes.c_int64), ("i64NumItems", ctypes.c_int64)]
        q = Q()
        q.cbSize = ctypes.sizeof(q)
        ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(q))
        return q.i64Size
    except Exception:
        return 0


NAV = [("overview", "tab_dashboard"), ("pie", "tab_overview"), ("folder", "tab_explorer"), ("map", "tab_treemap"),
       ("pie", "tab_types"), ("sort", "tab_largest"), ("search", "tab_search"), ("copy", "tab_dups"),
       ("broom", "tab_clean"), ("undo", "tab_backups"), ("scan", "tab_protect"),
       ("archive", "tab_quarantine"), ("chip", "tab_sysmon"), ("sort", "tab_procs"), ("wifi", "tab_network"),
       ("rocket", "tab_startup"), ("usb", "tab_usb"), ("globe", "tab_browser"), ("history", "tab_history"), ("gear", "tab_settings"),
       ("shield", "tab_sc"), ("pulse", "tab_realtime"), ("bolt", "tab_speed")]
# yan menü (referans düzen): ayraçlı gruplar; sekme sırası NAV'dır, menü sırası burada
MENU = [("tab", "tab_dashboard"), ("tab", "tab_sc"), ("tab", "tab_protect"), ("tab", "tab_realtime"), ("tab", "tab_quarantine"),
        ("sep", None),
        ("tab", "tab_sysmon"), ("tab", "tab_procs"), ("tab", "tab_network"), ("tab", "tab_speed"), ("tab", "tab_startup"), ("tab", "tab_usb"),
        ("sep", None),
        ("tab", "tab_browser"), ("tab", "tab_overview"), ("tab", "tab_clean"),
        ("sep", None),
        ("tab", "tab_history"), ("tab", "tab_backups"), ("tab", "tab_settings")]
DISK_SUB = ("tab_overview", "tab_explorer", "tab_treemap", "tab_types", "tab_largest", "tab_search", "tab_dups")
DISK_TABS = {"tab_overview", "tab_explorer", "tab_treemap", "tab_types", "tab_largest", "tab_search", "tab_dups",
             "tab_clean"}


# =========================================================================== main window
class VCard(QPushButton):
    """Dikey kart: üstte ikon, altta başlık + açıklama (referans arayüz)."""

    def __init__(self, icon):
        super().__init__()
        self.ic = icon
        self._t = ""
        self.setObjectName("scancard")

    def setText(self, t):
        self._t = t
        self.update()

    def text(self):
        return self._t

    def paintEvent(self, e):
        super().paintEvent(e)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        on = self.isEnabled()
        draw_icon(p, self.ic, w / 2 - 12, 12, 24, PAL["accent"] if on else PAL["muted"], 1.8)
        a, _, b = self._t.partition("\n")
        f = QFont(self.font())
        f.setBold(True)
        p.setFont(f)
        p.setPen(QColor(PAL["text"] if on else PAL["muted"]))
        p.drawText(QRectF(6, 42, w - 12, 20), Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter, a)
        f.setBold(False)
        f.setPointSizeF(max(7.5, f.pointSizeF() - 1.5))
        p.setFont(f)
        p.setPen(QColor(PAL["muted"]))
        p.drawText(QRectF(8, 62, w - 16, max(10, h - 66)), Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop | Qt.TextFlag.TextWordWrap, b)


class MainWindow(RP.PagesMixin, QMainWindow):
    def __init__(self):
        super().__init__()
        global LANG
        self.settings = QSettings("rawonzExE", "DiskAnalyzer")
        LANG = self.settings.value("lang", "tr")
        self.theme = self.settings.value("theme", "dark")
        apply_accent(str(self.settings.value("accent", "") or ""))
        PAL.update(THEMES[self.theme])
        self.root = None
        self.cur_drive = None
        self.drives = []
        self.scanner = None
        self.workers = []
        self.phys = None
        self.last_io = None
        self.btn_icons = []
        self._quitting = False
        self.tray = None
        self.av_worker = None
        self.p_find = []
        self.guard = None
        self.guard_last = None
        self.av_cache = AV.Cache()
        self.av_ign = AV.Ignore()
        self.setWindowIcon(app_icon())
        self.frameless = self.settings.value("custom_frame", "true") in (True, "true", "True")
        if self.frameless:
            self.setWindowFlag(Qt.WindowType.FramelessWindowHint, True)
        self.resize(1440, 880)
        self.setMinimumSize(1100, 680)
        self._build()
        QApplication.instance().setStyleSheet(qss())
        self.retranslate()
        self.refresh_icons()
        self.refresh_drives()
        self.refresh_backups()
        AV.log_event("app_start")
        QTimer.singleShot(9000, lambda: self.upd_check(False))
        days = int(self.settings.value("retention", 7))
        if days > 0:
            self.run_bg(lambda ctl: purge_old(days), lambda r: self.refresh_backups())
        self.io_timer = QTimer(self)
        self.io_timer.timeout.connect(self.tick_io)
        self.io_timer.start(1000)
        self._setup_tray()
        self._init_protect()
        self.retranslate_protect()
        self.retranslate_pages()

    # ---- helpers
    def run_bg(self, fn, cb, prog=None):
        w = Worker(fn)
        self.workers.append(w)
        w.result.connect(cb)
        if prog:
            w.prog.connect(prog)
        w.finished.connect(lambda: self.workers.remove(w) if w in self.workers else None)
        w.start()
        return w

    def run_blocking(self, fn):
        loop = QEventLoop()
        box = {}
        w = Worker(fn)
        self.workers.append(w)
        w.prog.connect(lambda s: self.status_lbl.setText(s))

        def done(r):
            box["r"] = r
            loop.quit()
        w.result.connect(done)
        w.finished.connect(lambda: self.workers.remove(w) if w in self.workers else None)
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        self.centralWidget().setEnabled(False)
        w.start()
        loop.exec()
        self.centralWidget().setEnabled(True)
        QApplication.restoreOverrideCursor()
        w.wait(2000)
        r = box.get("r")
        if isinstance(r, Exception):
            raise r
        return r

    def ibtn(self, btn, name, role="text"):
        self.btn_icons.append((btn, name, role))
        btn.setIcon(get_icon(name, role))
        btn.setIconSize(QSize(16, 16))
        return btn

    # ---- UI construction
    def _build(self):
        central = QWidget()
        self.setCentralWidget(central)
        hl = QHBoxLayout(central)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.setSpacing(0)

        sb = QFrame()
        sb.setObjectName("sidebar")
        sb.setFixedWidth(252)
        sv = QVBoxLayout(sb)
        sv.setContentsMargins(0, 18, 0, 10)
        sv.setSpacing(0)
        head = QHBoxLayout()
        head.setContentsMargins(18, 0, 14, 0)
        head.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(logo_pm(38))
        head.addWidget(logo)
        tv = QVBoxLayout()
        tv.setSpacing(0)
        self.lbl_app = QLabel()
        self.lbl_app.setObjectName("brand")
        self.lbl_app.setTextFormat(Qt.TextFormat.RichText)
        self.lbl_by = QLabel("")
        self.lbl_by.setObjectName("muted")
        tv.addWidget(self.lbl_app)
        tv.addWidget(self.lbl_by)
        head.addLayout(tv)
        head.addStretch()
        sv.addLayout(head)
        sv.addSpacing(16)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.nav.setIconSize(QSize(20, 20))
        self.nav_rows = []  # satır -> sekme indeksi (başlıklar None)
        keys = [k for _, k in NAV]
        for kind, key in MENU:
            it = QListWidgetItem()
            if kind == "sep":
                it.setFlags(Qt.ItemFlag.NoItemFlags)
                self.nav_rows.append(None)
                self.nav.addItem(it)
                holder = QWidget()
                hv = QVBoxLayout(holder)
                hv.setContentsMargins(14, 5, 14, 5)
                ln = QFrame()
                ln.setObjectName("hline")
                ln.setFixedHeight(1)
                hv.addWidget(ln)
                holder.setStyleSheet("background:transparent;")
                self.nav.setItemWidget(it, holder)
                it.setSizeHint(QSize(200, 12))
                continue
            self.nav_rows.append(keys.index(key))
            self.nav.addItem(it)
        sv.addWidget(self.nav, 1)
        vc = QFrame()
        vc.setObjectName("tile")
        vl = QVBoxLayout(vc)
        vl.setContentsMargins(14, 8, 14, 8)
        vl.setSpacing(0)
        t1 = QLabel(f"{APP} v2.0")
        t1.setObjectName("tt")
        self.lbl_dev = QLabel()
        self.lbl_dev.setObjectName("cap")
        vl.addWidget(t1)
        vl.addWidget(self.lbl_dev)
        vm = QHBoxLayout()
        vm.setContentsMargins(12, 4, 12, 4)
        vm.addWidget(vc)
        sv.addLayout(vm)
        hl.addWidget(sb)

        mv = QVBoxLayout()
        mv.setContentsMargins(0, 0, 0, 0)
        mv.setSpacing(0)
        tb = QFrame()
        tb.setObjectName("toolbar")
        self.topbar = tb
        tbl = QHBoxLayout(tb)
        tbl.setContentsMargins(22, 8, 8, 8)
        tbl.setSpacing(6)
        self.search_box = QLineEdit()
        self.search_box.setObjectName("gsearch")
        self.search_box.setFixedWidth(380)
        self.search_box.setClearButtonEnabled(True)
        self.search_box.returnPressed.connect(self.global_search)
        tbl.addWidget(self.search_box)
        tbl.addStretch(1)
        self.btn_bell = QPushButton()
        self.btn_bell.setObjectName("ghost")
        self.btn_bell.setFixedSize(38, 34)
        self.btn_bell.clicked.connect(self.on_bell)
        self.ibtn(self.btn_bell, "bell", "text")
        self.bell_badge = QLabel("", self.btn_bell)
        self.bell_badge.setObjectName("badge")
        self.bell_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.bell_badge.setFixedSize(16, 16)
        self.bell_badge.move(21, 2)
        self.bell_badge.hide()
        self.btn_theme = QPushButton()
        self.btn_theme.setObjectName("ghost")
        self.btn_theme.setFixedSize(38, 34)
        self.btn_theme.clicked.connect(self.toggle_theme)
        self.ibtn(self.btn_theme, "sun", "text")
        self.btn_lang = QPushButton()
        self.btn_lang.setObjectName("ghost")
        self.btn_lang.setFixedSize(46, 34)
        self.btn_lang.clicked.connect(self.toggle_lang)
        self.ibtn(self.btn_lang, "globe", "muted")
        self.btn_more = QPushButton()
        self.btn_more.setObjectName("ghost")
        self.btn_more.setFixedSize(34, 34)
        self.ibtn(self.btn_more, "dots", "muted")
        for w_ in (self.btn_bell, self.btn_theme, self.btn_lang, self.btn_more):
            tbl.addWidget(w_)
        sep = QFrame()
        sep.setObjectName("sep")
        sep.setFixedHeight(22)
        tbl.addSpacing(4)
        tbl.addWidget(sep)
        tbl.addSpacing(4)
        self.win_btns = {}
        for nm, ic in (("min", "win_min"), ("max", "win_max"), ("close", "win_close")):
            b_ = QPushButton()
            b_.setObjectName("wclose" if nm == "close" else "wbtn")
            b_.setFixedSize(40, 34)
            b_.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            self.ibtn(b_, ic, "text")
            self.win_btns[nm] = b_
            tbl.addWidget(b_)
        self.win_btns["min"].clicked.connect(self.showMinimized)
        self.win_btns["max"].clicked.connect(self.toggle_max)
        self.win_btns["close"].clicked.connect(self.close)
        mv.addWidget(tb)
        tr = QFrame()
        tr.setObjectName("titlerow")
        self.titlerow = tr
        trl = QHBoxLayout(tr)
        trl.setContentsMargins(26, 10, 22, 6)
        trl.setSpacing(8)
        lv = QVBoxLayout()
        lv.setSpacing(0)
        self.lbl_title = QLabel("")
        self.lbl_title.setObjectName("h1")
        self.lbl_path = QLabel("")
        self.lbl_path.setObjectName("muted")
        lv.addWidget(self.lbl_title)
        lv.addWidget(self.lbl_path)
        trl.addLayout(lv, 1)
        self.btn_scan = QPushButton()
        self.btn_scan.setObjectName("primary")
        self.btn_scan.clicked.connect(lambda: self.start_scan(self.cur_drive["mount"] if self.cur_drive else None))
        self.ibtn(self.btn_scan, "play", "white")
        self.btn_folder = QPushButton()
        self.btn_folder.clicked.connect(self.scan_folder)
        self.ibtn(self.btn_folder, "folder")
        self.btn_stop = QPushButton()
        self.btn_stop.setObjectName("danger")
        self.btn_stop.clicked.connect(self.stop_scan)
        self.btn_stop.setEnabled(False)
        self.ibtn(self.btn_stop, "stop", "white")
        for b_ in (self.btn_scan, self.btn_folder, self.btn_stop):
            trl.addWidget(b_)
        mv.addWidget(tr)
        self.disk_bar = QTabBar()
        self.disk_bar.setObjectName("subbar")
        self.disk_bar.setExpanding(False)
        self.disk_bar.setDrawBase(False)
        self.disk_bar.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        for k in DISK_SUB:
            self.disk_bar.addTab("")
        self.disk_bar.currentChanged.connect(self.on_disk_sub)
        self.disk_wrap = QFrame()
        self.disk_wrap.setObjectName("toolbar")
        dwl = QHBoxLayout(self.disk_wrap)
        dwl.setContentsMargins(22, 0, 22, 0)
        dwl.addWidget(self.disk_bar)
        dwl.addStretch()
        mv.addWidget(self.disk_wrap)
        self.drive_box = QFrame()
        self.drive_box.setObjectName("toolbar")
        dv = QHBoxLayout(self.drive_box)
        dv.setContentsMargins(22, 6, 22, 6)
        dv.setSpacing(8)
        dcol = QVBoxLayout()
        dcol.setSpacing(2)
        self.lbl_drives = QLabel()
        self.lbl_drives.setObjectName("sect")
        self.btn_refresh = QPushButton()
        self.btn_refresh.setObjectName("ghost")
        self.btn_refresh.setFixedSize(28, 28)
        self.btn_refresh.clicked.connect(self.refresh_drives)
        self.ibtn(self.btn_refresh, "refresh", "muted")
        dcol.addWidget(self.lbl_drives)
        dcol.addWidget(self.btn_refresh)
        dcol.addStretch()
        dv.addLayout(dcol)
        self.drive_list = QListWidget()
        self.drive_list.setObjectName("drives")
        self.drive_list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.drive_list.setFlow(QListWidget.Flow.LeftToRight)
        self.drive_list.setWrapping(False)
        self.drive_list.setFixedHeight(106)
        self.drive_list.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.drive_list.currentRowChanged.connect(self.on_drive_changed)
        dv.addWidget(self.drive_list, 1)
        mv.addWidget(self.drive_box)
        self.tabs = QTabWidget()
        self.tabs.tabBar().setVisible(False)
        mv.addWidget(self.tabs, 1)
        hl.addLayout(mv, 1)

        self._build_dashboard()
        self._build_overview()
        self._build_explorer()
        self._build_treemap()
        self._build_types()
        self._build_largest()
        self._build_search()
        self._build_dups()
        self._build_clean()
        self._build_backups()
        self._build_protect()
        self.build_pages()
        self.nav.setCurrentRow(self.nav_rows.index(0))
        self.nav.currentRowChanged.connect(self.on_nav_row)
        self.tabs.currentChanged.connect(self.on_tab_changed)
        QTimer.singleShot(0, lambda: self.on_tab_changed(self.tabs.currentIndex()))

        self.status_lbl = QLabel("")
        self.prog = QProgressBar()
        self.prog.setFixedWidth(160)
        self.prog.setRange(0, 1)
        self.prog.setTextVisible(False)
        self.statusBar().addWidget(self.status_lbl, 1)
        self.statusBar().addPermanentWidget(self.prog)
        if self.frameless:
            from PyQt6.QtWidgets import QSizeGrip
            self.statusBar().addPermanentWidget(QSizeGrip(self))
        else:
            for b_ in self.win_btns.values():
                b_.hide()
        self.bell_timer = QTimer(self)
        self.bell_timer.timeout.connect(self.update_bell)
        self.bell_timer.start(2500)

        mb = self.menuBar()
        self.m_file, self.m_view, self.m_help = mb.addMenu(""), mb.addMenu(""), mb.addMenu("")
        self.a_scanf = QAction(self)
        self.a_scanf.triggered.connect(self.scan_folder)
        self.a_exportd = QAction(self)
        self.a_exportd.triggered.connect(self.export_dirs)
        self.a_admin = QAction(self)
        self.a_admin.triggered.connect(self.restart_admin)
        self.a_exit = QAction(self)
        self.a_exit.triggered.connect(self.quit_app)
        for a in (self.a_scanf, self.a_exportd):
            self.m_file.addAction(a)
        if WIN:
            self.m_file.addAction(self.a_admin)
        self.m_file.addSeparator()
        self.m_file.addAction(self.a_exit)
        self.a_theme = QAction(self)
        self.a_theme.triggered.connect(self.toggle_theme)
        self.a_lang = QAction(self)
        self.a_lang.triggered.connect(self.toggle_lang)
        self.m_view.addAction(self.a_theme)
        self.m_view.addAction(self.a_lang)
        self.a_about = QAction(self)
        self.a_about.triggered.connect(lambda: QMessageBox.information(self, APP, T("about_txt", APP, VERSION, AUTHOR)))
        self.m_help.addAction(self.a_about)
        mb.setVisible(False)
        self.more_menu = QMenu(self)
        for a_ in (self.a_scanf, self.a_exportd):
            self.more_menu.addAction(a_)
        if WIN:
            self.more_menu.addAction(self.a_admin)
        self.a_hash = QAction(self)
        self.a_hash.triggered.connect(lambda: self.hash_dialog())
        self.more_menu.addAction(self.a_hash)
        self.more_menu.addSeparator()
        for a_ in (self.a_theme, self.a_lang, self.a_about):
            self.more_menu.addAction(a_)
        self.more_menu.addSeparator()
        self.more_menu.addAction(self.a_exit)
        self.btn_more.setMenu(self.more_menu)
        self.btn_more.setStyleSheet("QPushButton::menu-indicator{image:none;width:0;}")
        self.a_refresh = QAction(self)
        self.a_refresh.setShortcut(QKeySequence("F5"))
        self.a_refresh.triggered.connect(self.refresh_drives)
        self.addAction(self.a_refresh)
        self.a_find = QAction(self)
        self.a_find.setShortcut(QKeySequence("Ctrl+F"))
        self.a_find.triggered.connect(lambda: (self.tabs.setCurrentWidget(self.tab_search), self.s_q.setFocus()))
        self.addAction(self.a_find)

    def on_nav_row(self, row):
        if 0 <= row < len(self.nav_rows) and self.nav_rows[row] is not None:
            i = self.nav_rows[row]
            if NAV[i][1] == "tab_overview":
                i = [k for _, k in NAV].index(getattr(self, "_disk_last", "tab_overview"))
            self.tabs.setCurrentIndex(i)

    def on_disk_sub(self, n):
        if 0 <= n < len(DISK_SUB) and not getattr(self, "_sub_lock", False):
            self.tabs.setCurrentIndex([k for _, k in NAV].index(DISK_SUB[n]))

    def toggle_max(self):
        self.showNormal() if self.isMaximized() else self.showMaximized()

    def upd_url(self):
        return os.environ.get("RAWONIX_UPDATE_URL") or str(self.settings.value("update_url", "") or "") or UPDATE_URL

    def upd_check(self, manual=True):
        url = self.upd_url()
        auto = self.settings.value("update_auto", "true") in (True, "true", "True")
        if (not manual and (not auto or not url)) or getattr(self, "_upd_busy", False):
            if manual:
                QMessageBox.information(self, APP, T("upd_nourl"))
            return
        self._upd_busy = True
        self.run_bg(lambda ctl: UPD.check(url, VERSION), lambda r: self.upd_result(r, manual))

    def upd_result(self, r, manual):
        self._upd_busy = False
        if isinstance(r, Exception):
            if manual:
                QMessageBox.warning(self, APP, T("upd_fail"))
            return
        if not r:
            if manual:
                QMessageBox.information(self, APP, T("upd_none", VERSION))
            return
        ver = str(r.get("version"))
        if not manual and self.settings.value("update_skip", "") == ver:
            return
        AV.log_event("update_available", version=ver)
        self.notify(APP, T("upd_avail", ver), False, QSystemTrayIcon.MessageIcon.Information)
        box = QMessageBox(self)
        box.setWindowTitle(APP)
        box.setText(T("upd_avail", ver) + ("\n\n" + str(r.get("notes"))[:600] if r.get("notes") else ""))
        b_go = box.addButton(T("upd_go"), QMessageBox.ButtonRole.AcceptRole)
        b_skip = box.addButton(T("upd_skip"), QMessageBox.ButtonRole.RejectRole)
        box.addButton(T("upd_later"), QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() is b_skip:
            self.settings.setValue("update_skip", ver)
        elif box.clickedButton() is b_go:
            self.upd_install(r)

    def upd_install(self, info):
        try:
            path = self.run_blocking(lambda ctl: UPD.download(info, lambda f: ctl.prog.emit(f"%{int(f * 100)}"), lambda: ctl.cancel))
            if isinstance(path, Exception):
                raise path
        except Exception as e:
            QMessageBox.warning(self, APP, T("upd_dl_fail", str(e)))
            return
        AV.log_event("update_install", version=str(info.get("version")))
        try:
            if WIN:
                os.startfile(path)  # kurulum sihirbazı açılır; Rawonix'i kendisi kapatıp yeniden başlatır
            else:
                subprocess.Popen([path])
        except Exception as e:
            QMessageBox.warning(self, APP, T("upd_dl_fail", str(e)))

    NOTIF_EV = ("finding", "quarantine", "kill", "trust_revoked", "update_available", "scan_end", "guard_error", "speedtest")

    def notif_items(self, n=12):
        return [e for e in self.history() if e.get("ev") in self.NOTIF_EV][-n:][::-1]

    def notif_unread(self):
        seen = str(self.settings.value("notif_seen", "") or "")
        return sum(1 for e in self.notif_items(60) if str(e.get("ts", "")) > seen)

    def ev_color(self, e):
        return {"finding": PAL["warn"], "kill": PAL["danger"], "trust_revoked": PAL["danger"], "quarantine": PAL["ok"],
                "scan_end": PAL["cyan"], "update_available": PAL["accent"]}.get(e.get("ev"), PAL["muted"])

    def notif_mark_read(self):
        self.settings.setValue("notif_seen", time.strftime("%Y-%m-%d %H:%M:%S"))
        self.update_bell()

    def on_bell(self):
        pop = QFrame(self, Qt.WindowType.Popup)
        pop.setObjectName("tile")
        pop.setFixedWidth(400)
        v = QVBoxLayout(pop)
        v.setContentsMargins(16, 12, 16, 12)
        v.setSpacing(6)
        hd = QHBoxLayout()
        t = QLabel(T("bell_title"))
        t.setObjectName("h2")
        rd = QPushButton(T("bell_read"))
        rd.setFlat(True)
        hd.addWidget(t)
        hd.addStretch()
        hd.addWidget(rd)
        v.addLayout(hd)
        n_open = sum(1 for f in self.p_find if f.level in ("known", "high", "sus"))
        if n_open:
            b = QPushButton(T("bell_open", n_open))
            b.setObjectName("primary")
            b.clicked.connect(lambda: (pop.close(), self.go_key("tab_protect")))
            v.addWidget(b)
        items = self.notif_items(8)
        seen = str(self.settings.value("notif_seen", "") or "")
        if not items:
            lb = QLabel(T("bell_empty"))
            lb.setObjectName("muted")
            v.addWidget(lb)
        for e in items:
            lb = QLabel()
            lb.setTextFormat(Qt.TextFormat.RichText)
            lb.setWordWrap(True)
            wgt = "700" if str(e.get("ts", "")) > seen else "400"
            lb.setText(f"<table width='100%'><tr><td style='font-weight:{wgt}'><span style='color:{self.ev_color(e)}'>●</span>&nbsp;&nbsp;{self.ev_text(e)}</td>"
                       f"<td align='right'><span style='color:{PAL['muted']}'>{self.ago_txt(e.get('ts', ''))}</span></td></tr></table>")
            v.addWidget(lb)
        va = QPushButton(T("view_all") + "  →")
        va.setFlat(True)
        va.clicked.connect(lambda: (pop.close(), self.go_key("tab_history")))
        v.addWidget(va, 0, Qt.AlignmentFlag.AlignRight)
        rd.clicked.connect(lambda: (self.notif_mark_read(), pop.close()))
        pop.adjustSize()
        pt = self.btn_bell.mapToGlobal(self.btn_bell.rect().bottomRight())
        pop.move(pt.x() - pop.width(), pt.y() + 4)
        pop.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        pop.show()
        self._notif_pop = pop
        self.notif_mark_read()

    def update_bell(self):
        n = self.notif_unread()
        self.bell_badge.setText(str(n) if n < 10 else "9+")
        self.bell_badge.setVisible(n > 0)

    def mouseDoubleClickEvent(self, e):
        if e.position().y() < 50:
            self.toggle_max()
        super().mouseDoubleClickEvent(e)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and e.position().y() < 50 and getattr(self, "frameless", False):
            h = self.windowHandle()
            if h:
                h.startSystemMove()
                return
        super().mousePressEvent(e)

    def global_search(self):
        q = self.search_box.text().strip().lower()
        if not q:
            return
        for i, (_, key) in enumerate(NAV):
            if q in T(key).lower() or q in key.lower():
                self.tabs.setCurrentIndex(i)
                return

    def on_tab_changed(self, i):
        key = NAV[i][1]
        row_key = "tab_overview" if key in DISK_SUB else key
        keys = [k for _, k in NAV]
        self.nav.blockSignals(True)
        ri = keys.index(row_key)
        if ri in self.nav_rows:
            self.nav.setCurrentRow(self.nav_rows.index(ri))
        self.nav.blockSignals(False)
        if key in DISK_SUB:
            self._disk_last = key
            self._sub_lock = True
            self.disk_bar.setCurrentIndex(DISK_SUB.index(key))
            self._sub_lock = False
        self.lbl_title.setText(T("m_disk") if key in DISK_TABS and key != "tab_clean" else T(key))
        disk = key in DISK_TABS
        self.drive_box.setVisible(disk)
        self.disk_wrap.setVisible(key in DISK_SUB)
        self.titlerow.setVisible(key != "tab_dashboard")
        for b in (self.btn_scan, self.btn_folder, self.btn_stop, self.lbl_path):
            b.setVisible(disk)
        if key == "tab_backups":
            self.refresh_backups()
        self.on_page_shown(key)
        self.update_bell()
        if key == "tab_dashboard":
            self._d_tick = 0
            self.dash_refresh()

    def card(self, title=None):
        f = QFrame()
        f.setObjectName("card")
        v = QVBoxLayout(f)
        v.setContentsMargins(18, 14, 18, 16)
        v.setSpacing(8)
        lb = None
        if title is not None:
            lb = QLabel()
            lb.setObjectName("h2")
            v.addWidget(lb)
        return f, v, lb

    # ---- tab: overview
    def _build_overview(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(24, 18, 24, 12)
        v.setSpacing(14)
        top = QHBoxLayout()
        top.setSpacing(14)
        c1, v1, self.lbl_details = self.card("x")
        hh = QHBoxLayout()
        hh.setSpacing(22)
        self.donut = Donut()
        hh.addWidget(self.donut)
        self.prop_grid = QGridLayout()
        self.prop_grid.setHorizontalSpacing(24)
        self.prop_grid.setVerticalSpacing(8)
        hh.addLayout(self.prop_grid, 1)
        v1.addLayout(hh)
        top.addWidget(c1, 3)
        c2, v2, self.lbl_io = self.card("x")
        self.spark = Sparkline()
        v2.addWidget(self.spark)
        self.lbl_rs, self.lbl_ws, self.lbl_rt, self.lbl_wt = QLabel(), QLabel(), QLabel(), QLabel()
        for l in (self.lbl_rs, self.lbl_ws, self.lbl_rt, self.lbl_wt):
            v2.addWidget(l)
        v2.addStretch()
        top.addWidget(c2, 2)
        v.addLayout(top)
        c3, v3, self.lbl_phys = self.card("x")
        self.phys_tbl = QTableWidget(0, 6)
        self.phys_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.phys_tbl.setAlternatingRowColors(True)
        self.phys_tbl.verticalHeader().setVisible(False)
        self.phys_tbl.setShowGrid(False)
        self.phys_tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.phys_tbl.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        v3.addWidget(self.phys_tbl)
        self.lbl_tip = QLabel()
        self.lbl_tip.setObjectName("muted")
        v3.addWidget(self.lbl_tip)
        v.addWidget(c3, 1)
        self.tab_overview = w
        self.tabs.addTab(w, "")

    # ---- tab: explorer
    def _build_explorer(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        bar = QHBoxLayout()
        self.e_del = QPushButton()
        self.e_del.setObjectName("danger")
        self.e_del.clicked.connect(lambda: self.delete_objs(self.sel_objs(self.tree)))
        self.ibtn(self.e_del, "trash", "white")
        self.e_open = QPushButton()
        self.e_open.clicked.connect(lambda: self.act_open(self.sel_objs(self.tree)))
        self.ibtn(self.e_open, "pin")
        self.e_map = QPushButton()
        self.e_map.clicked.connect(lambda: self.act_map(self.sel_objs(self.tree)))
        self.ibtn(self.e_map, "map")
        for b in (self.e_del, self.e_open, self.e_map):
            bar.addWidget(b)
        bar.addStretch()
        v.addLayout(bar)
        self.tree = QTreeWidget()
        self.tree.setColumnCount(6)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setIconSize(QSize(16, 16))
        self.tree.setItemDelegateForColumn(2, BarDelegate(self.tree))
        self.tree.itemExpanded.connect(self.on_expand)
        self.tree.currentItemChanged.connect(self.on_tree_current)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(lambda pos: self.ctx_menu(self.tree, pos))
        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        hd = self.tree.header()
        hd.setStretchLastSection(False)
        hd.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for i, wd in ((1, 110), (2, 150), (3, 90), (4, 90), (5, 140)):
            hd.setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
            self.tree.setColumnWidth(i, wd)
        self.tree.keyPressEvent = self._tree_key(self.tree.keyPressEvent)
        v.addWidget(self.tree, 1)
        self.tab_explorer = w
        self.tabs.addTab(w, "")

    def _tree_key(self, orig):
        def h(e):
            if e.key() == Qt.Key.Key_Delete:
                perm = bool(e.modifiers() & Qt.KeyboardModifier.ShiftModifier)
                self.delete_objs(self.sel_objs(self.tree), force_perm=perm)
            else:
                orig(e)
        return h

    # ---- tab: treemap
    def _build_treemap(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        bar = QHBoxLayout()
        self.t_back = QPushButton()
        self.t_back.clicked.connect(self.map_up)
        self.ibtn(self.t_back, "back")
        self.t_crumb = QLabel("")
        self.t_crumb.setObjectName("h2")
        bar.addWidget(self.t_back)
        bar.addWidget(self.t_crumb, 1)
        v.addLayout(bar)
        self.tmap = Treemap()
        self.tmap.navigated.connect(self.map_goto)
        v.addWidget(self.tmap, 1)
        self.t_legend = QHBoxLayout()
        v.addLayout(self.t_legend)
        self.tab_treemap = w
        self.tabs.addTab(w, "")

    # ---- tab: types
    def _build_types(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        v.setSpacing(8)
        self.stack = StackBar()
        v.addWidget(self.stack)
        self.lbl_cats = QLabel()
        self.lbl_cats.setObjectName("h2")
        v.addWidget(self.lbl_cats)
        self.cat_tbl = self._table(5)
        self.cat_tbl.setMaximumHeight(300)
        v.addWidget(self.cat_tbl)
        self.lbl_exts = QLabel()
        self.lbl_exts.setObjectName("h2")
        v.addWidget(self.lbl_exts)
        self.ext_tbl = self._table(4)
        v.addWidget(self.ext_tbl, 1)
        self.tab_types = w
        self.tabs.addTab(w, "")

    def _table(self, cols, multi=False):
        t = QTableWidget(0, cols)
        t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        t.setAlternatingRowColors(True)
        t.verticalHeader().setVisible(False)
        t.verticalHeader().setDefaultSectionSize(30)
        t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        t.setIconSize(QSize(16, 16))
        if multi:
            t.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        t.setShowGrid(False)
        t.setItemDelegate(BarDelegate(t))
        t.setSortingEnabled(True)
        return t

    # ---- tab: largest
    def _build_largest(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        bar = QHBoxLayout()
        self.l_del = QPushButton()
        self.l_del.setObjectName("danger")
        self.l_del.clicked.connect(lambda: self.delete_objs(self.tbl_objs(self.l_tbl)))
        self.ibtn(self.l_del, "trash", "white")
        self.l_open = QPushButton()
        self.l_open.clicked.connect(lambda: self.act_open(self.tbl_objs(self.l_tbl)))
        self.ibtn(self.l_open, "pin")
        self.l_exp = QPushButton()
        self.l_exp.clicked.connect(lambda: self.export_table(self.l_tbl))
        self.ibtn(self.l_exp, "export")
        for b in (self.l_del, self.l_open, self.l_exp):
            bar.addWidget(b)
        bar.addStretch()
        v.addLayout(bar)
        self.l_tbl = self._table(5, True)
        self._file_table_setup(self.l_tbl)
        v.addWidget(self.l_tbl, 1)
        self.tab_largest = w
        self.tabs.addTab(w, "")

    def _file_table_setup(self, t):
        h = t.horizontalHeader()
        h.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        h.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        for i, wd in ((0, 280), (1, 90), (2, 110), (4, 140)):
            t.setColumnWidth(i, wd)
        t.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        t.customContextMenuRequested.connect(lambda pos, tt=t: self.ctx_menu(tt, pos))
        orig = t.keyPressEvent

        def kp(e, o=orig, tt=t):
            if e.key() == Qt.Key.Key_Delete:
                self.delete_objs(self.tbl_objs(tt), force_perm=bool(e.modifiers() & Qt.KeyboardModifier.ShiftModifier))
            else:
                o(e)
        t.keyPressEvent = kp

    # ---- tab: search
    def _build_search(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        bar = QHBoxLayout()
        self.s_q = QLineEdit()
        self.s_q.returnPressed.connect(self.do_search)
        self.s_ext = QLineEdit()
        self.s_ext.setFixedWidth(150)
        self.s_ext.returnPressed.connect(self.do_search)
        self.s_lbl = QLabel()
        self.s_size = QComboBox()
        self.s_dirs = QCheckBox()
        self.s_btn = QPushButton()
        self.s_btn.setObjectName("primary")
        self.s_btn.clicked.connect(self.do_search)
        self.ibtn(self.s_btn, "search", "white")
        bar.addWidget(self.s_q, 1)
        bar.addWidget(self.s_ext)
        bar.addWidget(self.s_lbl)
        bar.addWidget(self.s_size)
        bar.addWidget(self.s_dirs)
        bar.addWidget(self.s_btn)
        v.addLayout(bar)
        bar2 = QHBoxLayout()
        self.s_del = QPushButton()
        self.s_del.setObjectName("danger")
        self.s_del.clicked.connect(lambda: self.delete_objs(self.tbl_objs(self.s_tbl)))
        self.ibtn(self.s_del, "trash", "white")
        self.s_open = QPushButton()
        self.s_open.clicked.connect(lambda: self.act_open(self.tbl_objs(self.s_tbl)))
        self.ibtn(self.s_open, "pin")
        self.s_exp = QPushButton()
        self.s_exp.clicked.connect(lambda: self.export_table(self.s_tbl))
        self.ibtn(self.s_exp, "export")
        self.s_count = QLabel("")
        self.s_count.setObjectName("muted")
        for b in (self.s_del, self.s_open, self.s_exp):
            bar2.addWidget(b)
        bar2.addStretch()
        bar2.addWidget(self.s_count)
        v.addLayout(bar2)
        self.s_tbl = self._table(5, True)
        self._file_table_setup(self.s_tbl)
        v.addWidget(self.s_tbl, 1)
        self.tab_search = w
        self.tabs.addTab(w, "")

    # ---- tab: duplicates
    def _build_dups(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        bar = QHBoxLayout()
        self.d_lbl = QLabel()
        self.d_size = QComboBox()
        self.d_btn = QPushButton()
        self.d_btn.setObjectName("primary")
        self.d_btn.clicked.connect(self.do_dups)
        self.ibtn(self.d_btn, "search", "white")
        self.d_stop = QPushButton()
        self.d_stop.clicked.connect(self.stop_dups)
        self.ibtn(self.d_stop, "stop")
        self.d_stop.setFixedWidth(40)
        self.d_chk = QPushButton()
        self.d_chk.clicked.connect(lambda: self.dups_check(True))
        self.d_none = QPushButton()
        self.d_none.clicked.connect(lambda: self.dups_check(False))
        self.d_sel = QPushButton()
        self.d_sel.clicked.connect(lambda: self.dups_delete(False))
        self.ibtn(self.d_sel, "trash")
        self.d_all = QPushButton()
        self.d_all.setObjectName("danger")
        self.d_all.clicked.connect(lambda: self.dups_delete(True))
        self.ibtn(self.d_all, "trash", "white")
        for x in (self.d_lbl, self.d_size, self.d_btn, self.d_stop):
            bar.addWidget(x)
        bar.addStretch()
        for x in (self.d_chk, self.d_none, self.d_sel, self.d_all):
            bar.addWidget(x)
        v.addLayout(bar)
        self.d_legend = QLabel()
        v.addWidget(self.d_legend)
        self.d_hint = QLabel()
        self.d_hint.setObjectName("muted")
        self.d_hint.setWordWrap(True)
        v.addWidget(self.d_hint)
        self.d_info = QLabel("")
        self.d_info.setObjectName("h2")
        v.addWidget(self.d_info)
        self.d_tree = QTreeWidget()
        self.d_tree.setColumnCount(5)
        self.d_tree.setAlternatingRowColors(False)
        self.d_tree.setIconSize(QSize(16, 16))
        self.d_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.d_tree.customContextMenuRequested.connect(self.dups_ctx)
        self.d_tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        hd = self.d_tree.header()
        hd.setStretchLastSection(False)
        hd.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hd.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for i, wd in ((0, 130), (2, 100), (3, 420), (4, 140)):
            hd.setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
            self.d_tree.setColumnWidth(i, wd)
        v.addWidget(self.d_tree, 1)
        self.d_worker = None
        self.tab_dups = w
        self.tabs.addTab(w, "")

    # ---- tab: cleanup
    def _build_clean(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        self.c_info = QLabel()
        self.c_info.setObjectName("muted")
        v.addWidget(self.c_info)
        bar = QHBoxLayout()
        self.c_calc = QPushButton()
        self.c_calc.clicked.connect(self.clean_calc)
        self.ibtn(self.c_calc, "refresh")
        self.c_go = QPushButton()
        self.c_go.setObjectName("danger")
        self.c_go.clicked.connect(self.clean_go)
        self.ibtn(self.c_go, "spark", "white")
        bar.addWidget(self.c_calc)
        bar.addWidget(self.c_go)
        bar.addStretch()
        v.addLayout(bar)
        self.c_tbl = QTableWidget(0, 3)
        self.c_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.c_tbl.setAlternatingRowColors(True)
        self.c_tbl.verticalHeader().setVisible(False)
        self.c_tbl.verticalHeader().setDefaultSectionSize(34)
        self.c_tbl.setShowGrid(False)
        self.c_tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.c_tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.c_tbl.setColumnWidth(0, 320)
        self.c_tbl.setColumnWidth(2, 120)
        v.addWidget(self.c_tbl, 1)
        self.junk = junk_locations()
        self.tab_clean = w
        self.tabs.addTab(w, "")
        self.c_tbl.setRowCount(len(self.junk))
        for r, (k, p) in enumerate(self.junk):
            it = QTableWidgetItem(T(k))
            it.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            it.setCheckState(Qt.CheckState.Unchecked)
            self.c_tbl.setItem(r, 0, it)
            self.c_tbl.setItem(r, 1, QTableWidgetItem("—" if p == "$RECYCLE" else p))
            si = QTableWidgetItem("")
            si.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.c_tbl.setItem(r, 2, si)

    # ---- tab: backups
    def _build_backups(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        v.setSpacing(8)
        self.b_info = QLabel()
        self.b_info.setObjectName("muted")
        self.b_info.setWordWrap(True)
        v.addWidget(self.b_info)
        bar = QHBoxLayout()
        self.b_restore = QPushButton()
        self.b_restore.setObjectName("primary")
        self.b_restore.clicked.connect(self.bk_restore)
        self.ibtn(self.b_restore, "undo", "white")
        self.b_del = QPushButton()
        self.b_del.clicked.connect(self.bk_delete)
        self.ibtn(self.b_del, "trash")
        self.b_open = QPushButton()
        self.b_open.clicked.connect(self.bk_open)
        self.ibtn(self.b_open, "folder")
        self.b_sys = QPushButton()
        self.b_sys.clicked.connect(lambda: subprocess.Popen("rstrui.exe") if WIN else None)
        self.ibtn(self.b_sys, "shield")
        self.b_sys.setVisible(WIN)
        for b in (self.b_restore, self.b_del, self.b_open, self.b_sys):
            bar.addWidget(b)
        bar.addStretch()
        self.b_ret_lbl = QLabel()
        self.b_ret = QComboBox()
        bar.addWidget(self.b_ret_lbl)
        bar.addWidget(self.b_ret)
        v.addLayout(bar)
        self.rp_chk = QCheckBox()
        self.rp_chk.setChecked(self.settings.value("rp", "true") in (True, "true", "True"))
        self.rp_chk.setVisible(WIN)
        self.rp_chk.toggled.connect(lambda c: self.settings.setValue("rp", bool(c)))
        v.addWidget(self.rp_chk)
        self.b_tbl = QTableWidget(0, 5)
        self.b_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.b_tbl.setAlternatingRowColors(True)
        self.b_tbl.verticalHeader().setVisible(False)
        self.b_tbl.verticalHeader().setDefaultSectionSize(32)
        self.b_tbl.setShowGrid(False)
        self.b_tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.b_tbl.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.b_tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.b_tbl.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        for i, wd in ((0, 160), (1, 150), (2, 80), (3, 110)):
            self.b_tbl.setColumnWidth(i, wd)
        self.b_tbl.cellDoubleClicked.connect(self.bk_detail)
        v.addWidget(self.b_tbl, 1)
        self.b_empty = QLabel()
        self.b_empty.setObjectName("muted")
        v.addWidget(self.b_empty)
        self.tab_backups = w
        self.tabs.addTab(w, "")
        self.b_ret.currentIndexChanged.connect(lambda: self.settings.setValue("retention", self.b_ret.currentData()))

    # ---- tab: dashboard (Security Center home)
    def _build_dashboard(self):
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        sc.setFrameShape(QFrame.Shape.NoFrame)
        sc.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body = QWidget()
        sc.setWidget(body)
        g = QGridLayout(body)
        g.setContentsMargins(26, 14, 26, 24)
        g.setHorizontalSpacing(16)
        g.setVerticalSpacing(14)
        for c in range(12):
            g.setColumnStretch(c, 1)

        def tile(title_attr):
            f = QFrame()
            f.setObjectName("tile")
            v = QVBoxLayout(f)
            v.setContentsMargins(20, 14, 20, 16)
            v.setSpacing(6)
            lb = QLabel()
            lb.setObjectName("sech")
            lb.setStyleSheet("padding-left:0;")
            setattr(self, title_attr, lb)
            v.addWidget(lb)
            return f, v

        # --- karşılama + durum kutusu
        wl = QVBoxLayout()
        wl.setSpacing(0)
        self.d_welcome = QLabel()
        self.d_welcome.setObjectName("welcome")
        self.d_welcome_sub = QLabel()
        self.d_welcome_sub.setObjectName("muted")
        wl.addWidget(self.d_welcome)
        wl.addWidget(self.d_welcome_sub)
        bar = QFrame()
        bar.setFixedWidth(4)
        bar.setStyleSheet(f"background:{PAL['accent']};")
        wr = QHBoxLayout()
        wr.addWidget(bar)
        wr.addLayout(wl, 1)
        sf = QFrame()
        sf.setObjectName("tile")
        sl = QHBoxLayout(sf)
        sl.setContentsMargins(18, 10, 18, 10)
        sl.setSpacing(28)
        self.d_ls = [QLabel(), QLabel()]
        self.d_ps = [QLabel(), QLabel()]
        for pair in (self.d_ls, self.d_ps):
            col = QVBoxLayout()
            col.setSpacing(0)
            pair[0].setObjectName("cap")
            pair[1].setObjectName("tt")
            pair[1].setTextFormat(Qt.TextFormat.RichText)
            col.addWidget(pair[0])
            col.addWidget(pair[1])
            sl.addLayout(col)
        wr.addWidget(sf)
        g.addLayout(wr, 0, 0, 1, 12)

        # --- 1) Güvenlik Durumu
        f, v = tile("d_h_status")
        top = QHBoxLayout()
        self.d_badge = ShieldBadge(190)
        top.addWidget(self.d_badge, 0, Qt.AlignmentFlag.AlignVCenter)
        left = QVBoxLayout()
        self.d_head = QLabel()
        self.d_head.setObjectName("kpi")
        self.d_head.setWordWrap(True)
        self.d_sub = QLabel()
        self.d_sub.setObjectName("cap")
        self.d_sub.setWordWrap(True)
        left.addStretch()
        left.addWidget(self.d_head)
        left.addWidget(self.d_sub)
        left.addSpacing(8)
        br = QHBoxLayout()
        self.d_run = QPushButton()
        self.d_run.setObjectName("primary")
        self.d_run.setMinimumHeight(38)
        self.d_run.clicked.connect(lambda: self.av_start("quick"))
        self.ibtn(self.d_run, "play", "white")
        self.d_det = QPushButton()
        self.d_det.setMinimumHeight(38)
        self.d_det.clicked.connect(lambda: self.go_key('tab_sc'))
        br.addWidget(self.d_run)
        br.addWidget(self.d_det)
        left.addLayout(br)
        left.addStretch()
        top.addLayout(left, 1)
        v.addLayout(top)
        glow = QGraphicsDropShadowEffect(f)
        glow.setBlurRadius(46)
        glow.setOffset(0, 0)
        glow.setColor(QColor(229, 38, 43, 85))
        f.setGraphicsEffect(glow)
        g.addWidget(f, 1, 0, 1, 6)

        # --- 2) Sistem sağlığı (4 halka + mini grafik)
        f, v = tile("d_h_health")
        hb = QHBoxLayout()
        v.removeWidget(self.d_h_health)
        hb.addWidget(self.d_h_health)
        hb.addStretch()
        self.d_live = QLabel()
        self.d_live.setObjectName("live")
        hb.addWidget(self.d_live)
        v.insertLayout(0, hb)
        hr = QHBoxLayout()
        hr.setSpacing(10)
        self.d_cpu, self.d_ram, self.d_dsk = Ring(92, 8), Ring(92, 8), Ring(92, 8)
        self.d_cpu_t, self.d_ram_t, self.d_dsk_t = QLabel(), QLabel(), QLabel()
        self.d_cpu_c, self.d_ram_c, self.d_dsk_c = QLabel(), QLabel(), QLabel()
        self.d_trs = {}
        cols = {"cpu": "#e5262b", "ram": "#a35cf0", "dsk": "#3b8be6", "net": "#2fbf71"}
        for key, ring, ttl, cap in (("cpu", self.d_cpu, self.d_cpu_t, self.d_cpu_c), ("ram", self.d_ram, self.d_ram_t, self.d_ram_c),
                                    ("dsk", self.d_dsk, self.d_dsk_t, self.d_dsk_c)):
            cv_ = QVBoxLayout()
            cv_.setSpacing(2)
            ttl.setObjectName("tt")
            ttl.setAlignment(Qt.AlignmentFlag.AlignHCenter)
            cap.setObjectName("cap")
            cap.setWordWrap(True)
            cap.setAlignment(Qt.AlignmentFlag.AlignHCenter)
            tr_ = Trend()
            tr_.setFixedHeight(44)
            self.d_trs[key] = tr_
            cv_.addWidget(ttl)
            cv_.addWidget(ring, 0, Qt.AlignmentFlag.AlignHCenter)
            cv_.addWidget(cap)
            cv_.addWidget(tr_)
            hr.addLayout(cv_, 1)
        nv = QVBoxLayout()
        nv.setSpacing(2)
        self.d_net_t = QLabel()
        self.d_net_t.setObjectName("tt")
        self.d_net_t.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.d_net_c = QLabel()
        self.d_net_c.setObjectName("cap")
        self.d_net_c.setTextFormat(Qt.TextFormat.RichText)
        self.d_net_c.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.d_net = Trend()
        self.d_net.setFixedHeight(44)
        self.d_net_ring = Ring(92, 8)
        nv.addWidget(self.d_net_t)
        nv.addWidget(self.d_net_ring, 0, Qt.AlignmentFlag.AlignHCenter)
        nv.addWidget(self.d_net_c)
        nv.addWidget(self.d_net)
        hr.addLayout(nv, 1)
        v.addLayout(hr)
        g.addWidget(f, 1, 6, 1, 6)

        # --- 3) Hızlı işlemler
        f, v = tile("d_h_actions")
        self.d_act = []
        ag = QGridLayout()
        ag.setSpacing(8)
        acts = (("full", "search", lambda: self.av_start("full")), ("procs", "chip", lambda: self.tabs.setCurrentWidget(self.pg_procs)),
                ("sysmon", "overview", lambda: self.tabs.setCurrentWidget(self.pg_sysmon)),
                ("net", "globe", lambda: self.tabs.setCurrentWidget(self.pg_network)),
                ("clean", "trash", lambda: self.tabs.setCurrentWidget(self.tab_clean)),
                ("startup", "play", lambda: self.tabs.setCurrentWidget(self.pg_startup)))
        for n, (key, ic, fn) in enumerate(acts):
            b = QPushButton()
            b.setObjectName("scancard")
            b.setMinimumHeight(56)
            b.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            b.clicked.connect(fn)
            self.ibtn(b, ic)
            self.d_act.append((key, b))
            ag.addWidget(b, n // 2, n % 2)
        v.addLayout(ag)
        g.addWidget(f, 2, 0, 1, 6)

        # --- 4) Son güvenlik olayları
        f, v = tile("d_h_events")
        self.d_events = []
        for _ in range(6):
            lb = QLabel()
            lb.setTextFormat(Qt.TextFormat.RichText)
            lb.setWordWrap(True)
            self.d_events.append(lb)
            v.addWidget(lb)
        v.addStretch()
        va = QPushButton()
        va.setFlat(True)
        va.clicked.connect(lambda: self.tabs.setCurrentWidget(self.pg_history))
        self.d_viewall = va
        v.addWidget(va, 0, Qt.AlignmentFlag.AlignRight)
        g.addWidget(f, 2, 6, 1, 6)

        # --- 5) Tehdit tarayıcı (+ tespit sayaçları)
        f, v = tile("d_h_scan")
        rowc = QHBoxLayout()
        self.d_scan = {}
        for key, ic in (("quick", "spark"), ("deep", "search"), ("full", "cd"), ("custom", "folder")):
            b = VCard(ic)
            b.setMinimumHeight(112)
            b.clicked.connect(lambda _=False, k=key: self.av_start(k))
            b.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            self.d_scan[key] = b
            rowc.addWidget(b)
        v.addLayout(rowc)
        self.d_stats = []
        sr = QHBoxLayout()
        for _ in range(4):
            col = QVBoxLayout()
            col.setSpacing(0)
            k = QLabel()
            k.setObjectName("cap")
            n = QLabel()
            n.setObjectName("tt")
            col.addWidget(k)
            col.addWidget(n)
            sr.addLayout(col)
            self.d_stats.append((k, n))
        v.addLayout(sr)
        g.addWidget(f, 3, 0, 1, 7)

        # --- 6) Daha fazla bilgi: skor + kontroller + gerçek zamanlı
        f, v = tile("d_h_rt")
        mr = QHBoxLayout()
        self.d_ring = Ring(120, 10)
        mr.addWidget(self.d_ring, 0, Qt.AlignmentFlag.AlignVCenter)
        ck = QVBoxLayout()
        self.d_checks = []
        for _ in range(4):
            lb = QLabel()
            lb.setTextFormat(Qt.TextFormat.RichText)
            self.d_checks.append(lb)
            ck.addWidget(lb)
        mr.addLayout(ck, 1)
        v.addLayout(mr)
        self.d_rt_state = QLabel()
        self.d_rt_state.setObjectName("tt")
        self.d_rt_desc = QLabel()
        self.d_rt_desc.setObjectName("cap")
        self.d_rt_desc.setWordWrap(True)
        self.d_rt_last = QLabel()
        self.d_rt_last.setObjectName("cap")
        self.d_rt_def = QLabel()
        self.d_rt_def.setObjectName("cap")
        self.d_rt_def.setWordWrap(True)
        self.d_rt_chk = QCheckBox()
        self.d_rt_chk.setChecked(self.settings.value("guard", "true") in (True, "true", "True"))
        for w_ in (self.d_rt_state, self.d_rt_desc, self.d_rt_last, self.d_rt_def, self.d_rt_chk):
            v.addWidget(w_)
        g.addWidget(f, 3, 7, 1, 5)
        g.setRowStretch(4, 1)
        self.tab_dash = sc
        self.tabs.addTab(sc, "")
        self._d_tick = 0
        self._d_net = None
        self.def_status = None
        self.dash_timer = QTimer(self)
        self.dash_timer.timeout.connect(self.dash_refresh)
        self.dash_timer.start(1000)
        QTimer.singleShot(2500, self.def_status_async)

    def def_status_async(self):
        if not WIN:
            self.def_status = {}
            return
        self.run_bg(lambda ctl: AV.defender_status(), lambda r: setattr(self, "def_status", r if isinstance(r, dict) else {}))

    def history(self, n=400):
        out = []
        try:
            with open(os.path.join(AV.data_dir(), "av_history.jsonl"), "r", encoding="utf-8") as fh:
                for ln in fh.readlines()[-n:]:
                    try:
                        out.append(json.loads(ln))
                    except Exception:
                        pass
        except OSError:
            pass
        return out

    def ago_txt(self, ts):
        try:
            d = (datetime.now() - datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")).total_seconds()
        except Exception:
            return ""
        if d < 60:
            return T("ago_now")
        if d < 3600:
            return T("ago_m", int(d // 60))
        if d < 86400:
            return T("ago_h", int(d // 3600))
        return T("ago_d", int(d // 86400))

    def ev_text(self, e):
        ev = e.get("ev")
        nm = os.path.basename(e.get("path", "") or "")
        m = {"app_start": T("ev_app_start"), "speedtest": T("ev_speed", e.get("down") or 0, e.get("up") or 0),
             "scan_start": T("ev_scan_start", e.get("mode", "")), "scan_end": T("ev_scan_end", e.get("scanned", 0), e.get("found", 0)),
             "finding": T("ev_finding", nm), "quarantine": T("ev_quar", nm), "kill": T("ev_kill", nm),
             "ignore": T("ev_ign", nm), "trust_revoked": T("ev_trust", nm), "guard": T("ev_guard_on" if e.get("on") else "ev_guard_off"),
             "defender_check": T("ev_def", nm, e.get("result", "")), "autostart": T("ev_auto_on" if e.get("on") else "ev_auto_off"),
             "unhide": T("ev_unhide", e.get("count", 0)), "scan_error": T("ev_err"),
             "update_available": T("upd_avail", e.get("version", "")), "update_install": T("upd_avail", e.get("version", ""))}
        return m.get(ev, str(ev))

    def guard_state(self):
        if not self.p_guard.isChecked():
            return "off"
        ts = getattr(self, "guard_ok_ts", 0)
        if ts and time.time() - ts < 60:
            return "active"
        return "starting" if not ts else "stalled"

    def dash_refresh(self):
        if self.tabs.currentWidget() is not self.tab_dash or not self.isVisible():
            return
        self._d_tick += 1
        cpu = psutil.cpu_percent(None)
        vm = psutil.virtual_memory()
        try:
            du = psutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\" if WIN else "/")
        except Exception:
            du = None
        self.d_cpu.set(cpu, f"{cpu:.0f}%")
        self.d_trs['cpu'].push(cpu, 0)
        self.d_trs['ram'].push(vm.percent, 0)
        if du:
            self.d_trs['dsk'].push(du.percent, 0)
        self.d_cpu_c.setText(T("d_cores", psutil.cpu_count(logical=True) or 0))
        self.d_ram.set(vm.percent, f"{vm.percent:.0f}%")
        self.d_ram_c.setText(f"{human(vm.used)} / {human(vm.total)}")
        if du:
            self.d_dsk.set(du.percent, f"{du.percent:.0f}%")
            self.d_dsk_c.setText(T("free_of", human(du.free), human(du.total)))
        try:
            nio = psutil.net_io_counters()
            now = time.time()
            if self._d_net:
                dt = max(0.001, now - self._d_net[0])
                dn, up = (nio.bytes_recv - self._d_net[1]) / dt, (nio.bytes_sent - self._d_net[2]) / dt
                self.d_net.push(dn, up)
                self._net_peak = max(getattr(self, "_net_peak", 1e6) * 0.99, dn + up, 1e6)
                self.d_net_ring.set((dn + up) / self._net_peak * 100, human(dn + up).replace(" ", ""), "")
                self.d_net_c.setText(f"<span style='color:{PAL['cyan']}'>↓</span> {human(dn)}/s &nbsp;&nbsp; "
                                     f"<span style='color:{PAL['accent']}'>↑</span> {human(up)}/s")
            self._d_net = (now, nio.bytes_recv, nio.bytes_sent)
        except Exception:
            pass
        if self._d_tick % 3 == 1:
            self.dash_status()
        if self._d_tick % 600 == 0:
            self.def_status_async()

    def dash_status(self):
        st = self.guard_state()
        ok_c, warn_c, bad_c = PAL["ok"], PAL["warn"], PAL["danger"]
        col = {"active": ok_c, "off": bad_c, "starting": warn_c, "stalled": bad_c}[st]
        self.d_rt_state.setText(T("rt_" + st))
        ls = float(self.settings.value("last_scan", 0) or 0)
        self.d_ls[0].setText(T("sc_last"))
        self.d_ls[1].setText(datetime.fromtimestamp(ls).strftime("%d.%m %H:%M") if ls else T("ck_scan_never"))
        self.d_ps[0].setText(T("sc_prot"))
        self.d_ps[1].setText(f"<span style='color:{col}'>●</span> {T('rt_' + st)}")
        self.d_rt_state.setStyleSheet(f"color:{col};")
        self.d_rt_desc.setText(T("rt_desc"))
        last = self.guard_last.strftime("%H:%M:%S") if self.guard_last else "—"
        self.d_rt_last.setText(T("rt_last", last))
        ds = self.def_status
        if ds is None:
            dtxt = T("def_checking")
        elif not ds:
            dtxt = T("def_unknown")
        else:
            dtxt = T("def_on") if ds.get("rt") else T("def_off")
        self.d_rt_def.setText(T("def_line", dtxt))
        # checks (only verified facts)
        open_n = sum(1 for f in self.p_find if f.level in ("known", "high", "sus"))
        ls = float(self.settings.value("last_scan", 0) or 0)
        days = (time.time() - ls) / 86400 if ls else None
        ds_ok = bool(ds and ds.get("rt"))
        checks = [(st == "active", T("ck_guard"), T("ck_guard_ok") if st == "active" else T("ck_guard_no")),
                  (ds_ok, T("ck_def"), T("ck_def_ok") if ds_ok else (T("ck_def_unk") if not ds else T("ck_def_no"))),
                  (open_n == 0, T("ck_open"), T("ck_open_ok") if open_n == 0 else T("ck_open_n", open_n)),
                  (days is not None and days <= 7, T("ck_scan"),
                   (T("ck_scan_ok", (T("ago_h", max(1, int(days * 24))) if days < 1 else T("ago_d", int(days)))) if days is not None and days <= 7
                    else (T("ck_scan_old") if days is not None else T("ck_scan_never"))))]
        for lb, (ok, ttl, det) in zip(self.d_checks, checks):
            c = ok_c if ok else warn_c
            lb.setText(f"<span style='color:{c}'>●</span>&nbsp;&nbsp;<b>{ttl}</b> <span style='color:{PAL['muted']}'>— {det}</span>")
        passed = sum(1 for c in checks if c[0])
        self.d_badge.set(ok_c if passed == 4 else (warn_c if passed >= 2 else bad_c), passed == 4)
        self.d_ring.set(passed * 25, f"{passed * 25}", T("d_score"), ok_c if passed == 4 else (warn_c if passed >= 2 else bad_c))
        self.d_head.setText(T("hd_ok") if passed == 4 else (T("hd_mid") if passed >= 2 else T("hd_low")))
        self.d_head.setStyleSheet(f"color:{ok_c if passed == 4 else (warn_c if passed >= 2 else bad_c)};")
        self.d_sub.setText(T("d_checks_sub", passed, len(checks)))
        # threat detection + events from the real history log
        hist = self.history()
        cnt = lambda ev: sum(1 for e in hist if e.get("ev") == ev)
        vals = [(T("st_open"), open_n), (T("st_found"), cnt("finding")), (T("st_quar"), cnt("quarantine")), (T("st_scans"), cnt("scan_end"))]
        for (k, n), (lab, val) in zip(self.d_stats, vals):
            k.setText(lab)
            n.setText(str(val))
        ev = [e for e in hist if e.get("ev") not in ("scan_start",)][-6:][::-1]
        for i, lb in enumerate(self.d_events):
            if i < len(ev):
                e = ev[i]
                col = {"finding": PAL["warn"], "kill": PAL["danger"], "trust_revoked": PAL["danger"], "quarantine": PAL["ok"],
                       "scan_end": PAL["cyan"], "ignore": PAL["muted"]}.get(e.get("ev"), PAL["accent"])
                lb.setText(f"<table width='100%'><tr><td><span style='color:{col}'>●</span>&nbsp;&nbsp;{self.ev_text(e)}</td>"
                           f"<td align='right'><span style='color:{PAL['muted']}'>{self.ago_txt(e.get('ts', ''))}</span></td></tr></table>")
            else:
                lb.setText(f"<span style='color:{PAL['muted']}'>{T('ev_none') if (i == 0 and not ev) else ''}</span>")
        if self.tray is not None:
            self.tray.setToolTip(T("tray_tip_on") if st == "active" else T("tray_tip_off"))

    def retranslate_dash(self):
        for a, k in (("d_h_status", "h_status"), ("d_h_rt", "h_more"), ("d_h_health", "h_health"),
                     ("d_h_events", "h_events"), ("d_h_actions", "h_actions"), ("d_h_scan", "h_scanner")):
            getattr(self, a).setText(up(T(k)))
        self.d_cpu_t.setText("CPU")
        self.d_ram_t.setText("RAM")
        self.d_dsk_t.setText(T("d_disk"))
        self.d_net_t.setText(T("d_net"))
        self.d_live.setText(T("live"))
        self.d_rt_chk.setText(T("p_guard"))
        self.d_run.setText(T('qa_quick'))
        self.d_det.setText(T('view_details'))
        self.d_viewall.setText(T('view_all') + '  →')
        self.d_welcome.setText(T("welcome"))
        self.d_welcome_sub.setText(T("welcome_sub"))
        for k, b in self.d_scan.items():
            b.setText(f"{T('p_' + k)}\n{T('p_' + k + '_d')}")
        for key, b in self.d_act:
            b.setText(f"{T('qa_' + key)}\n{T('qs_' + key)}")
        self.dash_status()

    # ---- tab: protection (Koruma)
    def _build_protect(self):
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(20, 14, 20, 14)
        v.setSpacing(8)
        card, cv, _ = self.card()
        self.p_status = QLabel()
        self.p_status.setObjectName("h2")
        self.p_sub = QLabel()
        self.p_sub.setObjectName("muted")
        self.p_sub.setWordWrap(True)
        self.p_note = QLabel()
        self.p_note.setObjectName("muted")
        self.p_note.setWordWrap(True)
        cv.addWidget(self.p_status)
        cv.addWidget(self.p_sub)
        cv.addWidget(self.p_note)
        row = QHBoxLayout()
        self.p_guard = QCheckBox()
        self.p_guard.setChecked(self.settings.value("guard", "true") in (True, "true", "True"))
        self.p_guard.toggled.connect(self.on_guard_toggled)
        self.p_tray = QCheckBox()
        self.p_tray.setChecked(self.settings.value("tray_on_close", "true") in (True, "true", "True"))
        self.p_tray.toggled.connect(lambda c: self.settings.setValue("tray_on_close", bool(c)))
        self.p_auto = QCheckBox()
        self.p_auto.setVisible(WIN)
        if WIN:
            self.p_auto.setChecked(AV.autostart_get())
        self.p_auto.toggled.connect(self.on_autostart_toggled)
        self.p_prof_lbl = QLabel()
        self.p_prof = QComboBox()
        for k in ("low", "balanced", "fast"):
            self.p_prof.addItem("", k)
        self.p_prof.setCurrentIndex(max(0, self.p_prof.findData(self.settings.value("av_prof", "low"))))
        self.p_prof.currentIndexChanged.connect(lambda: self.settings.setValue("av_prof", self.p_prof.currentData()))
        v.addWidget(card)

        bar = QHBoxLayout()
        self.p_btns = {}
        for key, ic in (("quick", "spark"), ("deep", "search"), ("full", "cd"), ("custom", "folder")):
            b = VCard(ic)
            b.setMinimumHeight(112)
            b.clicked.connect(lambda _=False, k=key: self.av_start(k))
            self.p_btns[key] = b
            bar.addWidget(b)
        self.p_pause = QPushButton()
        self.p_pause.clicked.connect(self.av_toggle_pause)
        self.p_cancel = QPushButton()
        self.p_cancel.clicked.connect(self.av_cancel)
        bar.addWidget(self.p_pause)
        bar.addWidget(self.p_cancel)
        v.addLayout(bar)

        self.p_bar = QProgressBar()
        self.p_bar.setTextVisible(False)
        self.p_bar.setFixedHeight(6)
        self.p_bar.setRange(0, 1)
        self.p_cur = QLabel()
        self.p_cur.setObjectName("muted")
        self.p_cnt = QLabel()
        v.addWidget(self.p_bar)
        v.addWidget(self.p_cur)
        sr = QHBoxLayout()
        self.p_st = {}
        for k in ("pct", "files", "procs", "threats", "elapsed"):
            f = QFrame()
            f.setObjectName("tile")
            fl = QVBoxLayout(f)
            fl.setContentsMargins(14, 8, 14, 8)
            fl.setSpacing(0)
            a, b_ = QLabel(), QLabel("—")
            a.setObjectName("cap")
            b_.setObjectName("tt")
            fl.addWidget(a)
            fl.addWidget(b_)
            self.p_st[k] = (a, b_)
            sr.addWidget(f)
        v.addLayout(sr)
        self.p_cnt = QLabel()
        self.p_cnt.setVisible(False)

        self.p_tbl = QTableWidget(0, 4)
        self.p_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.p_tbl.setAlternatingRowColors(True)
        self.p_tbl.verticalHeader().setVisible(False)
        self.p_tbl.setShowGrid(False)
        self.p_tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.p_tbl.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        hh = self.p_tbl.horizontalHeader()
        hh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        for i, wd in ((0, 90), (1, 420), (2, 90)):
            self.p_tbl.setColumnWidth(i, wd)
        self.p_tbl.itemSelectionChanged.connect(self.av_sel_changed)
        v.addWidget(self.p_tbl, 1)
        self.p_detail = QLabel()
        self.p_detail.setWordWrap(True)
        self.p_detail.setObjectName("muted")
        self.p_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        v.addWidget(self.p_detail)
        act = QHBoxLayout()
        self.p_act = {}
        for key, ic, fn in (("q", "shield", self.av_quarantine_sel), ("qall", "shield", self.av_quarantine_high),
                            ("kill", "trash", self.av_kill_sel), ("open", "folder", self.av_open_sel),
                            ("def", "check", self.av_defender_sel), ("ign", "undo", self.av_ignore_sel), ("copy", "copy", self.av_copy_sel), ("vt", "search", self.av_hash_sel),
                            ("vis", "folder", self.av_unhide_sel)):
            b = QPushButton()
            b.clicked.connect(fn)
            self.ibtn(b, ic)
            self.p_act[key] = b
            act.addWidget(b)
        act.addStretch()
        v.addLayout(act)
        self.tab_protect = w
        self.tabs.addTab(w, "")

    def _init_protect(self):
        self.av_worker = None
        self.av_q = []
        self.av_keys = set()
        self.p_find = []
        self.guard = AV.Guardian(LANG)
        self.guard.cache, self.guard.ignore = self.av_cache, self.av_ign
        self.guard.usb_auto = self.settings.value("usb_auto", "true") in (True, "true", "True")
        self.guard_busy = False
        self.guard_last = None
        self.guard_new = []
        self.av_t0 = 0
        self.av_stats = None
        self.av_timer = QTimer(self)
        self.av_timer.timeout.connect(self.av_drain)
        self.av_timer.start(700)
        self.guard_timer = QTimer(self)
        self.guard_timer.timeout.connect(self.guard_tick)
        self.guard_timer.start(15000)
        self.p_cancel.setEnabled(False)
        self.p_pause.setEnabled(False)
        self.guard_ok_ts = 0
        self.d_rt_chk.setChecked(self.p_guard.isChecked())
        self.d_rt_chk.toggled.connect(self.p_guard.setChecked)
        self.p_guard.toggled.connect(lambda c: self.d_rt_chk.setChecked(c) if self.d_rt_chk.isChecked() != c else None)
        self.av_sel_changed()
        self.refresh_protect_status()
        QTimer.singleShot(4000, self.guard_tick)

    def _setup_tray(self):
        self.tray = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(app_icon(), self)
        m = QMenu()
        self.t_open = m.addAction("")
        self.t_open.triggered.connect(self.show_from_tray)
        self.t_quick = m.addAction("")
        self.t_quick.triggered.connect(lambda: (self.show_from_tray(), self.av_start("quick")))
        self.t_guard = m.addAction("")
        self.t_guard.setCheckable(True)
        self.t_guard.setChecked(self.p_guard.isChecked())
        self.t_guard.toggled.connect(self.p_guard.setChecked)
        m.addSeparator()
        self.t_quit = m.addAction("")
        self.t_quit.triggered.connect(self.quit_app)
        self.tray_menu = m
        self.tray.setContextMenu(m)
        self.tray.activated.connect(lambda r: self.show_from_tray() if r in (
            QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick) else None)
        self.tray.show()

    def retranslate_protect(self):
        self.p_note.setText(T("p_note") + "\n" + T("p_hist", os.path.join(AV.data_dir(), "av_history.jsonl")))
        self.p_guard.setText(T("p_guard"))
        self.p_tray.setText(T("p_tray"))
        self.p_auto.setText(T("p_auto"))
        self.p_prof_lbl.setText(T("p_prof"))
        for i, k in enumerate(("p_prof_low", "p_prof_bal", "p_prof_fast")):
            self.p_prof.setItemText(i, T(k))
        for k in ("quick", "deep", "full"):
            self.p_btns[k].setText(f"{T('p_' + k)}\n{T('p_' + k + '_d')}")
        self.p_btns["custom"].setText(f"{T('p_custom')}\n{T('p_custom_d')}")
        for k, tk in (("pct", "sc_pct"), ("files", "sc_files"), ("procs", "sc_procs"), ("threats", "sc_threats"), ("elapsed", "sc_elapsed")):
            self.p_st[k][0].setText(T(tk))
        self.p_pause.setText(T("p_resume") if (self.av_worker and getattr(self.av_worker, "paused", False)) else T("p_pause"))
        self.p_cancel.setText(T("p_cancel"))
        self.p_tbl.setHorizontalHeaderLabels([T("p_col_risk"), T("p_col_item"), T("p_col_type"), T("p_col_why")])
        for k, tk in (("q", "p_b_q"), ("qall", "p_b_qall"), ("kill", "p_b_kill"), ("open", "p_b_open"),
                      ("def", "p_b_def"), ("ign", "p_b_ign"), ("copy", "p_b_copy"), ("vt", "hash_btn"), ("vis", "p_b_vis")):
            self.p_act[k].setText(T(tk))
        if not (self.av_worker):
            self.p_cur.setText(T("p_idle"))
        if getattr(self, "t_open", None):
            self.t_open.setText(T("tray_open"))
            self.t_quick.setText(T("tray_quick"))
            self.t_guard.setText(T("tray_guard"))
            self.t_quit.setText(T("tray_quit"))
            self.tray.setToolTip(T("tray_tip"))
        if self.guard:
            self.guard.lang = LANG
        self.refresh_protect_status()
        for r, f in enumerate(self.p_find):
            self._av_row_texts(r, f)

    def refresh_protect_status(self):
        on = self.p_guard.isChecked()
        self.p_status.setText(T("p_title_ok") if on else T("p_title_off"))
        last = self.guard_last.strftime("%H:%M:%S") if self.guard_last else "—"
        self.p_sub.setText(T("p_sub_on", last) if on else T("p_sub_off"))

    # ---- settings
    def on_guard_toggled(self, c):
        self.settings.setValue("guard", bool(c))
        if getattr(self, "t_guard", None):
            self.t_guard.blockSignals(True)
            self.t_guard.setChecked(bool(c))
            self.t_guard.blockSignals(False)
        AV.log_event("guard", on=bool(c))
        self.refresh_protect_status()

    def on_autostart_toggled(self, c):
        if getattr(sys, "frozen", False):
            cmd = f'"{sys.executable}" --tray'
        else:
            py = sys.executable.replace("python.exe", "pythonw.exe")
            cmd = f'"{py}" "{os.path.abspath(__file__)}" --tray'
        ok = AV.autostart_set(bool(c), cmd)
        AV.log_event("autostart", on=bool(c), ok=ok)
        if not ok and c:
            self.p_auto.blockSignals(True)
            self.p_auto.setChecked(False)
            self.p_auto.blockSignals(False)
            QMessageBox.warning(self, APP, T("p_auto_fail"))

    # ---- scanning
    def av_start(self, mode, custom=None):
        if self.av_worker is not None:
            return
        if mode == "custom" and not custom:
            custom = QFileDialog.getExistingDirectory(self, T("p_pick"))
            if not custom:
                return
        self._av_cancelled = False
        self.tabs.setCurrentWidget(self.tab_protect)
        self.p_tbl.setRowCount(0)
        self.p_find.clear()
        self.av_keys.clear()
        th = AV.Throttle(self.p_prof.currentData())
        self.av_t0 = time.time()
        AV.log_event("scan_start", mode=mode, custom=custom, profile=th.profile)

        t0 = time.time()

        def fn(ctl):
            def prog(st):
                ctl.prog.emit(f"{st['scanned']}|{st['cached']}|{st['found']}|{st.get('pct', 0)}|{st.get('procs', 0)}|{int(time.time() - t0)}|{st['where']}")
            return AV.scan(mode, ctl, prog, self.av_q.append, th, LANG, custom, self.av_cache, self.av_ign)
        w = self.run_bg(fn, lambda r, m=mode: self.av_done(r, m), self.av_prog)
        w.paused = False
        self.av_worker = w
        self.p_bar.setRange(0, 100)
        self.p_bar.setValue(0)
        for _k in self.p_st.values():
            _k[1].setText("—")
        self.p_cur.setText(T("p_run"))
        for b in self.p_btns.values():
            b.setEnabled(False)
        self.p_cancel.setEnabled(True)
        self.p_pause.setEnabled(True)
        self.p_pause.setText(T("p_pause"))

    def av_prog(self, s):
        try:
            a, c, f, pct, pr, el, where = s.split("|", 6)
        except ValueError:
            return
        self.p_bar.setRange(0, 100)
        self.p_bar.setValue(int(pct))
        self.p_st["pct"][1].setText(f"%{pct}" if LANG == "tr" else f"{pct}%")
        self.p_st["files"][1].setText(a)
        self.p_st["procs"][1].setText(pr)
        self.p_st["threats"][1].setText(f)
        self.p_st["elapsed"][1].setText(f"{int(el) // 60}:{int(el) % 60:02d}")
        self.p_cur.setText(where[-110:])

    def av_toggle_pause(self):
        w = self.av_worker
        if w:
            w.paused = not getattr(w, "paused", False)
            self.p_pause.setText(T("p_resume") if w.paused else T("p_pause"))

    def hash_dialog(self, path=None):
        if not path:
            path, _ = QFileDialog.getOpenFileName(self, T("hash_menu"))
        if not path or not os.path.isfile(path):
            return

        def done(h):
            if not isinstance(h, str):
                QMessageBox.warning(self, APP, T("hash_fail"))
                return
            box = QMessageBox(self)
            box.setWindowTitle(T("hash_title"))
            box.setText(f"{path}\n\nSHA-256:\n{h}\n\n{T('hash_note')}")
            box.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            b_c = box.addButton(T("hash_copy"), QMessageBox.ButtonRole.ActionRole)
            b_v = box.addButton(T("hash_vt"), QMessageBox.ButtonRole.ActionRole)
            box.addButton(QMessageBox.StandardButton.Close)
            box.exec()
            if box.clickedButton() is b_c:
                QApplication.clipboard().setText(h)
            elif box.clickedButton() is b_v:
                from PyQt6.QtGui import QDesktopServices
                from PyQt6.QtCore import QUrl
                QDesktopServices.openUrl(QUrl("https://www.virustotal.com/gui/file/" + h))
        self.status_lbl.setText(T("loading"))
        self.run_bg(lambda ctl: AV.sha256_file(path), done)

    def av_hash_sel(self):
        sel = [f for f in self._sel() if f.path and os.path.isfile(f.path)]
        if sel:
            self.hash_dialog(sel[0].path)

    def av_copy_sel(self):
        sel = self._sel()
        if sel:
            QApplication.clipboard().setText("\n\n".join(f.report_text(LANG) for f in sel))
            self.status_lbl.setText(T("p_copied"))

    def av_cancel(self):
        self._av_cancelled = True
        if self.av_worker:
            self.av_worker.cancel = True
            self.av_worker.paused = False

    def av_done(self, r, mode):
        self.av_worker = None
        self.av_drain()
        self.p_bar.setRange(0, 100)
        self.p_bar.setValue(100 if not getattr(self, '_av_cancelled', False) else self.p_bar.value())
        self.p_st['threats'][1].setText(str(len(self.p_find)))
        for b in self.p_btns.values():
            b.setEnabled(True)
        self.p_cancel.setEnabled(False)
        self.p_pause.setEnabled(False)
        self.p_pause.setText(T("p_pause"))
        if isinstance(r, Exception):
            self.p_cur.setText(f"Hata / Error: {r}")
            AV.log_event("scan_error", err=str(r))
            return
        self.p_cur.setText(T("p_done", r["scanned"], r["cached"], len(self.p_find), int(r.get("elapsed", 0))))
        if not getattr(self, "_av_cancelled", False):
            self.settings.setValue("last_scan", time.time())
        AV.log_event("scan_end", mode=mode, **{k: r[k] for k in ("scanned", "cached", "skipped", "found")})
        if self.tray is not None and not self.isVisible():
            self.notify(APP, T("p_done", r["scanned"], r["cached"], len(self.p_find), int(r.get("elapsed", 0))))

    def av_drain(self):
        q, self.av_q = self.av_q, []
        for f in q:
            k = f.key()
            if k in self.av_keys:
                continue
            self.av_keys.add(k)
            self._av_add(f)
            AV.log_event("finding", path=f.path, kind=f.kind, score=f.score, reasons=[c for c, _, _ in f.reasons])
        if self.guard_new:
            n = self.guard_new
            self.guard_new = []
            crit = any(f.level in ("known", "high") for f in n)
            if crit:  # "şüpheli" düzeyi yalnızca listede/zilde görünür, balonla rahatsız etmez
                self.notify(APP, T("p_new_crit"), True, QSystemTrayIcon.MessageIcon.Critical)

    def _av_add(self, f):
        r = self.p_tbl.rowCount()
        self.p_tbl.insertRow(r)
        self.p_find.append(f)
        self._av_row_texts(r, f)

    def _av_row_texts(self, r, f):
        hi = f.level in ("known", "high")
        risk = QTableWidgetItem(T("risk_known") if f.level == "known" else (T("risk_mal") if hi else T("risk_sus")))
        risk.setForeground(QColor(PAL["danger"] if hi else PAL["warn"]))
        risk.setData(Qt.ItemDataRole.UserRole, r)
        pl = ", ".join(map(str, f.pids[:6])) or str(f.pid)
        name = f.path if f.kind != "process" else f"{os.path.basename(f.path)}  (PID {pl}{'…' if len(f.pids) > 6 else ''})"
        why = "; ".join(t.split("  (+")[0] for t in f.text(LANG)[:2])
        for c, txt in enumerate((None, name, T("pk_" + f.kind), why)):
            self.p_tbl.setItem(r, c, risk if c == 0 else QTableWidgetItem(txt))
        self.p_tbl.item(r, 1).setToolTip(f.path)

    def _sel(self):
        rows = sorted({i.row() for i in self.p_tbl.selectedItems()})
        return [self.p_find[r] for r in rows if r < len(self.p_find)]

    def av_sel_changed(self):
        sel = self._sel()
        if sel:
            f = sel[0]
            self.p_detail.setText(f"{f.path}\n{T('p_sig')}: {f.sig or '—'}   |   score {f.score}\n{T('p_det_hdr')}\n• " + "\n• ".join(f.text(LANG)))
        else:
            self.p_detail.setText("")
        fl = [x for x in sel if x.kind in ("file", "startup", "process") and x.path and os.path.isfile(x.path)]
        self.p_act["q"].setEnabled(bool(fl))
        self.p_act["kill"].setEnabled(any(x.kind == "process" and x.pid for x in sel))
        self.p_act["open"].setEnabled(bool(sel) and any(os.path.exists(x.path) for x in sel))
        self.p_act["def"].setEnabled(bool(fl))
        self.p_act["ign"].setEnabled(any(x.kind in ("file", "startup", "process", "usb") for x in sel))
        self.p_act["vis"].setEnabled(any(x.kind == "usb" for x in sel))
        self.p_act["copy"].setEnabled(bool(sel))
        self.p_act["vt"].setEnabled(any(x.path and os.path.isfile(x.path) for x in sel))
        self.p_act["qall"].setEnabled(any(x.level in ("known", "high") and x.kind in ("file", "startup", "process") for x in self.p_find))

    def _av_remove(self, items):
        ids = {id(x) for x in items}
        keep = [x for x in self.p_find if id(x) not in ids]
        self.p_tbl.setRowCount(0)
        self.p_find.clear()
        for f in keep:
            self._av_add(f)
        self.av_sel_changed()

    # ---- actions
    def _quarantine(self, items):
        todo, skipped, seen = [], [], set()
        for f in items:
            p = f.path
            if not p or not os.path.isfile(p) or p in seen:
                continue
            seen.add(p)
            if is_system_path(p) or is_protected(p):
                skipped.append(p)
                continue
            todo.append((f, p))
        if not todo:
            if skipped:
                QMessageBox.information(self, APP, T("p_q_skip", "\n".join(skipped[:6])))
            return
        if QMessageBox.question(self, APP, T("p_q_confirm", len(todo))) != QMessageBox.StandardButton.Yes:
            return
        for f, p in todo:
            if f.kind == "process" and f.pid:
                AV.kill_process(f.pid)
        data = [(p, os.path.getsize(p), False) for _, p in todo]
        meta = {p: dict(score=f.score, sig=f.sig, reasons=[reason for reason in f.text(LANG)]) for f, p in todo}
        ok, errs = self.run_blocking(lambda ctl: backup_move(data, "virus", ctl.prog.emit, defang=True, meta=meta))
        for p in ok:
            AV.log_event("quarantine", path=p)
        done = [f for f, p in todo if p in ok]
        self._av_remove(done)
        self.refresh_backups()
        msg = T("p_q_done", len(ok))
        if skipped:
            msg += "\n" + T("p_q_skip", "\n".join(skipped[:6]))
        if errs:
            msg += "\n\n" + "\n".join(errs[:5])
        QMessageBox.information(self, APP, msg)

    def av_quarantine_sel(self):
        self._quarantine([f for f in self._sel() if f.kind in ("file", "startup", "process")])

    def av_quarantine_high(self):
        self._quarantine([f for f in self.p_find if f.level in ("known", "high") and f.kind in ("file", "startup", "process")])

    def av_kill_sel(self):
        for f in [x for x in self._sel() if x.kind == "process" and x.pid]:
            if QMessageBox.question(self, APP, T("p_kill_confirm", f"{f.path} (PID {f.pid})")) != QMessageBox.StandardButton.Yes:
                continue
            ok, msg = AV.kill_pids(f.pids or [f.pid])
            AV.log_event("kill", pid=f.pid, path=f.path, ok=ok)
            QMessageBox.information(self, APP, T("p_kill_ok") if ok else T("p_kill_fail", msg))

    def av_open_sel(self):
        for f in self._sel()[:1]:
            if os.path.exists(f.path):
                open_location(f.path)

    def av_defender_sel(self):
        fl = [x for x in self._sel() if os.path.isfile(x.path)]
        if not fl:
            return
        path = fl[0].path
        self.p_detail.setText(T("p_def_run"))
        key = {"clean": "p_def_clean", "threat": "p_def_threat", "unavailable": "p_def_na", "error": "p_def_err"}

        def done(r):
            self.p_detail.setText(f"{path}\n{T(key.get(r, 'p_def_err'))}")
            AV.log_event("defender_check", path=path, result=r)
        self.run_bg(lambda ctl: AV.defender_check(path), done)

    def av_ignore_sel(self):
        sel = [f for f in self._sel() if f.kind in ("file", "startup", "process", "usb")]
        for f in sel:
            self.av_ign.add(f.path)
            AV.log_event("ignore", path=f.path)
        self._av_remove(sel)
        if sel:
            QMessageBox.information(self, APP, T("p_ign_ok"))

    def av_unhide_sel(self):
        n = 0
        for f in [x for x in self._sel() if x.kind == "usb"]:
            n += AV.restore_hidden_folders(os.path.dirname(f.path))
        AV.log_event("unhide", count=n)
        QMessageBox.information(self, APP, T("p_vis_ok", n))

    # ---- continuous protection
    def guard_tick(self):
        if not self.p_guard.isChecked() or self.guard_busy or self.av_worker is not None or self._quitting:
            return
        self.guard_busy = True
        th = AV.Throttle(self.p_prof.currentData() if self.p_prof.currentData() != "fast" else "balanced")
        found = []

        def fn(ctl):
            AV.set_low_priority(True)
            n = self.guard.step(found.append, th, ctl)
            return n

        def done(r):
            self.guard_busy = False
            if isinstance(r, Exception):
                AV.log_event("guard_error", err=str(r))
                return
            self.guard_last = datetime.now()
            self.guard_ok_ts = time.time()
            self.av_q.extend(found)
            self.guard_new.extend(found)
            self.refresh_protect_status()
        self.run_bg(fn, done)

    # ---- translation
    def retranslate(self):
        self.setWindowTitle(f"{APP} | Security & System Management")
        self.lbl_dev.setText(f"{'Geliştirici' if LANG == 'tr' else 'Developed by'} {AUTHOR}")
        self.lbl_by.setText("Security & System Control")
        self._fill_nav()
        self.lbl_drives.setText(T("drives"))
        self.btn_scan.setText(T("scan"))
        self.btn_folder.setText(T("scan_folder"))
        self.btn_stop.setText(T("stop"))
        self.btn_refresh.setToolTip(T("refresh"))
        self.btn_lang.setText(LANG.upper())
        self.search_box.setPlaceholderText(T('search_ph'))
        self.btn_theme.setToolTip(T("tip_theme"))
        self.btn_lang.setToolTip(T("tip_lang"))
        self._fill_nav()
        for i, (_, key) in enumerate(NAV):
            self.tabs.setTabText(i, T(key))
        self.lbl_title.setText(T(NAV[self.tabs.currentIndex()][1]))
        self.retranslate_dash()
        self.lbl_details.setText(T("details"))
        self.lbl_io.setText(T("io"))
        self.lbl_phys.setText(T("phys"))
        self.lbl_tip.setText(T("admin_tip"))
        self.phys_tbl.setHorizontalHeaderLabels([T("model"), T("media"), T("bus"), T("psize"), T("health"), T("pserial")])
        self.fill_phys()
        self.render_overview()
        self.tree.setHeaderLabels([T("c_name"), T("c_size"), T("c_pct"), T("c_files"), T("c_dirs"), T("c_mod")])
        self.e_del.setText(T("delete") + "  (Del)")
        self.e_open.setText(T("open_loc"))
        self.e_map.setText(T("show_map"))
        self.t_back.setText(T("back"))
        self.lbl_cats.setText(T("cats"))
        self.lbl_exts.setText(T("exts"))
        self.cat_tbl.setHorizontalHeaderLabels([T("c_type"), T("c_count"), T("c_size"), T("c_pct"), ""])
        self.ext_tbl.setHorizontalHeaderLabels([T("c_ext"), T("c_count"), T("c_size"), T("c_pct")])
        fh = [T("c_name"), T("c_type"), T("c_size"), T("c_path"), T("c_mod")]
        self.l_tbl.setHorizontalHeaderLabels(fh)
        self.s_tbl.setHorizontalHeaderLabels(fh)
        for b in (self.l_del, self.s_del):
            b.setText(T("delete"))
        for b in (self.l_open, self.s_open):
            b.setText(T("open_loc"))
        for b in (self.l_exp, self.s_exp):
            b.setText(T("export"))
        self.s_q.setPlaceholderText(T("search_ph"))
        self.s_ext.setPlaceholderText(T("ext_ph"))
        self.s_lbl.setText(T("min_size"))
        self._fill_sizecombo(self.s_size, [0, 1 << 20, 10 << 20, 100 << 20, 1 << 30])
        self._fill_sizecombo(self.d_size, [1 << 10, 100 << 10, 1 << 20, 10 << 20, 100 << 20], default=2)
        self.s_dirs.setText(T("incl_dirs"))
        self.s_btn.setText(T("search_btn"))
        self.d_lbl.setText(T("dup_min"))
        self.d_btn.setText(T("dup_btn"))
        self.d_chk.setText(T("dup_chk"))
        self.d_none.setText(T("dup_none"))
        self.d_sel.setText(T("dup_sel"))
        self.d_all.setText(T("dup_all"))
        self.d_hint.setText(T("dup_hint"))
        self.d_legend.setText(
            f"<span style='color:{PAL['ok']}'><b>● {T('orig')}</b></span> {T('leg_orig')} &nbsp;&nbsp; "
            f"<span style='color:{PAL['warn']}'><b>● {T('copy')}</b></span> {T('leg_copy')} &nbsp;&nbsp; "
            f"<span style='color:{PAL['muted']}'><b>● {T('sysfile')}</b></span> {T('leg_sys')}")
        self.d_tree.setHeaderLabels([T("c_state"), T("c_name"), T("c_size"), T("c_path"), T("c_mod")])
        self.c_info.setText(T("clean_info"))
        self.c_calc.setText(T("calc"))
        self.c_go.setText(T("clean_sel"))
        self.c_tbl.setHorizontalHeaderLabels([T("c_name"), T("c_path"), T("c_size")])
        for r, (k, p) in enumerate(self.junk):
            self.c_tbl.item(r, 0).setText(T(k))
        self.b_info.setText(T("bk_info"))
        self.b_tbl.setHorizontalHeaderLabels([T("bk_date"), T("bk_kind"), T("bk_items"), T("c_size"), T("bk_loc")])
        self.b_restore.setText(T("bk_restore"))
        self.b_del.setText(T("bk_delete"))
        self.b_open.setText(T("bk_open"))
        self.b_sys.setText(T("bk_sysrestore"))
        self.b_ret_lbl.setText(T("bk_retention"))
        cur = int(self.settings.value("retention", 7))
        self.b_ret.blockSignals(True)
        self.b_ret.clear()
        for d in (0, 3, 7, 30):
            self.b_ret.addItem(T("bk_never") if d == 0 else T("bk_days", d), d)
        self.b_ret.setCurrentIndex(max(0, self.b_ret.findData(cur)))
        self.b_ret.blockSignals(False)
        self.rp_chk.setText(T("rp_opt"))
        self.b_empty.setText(T("bk_none") if self.b_tbl.rowCount() == 0 else "")
        self.m_file.setTitle(T("m_file"))
        self.m_view.setTitle(T("m_view"))
        self.m_help.setTitle(T("m_help"))
        self.a_scanf.setText(T("scan_folder"))
        self.a_exportd.setText(T("export_dirs"))
        self.a_admin.setText(T("m_admin"))
        self.a_exit.setText(T("m_exit"))
        self.a_theme.setText(T("m_theme"))
        self.a_lang.setText(T("m_lang"))
        self.a_about.setText(T("m_about"))
        self.a_hash.setText(T("hash_menu"))
        self.rebuild_legend()
        self.update_crumb()
        if self.root:
            self.populate_explorer()
            self.populate_analysis()
        else:
            self.status_lbl.setText(T("need_scan"))
        if hasattr(self, "_bk_cache"):
            self.on_backups(self._bk_cache)
        self.retranslate_protect()
        self.retranslate_pages()

    def _fill_nav(self):
        icons = {k: ico for ico, k in NAV}
        for row, (kind, key) in enumerate(MENU):
            it = self.nav.item(row)
            if kind == "sep":
                continue
            lab = {"tab_backups": "m_restore", "tab_overview": "m_disk"}.get(key, key)
            it.setText("  " + T(lab))
            it.setIcon(nav_icon(icons[key]))
            it.setSizeHint(QSize(200, 33))
        self.lbl_app.setText(f'RAWON<span style="color:{PAL["accent"]}">IX</span>')
        for n, k in enumerate(DISK_SUB):
            self.disk_bar.setTabText(n, T(k))

    def refresh_icons(self):
        ICON_CACHE.clear()
        self._fill_nav()
        for btn, name, role in self.btn_icons:
            btn.setIcon(get_icon(name, role))
        self.setWindowIcon(app_icon())

    def _fill_sizecombo(self, cb, vals, default=0):
        cur = cb.currentIndex()
        cb.blockSignals(True)
        cb.clear()
        for v in vals:
            cb.addItem(T("any") if v == 0 else "≥ " + human(v), v)
        cb.setCurrentIndex(cur if cur >= 0 else default)
        cb.blockSignals(False)

    def rebuild_legend(self):
        while self.t_legend.count():
            it = self.t_legend.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        for k, (col, _) in CATS.items():
            lb = QLabel(f'<span style="color:{col}">■</span> {T("cat_" + k)}')
            lb.setObjectName("muted")
            self.t_legend.addWidget(lb)
        self.t_legend.addStretch()

    # ---- theme / lang
    def toggle_theme(self):
        self.theme = "light" if self.theme == "dark" else "dark"
        PAL.update(THEMES[self.theme])
        self.settings.setValue("theme", self.theme)
        QApplication.instance().setStyleSheet(qss())
        self.refresh_icons()
        for w in self.findChildren(QWidget):
            w.update()
        self.render_overview()
        self.retranslate()

    def set_accent(self, hexc):
        self.settings.setValue("accent", "" if hexc == ACCENTS[0] else hexc)
        apply_accent(hexc)
        PAL.update(THEMES[self.theme])
        QApplication.instance().setStyleSheet(qss())
        self.refresh_icons()
        for w in self.findChildren(QWidget):
            w.update()
        self.render_overview()
        self.retranslate()

    def toggle_lang(self):
        global LANG
        LANG = "en" if LANG == "tr" else "tr"
        self.settings.setValue("lang", LANG)
        self.retranslate()

    # ---- drives
    def refresh_drives(self):
        self.status_lbl.setText(T("loading"))
        self.run_bg(get_drives, self.on_drives)
        if self.phys is None:
            self.phys = []
            self.run_bg(get_physical_disks, self.on_phys)

    def on_drives(self, res):
        if isinstance(res, Exception):
            res = []
        sel = self.cur_drive["mount"] if self.cur_drive else None
        self.drives = res
        self.drive_list.blockSignals(True)
        self.drive_list.clear()
        row = 0
        for i, d in enumerate(res):
            it = QListWidgetItem()
            it.setSizeHint(QSize(236, 82))
            self.drive_list.addItem(it)
            self.drive_list.setItemWidget(it, DriveCard(d))
            if d["mount"] == sel or (sel is None and d["mount"].upper().startswith("C:")):
                row = i
        self.drive_list.blockSignals(False)
        if res:
            self.drive_list.setCurrentRow(row)
            self.on_drive_changed(row)
        self.status_lbl.setText(T("need_scan") if not self.root else "")

    def on_phys(self, res):
        self.phys = res if isinstance(res, list) else []
        self.fill_phys()

    def fill_phys(self):
        if not hasattr(self, "phys_tbl"):
            return
        t = self.phys_tbl
        data = self.phys or []
        t.setRowCount(max(1, len(data)))
        if not data:
            t.clearSpans()
            t.setItem(0, 0, QTableWidgetItem(T("loading") if self.phys is None else T("nophys")))
            for c in range(1, 6):
                t.setItem(0, c, QTableWidgetItem(""))
            t.setSpan(0, 0, 1, 6)
            return
        t.clearSpans()
        media_map = {3: "HDD", 4: "SSD", 5: "SCM", 0: "?"}
        bus_map = {17: "NVMe", 11: "SATA", 7: "USB", 10: "SAS", 8: "RAID", 3: "ATA", 1: "SCSI"}
        health_map = {0: "OK", 1: "Warning", 2: "Unhealthy"}
        for r, d in enumerate(data):
            m, b, h = d.get("MediaType"), d.get("BusType"), d.get("HealthStatus")
            vals = [str(d.get("FriendlyName", "")), str(media_map.get(m, m) if isinstance(m, int) else m or ""),
                    str(bus_map.get(b, b) if isinstance(b, int) else b or ""),
                    human(d.get("Size") or 0), str(health_map.get(h, h) if isinstance(h, int) else h or ""),
                    str(d.get("SerialNumber") or "").strip()]
            for c, s in enumerate(vals):
                t.setItem(r, c, QTableWidgetItem(s))

    def on_drive_changed(self, row):
        if 0 <= row < len(self.drives):
            self.cur_drive = self.drives[row]
            self.render_overview()
            if not self.root:
                self.lbl_path.setText(self.cur_drive["mount"])

    def render_overview(self):
        g = self.prop_grid
        while g.count():
            it = g.takeAt(0)
            if it.widget():
                it.widget().deleteLater()
        d = self.cur_drive
        if not d:
            return
        self.donut.set(d["percent"], f"{d['percent']:.0f}%", T("pu"))
        dt = T("dt_" + d["dtype"]) if ("dt_" + d["dtype"]) in STR[LANG] else T("dt_unknown")
        ro = "ro" in (d["opts"] or "").split(",")
        rows = [("mount", d["mount"]), ("label", d["label"] or "—"), ("type", dt), ("fs", d["fs"] or "—"),
                ("serial", d["serial"] or "—"), ("device", d["device"]),
                ("total", f"{human(d['total'])}  ({num(d['total'])} B)"),
                ("used", f"{human(d['used'])}  ({d['percent']:.1f}%)"),
                ("free", f"{human(d['free'])}  ({100 - d['percent']:.1f}%)"),
                ("readonly", T("yes") if ro else T("no"))]
        if self.root and self.root.path == d["mount"]:
            rows.append(("scanned_info", T("filesn", num(self.root.nfiles), num(self.root.ndirs))))
        for i, (k, v) in enumerate(rows):
            a = QLabel(T(k))
            a.setObjectName("muted")
            b = QLabel(str(v))
            b.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            f = b.font()
            f.setWeight(QFont.Weight.DemiBold)
            b.setFont(f)
            g.addWidget(a, i, 0)
            g.addWidget(b, i, 1)

    def tick_io(self):
        try:
            c = psutil.disk_io_counters()
        except Exception:
            c = None
        if not c:
            return
        now = time.time()
        if self.last_io:
            dt = max(0.001, now - self.last_io[0])
            rs = (c.read_bytes - self.last_io[1]) / dt
            ws = (c.write_bytes - self.last_io[2]) / dt
            self.spark.push(rs, ws)
            self.lbl_rs.setText(f"<span style='color:{PAL['cyan']}'>●</span> {T('read')}: <b>{human(rs)}/s</b>")
            self.lbl_ws.setText(f"<span style='color:{PAL['accent']}'>●</span> {T('write')}: <b>{human(ws)}/s</b>")
        self.lbl_rt.setText(f"{T('totalread')}: {human(c.read_bytes)}")
        self.lbl_wt.setText(f"{T('totalwrite')}: {human(c.write_bytes)}")
        self.last_io = (now, c.read_bytes, c.write_bytes)

    # ---- scanning
    def scan_folder(self):
        p = QFileDialog.getExistingDirectory(self, T("scan_folder"))
        if p:
            self.start_scan(os.path.normpath(p))

    def start_scan(self, path):
        if not path or (self.scanner and self.scanner.isRunning()):
            return
        self.btn_scan.setEnabled(False)
        self.btn_folder.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.prog.setRange(0, 0)
        self.lbl_path.setText(path)
        self.status_lbl.setText(T("scanning"))
        self.scanner = Scanner(path)
        self.scanner.progress.connect(lambda nf, nb, cur: self.status_lbl.setText(
            f"{T('scanning')}  {num(nf)} • {human(nb)}  —  {cur}"))
        self.scanner.done.connect(self.on_scan_done)
        self.scanner.start()

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()

    def on_scan_done(self, root, secs, errs, stopped):
        self.root = root
        self.prog.setRange(0, 1)
        self.btn_scan.setEnabled(True)
        self.btn_folder.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.status_lbl.setText(T("scan_stopped") if stopped else
                                T("scan_done", num(root.nfiles), num(root.ndirs), human(root.size), f"{secs:.1f}",
                                  num(errs)))
        self.tmap.set_node(root)
        self.update_crumb()
        self.populate_explorer()
        self.populate_analysis()
        self.render_overview()
        self.tabs.setCurrentWidget(self.tab_explorer)

    # ---- explorer
    def populate_explorer(self):
        expanded = set()

        def collect(item):
            for i in range(item.childCount()):
                c = item.child(i)
                if c.isExpanded():
                    o = c.data(0, R_OBJ)
                    if o is not None:
                        expanded.add(o.path)
                    collect(c)
        collect(self.tree.invisibleRootItem())
        self.tree.clear()
        if not self.root:
            return
        ti = self.make_item(self.root, self.root.size)
        self.tree.addTopLevelItem(ti)
        ti.setExpanded(True)

        def restore(item):
            for i in range(item.childCount()):
                c = item.child(i)
                o = c.data(0, R_OBJ)
                if o is not None and o.isdir and o.path in expanded:
                    c.setExpanded(True)
                    restore(c)
        restore(ti)

    def make_item(self, obj, total):
        it = TItem()
        it.setData(0, R_OBJ, obj)
        self.fill_item(it, obj, total)
        if obj.isdir and (obj.dirs or obj.files):
            it.addChild(QTreeWidgetItem())
        return it

    def fill_item(self, it, obj, total):
        isd = obj.isdir
        pct = obj.size / total * 100 if total else 0
        it.setIcon(0, get_icon("folder", "folder", 16) if isd else get_icon("file", "muted", 16))
        it.setText(0, obj.name)
        it.setText(1, human(obj.size))
        it.setText(3, num(obj.nfiles) if isd else "")
        it.setText(4, num(obj.ndirs) if isd else "")
        it.setText(5, fmt_time(obj.mtime))
        it.setData(2, R_PCT, pct)
        for c in (1, 3, 4):
            it.setTextAlignment(c, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        for c, v in enumerate((obj.name.lower(), obj.size, pct, obj.nfiles, obj.ndirs, obj.mtime)):
            it.setData(c, R_SORT, v)

    def on_expand(self, it):
        if it.data(0, R_LOADED):
            return
        it.setData(0, R_LOADED, True)
        node = it.data(0, R_OBJ)
        if node is None:
            return
        it.takeChildren()
        kids = list(node.dirs) + list(node.files)
        kids.sort(key=lambda o: o.size, reverse=True)
        LIM = 4000
        total = node.size or 1
        items = [self.make_item(k, total) for k in kids[:LIM]]
        self.tree.setSortingEnabled(False)
        it.addChildren(items)
        if len(kids) > LIM:
            m = TItem()
            m.setText(0, T("more", num(len(kids) - LIM)))
            it.addChild(m)
        self.tree.setSortingEnabled(True)

    def on_tree_current(self, cur, _prev):
        if not cur:
            return
        o = cur.data(0, R_OBJ)
        if o is not None:
            n = o if o.isdir else o.parent
            if n is not None and n is not self.tmap.node:
                self.tmap.set_node(n)
                self.update_crumb()

    # ---- treemap
    def map_goto(self, node):
        self.tmap.set_node(node)
        self.update_crumb()

    def map_up(self):
        n = self.tmap.node
        if n and n.parent:
            self.map_goto(n.parent)

    def update_crumb(self):
        n = self.tmap.node if hasattr(self, "tmap") else None
        self.t_crumb.setText(f"{n.path}   •   {human(n.size)}" if n else "")
        self.t_back.setEnabled(bool(n and n.parent))

    def act_map(self, objs):
        if not objs:
            return
        o = objs[0]
        self.map_goto(o if o.isdir else o.parent)
        self.tabs.setCurrentWidget(self.tab_treemap)

    # ---- analysis
    def populate_analysis(self):
        root = self.root

        def fn(ctl):
            ext, heap = {}, []
            for n in iter_nodes(root):
                for f in n.files:
                    e = ext_of(f.name)
                    r = ext.get(e)
                    if r is None:
                        ext[e] = [1, f.size]
                    else:
                        r[0] += 1
                        r[1] += f.size
                    if len(heap) < 1000:
                        heapq.heappush(heap, (f.size, id(f), f))
                    elif f.size > heap[0][0]:
                        heapq.heapreplace(heap, (f.size, id(f), f))
            return ext, [h[2] for h in sorted(heap, reverse=True)]
        self.run_bg(fn, self.on_analysis)

    def on_analysis(self, res):
        if isinstance(res, Exception):
            return
        ext, top = res
        cats = defaultdict(lambda: [0, 0])
        for e, (c, s) in ext.items():
            k = EXT2CAT.get(e, "other")
            cats[k][0] += c
            cats[k][1] += s
        total = sum(v[1] for v in cats.values()) or 1
        self.stack.set([(CATS[k][0], v[1]) for k, v in sorted(cats.items(), key=lambda x: -x[1][1])])
        t = self.cat_tbl
        t.setSortingEnabled(False)
        t.setRowCount(0)
        for k, v in sorted(cats.items(), key=lambda x: -x[1][1]):
            r = t.rowCount()
            t.insertRow(r)
            a = SItem(T("cat_" + k))
            a.setForeground(QColor(CATS[k][0]))
            a.setData(R_SORT, T("cat_" + k))
            f = a.font()
            f.setWeight(QFont.Weight.DemiBold)
            a.setFont(f)
            t.setItem(r, 0, a)
            self._num(t, r, 1, v[0], num(v[0]))
            self._num(t, r, 2, v[1], human(v[1]))
            p = SItem("")
            p.setData(R_PCT, v[1] / total * 100)
            p.setData(R_SORT, v[1])
            t.setItem(r, 3, p)
            t.setItem(r, 4, SItem(""))
        t.setSortingEnabled(True)
        t.sortByColumn(2, Qt.SortOrder.DescendingOrder)
        t.setColumnHidden(4, True)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        t = self.ext_tbl
        t.setSortingEnabled(False)
        t.setRowCount(0)
        for e, (c, s) in sorted(ext.items(), key=lambda x: -x[1][1])[:400]:
            r = t.rowCount()
            t.insertRow(r)
            a = SItem("." + e if e else "(—)")
            a.setData(R_SORT, e)
            a.setForeground(QColor(CATS[EXT2CAT.get(e, "other")][0]))
            t.setItem(r, 0, a)
            self._num(t, r, 1, c, num(c))
            self._num(t, r, 2, s, human(s))
            p = SItem("")
            p.setData(R_PCT, s / total * 100)
            p.setData(R_SORT, s)
            t.setItem(r, 3, p)
        t.setSortingEnabled(True)
        t.sortByColumn(2, Qt.SortOrder.DescendingOrder)
        t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.fill_file_table(self.l_tbl, top)

    def _num(self, t, r, c, val, text):
        it = SItem(text)
        it.setData(R_SORT, val)
        it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        t.setItem(r, c, it)

    def fill_file_table(self, t, objs):
        t.setSortingEnabled(False)
        t.setRowCount(len(objs))
        for r, o in enumerate(objs):
            a = SItem(o.name)
            a.setIcon(get_icon("folder", "folder", 16) if o.isdir else get_icon("file", "muted", 16))
            a.setData(R_OBJ, o)
            a.setData(R_SORT, o.name.lower())
            t.setItem(r, 0, a)
            ty = SItem(T("folder") if o.isdir else (ext_of(o.name).upper() or T("file")))
            ty.setData(R_SORT, ty.text())
            t.setItem(r, 1, ty)
            self._num(t, r, 2, o.size, human(o.size))
            pa = SItem(o.path)
            pa.setData(R_SORT, o.path.lower())
            t.setItem(r, 3, pa)
            m = SItem(fmt_time(o.mtime))
            m.setData(R_SORT, o.mtime)
            t.setItem(r, 4, m)
        t.setSortingEnabled(True)

    # ---- search
    def do_search(self):
        if not self.root:
            self.s_count.setText(T("need_scan"))
            return
        q = self.s_q.text().strip().lower()
        exts = {e.strip().lstrip(".").lower() for e in self.s_ext.text().replace(";", ",").split(",") if e.strip()}
        minsize = self.s_size.currentData() or 0
        dirs = self.s_dirs.isChecked()
        wild = any(c in q for c in "*?[")
        root = self.root

        def match(name):
            if not q:
                return True
            n = name.lower()
            return fnmatch.fnmatch(n, q) if wild else q in n

        def fn(ctl):
            res = []
            for n in iter_nodes(root):
                if ctl.cancel or len(res) >= 20000:
                    break
                if dirs and n is not root and not exts and n.size >= minsize and match(n.name):
                    res.append(n)
                for f in n.files:
                    if f.size >= minsize and (not exts or ext_of(f.name) in exts) and match(f.name):
                        res.append(f)
            res.sort(key=lambda o: o.size, reverse=True)
            return res
        self.s_btn.setEnabled(False)
        self.s_count.setText(T("scanning"))
        self.run_bg(fn, self.on_search)

    def on_search(self, res):
        self.s_btn.setEnabled(True)
        if isinstance(res, Exception):
            res = []
        self.fill_file_table(self.s_tbl, res)
        self.s_count.setText(T("results", num(len(res))))

    # ---- duplicates
    def do_dups(self):
        if not self.root:
            self.d_info.setText(T("need_scan"))
            return
        minsize = self.d_size.currentData() or 1
        root = self.root

        def fn(ctl):
            by = defaultdict(list)
            for n in iter_nodes(root, skip_vault=True):
                for f in n.files:
                    if f.size >= minsize:
                        by[f.size].append(f)
            cands = [g for g in by.values() if len(g) > 1]
            groups = []
            for i, g in enumerate(cands):
                if ctl.cancel:
                    break
                ctl.prog.emit(f"{i}/{len(cands)}")
                part = defaultdict(list)
                for f in g:
                    h = hash_file(f.path, 65536, ctl)
                    if h:
                        part[h].append(f)
                for pg in part.values():
                    if len(pg) < 2:
                        continue
                    if pg[0].size <= 65536:
                        groups.append(pg)
                        continue
                    full = defaultdict(list)
                    for f in pg:
                        h = hash_file(f.path, None, ctl)
                        if h:
                            full[h].append(f)
                    groups.extend(x for x in full.values() if len(x) > 1)
            groups.sort(key=lambda g: g[0].size * (len(g) - 1), reverse=True)
            return groups
        self.d_btn.setEnabled(False)
        self.d_tree.clear()
        self.d_worker = self.run_bg(fn, self.on_dups, prog=lambda s: self.d_info.setText(T("dup_prog", s)))

    def stop_dups(self):
        if self.d_worker:
            self.d_worker.cancel = True

    def style_dup(self, item, state):
        item.setData(0, R_STATE, state)
        col = {"orig": PAL["ok"], "copy": PAL["warn"], "sys": PAL["muted"]}[state]
        item.setText(0, {"orig": T("orig"), "copy": T("copy"), "sys": T("sysfile")}[state])
        f = item.font(0)
        f.setWeight(QFont.Weight.Bold)
        item.setFont(0, f)
        item.setForeground(0, QBrush(QColor(col)))
        tint = QColor(col)
        tint.setAlpha(26)
        for c in range(5):
            item.setBackground(c, QBrush(tint))
        if state == "copy":
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(0, Qt.CheckState.Checked)
        else:
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsUserCheckable)
            item.setData(0, Qt.ItemDataRole.CheckStateRole, None)

    def on_dups(self, groups):
        self.d_btn.setEnabled(True)
        if isinstance(groups, Exception):
            groups = []
        self.d_tree.clear()
        wasted = ncopies = shown = 0
        for g in groups:
            if shown >= 2000:
                break
            orig = pick_original(g)
            copies = [o for o in g if o is not orig and not is_system_path(o.path)]
            if not copies:
                continue
            shown += 1
            size = g[0].size
            w = size * len(copies)
            wasted += w
            ncopies += len(copies)
            top = QTreeWidgetItem()
            top.setText(0, T("grp", len(copies), human(size), human(w)))
            f = top.font(0)
            f.setWeight(QFont.Weight.DemiBold)
            top.setFont(0, f)
            self.d_tree.addTopLevelItem(top)
            top.setFirstColumnSpanned(True)
            rest = sorted([o for o in g if o is not orig], key=lambda x: x.mtime)
            for o in [orig] + rest:
                state = "orig" if o is orig else ("sys" if is_system_path(o.path) else "copy")
                c = QTreeWidgetItem(["", o.name, human(o.size), o.path, fmt_time(o.mtime)])
                c.setIcon(1, get_icon("file", "muted", 16))
                c.setData(0, R_OBJ, o)
                c.setTextAlignment(2, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                top.addChild(c)
                self.style_dup(c, state)
            top.setExpanded(True)
        self.d_info.setText(T("dup_sum", num(shown), num(ncopies), human(wasted)))

    def dups_iter(self):
        for i in range(self.d_tree.topLevelItemCount()):
            t = self.d_tree.topLevelItem(i)
            yield t, [t.child(j) for j in range(t.childCount())]

    def dups_check(self, on):
        for t, kids in self.dups_iter():
            for c in kids:
                if c.data(0, R_STATE) == "copy":
                    c.setCheckState(0, Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)

    def dups_ctx(self, pos):
        it = self.d_tree.itemAt(pos)
        if not it or it.parent() is None:
            return
        o = it.data(0, R_OBJ)
        m = QMenu(self)
        a_mk = m.addAction(T("make_orig")) if it.data(0, R_STATE) == "copy" else None
        a_open = m.addAction(T("open_loc"))
        a_copy = m.addAction(T("copy_path"))
        act = m.exec(self.d_tree.viewport().mapToGlobal(pos))
        if act is None:
            return
        if act == a_mk:
            for c in [it.parent().child(j) for j in range(it.parent().childCount())]:
                if c.data(0, R_STATE) == "sys":
                    continue
                self.style_dup(c, "orig" if c is it else "copy")
        elif act == a_open:
            open_location(o.path)
        elif act == a_copy:
            QApplication.clipboard().setText(o.path)

    def dups_delete(self, all_copies):
        objs, skipped, origs = [], 0, 0
        for t, kids in self.dups_iter():
            orig = next((c for c in kids if c.data(0, R_STATE) == "orig"), None)
            sel = [c for c in kids if c.data(0, R_STATE) == "copy" and
                   (all_copies or c.checkState(0) == Qt.CheckState.Checked)]
            if orig is None or not sel:
                continue
            oo = orig.data(0, R_OBJ)

            def same(o):
                try:
                    st = os.stat(o.path)
                    return st.st_size == o.size and abs(st.st_mtime - o.mtime) < 2
                except OSError:
                    return False
            if not same(oo):
                skipped += 1
                continue
            good = [c.data(0, R_OBJ) for c in sel if same(c.data(0, R_OBJ))]
            if good:
                objs += good
                origs += 1
        if skipped:
            self.d_info.setText(T("dup_skip", skipped))
        if not objs:
            if not skipped:
                QMessageBox.information(self, APP, T("dup_nothing"))
            return
        self.delete_objs(objs, kind="dups", header=T("dup_confirm", len(objs), human(sum(o.size for o in objs)), origs))

    # ---- cleanup
    def clean_calc(self):
        junk = self.junk

        def fn(ctl):
            return [recycle_bin_size() if p == "$RECYCLE" else dir_size(p) for _, p in junk]
        self.c_calc.setEnabled(False)
        self.run_bg(fn, self.on_clean_calc)

    def on_clean_calc(self, res):
        self.c_calc.setEnabled(True)
        if isinstance(res, Exception):
            return
        for r, s in enumerate(res):
            self.c_tbl.item(r, 2).setText(human(s))
            self.c_tbl.item(r, 2).setData(R_SORT, s)
            if s > 0 and self.junk[r][1] != "$RECYCLE":
                self.c_tbl.item(r, 0).setCheckState(Qt.CheckState.Checked)

    def rp_text(self, res):
        if res is None or res[0] is None:
            return ""
        ok, msg = res
        if ok and "1440" in msg:
            return T("rp_exists")
        return T("rp_ok") if ok else T("rp_fail")

    def clean_go(self):
        sel = [i for i in range(len(self.junk)) if self.c_tbl.item(i, 0).checkState() == Qt.CheckState.Checked]
        if not sel:
            return
        txt = T("clean_confirm") + "\n\n" + "\n".join("• " + T(self.junk[i][0]) for i in sel)
        if any(self.junk[i][1] == "$RECYCLE" for i in sel):
            txt += "\n\n⚠ " + T("rb_warn")
        if QMessageBox.question(self, T("confirm_title"), txt) != QMessageBox.StandardButton.Yes:
            return
        junk, rp = self.junk, WIN and self.rp_chk.isChecked()

        def fn(ctl):
            rpres = None
            if rp:
                ctl.prog.emit(T("rp_making"))
                rpres = create_restore_point()
            items = []
            for i in sel:
                k, p = junk[i]
                if p == "$RECYCLE":
                    try:
                        import ctypes
                        ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7)
                    except Exception:
                        pass
                    continue
                try:
                    for e in os.scandir(p):
                        try:
                            isd = e.is_dir(follow_symlinks=False)
                            size = dir_size(e.path) if isd else e.stat(follow_symlinks=False).st_size
                            items.append((e.path, size, isd))
                        except OSError:
                            pass
                except OSError:
                    pass
            ctl.prog.emit(T("clean_run"))
            ok, errs = backup_move(items, "clean", ctl.prog.emit)
            okset = set(ok)
            return dict(n=len(ok), size=sum(s for (pth, s, _) in items if pth in okset), errs=errs, rp=rpres)
        r = self.run_blocking(fn)
        msg = T("clean_ok", r["n"], human(r["size"]))
        rt = self.rp_text(r["rp"])
        if rt:
            msg += "\n" + rt
        if r["errs"]:
            msg += "\n" + T("clean_busy", len(r["errs"]))
        self.status_lbl.setText(msg.split("\n")[0])
        QMessageBox.information(self, APP, msg)
        self.clean_calc()
        self.refresh_backups()
        self.refresh_drives()

    # ---- backups tab
    def refresh_backups(self):
        self.run_bg(list_backups, self.on_backups)

    def on_backups(self, res):
        if isinstance(res, Exception):
            res = []
        self._bk_cache = res
        t = self.b_tbl
        t.setRowCount(len(res))
        for r, m in enumerate(res):
            vals = [fmt_time(m.get("created", 0)), T("kind_" + m.get("kind", "manual")),
                    num(len(m.get("entries", []))), human(m.get("total", 0)), m.get("dir", "")]
            for c, s in enumerate(vals):
                it = QTableWidgetItem(s)
                if c == 0:
                    it.setData(R_OBJ, m)
                if c in (2, 3):
                    it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                t.setItem(r, c, it)
        self.b_empty.setText(T("bk_none") if not res else "")

    def sel_backup(self):
        r = self.b_tbl.currentRow()
        if r < 0 or self.b_tbl.item(r, 0) is None:
            QMessageBox.information(self, APP, T("bk_sel"))
            return None
        return self.b_tbl.item(r, 0).data(R_OBJ)

    def bk_restore(self):
        m = self.sel_backup()
        if not m:
            return
        n = len(m.get("entries", []))
        if QMessageBox.question(self, T("bk_restore"), T("bk_confirm_restore", n)) != QMessageBox.StandardButton.Yes:
            return
        done, errs = self.run_blocking(lambda ctl: restore_backup(m["dir"], ctl))
        msg = T("bk_restored", done)
        if errs:
            msg += "\n\n" + T("bk_restore_err") + "\n" + "\n".join(errs[:8])
        self.status_lbl.setText(T("bk_restored", done))
        QMessageBox.information(self, APP, msg)
        self.refresh_backups()
        self.refresh_drives()

    def bk_delete(self):
        m = self.sel_backup()
        if not m:
            return
        if QMessageBox.question(self, T("bk_delete"), T("bk_confirm_del")) != QMessageBox.StandardButton.Yes:
            return
        self.run_blocking(lambda ctl: rmtree_force(m["dir"]))
        self.refresh_backups()
        self.refresh_drives()

    def bk_open(self):
        m = self.sel_backup()
        if m:
            open_location(m["dir"], select=False)

    def bk_detail(self, row, col):
        it = self.b_tbl.item(row, 0)
        if not it:
            return
        m = it.data(R_OBJ)
        es = m.get("entries", [])
        lines = [f"{human(e.get('size', 0)):>10}   {e['orig']}" for e in es[:40]]
        if len(es) > 40:
            lines.append(T("more", len(es) - 40))
        QMessageBox.information(self, T("tab_backups"), "\n".join(lines))

    # ---- selection helpers & actions
    def sel_objs(self, tree):
        return [o for o in (it.data(0, R_OBJ) for it in tree.selectedItems()) if o is not None]

    def tbl_objs(self, t):
        rows = sorted({i.row() for i in t.selectedItems()})
        return [o for o in (t.item(r, 0).data(R_OBJ) for r in rows) if o is not None]

    def objs_of(self, w):
        return self.sel_objs(w) if isinstance(w, QTreeWidget) else self.tbl_objs(w)

    def ctx_menu(self, w, pos):
        objs = self.objs_of(w)
        if not objs:
            return
        m = QMenu(self)
        a_del = m.addAction(get_icon("trash"), T("delete"))
        a_perm = m.addAction(T("delete_perm") + "  (Shift+Del)")
        m.addSeparator()
        a_open = m.addAction(get_icon("pin"), T("open_loc"))
        a_copy = m.addAction(get_icon("copy"), T("copy_path"))
        a_map = m.addAction(get_icon("map"), T("show_map"))
        a_prop = m.addAction(T("props"))
        vp = w.viewport() if hasattr(w, "viewport") else w
        act = m.exec(vp.mapToGlobal(pos))
        if act == a_del:
            self.delete_objs(objs)
        elif act == a_perm:
            self.delete_objs(objs, force_perm=True)
        elif act == a_open:
            self.act_open(objs)
        elif act == a_copy:
            QApplication.clipboard().setText("\n".join(o.path for o in objs))
        elif act == a_map:
            self.act_map(objs)
        elif act == a_prop:
            self.show_props(objs[0])

    def act_open(self, objs):
        if objs:
            open_location(objs[0].path)

    def show_props(self, o):
        lines = [f"{T('c_path')}: {o.path}", f"{T('c_type')}: {T('folder') if o.isdir else T('file')}",
                 f"{T('size_props')}: {human(o.size)}  ({num(o.size)} B)"]
        if o.isdir:
            lines.append(f"{T('contains')}: {T('filesn', num(o.nfiles), num(o.ndirs))}")
        try:
            st = os.stat(o.path)
            lines += [f"{T('created')}: {fmt_time(st.st_ctime)}", f"{T('modified')}: {fmt_time(st.st_mtime)}",
                      f"{T('accessed')}: {fmt_time(st.st_atime)}"]
            if not (st.st_mode & stat.S_IWRITE):
                lines.append(f"{T('readonly_lbl')}: {T('yes')}")
        except OSError:
            pass
        QMessageBox.information(self, T("props"), "\n".join(lines))

    # ---- deletion
    def delete_objs(self, objs, force_perm=False, extra_warn="", kind="manual", header=None):
        if not objs:
            return
        paths = sorted({o.path: o for o in objs}.items(), key=lambda kv: len(kv[0]))
        keep, dirs_sel = [], []
        for p, o in paths:
            if any(p.startswith(d + os.sep) for d in dirs_sel):
                continue
            keep.append(o)
            if o.isdir:
                dirs_sel.append(p)
        for o in keep:
            if in_vault(o.path):
                QMessageBox.warning(self, APP, T("protected_vault"))
                return
            if is_protected(o.path):
                QMessageBox.warning(self, APP, T("protected", o.path))
                return
        total = sum(o.size for o in keep)
        text = (header or T("confirm_text", len(keep), human(total))) + "\n\n"
        text += "\n".join("• " + o.path for o in keep[:8])
        if len(keep) > 8:
            text += "\n" + T("more", len(keep) - 8)
        sysy = any(is_system_path(o.path) for o in keep)
        if sysy:
            text += "\n\n" + T("sys_warn")
        if extra_warn:
            text += "\n\n" + extra_warn
        box = QMessageBox(self)
        box.setWindowTitle(T("confirm_title"))
        box.setIcon(QMessageBox.Icon.Warning)
        b_vault = b_bin = None
        if not force_perm:
            text += "\n\n" + T("mode_hint")
            b_vault = box.addButton(T("del_backup"), QMessageBox.ButtonRole.AcceptRole)
            if send2trash is not None:
                b_bin = box.addButton(T("del_bin"), QMessageBox.ButtonRole.ActionRole)
        box.setText(text)
        b_perm = box.addButton(T("del_perm"), QMessageBox.ButtonRole.DestructiveRole)
        box.addButton(T("cancel"), QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(b_vault or b_perm)
        box.exec()
        c = box.clickedButton()
        if b_vault is not None and c is b_vault:
            mode = "vault"
        elif b_bin is not None and c is b_bin:
            mode = "bin"
        elif c is b_perm:
            mode = "perm"
        else:
            return
        need_rp = WIN and sysy and self.rp_chk.isChecked()
        items = [(o.path, o.size, o.isdir) for o in keep]
        okpaths, errs, rpres = set(), [], None

        if mode == "bin":
            QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
            for o in keep:
                try:
                    send2trash(o.path)
                    okpaths.add(o.path)
                except Exception as e:  # noqa
                    errs.append(f"{o.path}\n   {e}")
            QApplication.restoreOverrideCursor()
        else:
            def fn(ctl):
                rp = None
                if need_rp:
                    ctl.prog.emit(T("rp_making"))
                    rp = create_restore_point()
                if mode == "vault":
                    ok, er = backup_move(items, kind, ctl.prog.emit)
                    return set(ok), er, rp
                ok, er = set(), []
                for (path, size, isd) in items:
                    try:
                        if isd:
                            rmtree_force(path)
                            if os.path.exists(path):
                                raise OSError("not fully deleted")
                        else:
                            try:
                                os.chmod(path, stat.S_IWRITE)
                            except Exception:
                                pass
                            os.remove(path)
                        ok.add(path)
                    except Exception as e:  # noqa
                        er.append(f"{path}\n   {e}")
                return ok, er, rp
            okpaths, errs, rpres = self.run_blocking(fn)

        done = [o for o in keep if o.path in okpaths]
        freed = sum(o.size for o in done)
        for o in done:
            try:
                remove_from_model(o)
            except Exception:
                pass
        deleted_paths = [o.path for o in done]
        if self.tmap.node and any(self.tmap.node.path == p or self.tmap.node.path.startswith(p + os.sep)
                                  for p in deleted_paths):
            self.tmap.set_node(self.root)
        else:
            self.tmap.set_node(self.tmap.node)
        self.populate_explorer()
        self.update_crumb()
        self.purge_results(deleted_paths)
        self.populate_analysis()
        self.refresh_drives()
        self.refresh_backups()
        self.render_overview()
        msg = T("bk_saved", len(done), human(freed)) if mode == "vault" else T("del_ok", len(done), human(freed))
        self.status_lbl.setText(msg)
        extra = ""
        rt = self.rp_text(rpres)
        if rt:
            extra += "\n" + rt
        if errs:
            extra += "\n\n" + T("del_err") + "\n" + "\n".join(errs[:10])
        if extra:
            QMessageBox.warning(self, APP, msg + extra)

    def purge_results(self, paths):
        def gone(p):
            return any(p == d or p.startswith(d + os.sep) for d in paths)
        for t in (self.l_tbl, self.s_tbl):
            for r in range(t.rowCount() - 1, -1, -1):
                o = t.item(r, 0).data(R_OBJ)
                if o is not None and gone(o.path):
                    t.removeRow(r)
        for i in range(self.d_tree.topLevelItemCount() - 1, -1, -1):
            top = self.d_tree.topLevelItem(i)
            for j in range(top.childCount() - 1, -1, -1):
                o = top.child(j).data(0, R_OBJ)
                if o is not None and gone(o.path):
                    top.removeChild(top.child(j))
            if not any(top.child(j).data(0, R_STATE) == "copy" for j in range(top.childCount())):
                self.d_tree.takeTopLevelItem(i)

    # ---- export
    def export_table(self, t):
        fn, _ = QFileDialog.getSaveFileName(self, T("export"), "rawonix.csv", "CSV (*.csv)")
        if not fn:
            return
        with open(fn, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow([T("c_name"), T("c_type"), "Bytes", T("c_path"), T("c_mod")])
            for r in range(t.rowCount()):
                o = t.item(r, 0).data(R_OBJ)
                if o is not None:
                    w.writerow([o.name, T("folder") if o.isdir else T("file"), o.size, o.path, fmt_time(o.mtime)])
        QMessageBox.information(self, APP, T("exported", fn))

    def export_dirs(self):
        if not self.root:
            QMessageBox.information(self, APP, T("need_scan"))
            return
        fn, _ = QFileDialog.getSaveFileName(self, T("export_dirs"), "klasorler.csv", "CSV (*.csv)")
        if not fn:
            return
        with open(fn, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow([T("c_path"), "Bytes", T("c_size"), T("c_files"), T("c_dirs")])
            for n in iter_nodes(self.root):
                w.writerow([n.path, n.size, human(n.size), n.nfiles, n.ndirs])
        QMessageBox.information(self, APP, T("exported", fn))

    def restart_admin(self):
        if not WIN:
            return
        try:
            import ctypes
            if getattr(sys, "frozen", False):
                exe, params = sys.executable, " ".join(f'"{a}"' for a in sys.argv[1:])
            else:
                exe, params = sys.executable, " ".join(f'"{a}"' for a in sys.argv)
            if ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32:
                QApplication.quit()
        except Exception:
            pass

    def closeEvent(self, e):
        saving = False
        try:
            from PyQt6.QtGui import QGuiApplication
            saving = QGuiApplication.isSavingSession()
        except Exception:
            pass
        if (not self._quitting and not saving and self.tray is not None and self.tray.isVisible()
                and self.settings.value("tray_on_close", "true") in (True, "true", "True")):
            e.ignore()
            self.hide()
            self.tray.showMessage(T("tray_title"), T("tray_msg"), QSystemTrayIcon.MessageIcon.Information, 6000)
            return
        self._shutdown()
        super().closeEvent(e)
        QApplication.quit()

    def _shutdown(self):
        self._quitting = True
        for t in (getattr(self, "av_timer", None), getattr(self, "guard_timer", None)):
            if t:
                t.stop()
        if self.scanner and self.scanner.isRunning():
            self.scanner.stop()
            self.scanner.wait(3000)
        for w in list(self.workers):
            w.cancel = True
            w.wait(1500)
        try:
            self.av_cache.save()
        except Exception:
            pass
        if self.tray is not None:
            self.tray.hide()

    def quit_app(self):
        if self.guard_state() == "active" and not self._quitting:
            if self.isVisible():
                if QMessageBox.question(self, APP, T("quit_confirm")) != QMessageBox.StandardButton.Yes:
                    return
            elif self.tray is not None:
                self.tray.showMessage(APP, T("quit_msg"), QSystemTrayIcon.MessageIcon.Warning, 3000)
                t0 = time.time()
                while time.time() - t0 < 1.2:
                    QApplication.processEvents()
        AV.log_event("app_quit", guard=self.guard_state())
        self._quitting = True
        self.close()

    def scan_path_request(self, path):
        if self.av_worker is not None:
            QMessageBox.information(self, APP, T("ctx_busy"))
            return
        self.av_start("custom", path)

    def show_from_tray(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()


# =========================================================================== entry
def main():
    if WIN:
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("RawonzExE.Rawonix.DiskAnalyzer")
        except Exception:
            pass
    app = QApplication(sys.argv)
    app.setApplicationName(APP)
    app.setWindowIcon(app_icon())
    app.setQuitOnLastWindowClosed(False)
    sock = QLocalSocket()
    sock.connectToServer("RawonzExE.Rawonix.single")
    scan_path = None
    if "--scan" in sys.argv:
        try:
            scan_path = os.path.abspath(sys.argv[sys.argv.index("--scan") + 1])
        except IndexError:
            scan_path = None
        if scan_path and not os.path.exists(scan_path):
            scan_path = None
    if sock.waitForConnected(300):  # zaten çalışıyor (tepside) → onu öne getir
        sock.write(("scan\n" + scan_path).encode("utf-8") if scan_path else b"show")
        sock.waitForBytesWritten(500)
        return
    st = QSettings("rawonzExE", "DiskAnalyzer")
    global LANG
    LANG = st.value("lang", "tr")
    apply_accent(str(st.value("accent", "") or ""))
    PAL.update(THEMES[st.value("theme", "dark")])
    app.setStyleSheet(qss())
    win = MainWindow()
    QLocalServer.removeServer("RawonzExE.Rawonix.single")
    srv = QLocalServer()
    srv.listen("RawonzExE.Rawonix.single")

    def on_conn():
        c = srv.nextPendingConnection()
        if c:
            def got(c=c):
                data = bytes(c.readAll()).decode("utf-8", "ignore")
                win.show_from_tray()
                if data.startswith("scan\n") and os.path.exists(data[5:]):
                    win.scan_path_request(data[5:])
            c.readyRead.connect(got)
    srv.newConnection.connect(on_conn)
    win._srv = srv
    if "--tray" in sys.argv and win.tray is not None:
        win.tray.showMessage(APP, T("tray_started"), QSystemTrayIcon.MessageIcon.Information, 4000)
        sys.exit(app.exec())
    splash = Splash()
    splash.show()

    def start():
        splash.close()
        win.show()
        win.raise_()
        win.activateWindow()
        if scan_path:
            win.scan_path_request(scan_path)
    splash.done.connect(start)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
