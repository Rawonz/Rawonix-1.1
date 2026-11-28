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
from PyQt6.QtCore import (Qt, QThread, pyqtSignal, QTimer, QRectF, QPointF, QElapsedTimer, QSettings, QSize,
                          QEventLoop)
from PyQt6.QtGui import (QPainter, QColor, QFont, QFontMetrics, QLinearGradient, QPainterPath, QPen, QBrush,
                         QIcon, QPixmap, QAction, QKeySequence, QGuiApplication, QPolygonF)
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel,
                             QPushButton, QListWidget, QListWidgetItem, QTabWidget, QTreeWidget, QTreeWidgetItem,
                             QTableWidget, QTableWidgetItem, QHeaderView, QFrame, QProgressBar, QFileDialog,
                             QMessageBox, QLineEdit, QComboBox, QCheckBox, QMenu, QStyledItemDelegate, QStyle,
                             QStyleOptionViewItem, QAbstractItemView, QToolTip)

try:
    from send2trash import send2trash
except Exception:  # pragma: no cover
    send2trash = None

WIN = sys.platform.startswith("win")
APP = "Rawonix"
AUTHOR = "RawonzExE"
VERSION = "1.1"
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


def T(key, *a):
    s = STR.get(LANG, {}).get(key) or STR["en"].get(key, key)
    return s.format(*a) if a else s


# =========================================================================== theme
THEMES = {
    "dark": dict(bg="#0f1114", panel="#15181c", panel2="#1b1f25", alt="#171a1f", border="#262b32", text="#e8eaee",
                 muted="#8b929e", accent="#ff7a3d", accent2="#ff935f", cyan="#5aa9e6", danger="#e5484d",
                 warn="#f5b73b", ok="#3fb97f", sel="#2c2420"),
    "light": dict(bg="#f5f4f2", panel="#ffffff", panel2="#f0eeeb", alt="#faf9f7", border="#dedbd6", text="#1c1d20",
                  muted="#6f737c", accent="#e8590c", accent2="#f06a1f", cyan="#2f80c9", danger="#d93a40",
                  warn="#d99100", ok="#2a9d68", sel="#fde6d8"),
}
PAL = dict(THEMES["dark"])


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
QFrame#card{background:%(panel)s;border:1px solid %(border)s;border-radius:8px;}
QFrame#sep{background:%(border)s;max-width:1px;min-width:1px;}
QPushButton{background:%(panel2)s;border:1px solid %(border)s;border-radius:6px;padding:6px 12px;}
QPushButton:hover{background:%(border)s;}
QPushButton:pressed{background:%(sel)s;}
QPushButton:disabled{color:%(muted)s;background:%(panel)s;}
QPushButton#primary{background:%(accent)s;border:1px solid %(accent)s;color:#ffffff;font-weight:600;}
QPushButton#primary:hover{background:%(accent2)s;border-color:%(accent2)s;}
QPushButton#primary:disabled{background:%(border)s;border-color:%(border)s;color:%(muted)s;}
QPushButton#danger{background:%(danger)s;border:1px solid %(danger)s;color:#ffffff;font-weight:600;}
QPushButton#danger:hover{background:#f06267;}
QPushButton#danger:disabled{background:%(border)s;border-color:%(border)s;color:%(muted)s;}
QPushButton#ghost{background:transparent;border:1px solid transparent;padding:4px;}
QPushButton#ghost:hover{background:%(panel2)s;}
QTabWidget::pane{border:none;}
QListWidget#nav{background:transparent;border:none;outline:0;}
QListWidget#nav::item{height:36px;margin:1px 10px;padding-left:8px;border-radius:6px;color:%(muted)s;border-left:3px solid transparent;}
QListWidget#nav::item:hover{background:%(panel2)s;color:%(text)s;}
QListWidget#nav::item:selected{background:%(panel2)s;color:%(text)s;border-left:3px solid %(accent)s;font-weight:600;}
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
    ic.addPixmap(icon_pm(name, PAL["accent"], 20), QIcon.Mode.Selected)
    return ic


def app_icon():
    pm = QPixmap(128, 128)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    path = QPainterPath()
    path.addRoundedRect(QRectF(6, 6, 116, 116), 26, 26)
    p.fillPath(path, QColor("#ff7a3d"))
    p.setPen(QColor("#ffffff"))
    f = QFont("Segoe UI", 62)
    f.setWeight(QFont.Weight.Bold)
    p.setFont(f)
    p.drawText(QRectF(0, 0, 128, 122), Qt.AlignmentFlag.AlignCenter, "R")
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


def backup_move(items, kind, prog=None):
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
            stored = f"{len(entries):05d}_{os.path.basename(path)}"
            dst = os.path.join(sdir, "data", stored)
            try:
                mtime = os.lstat(path).st_mtime
            except OSError:
                mtime = 0
            _move_in(path, dst)
            entries.append(dict(orig=os.path.abspath(path), stored=stored, size=size, isdir=isdir, mtime=mtime))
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


def restore_backup(sdir, ctl=None):
    mf = os.path.join(sdir, "manifest.json")
    with open(mf, encoding="utf-8") as f:
        m = json.load(f)
    left, errs, done = [], [], 0
    for i, e in enumerate(m.get("entries", [])):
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


def purge_old(days, ctl=None):
    if days <= 0:
        return 0
    n = 0
    lim = time.time() - days * 86400
    for m in list_backups():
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


NAV = [("overview", "tab_overview"), ("folder", "tab_explorer"), ("map", "tab_treemap"), ("pie", "tab_types"),
       ("sort", "tab_largest"), ("search", "tab_search"), ("copy", "tab_dups"), ("spark", "tab_clean"),
       ("archive", "tab_backups")]


# =========================================================================== main window
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        global LANG
        self.settings = QSettings("rawonzExE", "DiskAnalyzer")
        LANG = self.settings.value("lang", "tr")
        self.theme = self.settings.value("theme", "dark")
        PAL.update(THEMES[self.theme])
        self.root = None
        self.cur_drive = None
        self.drives = []
        self.scanner = None
        self.workers = []
        self.phys = None
        self.last_io = None
        self.btn_icons = []
        self.setWindowIcon(app_icon())
        self.resize(1440, 880)
        self.setMinimumSize(1100, 680)
        self._build()
        QApplication.instance().setStyleSheet(qss())
        self.retranslate()
        self.refresh_icons()
        self.refresh_drives()
        self.refresh_backups()
        days = int(self.settings.value("retention", 7))
        if days > 0:
            self.run_bg(lambda ctl: purge_old(days), lambda r: self.refresh_backups())
        self.io_timer = QTimer(self)
        self.io_timer.timeout.connect(self.tick_io)
        self.io_timer.start(1000)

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
        logo.setPixmap(app_icon().pixmap(34, 34))
        head.addWidget(logo)
        tv = QVBoxLayout()
        tv.setSpacing(0)
        self.lbl_app = QLabel(APP)
        self.lbl_app.setObjectName("brand")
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
        self.nav.setFixedHeight(len(NAV) * 38 + 6)
        for _ in NAV:
            self.nav.addItem(QListWidgetItem())
        sv.addWidget(self.nav)
        sv.addSpacing(10)
        row = QHBoxLayout()
        row.setContentsMargins(20, 6, 10, 2)
        self.lbl_drives = QLabel()
        self.lbl_drives.setObjectName("sect")
        row.addWidget(self.lbl_drives)
        row.addStretch()
        self.btn_refresh = QPushButton()
        self.btn_refresh.setObjectName("ghost")
        self.btn_refresh.setFixedSize(28, 28)
        self.btn_refresh.clicked.connect(self.refresh_drives)
        self.ibtn(self.btn_refresh, "refresh", "muted")
        row.addWidget(self.btn_refresh)
        sv.addLayout(row)
        self.drive_list = QListWidget()
        self.drive_list.setObjectName("drives")
        self.drive_list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.drive_list.currentRowChanged.connect(self.on_drive_changed)
        sv.addWidget(self.drive_list, 1)
        hl.addWidget(sb)

        mv = QVBoxLayout()
        mv.setContentsMargins(0, 0, 0, 0)
        mv.setSpacing(0)
        tb = QFrame()
        tb.setObjectName("toolbar")
        tbl = QHBoxLayout(tb)
        tbl.setContentsMargins(26, 14, 20, 14)
        tbl.setSpacing(8)
        lv = QVBoxLayout()
        lv.setSpacing(0)
        self.lbl_title = QLabel("")
        self.lbl_title.setObjectName("h1")
        self.lbl_path = QLabel("")
        self.lbl_path.setObjectName("muted")
        lv.addWidget(self.lbl_title)
        lv.addWidget(self.lbl_path)
        tbl.addLayout(lv, 1)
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
        sep = QFrame()
        sep.setObjectName("sep")
        sep.setFixedHeight(24)
        self.btn_theme = QPushButton()
        self.btn_theme.setObjectName("ghost")
        self.btn_theme.setFixedSize(34, 32)
        self.btn_theme.clicked.connect(self.toggle_theme)
        self.ibtn(self.btn_theme, "theme")
        self.btn_lang = QPushButton()
        self.btn_lang.setObjectName("ghost")
        self.btn_lang.setFixedSize(46, 32)
        self.btn_lang.clicked.connect(self.toggle_lang)
        self.ibtn(self.btn_lang, "globe", "muted")
        for b in (self.btn_scan, self.btn_folder, self.btn_stop):
            tbl.addWidget(b)
        tbl.addSpacing(6)
        tbl.addWidget(sep)
        tbl.addSpacing(6)
        tbl.addWidget(self.btn_theme)
        tbl.addWidget(self.btn_lang)
        mv.addWidget(tb)
        self.tabs = QTabWidget()
        self.tabs.tabBar().setVisible(False)
        mv.addWidget(self.tabs, 1)
        hl.addLayout(mv, 1)

        self._build_overview()
        self._build_explorer()
        self._build_treemap()
        self._build_types()
        self._build_largest()
        self._build_search()
        self._build_dups()
        self._build_clean()
        self._build_backups()
        self.nav.setCurrentRow(0)
        self.nav.currentRowChanged.connect(self.tabs.setCurrentIndex)
        self.tabs.currentChanged.connect(self.on_tab_changed)

        self.status_lbl = QLabel("")
        self.prog = QProgressBar()
        self.prog.setFixedWidth(160)
        self.prog.setRange(0, 1)
        self.prog.setTextVisible(False)
        self.statusBar().addWidget(self.status_lbl, 1)
        self.statusBar().addPermanentWidget(self.prog)

        mb = self.menuBar()
        self.m_file, self.m_view, self.m_help = mb.addMenu(""), mb.addMenu(""), mb.addMenu("")
        self.a_scanf = QAction(self)
        self.a_scanf.triggered.connect(self.scan_folder)
        self.a_exportd = QAction(self)
        self.a_exportd.triggered.connect(self.export_dirs)
        self.a_admin = QAction(self)
        self.a_admin.triggered.connect(self.restart_admin)
        self.a_exit = QAction(self)
        self.a_exit.triggered.connect(self.close)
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
        self.a_refresh = QAction(self)
        self.a_refresh.setShortcut(QKeySequence("F5"))
        self.a_refresh.triggered.connect(self.refresh_drives)
        self.addAction(self.a_refresh)
        self.a_find = QAction(self)
        self.a_find.setShortcut(QKeySequence("Ctrl+F"))
        self.a_find.triggered.connect(lambda: (self.tabs.setCurrentWidget(self.tab_search), self.s_q.setFocus()))
        self.addAction(self.a_find)

    def on_tab_changed(self, i):
        self.nav.blockSignals(True)
        self.nav.setCurrentRow(i)
        self.nav.blockSignals(False)
        self.lbl_title.setText(T(NAV[i][1]))
        if NAV[i][1] == "tab_backups":
            self.refresh_backups()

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

    # ---- translation
    def retranslate(self):
        self.setWindowTitle(f"{APP} — {T('sub')}  |  {AUTHOR}")
        self.lbl_by.setText(f"{'Yapımcı' if LANG == 'tr' else 'by'} {AUTHOR}")
        self.lbl_drives.setText(T("drives"))
        self.btn_scan.setText(T("scan"))
        self.btn_folder.setText(T("scan_folder"))
        self.btn_stop.setText(T("stop"))
        self.btn_refresh.setToolTip(T("refresh"))
        self.btn_lang.setText(LANG.upper())
        self.btn_theme.setToolTip(T("tip_theme"))
        self.btn_lang.setToolTip(T("tip_lang"))
        for i, (ico, key) in enumerate(NAV):
            self.nav.item(i).setText("  " + T(key))
            self.tabs.setTabText(i, T(key))
        self.lbl_title.setText(T(NAV[self.tabs.currentIndex()][1]))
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
        self.rebuild_legend()
        self.update_crumb()
        if self.root:
            self.populate_explorer()
            self.populate_analysis()
        else:
            self.status_lbl.setText(T("need_scan"))
        if hasattr(self, "_bk_cache"):
            self.on_backups(self._bk_cache)

    def refresh_icons(self):
        ICON_CACHE.clear()
        for i, (ico, _) in enumerate(NAV):
            self.nav.item(i).setIcon(nav_icon(ico))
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
            it.setSizeHint(QSize(100, 80))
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
        if self.scanner and self.scanner.isRunning():
            self.scanner.stop()
            self.scanner.wait(3000)
        for w in list(self.workers):
            w.cancel = True
            w.wait(1500)
        super().closeEvent(e)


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
    st = QSettings("rawonzExE", "DiskAnalyzer")
    global LANG
    LANG = st.value("lang", "tr")
    PAL.update(THEMES[st.value("theme", "dark")])
    app.setStyleSheet(qss())
    win = MainWindow()
    splash = Splash()
    splash.show()

    def start():
        splash.close()
        win.show()
        win.raise_()
        win.activateWindow()
    splash.done.connect(start)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
