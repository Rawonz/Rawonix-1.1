# Rawonix-1.1

Rawonix 1.1 — Disk Analyzer & Cleaner


Hi everyone,

I developed Rawonix, a Windows app that helps you find what is taking up space on your disks and folders. It can locate large files and duplicates, show disk usage by file type, and clean certain temporary file locations. It also offers a backup option before deleting files.
Setup
1. Install Python 3 and select Add Python to PATH during installation.
2. Extract the archive and double-click exe_olustur.bat. It will install the required packages and build the app.
3. When it finishes, open dist and run Rawonix.exe.
Archive password: rawonz001


GitHub: [(https://github.com/Rawonz/Rawonix-1.1)]

VirusTotal: [(https://www.virustotal.com/gui/file/20fefa18fb749eb6a6a9376d69f56e8270c69949a7947d0ce4c3450ef8ef5dce?nocache=1)]

VirusTotal currently reports Trojan:Script/Wacatac.B!ml. I developed the app, but I haven’t independently confirmed whether this is a false positive. I’ll update this post when I have more information.

Feedback is welcome. You can reach me on Discord at rawonz_exe or find RawonzExE on the Siberdeyiz forum.

Enjoy!


## Koruma (yeni) / Protection (new)
- **Hızlı / Derin / Genel / Klasör taramaları**: sezgisel (heuristic) analiz; PE yapısı, betikler, kısayollar, Office/PDF, USB kısayol virüsü, fidye ve madenci izleri, başlangıç girdileri, çalışan süreçler.
- **Düşük sistem yükü**: iş süresine oranlı bekleme + önbellek (temiz dosya tekrar okunmaz). Düşük profilde ölçülen CPU payı ≈ %2-3.
- **Karantina**: dosya silinmez; çalıştırılamaz biçimde (.rqx) Yedekler'e taşınır, SHA-256 kaydedilir, geri yüklemede bütünlük doğrulanır.
- **Sürekli izleme**: ~15 sn aralıkla periyodik kontrol (gerçek zamanlı sürücü/çekirdek koruması DEĞİLDİR). X ile kapatınca sistem tepsisine küçülür; "Çıkış" tepsi menüsündedir.
- İşlem geçmişi: `%APPDATA%\Rawonix\av_history.jsonl`.
- **Sınır:** Rawonix, Windows Defender'ın yerine geçmez ve tüm zararlıları bulacağını garanti etmez.

## Yeni arayüz (2.0)
Sol menü: Dashboard · Güvenlik Merkezi · Tehdit Tarayıcı · Gerçek Zamanlı Koruma · Karantina | Sistem İzleyici · Süreç Gezgini · Ağ İzleyici · Hız Testi · Başlangıç Yöneticisi · USB Tarayıcı | Tarayıcı Koruması · Disk Analizi · Temizlik | Güvenlik Geçmişi · Geri Yükleme Merkezi · Ayarlar.
- **Hız Testi:** ping/jitter/indirme/yükleme; yalnızca siz başlatınca çalışır, speed.cloudflare.com'a bağlanır (~100–300 MB veri). Kişisel veri gönderilmez.
- Tepsi balonu yalnızca "bilinen/yüksek riskli" bulguda çıkar; "şüpheli" bulgular listede ve zilde görünür. Bir bulgu yanlış alarmsa "Bulguyu Kopyala" ile gerekçeyi bildirebilirsiniz.
- Çerçevesiz pencere varsayılandır; ayar değeri `custom_frame=false` ile normal çerçeveye dönülür.
- Gerçek zamanlı koruma ~15 sn aralıklı denetimdir, çekirdek düzeyinde sürücü değildir; Windows Defender'ın yerine geçmez.
- **Bildirim merkezi:** zil ikonuna basınca son olaylar açılır; rozet okunmamış olay sayısını gösterir.
- **Dosya Hash'i / VirusTotal:** "⋮" menüsü veya Tehdit Tarayıcı'daki düğme. Dosya yüklenmez; yalnızca siz "VirusTotal'da Ara"ya basarsanız hash'i o siteye iletilir.
- **Sağ tık "Rawonix ile tara":** kurulumda isteğe bağlı kutu; komut satırı: `Rawonix.exe --scan "yol"` (dosya veya klasör).
- **Vurgu rengi:** Ayarlar > Genel (8 renk).
