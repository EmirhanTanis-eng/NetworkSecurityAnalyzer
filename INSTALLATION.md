# Kurulum ve doğrulama

## Windows x86-64

1. 64 bit Python 3.10–3.14 kur. Python’u PATH’e ekle veya Windows Python başlatıcısını etkinleştir. [Python Windows kılavuzu](https://docs.python.org/3/using/windows.html)
2. Proje kökündeki `NetworkSecurityAnalyzer.bat` dosyasına çift tıkla. İlk çalıştırmada proje altında `.venv` oluşturulur ve gerekli Qt paketi yüklenir.
3. Canlı işlemler için resmî Nmap Windows yükleyicisini kullan. Nmap’i PATH’e ekle veya **Ayarlar** ekranından güvenilir kurulumdaki dosyayı seç. [Resmî Nmap kurulum kılavuzu](https://nmap.org/book/inst-windows.html)

PowerShell ile elle kurulum:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

## Kali Linux x86-64

Masaüstü oturumunda komutları proje kökünden çalıştır. Qt paketinin Linux x86-64 dağıtımı glibc 2.34 ve üzerini gerektirir. [PySide6-Essentials dağıtım dosyaları](https://pypi.org/project/PySide6-Essentials/6.11.3/) · [Qt Linux çalışma zamanı gereksinimleri](https://doc.qt.io/qtforpython-6.11/overviews/qtdoc-linux-requirements.html)

```bash
sudo apt update
sudo apt install python3 python3-venv nmap libegl1 libgl1 libxcb-cursor0
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py
```

Paket yöneticisini sistem paketleri için, sanal ortamı Python bağımlılıkları için kullan. Uygulamayı `sudo` olmadan başlat. Nmap olmadan **Örnek Laboratuvarı Aç** ile çevrimdışı demo çalıştırılabilir.

Qt’nin `xcb` eklentisi yüklenemiyorsa hata çıktısında bildirilen sistem kitaplıklarını kontrol et. Grafik oturumu kullanılmayan otomatik testlerde `QT_QPA_PLATFORM=offscreen` uygundur.

## Testler

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Kali:

```bash
.venv/bin/python -m pip check
.venv/bin/python -m unittest discover -s tests -v
```

İsteğe bağlı Nmap entegrasyon testi yalnızca geri döngü adresinde yerel bir geçici TCP servisini sınar. Nmap kuruluysa test çalıştırırken PowerShell’de `$env:NSA_RUN_LIVE_NMAP = '1'` ayarla veya Linux’ta test komutunun başına `NSA_RUN_LIVE_NMAP=1` ekle. Windows grafik arka ucunu sınamak için `$env:QT_QPA_PLATFORM = 'windows'` kullanılabilir.

## Veri konumları

Gerçek taramalar ve raporlar, Qt’nin işletim sistemi için seçtiği kullanıcı dizininde saklanır. Konumu **Ayarlar → Veri konumları** ekranından doğrula. Örnek laboratuvarın geçici dosyaları oturum kapanınca temizlenir. Saklamak istediğin lab raporunu kullanıcı tarafından seçilen bir konuma dışa aktar.

