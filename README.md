# Network Security Analyzer

Yetkili yerel ağlarda cihaz envanteri, TCP servis görünürlüğü, bulgu takibi ve kanıta dayalı raporlama için geliştirilmiş bir Python masaüstü uygulaması.

## Projenin amacı

Ağdaki cihazların ve erişilebilir servislerin zamanla nasıl değiştiğini izlemek. Uygulama, örneğin bir servisi kapattıktan sonra aynı IP ve port için yeni bir gözlemi önceki bulguyla ilişkilendirerek yapılan değişikliğin tarama noktasından nasıl göründüğünü belgeler.

## Hızlı demo

Uygulamayı başlatıp giriş ekranından **Örnek Laboratuvarı Aç** düğmesine bas. Senaryo çevrimdışı çalışır ve ayrı bir geçici çalışma alanı kullanır.

1. Örnek cihazları keşfet, **Bilinen Cihazları Kaydet** düğmesine bas ve örnek sunucu için 23 ve 443 numaralı TCP portlarını beklenen olarak kaydet.
2. Örnek sunucu `192.0.2.10` için **Güvenlik Analizi** çalıştır ve Telnet bulgusunu incele.
3. Dashboard’da **Örnek Değişikliği Uygula** düğmesine bas. Keşfi ve taramayı tekrarla. Yeni cihazı ve beklenmedik 8080 portunu incele.
4. İlk kayıttaki Telnet bulgusuna bir not ekle, **Yeni Taramayla Doğrula** düğmesini kullan ve raporu önizle.

## Temel özellikler

- Yerel IPv4 bilgisi, yetkili cihaz keşfi, etiketler, cihaz geçmişi ve ağ topolojisi.
- Tek bir IP veya hostname için yaygın 100 TCP portu ya da tek TCP portu. Temel Tarama, Servis Tespiti ve Güvenlik Analizi profilleri.
- Beklenen ağ durumu, tarama geçmişi, iki uyumlu taramanın karşılaştırması, düzeltme notu ve yeniden tarama kanıtı.
- HTML/PDF raporları, port ve bulgu CSV çıktıları, özelleştirilebilir yerel giriş ve 15 ekranlı uygulama tanıtımı.

## Kullanılan teknolojiler

Python 3.10–3.14, Qt Widgets ve PySide6-Essentials, SQLite, Nmap ve Python `unittest`. Windows başlatıcısı bir Batch dosyasıdır.

## Sistem mimarisi

```mermaid
flowchart LR
    UI["PySide6 arayüzü"] --> Worker["QThread çalışanları"]
    Worker --> Nmap["Yerel Nmap süreci"]
    Nmap --> Core["XML gözlemleri ve kural tabanlı analiz"]
    Lab["Çevrimdışı senaryo"] --> Core
    Core --> DB["SQLite geçmişi ve envanter"]
    DB --> Reports["HTML, PDF ve CSV"]
```

## Proje klasör yapısı

```text
app/
  core/         Tarama, kanıt, hesap ve rapor mantığı
  database/     SQLite deposu ve şema yükseltmeleri
  pages/        Giriş, tarama, sonuç ve yönetim ekranları
  resources/    Koyu tema ve örnek tur görselleri
  utils/         Platform, ağ ve hedef doğrulama yardımcıları
  widgets/      Paylaşılan Qt bileşenleri
  workers/      Arayüz dışındaki tarama ve keşif işçileri
tests/          Birim ve masaüstü akış testleri
.github/        Windows ve Ubuntu test iş akışı
```

## Kurulum

Windows x86-64’te [NetworkSecurityAnalyzer.bat](NetworkSecurityAnalyzer.bat) dosyasını aç. Kali Linux x86-64’te `python3 -m venv .venv` ile bir ortam oluştur, `requirements.txt` bağımlılıklarını yükle ve sanal ortamın Python’u ile `main.py` dosyasını çalıştır. Canlı kullanım için Nmap ayrıca kurulur. Sistem paketleri ve test komutları [kurulum belgesinde](INSTALLATION.md) yer alır.

## Kullanım

İlk açılışta bir yerel kullanıcı adı ve şifre oluştur. **Yeni Tarama** ekranında tek hedef ve kapsamı seç. Canlı tarama veya keşif başlatmadan önce arayüzde yetkini onayla. **Cihaz Envanteri** sayfasından bilinen cihazları ve beklenen portları kaydet. Açık bir portun sonraki kayıtta kapalı olarak listelenmesi, ilk bulguda **Yeni Taramayla Doğrula** ile kaydedilebilir. Raporları saklamak istediğin yere aktar.

## Ekran görüntüleri

Görseller örnek verilerle hazırlanmıştır.

| Çevrimdışı laboratuvar | Ağ topolojisi |
| --- | --- |
| ![Örnek laboratuvar adımları](app/resources/tour/lab.png) | ![Örnek ağ haritası](app/resources/tour/topology.png) |

[Tarama sonuçları](app/resources/tour/results.png) · [Güvenlik bulguları](app/resources/tour/findings.png) · [Rapor önizleme](app/resources/tour/preview.png)

## Testler

`python -m unittest discover -s tests -v` komutuyla testleri çalıştır. Varsayılan Qt test arka ucu ekran gerektirmez. Bitirilen ve bekleyen platform doğrulamaları [teknik raporda](PROJECT_REPORT.md) listelenir.

## Güvenlik ve yetkili kullanım

Canlı işlemleri yalnızca açık yetkin olan ağ ve sistemlerde çalıştır. Uygulamayı normal kullanıcı hesabıyla başlat. Gerçek kayıtlar ve dışa aktarımlar hassas ağ bilgileri içerebilir. [Güvenlik politikası ve veri saklama ayrıntıları](SECURITY.md).

## Bilinen sınırlamalar

- Envanter keşfi seçili yerel IPv4 ağıyla ve işlem başına 256 adresle sınırlıdır. MAC ve üretici bilgisi gözleme bağlıdır.
- Topoloji aynı ağdaki cihazları gruplar. Fiziksel bağlantı ilişkileri ölçülmez.
- Risk kuralları gözlenen servisleri değerlendirir. CVE eşleştirmesi ve erişim kontrolü doğrulaması kapsam dışında kalır.
- Listelenmeyen, filtreli veya erişilemeyen bir port kapalı sayılmaz. İşletim sistemi tahmininin kaynağı ve güveni envanterde gösterilir.
- Yerel oturum açma arayüz erişimini yönetir. SQLite ve rapor erişimi işletim sistemi izinlerine bağlıdır.

## Gelecek geliştirmeler

- Büyük arşivlerde sayfalama ve ölçülebilir performans karşılaştırması.
- Ayrı hesaplar, erişim rolleri ve veri saklama süresi seçenekleri.
- Düzenli bağımlılık incelemesi ve Kali VM üzerinde sürüm kabul testleri.

## Lisans

Proje kaynak kodu için lisans kararı bekliyor. PySide6-Essentials ayrı lisans koşullarına, Nmap Nmap Public Source License’a ve Npcap kendi lisansına tabidir. Nmap ve Npcap bu kaynak ağacında paketlenmez. [GitHub lisans rehberi](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository) · [PySide6-Essentials lisans bilgisi](https://pypi.org/project/PySide6-Essentials/6.11.3/) · [Nmap ve Npcap lisans bilgileri](https://nmap.org/book/man-legal.html)

**Belgeler** · [Kurulum](INSTALLATION.md) · [Teknik rapor](PROJECT_REPORT.md) · [Güvenlik](SECURITY.md) · [Değişiklik günlüğü](CHANGELOG.md)

