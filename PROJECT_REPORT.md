# Network Security Analyzer — Teknik Denetim Raporu

## Değişiklik öncesi analiz

29 Kasım 2026 tarihinde Windows proje klasöründeki Python kodu, komut dosyası, bağımlılıklar, uygulama kaynakları, testler, yerel dokümanlar ve Git durumu incelendi. Geliştirme ortamındaki üçüncü taraf kitaplıklar ayrı değerlendirildi. 72 Python dosyası AST ile ayrıştırıldı. En az yedi deyim içeren fonksiyon gövdelerinde birebir tekrar bulunmadı. Başka biçimlerdeki tekrarlar için ana kullanıcı akışları elle incelendi.

| Alan | İlk gözlem |
| --- | --- |
| Mimari | Qt masaüstü arayüzü, QThread çalışanları, Nmap süreç katmanı, kanıt kuralları, SQLite deposu ve rapor üreticileri ayrılmış. Veri kullanıcı dizininde saklanıyor. |
| Dağıtım | İngilizce README kurulum ve özellik bilgisi içeriyor. İstenen teknik belgeler ve CI dosyası eksik. Git deposu veya yerel geçmiş bulunamadı. Proje lisansı seçilmemiş. |
| Bağımlılıklar | Python, PySide6-Essentials ve onun Shiboken bağımlılığı kullanılıyor. SQLite standart kütüphaneden geliyor. Nmap ayrı sistem bağımlılığı. Node, uzak API ve dotenv yapılandırması kullanılmıyor. |
| Dosya düzeni | 15 tur görseli çalışma zamanında kullanılıyor. Kökteki dört eski ekran görüntüsü ve yerel Word raporu uygulama için gerekmiyor. Word arşivinde yazar metadata alanları var. Sanal ortam yaklaşık 232 MB ve mevcut Git kuralıyla dışarıda. |
| Güvenlik | Belirli anahtar ve token kalıpları kaynakta eşleşmedi. Ana sorgular parametreli ve Nmap kabuk çağırmadan başlatılıyor. Nmap metin günlüğü ve XML için boyut tavanı yok. Açık raporlar ve ayarlar hassas ağ bilgisi taşıyabilir. |
| Bakım | Windows başlatıcısı kurulu Qt paketini yalnızca içe aktararak kontrol ediyor. Tarihsel karşılaştırma ve yeniden tarama doğrulaması örnek kayıtlarla canlı kayıtların aynı depoda karışması durumuna açık. |

## Teknik amaç ve mimari

Uygulama, yetkili ağlarda servis görünürlüğünü ve envanter değişikliklerini ölçmek, bulguları gözlemle ilişkilendirmek ve düzeltmenin sonucunu raporlamak için tasarlandı.

| Katman | Bileşenler ve sorumluluk |
| --- | --- |
| Başlangıç | `main.py`, Qt uygulamasını, yerel hesap ekranını ve bağımsız örnek laboratuvar oturumunu açar. |
| Arayüz | `app/pages` ve `app/widgets`, gezinmeyi, tarama formlarını, bulguları, envanteri ve çıktı önizlemelerini yönetir. |
| Çalışanlar | `app/workers`, keşif ve taramayı arayüzden ayırır. Qt sinyalleriyle ilerleme ve sonuç bildirir. |
| Çekirdek | `app/core`, sabit Nmap profillerini çalıştırır, XML gözlemlerini işler, beklenen portları ve bulguları hesaplar, HTML/PDF/CSV üretir. |
| Depolama | `app/database`, SQLite şema yükseltmelerini ve işlemleri yönetir. Hesap doğrulayıcısı ayrı bir SQLite dosyasındadır. |
| Sistem uyarlaması | `app/utils`, işletim sistemine göre yerel dizinleri, ağ arayüzlerini, rota bilgilerini ve Nmap konumunu bulur. |

İş akışı, kullanıcı onayı ve hedef doğrulamasıyla başlar. Canlı çalıştırmada Nmap XML'i geçici bir dizinde üretilir. Yapısal gözlemler ve uygulanan kurallar bir tarama kaydı olarak saklanır. Geçmiş, aynı kapsamı karşılaştırır ve açık portun daha sonra açıkça kapalı gözlenmesi düzeltme kanıtı olur. Laboratuvar aynı sonuç ve rapor ekranlarına çevrimdışı örnek veri sağlar.


## Son değerlendirme

| No | Başlık | Durum | Kanıt ve kalan iş |
| --- | --- | --- | --- |
| 1 | Projenin mevcut durumu | BAŞARILI | Mevcut masaüstü mimarisi ve çalışma akışları korundu. Türkçe README ve destek belgeleri güncel. |
| 2 | Tespit edilen hatalar | BAŞARILI | Boyutu sınırlanmayan tarama çıktıları, yerel bağımlılık sürümü denetimi ve karışık kayıtlarla kanıt eşleştirme sorunları belirlendi. Ekransız Windows testinde geçici dosyayı açık tutabilen test süreci saptandı. |
| 3 | Düzeltilen hatalar | BAŞARILI | Sınırlı XML okuma, günlük boyutu denetimi, süreç kapanışını bekleme, sanal ortam dışındaki temel Python ile kontrollü süreç testi ve canlı/örnek kanıt ayrımı eklendi. Başlatıcı kurulu PySide6-Essentials sürümünü gereksinimle karşılaştırıyor. |
| 4 | Yapılan optimizasyonlar | BAŞARILI | Tarama ve keşif ortak XML okuyucusu kullanıyor. Günlük boş okumalarda tekrar ayrıştırılmıyor. Demo ağ şeması tek adres kaynağı kullanıyor. Uçtan uca hız kazanımı ölçülmedi. |
| 5 | Güvenlik açıkları ve riskler | KONTROL EDİLMELİ | İncelenen kaynaklarda anahtar, token veya sabit üretim parolası bulunmadı. Yerel dosya erişimi, gerçek veri çıktıları ve seçilen Nmap yürütülebilir dosyası güven sınırlarıdır. İki PyPI bağımlılığı için OSV kontrolü yapıldı. Sistem bileşenlerinin tamamını kapsayan zafiyet taraması ve dış penetrasyon testi yapılmadı. |
| 6 | Oluşturulan dosyalar | BAŞARILI | `PROJECT_REPORT.md`, `INSTALLATION.md`, `SECURITY.md`, `CHANGELOG.md`, `.github/workflows/tests.yml`, ortak XML modülü ve üç regresyon testi eklendi. README, Git filtreleri ve Windows başlatıcısı güncellendi. |
| 7 | Test sonuçları | BAŞARILI | Windows yerel Qt çalıştırmasında 56/56 test geçti ve gerçek Nmap testi yalnızca geri döngüde çalıştı. Ekransız Qt çalıştırmasında 55 test geçti, isteğe bağlı canlı test atlandı. `pip check` eksik veya uyumsuz bağımlılık bildirmedi. |
| 8 | Windows uyumluluk durumu | BAŞARILI | Windows yapı 26300, Python 3.12.0, PySide6 6.11.3 ve Nmap 7.993 ile doğrulandı. Ayrı test kopyasında BAT üzerinden ilk hesap açılışı, bağımsız laboratuvar ve temizleme doğrulandı. İlk kurulum paket indirmesi ve ayrı bir Windows 10 kurulumu denenmedi. |
| 9 | Kali Linux uyumluluk durumu | UYGULANAMADI | Kurulum komutları, glibc gereksinimi ve platforma özgü yollar incelendi. Bu bilgisayarda erişilebilir Kali oturumu bulunmadığı için denetim sonrası sürüm Kali’de çalıştırılmadı. |
| 10 | GitHub'a yüklenmeye hazır olup olmadığı | KONTROL EDİLMELİ | Kaynak ve belgeler paylaşım için hazırlandı. Açık kaynak lisansı proje sahibi tarafından seçilmeli. GitHub Actions dosyası actionlint ile doğrulandı ve uzak çalıştırma bekliyor. Aktif proje klasöründe Git geçmişi yok. |

## Son güvenlik ve yayın kontrolü

- Geçici, commitsiz bir Git çalışma alanında 21 yok sayma örneği doğrulandı. 99 paylaşım adayının toplam boyutu yaklaşık 1,12 MB. En büyük aday dosya 111 KB’ın altında. Sanal ortam, yerel Word raporu ve dört eski kök ekran görüntüsü Git dışında. Kullanıcı dosyaları silinmedi.
- Paylaşım adaylarında bilinen kimlik bilgisi kalıpları, kişisel Windows dosya yolu ve PNG metin/EXIF metadata’sı eşleşmedi. 13 yerel doküman bağlantısı doğrulandı. Kalıp taraması, bilinmeyen biçimlerdeki gizli bilgileri saptama garantisi vermez.
- Aktif klasör bir Git deposu olmadığından taranabilecek yerel commit geçmişi yok. Ayrı bir eski depo kullanılırsa geçmişi ayrıca denetle. Bir sır geçmişe girmişse dosyayı silmek tek başına yeterli değildir. [GitHub hassas veri rehberi](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
- PySide6-Essentials 6.11.3, Shiboken bağımlılığını beraberinde getirir. Nmap ve Npcap dış sistem bileşenleridir. Kaynak projenin lisansı ile bu bağımlılıkların koşulları ayrı değerlendirilmelidir. [PySide6 paket kaydı](https://pypi.org/project/PySide6-Essentials/6.11.3/) · [Nmap/Npcap lisans bilgisi](https://nmap.org/book/man-legal.html)
- GitHub Actions akışı Windows ve Ubuntu’yu kapsar. Ubuntu otomatik testleri, Kali masaüstü kabul testinin yerini tutmaz. Uzakta depo oluşturma, yükleme, commit ve push yapılmadı.

## Sonraki geliştirmeler

1. Kali VM üzerinde giriş, demo, PDF ve isteğe bağlı yerel Nmap testini tamamlayıp sonuçları sürüm kaydına ekle.
2. Proje sahibinin seçtiği lisansı ve telif bilgisini ekle. İlk GitHub Actions çalıştırmasının Windows ve Ubuntu sonuçlarını incele.
3. Arşiv büyüdüğünde sorgular ve Qt tablo oluşturma süreleri için ölçüm yap. Gerekirse sayfalama ekle.

## Ek doğrulamalar

- GitHub Actions dosyası `actionlint 1.7.12` ile doğrulandı. Araç arşivinin SHA-256 değeri yayımlanan listeyle karşılaştırıldı. Bu denetim, GitHub üzerinde iş akışının çalıştırıldığı anlamına gelmez. [actionlint sürüm kaydı](https://github.com/rhysd/actionlint/releases/tag/v1.7.12)
- OSV, PySide6-Essentials ve shiboken6 paketlerinin 6.11.3 sürümleri için kayıt döndürmedi. Bu sonuç yalnızca sorgulanan PyPI paketlerini kapsar. Qt’nin WebEngine duyurusu, uygulamanın kullanmadığı bir bileşeni kapsar. [OSV API](https://google.github.io/osv.dev/post-v1-querybatch/) · [Qt WebEngine duyurusu](https://www.qt.io/blog/security-advisory-cve-2026-111497-qt-webengine)
- Bu ortamda VMware üzerinde çalışan bir sanal makine görünmedi. VirtualBox iki kaydı erişilemez gösterdi ve erişilebilir bir Kali oturumu bulunamadı. Kali masaüstü testi için sanal makinenin açılıp proje klasörüne erişimin sağlanması gerekiyor.
