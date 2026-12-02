# Güvenlik politikası

## Bildirim

Depo yayımlandığında özel güvenlik bildirimi etkinse **Security → Report a vulnerability** üzerinden sürüm ve etki bilgisi gönder. Bu kanal kapalıysa proje sahibinden özel bir iletişim kanalı iste. Açık bildirimlere parola, anahtar, kullanıcı verisi, hedef bilgisi veya gerçek ağ raporu ekleme. [GitHub özel bildirim kılavuzu](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/reporting-a-vulnerability-privately-to-a-repository-maintainer)

## Yetkilendirme ve veri sınırları

- Uygulama, canlı işlemlerden önce kullanıcıdan yetkili olduğunu onaylamasını ister. Sistem sahibinin verdiği izin uygulama dışında belirlenir.
- Yerel giriş tek kullanıcı arayüzünü korur. Parola, rastgele tuzlu PBKDF2-HMAC-SHA256 doğrulayıcısı olarak saklanır. Tarama veritabanı ve raporlar işletim sistemi izinleriyle korunur ve uygulama tarafından şifrelenmez.
- Canlı hedef, IP, hostname, MAC, servis ayrıntıları ve operatör notları çıktılarda bulunabilir. Bunları ve terminal tanı kayıtlarını paylaşmadan önce ayıkla. Uygulama bir telemetri veya uzak hesap hizmeti kullanmaz.
- Nmap yolu seçildiğinde doğrulama amacıyla seçilen yürütülebilir dosya yerel hesap yetkileriyle başlatılır. Resmî kaynaktan kurulan dosyayı seç. Kullanıcı ayarları, PATH ve yürütülebilir dosya konumunu işletim sistemi izinleriyle koru.

## Denetlenen kontroller

- Uygulama sorgularında dinamik değerler parametreyle verilir. Nmap argüman listesi hedef doğrulamasından sonra oluşturulur ve kabuk kullanılmaz.
- XML, geçici dizinde Nmap tarafından üretilir. XML okuması 8 MiB, işlem sırasında izlenen günlük 4 MiB ile sınırlandırılır. Çıktı boyutu ve süre sınırı aşılırsa işlem durdurulur veya kayıt reddedilir.
- Genel dosya yükleme özelliği yoktur. Dosya seçici, Nmap konumu ve kullanıcı tarafından seçilen dışa aktarma hedefi için kullanılır.
- Dinamik HTML değerleri kaçışlanır. CSV’de elektronik tabloların formül olarak yorumlayabileceği belirli metin önekleri zararsızlaştırılır.
- Örnek laboratuvar verileri ayrı geçici depoda saklanır. Canlı ve örnek kayıtlar birlikte karşılaştırılamaz ve yeniden tarama kanıtı olarak eşleştirilmez.

## Kaynak kodunu paylaşma

`.gitignore` sanal ortamları, veritabanlarını, yerel ayarları, anahtar dosyalarını, günlükleri ve standart rapor klasörlerini dışarıda bırakır. Serbest konuma dışa aktarılan raporları ilk yayımdan önce aday dosya listesinde kontrol et.

Bir gizli bilgi geçmişe girdiyse dosyayı silmek veya `.gitignore` eklemek yeterli değildir. Önce erişim bilgisini iptal et ya da değiştir. Ardından geçmiş, uzak kopyalar ve çatallar için gerekli temizliği ayrı olarak değerlendir. [GitHub geçmişten hassas veri kaldırma kılavuzu](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)

