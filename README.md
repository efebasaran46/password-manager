# Şifre Yöneticisi

Windows laptopta çalışan, hesap girişli yerel parola kasası. Uygulama HTTPS kullanır ve yalnızca kendi bilgisayarından erişilecek şekilde `localhost` üzerinde dinler.

## Gereksinimler

- Windows 10 veya 11
- Python 3.10 veya üzeri
- İlk kurulumda internet bağlantısı (Python paketlerini indirmek için)

Sanal ortam kurulumu gerekmez. PowerShell'i proje klasöründe aç.

## Kurulum ve Başlatma

Bağımlılıkları bir kez yükle:

```powershell
python -m pip install -r requirements.txt
```

Uygulamayı başlat:

```powershell
python start.py
```

İlk başlatmada `start.py` şunları hazırlar:

- Proje klasöründe `.env` oluşturur ve rastgele `APP_SECRET_KEY` ile `ENCRYPTION_KEY` üretir.
- Yerel sertifika otoritesi ve `localhost` HTTPS sertifikası oluşturur.
- Sertifika otoritesini yalnızca Windows'taki mevcut kullanıcı hesabının güvenilir sertifika deposuna ekler.
- Flask uygulamasını `127.0.0.1` üzerinde başlatır.

Tarayıcıda [https://localhost:5000](https://localhost:5000) adresini aç. İlk defa kullanıyorsan **Kayıt ol** ile hesap oluştur. Uygulama çalışırken terminal penceresini açık bırak; durdurmak için o terminalde `Ctrl+C` bas. Sonraki kullanımlarda yalnızca `python start.py` yeterlidir.

## Kullanım

1. **Kayıt ol:** Kullanıcı adı belirle ve en az 12 karakterli ana parola oluştur.
2. **Yeni kayıt:** Platform, o platformdaki kullanıcı adı ve parolayı gir. Kayıt kasana eklenir.
3. **Parolayı kullan:** Kasa tablosunda parolayı gösterebilir veya panoya kopyalayabilirsin.
4. **Şifre üret:** Uzunluğu 12-64 karakter arasında seç; küçük/büyük harf, rakam ve sembol seçeneklerini ayarla. Benzer karakterleri de çıkarabilirsin. Üretilen parola tarayıcıda kalır, otomatik kaydedilmez.
5. **Hesabı sil:** Ana parolanı tekrar girerek hesabını ve ona bağlı tüm kayıtları kalıcı olarak sil.

## Mimari

- `start.py` önce yerel ayar ve HTTPS hazırlığını, sonra `main.py` içindeki Flask uygulamasını çalıştırır.
- `main.py` sayfaları ve form işlemlerini yönetir; `templates/` HTML şablonlarını, `static/` CSS ve JavaScript dosyalarını içerir.
- `passwords.db`, hesapları ve şifrelenmiş kasa kayıtlarını tutan SQLite veritabanıdır. Her kasa kaydı bir kullanıcı kimliğine bağlıdır.
- `.env`, uygulama sırlarını ve yerel ayarları saklar. `.env.example` yalnızca örnektir; uygulama gerçek `.env` dosyasını okur.
- `certs/` HTTPS sunucu sertifikası ile özel anahtarı içerir. Yerel CA'nın özel anahtarı Windows kullanıcı profilindeki `%LOCALAPPDATA%\KasaLocalCA` altında tutulur.

## Güvenlik

- Ana hesap parolası veritabanına açık yazılmaz; Werkzeug parola hash'i olarak saklanır. Girişte IP adresi başına 15 dakikada 10 başarısız denemeden sonra istekler sınırlandırılır.
- Kasa içindeki kullanıcı adı, parola ve platform AES-GCM ile şifrelenir. Her alan için rastgele nonce kullanılır ve şifreli değer kullanıcı/alan kimliğine bağlanır. Veritabanının tek başına ele geçirilmesi içerikleri doğrudan okunabilir yapmaz.
- Kasa şifreleme anahtarı kullanıcının ana parolasından türetilmez. `ENCRYPTION_KEY`, `.env` içindeki uygulama anahtarıdır; bu dosyaya erişebilen biri veritabanını çözebilir. Bu nedenle cihaz hesabını koru ve `.env` dosyasını paylaşma.
- Form POST isteklerinde CSRF token kontrolü yapılır. SQL işlemleri parametreli sorgular kullanır; HTML şablonlarında otomatik kaçış ve ek olarak CSP güvenlik politikası bulunur.
- Oturum çerezi `Secure`, `HttpOnly` ve `SameSite=Lax` ayarlarıyla kullanılır ve 30 dakika sonra sona erer.
- Yerel HTTPS sertifikası yalnızca bu bilgisayar/kullanıcı için üretilir. Uygulama `127.0.0.1`'e bağlandığından başka laptoplardan veya internetten erişim sağlamaz. Bu sertifika genel bir web sitesi için geçerli TLS sertifikası değildir.

Bu önlemler yerel kullanım içindir; cihazdaki zararlı yazılımlara, açık bırakılmış oturuma veya bilgisayara erişimi olan kişilere karşı tam koruma sağlamaz.

## Veriler, Yedekleme ve Taşıma

Önemli dosyalar:

- `passwords.db`: hesaplar ve şifrelenmiş kayıtlar.
- `.env`: `APP_SECRET_KEY`, `ENCRYPTION_KEY` ve yerel ayarlar.
- `certs/`: bu bilgisayara ait HTTPS sertifikası ve özel anahtarı.

Yedek almadan önce uygulamayı durdur. Veritabanı ve `.env` dosyasını ayrı, güvenli ve tercihen şifreli bir yedekte sakla. `ENCRYPTION_KEY` kaybolursa kayıtlar kurtarılamaz; değişirse mevcut kayıtlar açılamaz.

Yeni bilgisayara taşırken `passwords.db` ile eski `.env` dosyasını güvenli yoldan aktar. Eski `ENCRYPTION_KEY` değerini koru. `certs/` klasörünün taşınması gerekmez; klasör kopyalanmış olsa bile `start.py` sertifikanın yerel CA ile eşleştiğini kontrol eder ve gerekirse yenisini oluşturur. `.env` ve kasa veritabanını GitHub'a koyma.

Eski ve kullanıcıya bağlanmamış parola kayıtları otomatik olarak yeni hesaba atanmaz. Başka bir veritabanındaki kayıtlar (`databases/passwords.db` gibi) otomatik içe aktarılmaz.

## Sorun Giderme

- **`python` bulunamadı:** Python 3.10+ kur ve kurulum sırasında PATH'e ekleme seçeneğini etkinleştir; sonra yeni bir PowerShell aç.
- **`No module named ...`:** Proje klasöründe `python -m pip install -r requirements.txt` komutunu tekrar çalıştır.
- **Port kullanımda:** Uygulamanın açık olduğu terminalde `Ctrl+C` bas. İstersen `.env` dosyasına `PORT=5001` ekleyip yeniden başlat; adres `https://localhost:5001` olur.
- **Sertifika uyarısı veya sertifika dosyası eksik:** Uygulamayı durdurup `python setup_local_https.py` çalıştır; ardından `python start.py` ile aç. Gerekirse tarayıcıyı tamamen kapatıp yeniden başlat.
- **Başka bilgisayardan erişemiyorum:** Bu beklenen davranış; uygulama yalnızca `localhost` için ayarlanmıştır.

## GitHub'a Yükleme

Bu klasör henüz Git deposu değil. `.gitignore`, `.env`, veritabanı, sertifikalar ve özel anahtar dosyalarını dışarıda tutar; `.env.example` paylaşılabilir bir şablondur. Git deposunu başlattıktan sonra yüklemeden önce `git status --short` çıktısını gözden geçir. Gizli dosyalar daha önce commit edildiyse `.gitignore` tek başına yetmez; anahtarları yenilemek ve Git geçmişini temizlemek gerekir.
