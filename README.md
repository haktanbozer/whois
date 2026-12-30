# Alan adı ve IP sorgulama

Bir alan adının kime, hangi firma üzerinden ve ne zamana kadar kayıtlı olduğunu gösteren PHP sayfası. IPv4 ve IPv6 adreslerinin hangi kuruluşa ait olduğunu da sorgular. Veritabanı, Composer veya derleme adımı gerektirmez.

![Alan adı sorgu sonucu](docs/alan-adi.png)

## Ekran görüntüleri

Görüntüler PHP 8.6'da çalışan sayfadan alınmıştır; içindeki kayıtlar örnek veridir.

**Ana sayfa**

![Arama kutusunun bulunduğu ana sayfa](docs/ana-sayfa.png)

**IP adresi sorgusu**

![IP adresi sorgu sonucu](docs/ip.png)

**Telefon, açık ve koyu tema**

<img src="docs/telefon.png" width="300" alt="Telefonda açık tema"> <img src="docs/telefon-koyu.png" width="300" alt="Telefonda koyu tema">

## Kurulum

### Gereksinimler

- PHP 8.0 veya üzeri (8.0 ve 8.6 ile denendi)
- Sunucudan dışarıya 43 (whois) ve 443 (RDAP) numaralı portlara erişim. Paylaşımlı barındırmada 43 numaralı port kapalı olabilir; firmanıza sorun.
- RDAP için `openssl` eklentisi ve açık `allow_url_fopen` ayarı
- Türkçe karakterli alan adları için `intl` eklentisi (isteğe bağlı)
- Yazılabilir bir geçici dizin (istek sınırı sayaçları için)

### Bilgisayarınızda deneyin

```bash
git clone https://github.com/haktanbozer/whois.git
```

```bash
cd whois
```

```bash
php -S localhost:8000
```

Ardından <http://localhost:8000/whois.php> adresini açın.

### Sunucuya yükleyin

Aşağıdakileri web dizininizde aynı klasöre koyun, sonra tarayıcıda `whois.php` dosyasını açın:

| Dosya | Görevi |
|---|---|
| `whois.php` | Sayfa, giriş denetimi ve sorgular |
| `parser.php` | Whois yanıtlarını okuyup alanlara ayırır |
| `servers.php` | Uzantıların whois ve RDAP sunucuları |
| `style.css` | Görünüm |
| `fonts/` | Archivo yazı tipi |

`docs/` ve `tools/` klasörlerini yüklemeniz gerekmez.

### Vekil sunucu kullanıyorsanız

Site Cloudflare veya nginx gibi bir vekil sunucunun arkasındaysa web sunucusunu gerçek ziyaretçi adresini `REMOTE_ADDR` olarak verecek biçimde ayarlayın. Yoksa tüm ziyaretçiler aynı istek sınırını paylaşır.

## Çalışma mantığı

```mermaid
flowchart TD
    A[Girilen metin] --> B[Adresi ayıkla ve doğrula]
    B -->|Geçersiz| H[Hata iletisi]
    B -->|Geçerli| C{İstek sınırı aşıldı mı?}
    C -->|Evet| H
    C -->|Hayır| D{Adres türü}
    D -->|IP adresi| E[Dört bölgesel kayıt sunucusu]
    D -->|Alan adı| F[Uzantının whois sunucusu]
    F -->|Sunucu yok veya yanıt vermedi| G[RDAP sunucusu]
    F -->|Yanıt geldi| I[Alanlara ayır ve göster]
    G -->|Yanıt geldi| I
    G -->|Yanıt yok| H
    E --> I
```

1. **Giriş:** `https://www.ornek.com/sayfa` gibi bir adresten alan adı ayıklanır, Türkçe karakterli adlar `xn--` biçimine çevrilir. Genel uzantılarda alt alan adı atılır (`blog.ornek.com` yerine `ornek.com` sorgulanır); ülke uzantılarında yazılan ad olduğu gibi sorgulanır.
2. **İstek sınırı:** Her ziyaretçi dakikada 10 sorgu yapabilir.
3. **Alan adı sorgusu:** Uzantının sunucusu `servers.php` listesinden bulunur ve 43 numaralı porttan sorulur. Whois sunucusu yoksa veya yanıt vermezse aynı bilgi RDAP ile, yani whois'in HTTPS üzerinden çalışan yeni karşılığıyla istenir.
4. **Yönlendirme:** Yanıt başka bir whois sunucusunu gösterirse en fazla 3 kez izlenir. İç ağa bağlanılmaması için yalnızca genel IPv4 adreslerine izin verilir.
5. **IP sorgusu:** LACNIC, APNIC, ARIN ve RIPE sırayla sorulur; her yanıt ayrı gösterilir.
6. **Sonuç:** Yanıttan kayıt firması, tarihler, durum ve ad sunucuları çıkarılır. Kayıt kuruluşlarının biçimleri farklı olduğundan bazı alanlar eksik kalabilir; ham yanıt her zaman "Ham yanıt" bölümündedir.

"Kayıt bulunamadı" sonucu alan adının kesin olarak boşta olduğu anlamına gelmez; satın almadan önce bir kayıt firmasından doğrulayın.

## Ayarlar

`whois.php` dosyasının başındaki değerleri değiştirebilirsiniz:

| Ayar | Varsayılan | Anlamı |
|---|---|---|
| `RATE_LIMIT` | 10 | Bir ziyaretçinin süre içinde yapabileceği sorgu |
| `RATE_WINDOW` | 60 | İstek sınırının süresi (saniye) |
| `QUERY_TIMEOUT` | 10 | Sunucu başına bekleme süresi (saniye) |
| `MAX_RESPONSE` | 262144 | Sunucu başına en fazla yanıt boyutu (bayt) |

## Uzantı listesini güncelleme

```bash
php tools/update-servers.php
```

`servers.php` dosyasını [IANA](https://data.iana.org) ve [rfc1036/whois](https://github.com/rfc1036/whois) verilerinden yeniden üretir. `curl` eklentisi gerekir.

## Kaynaklar

- Özgün kod: [php easy whois lookup script](https://gist.github.com/SaptakS/03ad5dd389935499557d). Bu proje onun Türkçeye çevrilmiş ve güncellenmiş halidir.
- Uzantı listesi: IANA ve GPL lisanslı [rfc1036/whois](https://github.com/rfc1036/whois)
- Yazı tipi: [Archivo](https://github.com/Omnibus-Type/Archivo), SIL Open Font License (`fonts/OFL.txt`)
