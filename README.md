Bu proje https://gist.github.com/SaptakS/03ad5dd389935499557d adresinde bulunan projenn çevrilmiş ve güncellenmiş halidir.


## Gereksinimler

- PHP 8.0 veya üzeri (8.0 ve 8.6 ile denendi)
- Dışarıya 43 (whois) ve 443 (RDAP) numaralı portlardan erişim; RDAP için `openssl` eklentisi ve `allow_url_fopen`
- Türkçe karakterli alan adları için `intl` eklentisi

`whois.php`, `parser.php`, `servers.php`, `style.css` ve `fonts/` klasörünü aynı dizine koyun. Yazı tipi [Archivo](https://github.com/Omnibus-Type/Archivo), SIL Open Font License ile dağıtılır (`fonts/OFL.txt`).

## İstek sınırı

Her ziyaretçi (IP adresi) dakikada 10 sorgu yapabilir. Değerler `whois.php` başındaki `RATE_LIMIT` ve `RATE_WINDOW` ile değişir; sayaçlar PHP'nin geçici dizininde tutulur.

Site bir vekil sunucunun (Cloudflare, nginx vb.) arkasındaysa web sunucusunu gerçek ziyaretçi adresini `REMOTE_ADDR` olarak verecek biçimde ayarlayın; yoksa tüm ziyaretçiler aynı sınırı paylaşır.

## Uzantı listesini güncelleme

```bash
php tools/update-servers.php
```

`servers.php` dosyasını [IANA](https://data.iana.org) ve [rfc1036/whois](https://github.com/rfc1036/whois) verilerinden yeniden üretir (`curl` eklentisi gerekir).
