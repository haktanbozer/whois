<?php
/*************************************************************************
php easy :: whois lookup script
==========================================================================
Author: php easy code, www.phpeasycode.com
Web Site: http://www.phpeasycode.com
Contact: webmaster@phpeasycode.com
==========================================================================
Çeviri ve Güncelleme: https://haktanbozer.com.tr
*************************************************************************/

require __DIR__ . '/parser.php';

const RATE_LIMIT = 10;          // bir ziyaretçinin RATE_WINDOW içinde yapabileceği sorgu
const RATE_WINDOW = 60;         // saniye
const QUERY_TIMEOUT = 10;       // sunucu başına saniye
const MAX_RESPONSE = 262144;    // sunucu başına bayt

// Girilen metinden adresi ayıklar: şema, yol, port, "www." ve köşeli parantezleri atar
function NormalizeInput($input) {
    $input = trim($input);
    $input = preg_replace('~^[a-z][a-z0-9+.-]*://~i', '', $input);
    $input = preg_replace('~[/?#].*$~s', '', $input);
    if(preg_match('/^\[([0-9a-f:.]+)\](:\d+)?$/i', $input, $matches)) return $matches[1];
    if(ValidateIP($input)) return $input;
    $input = preg_replace('/:\d+$/', '', $input);
    $input = preg_replace('/\.$/', '', $input);
    return preg_replace('/^www\.(?=[^.]+\.)/i', '', $input);
}

function ValidateIP($ip) {
    return filter_var($ip, FILTER_VALIDATE_IP);
}

// Alan adını sorguya uygun ASCII biçiminde, geçersizse false olarak döndürür
function ValidateDomain($domain) {
    if(preg_match('/[^\x00-\x7F]/', $domain)) {
        if(!function_exists('idn_to_ascii')) return false;
        $domain = idn_to_ascii(str_replace('İ', 'i', $domain), IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES, INTL_IDNA_VARIANT_UTS46);
        if($domain === false) return false;
    }
    $domain = strtolower($domain);
    if(strlen($domain) > 253) return false;
    $label = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
    return preg_match("/^(?:$label\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{0,58}[a-z0-9])$/D", $domain) ? $domain : false;
}

function LookupError($message) {
    return array('type' => 'error', 'message' => $message);
}

function LookupDomain($domain) {
    $servers = require __DIR__ . '/servers.php';
    $labels = explode('.', $domain);
    $tld = end($labels);

    // En uzun eşleşen uzantıyı bul (ör. uk.com, com'dan önce gelir)
    $whoisserver = null;
    $known = false;
    for($i = 1; $i < count($labels); $i++) {
        $suffix = implode('.', array_slice($labels, $i));
        if(array_key_exists($suffix, $servers['whois'])) {
            $whoisserver = $servers['whois'][$suffix];
            $known = true;
            // Genel uzantılarda alt alan adını at; ülke uzantılarında (com.tr gibi) kayıt düzeyi değişir
            if(strlen($tld) > 2 && $tld !== 'name' && strpos($tld, 'xn--') !== 0) $domain = $labels[$i - 1] . '.' . $suffix;
            break;
        }
    }
    $rdapserver = $servers['rdap'][$tld] ?? null;
    if(!$whoisserver && !$rdapserver) {
        return LookupError($known ? "Bu uzantının herkese açık bir whois sunucusu yok; $domain sorgulanamadı." : ".$tld uzantısı tanınmıyor. Yazımı denetleyin.");
    }

    $result = $whoisserver ? QueryWhoisServer($whoisserver, $domain) : '';
    if($result) {
        // Sonsuz döngüyü önlemek için en fazla 3 yönlendirme izlenir
        for($i = 0; $i < 3 && preg_match("/Whois Server: (.*)/", $result, $matches); $i++) {
            $secondary = strtolower(trim($matches[1]));
            if($secondary === $whoisserver) break;
            $address = ResolvePublicHost($secondary);
            if(!$address) break;
            $secondaryresult = QueryWhoisServer($address, $domain);
            if(!$secondaryresult) break;
            $result = $secondaryresult;
            $whoisserver = $secondary;
        }
        $source = $whoisserver;
    }
    elseif($rdapserver && ($result = QueryRdapServer($rdapserver, $domain))) {
        $source = parse_url($rdapserver, PHP_URL_HOST);
    }
    else {
        return LookupError(($whoisserver ?: parse_url($rdapserver, PHP_URL_HOST)) . " sunucusu yanıt vermedi. Biraz sonra yeniden deneyin.");
    }
    return array('type' => 'domain', 'query' => $domain, 'source' => $source, 'raw' => $result);
}

function LookupIP($ip) {
    $whoisservers = array(
        //"whois.afrinic.net", // Africa - returns timeout error :-(
        "whois.lacnic.net", // Latin America and Caribbean - returns data for ALL locations worldwide :-)
        "whois.apnic.net", // Asia/Pacific only
        "whois.arin.net", // North America only
        "whois.ripe.net" // Europe, Middle East and Central Asia only
    );
    $results = array();
    foreach($whoisservers as $whoisserver) {
        $result = QueryWhoisServer($whoisserver, $ip, true);
        if($result && !in_array($result, $results)) {
            $results[$whoisserver] = $result;
        }
    }
    if(!$results) return LookupError("Bölgesel kayıt sunucularının hiçbiri $ip için bilgi vermedi. Biraz sonra yeniden deneyin.");
    return array('type' => 'ip', 'query' => $ip, 'results' => $results);
}

// Yanıtın içinden gelen sunucu adına güvenilmez: yalnızca genel internetteki bir
// IPv4 adresine çözülürse o adres döner. Bağlantı ada değil bu adrese yapılır ki
// denetimden sonra DNS yanıtı değiştirilemesin.
function ResolvePublicHost($host) {
    if(strlen($host) > 253 || !preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/D', $host)) return false;
    $addresses = gethostbynamel($host);
    if(!$addresses) return false;
    foreach($addresses as $address) {
        if(!IsPublicIPv4($address)) return false;
    }
    return $addresses[0];
}

function IsPublicIPv4($ip) {
    if(!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return false;
    // filter_var'ın kapsamadığı özel aralıklar: CGNAT, IETF, test ağları, 6to4, çoklu yayın
    foreach(array('100.64.0.0/10', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4') as $range) {
        list($network, $bits) = explode('/', $range);
        if((ip2long($ip) >> (32 - $bits)) === (ip2long($network) >> (32 - $bits))) return false;
    }
    return true;
}

function QueryWhoisServer($whoisserver, $query, $iplookup = false) {
    $fp = @fsockopen($whoisserver, 43, $errno, $errstr, QUERY_TIMEOUT);
    if(!$fp) return "";
    stream_set_timeout($fp, QUERY_TIMEOUT);
    $deadline = time() + QUERY_TIMEOUT;
    fputs($fp, $query . "\r\n");
    $out = "";
    while(strlen($out) < MAX_RESPONSE && time() <= $deadline && ($line = fgets($fp, 4096)) !== false) {
        $out .= $line;
    }
    fclose($fp);
    // Bazı sunucular hâlâ Latin kodlaması kullanır
    if(!preg_match('//u', $out)) $out = iconv(substr($whoisserver, -3) === '.tr' ? 'ISO-8859-9' : 'ISO-8859-1', 'UTF-8//IGNORE', $out);

    // Adresin başka bir bölge kaydında olduğunu söyleyen IP yanıtları sonuç sayılmaz
    if($iplookup && stripos($out, "not allocated") !== false) return "";
    $res = "";
    foreach(explode("\n", $out) as $row) {
        $row = trim($row);
        if(($row != '') && ($row[0] != '#') && ($row[0] != '%')) {
            $res .= $row . "\n";
        }
    }
    // Bazı sunucular "bulunamadı" veya "sınır aşıldı" iletisini yalnızca yorum satırıyla verir
    if($res === "" && !$iplookup) $res = trim($out);
    return $res;
}

function QueryRdapServer($rdapserver, $domain) {
    $context = stream_context_create(array('http' => array(
        'timeout' => QUERY_TIMEOUT,
        'follow_location' => 0,
        'ignore_errors' => true,
        'header' => "Accept: application/rdap+json\r\n"
    )));
    $fp = @fopen($rdapserver . 'domain/' . $domain, 'r', false, $context);
    if(!$fp) return "";
    $status = stream_get_meta_data($fp)['wrapper_data'][0] ?? '';
    $body = stream_get_contents($fp, MAX_RESPONSE);
    fclose($fp);
    if(preg_match('~^HTTP/\S+ 404~', $status)) return "Kayıt bulunamadı: $domain\n";
    if(!preg_match('~^HTTP/\S+ 200~', $status)) return "";
    $data = json_decode($body, true);
    return is_array($data) ? FormatRdap($data) : "";
}

function FormatRdap($data) {
    $rows = array();
    $add = function($name, $value) use (&$rows) {
        if(is_string($value) && $value !== '') $rows[] = "$name: " . preg_replace('/\s+/', ' ', $value);
    };
    $list = function($value) { return is_array($value) ? $value : array(); };
    $add('Domain Name', $data['ldhName'] ?? null);
    foreach($list($data['entities'] ?? null) as $entity) {
        if(!in_array('registrar', $list($entity['roles'] ?? null), true)) continue;
        foreach($list($entity['vcardArray'][1] ?? null) as $field) {
            if(($field[0] ?? null) === 'fn') $add('Registrar', $field[3] ?? null);
        }
    }
    $names = array('registration' => 'Creation Date', 'last changed' => 'Updated Date', 'expiration' => 'Expiry Date');
    foreach($list($data['events'] ?? null) as $event) {
        $action = $event['eventAction'] ?? null;
        if(is_string($action) && isset($names[$action])) $add($names[$action], $event['eventDate'] ?? null);
    }
    foreach($list($data['status'] ?? null) as $status) $add('Domain Status', $status);
    foreach($list($data['nameservers'] ?? null) as $server) $add('Name Server', $server['ldhName'] ?? null);
    return $rows ? implode("\n", $rows) . "\n" : "";
}

// Ziyaretçi sınırı aşmadıysa true, aştıysa false, sayaç tutulamıyorsa null döndürür
function CheckRateLimit($client) {
    // IPv6'da tek kullanıcı koca bir /64 bloğuna sahip olabilir; bloğu tek ziyaretçi say
    $packed = @inet_pton($client);
    if($packed !== false && strlen($packed) === 16) $client = bin2hex(substr($packed, 0, 8));

    $dir = sys_get_temp_dir() . '/whois-limit-' . md5(__DIR__);
    if(!is_dir($dir)) @mkdir($dir, 0700);
    // Ziyaretçiler sabit sayıda dosyaya dağıtılır, böylece dizin sınırsız büyümez
    $fp = @fopen($dir . '/' . substr(md5($client), 0, 2), 'c+');
    if(!$fp || !flock($fp, LOCK_EX)) return null;
    $now = time();
    $clients = json_decode(stream_get_contents($fp), true);
    if(!is_array($clients)) $clients = array();
    foreach($clients as $key => $times) {
        $clients[$key] = array_values(array_filter($times, function($time) use ($now) { return $time > $now - RATE_WINDOW; }));
        if(!$clients[$key]) unset($clients[$key]);
    }
    $key = md5($client);
    $allowed = count($clients[$key] ?? array()) < RATE_LIMIT;
    if($allowed) $clients[$key][] = $now;
    rewind($fp);
    ftruncate($fp, 0);
    $saved = fwrite($fp, json_encode($clients)) && fflush($fp);
    fclose($fp);
    return $saved ? $allowed : null;
}

function Lookup($input) {
    $query = NormalizeInput($input);
    $ip = ValidateIP($query);
    $domain = $ip ? false : ValidateDomain($query);
    if(!$ip && !$domain) {
        if(preg_match('/[^\x00-\x7F]/', $query) && !function_exists('idn_to_ascii')) {
            return LookupError("Türkçe karakterli alan adları için sunucuda PHP intl eklentisi kurulu olmalıdır.");
        }
        return LookupError("Bu bir alan adı veya IP adresi değil. Örneğin ornek.com.tr ya da 8.8.8.8 yazın.");
    }
    $allowed = CheckRateLimit($_SERVER['REMOTE_ADDR'] ?? '');
    if($allowed === null) {
        http_response_code(503);
        return LookupError("Sorgu sınırı denetlenemedi. Sunucudaki geçici dizinin yazılabilir olduğundan emin olun.");
    }
    if(!$allowed) {
        http_response_code(429);
        header('Retry-After: ' . RATE_WINDOW);
        return LookupError("Çok fazla sorgu yaptınız. Bir dakika sonra yeniden deneyin.");
    }
    return $ip ? LookupIP($ip) : LookupDomain($domain);
}

function Escape($text) {
    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// xn-- ile başlayan adları okunur biçimde gösterir
function DisplayDomain($domain) {
    if(strpos($domain, 'xn--') === false || !function_exists('idn_to_utf8')) return $domain;
    return idn_to_utf8($domain, IDNA_NONTRANSITIONAL_TO_UNICODE, INTL_IDNA_VARIANT_UTS46) ?: $domain;
}

function Row($label, $values) {
    $values = array_filter((array)$values, 'strlen');
    if(!$values) return;
    echo '<div class="row"><dt>' . Escape($label) . '</dt><dd>';
    foreach($values as $value) echo '<span>' . Escape($value) . '</span>';
    echo "</dd></div>\n";
}

$domain = $_GET['domain'] ?? '';
if(!is_string($domain)) $domain = '';
$result = trim($domain) !== '' ? Lookup($domain) : null;
$type = $result['type'] ?? '';
$name = isset($result['query']) ? DisplayDomain($result['query']) : '';
?>
<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?=$name !== '' ? Escape($name) . ' – ' : '';?>Alan adı sorgulama</title>
<link rel="stylesheet" href="<?=Escape(rtrim(dirname($_SERVER['SCRIPT_NAME']), '/\\'));?>/style.css?v=<?=filemtime(__DIR__ . '/style.css');?>">
</head>

<body<?=$name === '' ? ' class="empty"' : '';?>>
<header>
<form action="<?=Escape($_SERVER['SCRIPT_NAME']);?>" id="search">
<h1><label for="domain">Bu alan adı kimin?</label></h1>
<div class="field">
<input type="text" name="domain" id="domain" value="<?=Escape($domain);?>" placeholder="ornek.com.tr" required autocapitalize="none" autocomplete="off" autocorrect="off" spellcheck="false" enterkeyhint="search" aria-describedby="hint<?=$type === 'error' ? ' error' : '';?>"<?=$result === null ? ' autofocus' : '';?><?=$type === 'error' ? ' aria-invalid="true"' : '';?>>
<button type="submit">Sorgula</button>
</div>
<p id="hint">Alan adı, web adresi, IPv4 veya IPv6 yazabilirsiniz.</p>
<?php if($type === 'error') { ?>
<p id="error" role="alert"><?=Escape($result['message']);?></p>
<?php } ?>
</form>
</header>
<?php if($type === 'domain') {
    $fields = ParseDomainResult($result['raw']);
    $span = RegistrationSpan($fields, time());
    $verdicts = array(
        'registered' => 'Bu alan adı kayıtlı.',
        'missing' => 'Kayıt bulunamadı. Alan adı boşta olabilir; kesin bilgiyi bir kayıt firmasından alın.',
        'unknown' => 'Yanıt özetlenemedi. Sunucunun gönderdiği metin aşağıda.'
    );
?>
<main>
<h2><?=Escape($name);?></h2>
<p class="verdict"><?=$verdicts[$fields['state']];?></p>
<?php if($span) { ?>
<div class="span">
<p class="left"><?=Escape($span['text']);?></p>
<div class="bar"><i style="width:<?=$span['percent'];?>%"></i></div>
<p class="ends"><span>Kayıt <b><?=Escape($span['start']);?></b></span><span>Bitiş <b><?=Escape($span['end']);?></b></span></p>
</div>
<?php } ?>
<?php if($fields['state'] === 'registered') { ?>
<dl>
<?php
    Row('Kayıt firması', $fields['registrar']);
    Row('Sahibi', $fields['registrant']);
    if(!$span) {
        Row('Kayıt tarihi', DescribeDate($fields['created']));
        Row('Bitiş tarihi', DescribeDate($fields['expires']));
    }
    Row('Son güncelleme', DescribeDate($fields['updated']));
    Row('Durum', $fields['status']);
    Row('Ad sunucuları', $fields['nameservers']);
    if($name !== $result['query']) Row('ASCII biçimi', $result['query']);
?>
</dl>
<?php } ?>
<details<?=$fields['state'] === 'unknown' ? ' open' : '';?>>
<summary>Ham yanıt <small><?=Escape($result['source']);?></small></summary>
<pre tabindex="0"><?=Escape($result['raw']);?></pre>
</details>
</main>
<?php } elseif($type === 'ip') { ?>
<main>
<h2><?=Escape($name);?></h2>
<p class="verdict"><?=count($result['results']);?> kayıt sunucusu yanıt verdi. Adres başka bir bölgedeyse sunucu yalnızca o bölgenin genel kaydını gösterebilir.</p>
<?php foreach($result['results'] as $server => $raw) { $fields = ParseIPResult($raw); ?>
<section>
<h3><?=Escape($server);?></h3>
<dl>
<?php
    Row('Kuruluş', $fields['org']);
    Row('Ağ adı', $fields['name']);
    Row('Adres aralığı', $fields['range']);
    Row('Ülke', $fields['country']);
?>
</dl>
<details>
<summary>Ham yanıt</summary>
<pre tabindex="0"><?=Escape($raw);?></pre>
</details>
</section>
<?php } ?>
</main>
<?php } ?>
<script>
// Sorgu onlarca saniye sürebilir: beklerken düğmeyi kilitle, geri dönülünce aç
(function() {
    var button = document.querySelector('#search button');
    document.getElementById('search').addEventListener('submit', function() {
        button.disabled = true;
        button.textContent = 'Sorgulanıyor…';
    });
    window.addEventListener('pageshow', function() {
        button.disabled = false;
        button.textContent = 'Sorgula';
    });
})();
</script>
</body>
</html>
