<?php
// servers.php dosyasını güncel kaynaklardan yeniden üretir.
// Kullanım: php tools/update-servers.php
if(PHP_SAPI !== 'cli') { http_response_code(404); exit; }

function Fetch($url) {
    $ch = curl_init($url);
    curl_setopt_array($ch, array(CURLOPT_RETURNTRANSFER => true, CURLOPT_FAILONERROR => true, CURLOPT_TIMEOUT => 60));
    $body = curl_exec($ch);
    if($body === false) { fwrite(STDERR, "İndirilemedi: $url - " . curl_error($ch) . "\n"); exit(1); }
    return $body;
}

function Lines($text) {
    $lines = array();
    foreach(explode("\n", $text) as $line) {
        $line = trim(preg_replace('/#.*/', '', $line));
        if($line !== '') $lines[] = $line;
    }
    return $lines;
}

$source = 'https://raw.githubusercontent.com/rfc1036/whois/next/';
$tlds = array_map('strtolower', Lines(Fetch('https://data.iana.org/TLD/tlds-alpha-by-domain.txt')));
$bootstrap = json_decode(Fetch('https://data.iana.org/rdap/dns.json'), true);
$whois = $rdap = array();

// Yeni gTLD'ler standart olarak whois.nic.<uzantı> adresini kullanır
foreach(Lines(Fetch($source . 'new_gtlds_list')) as $tld) $whois[$tld] = "whois.nic.$tld";
foreach(Lines(Fetch($source . 'tld_serv_list')) as $line) {
    $parts = preg_split('/\s+/', $line);
    if($parts[0][0] !== '.') continue;
    $server = end($parts);
    if(count($parts) < 2 || in_array($parts[1], array('WEB', 'NONE')) || !preg_match('/^[a-z0-9-]+(\.[a-z0-9-]+)+$/', $server)) $server = null;
    $whois[substr($parts[0], 1)] = $server;
}
foreach($bootstrap['services'] as $service) {
    foreach($service[1] as $url) {
        if(strpos($url, 'https://') !== 0) continue;
        foreach($service[0] as $tld) $rdap[$tld] = rtrim($url, '/') . '/';
        break;
    }
}

// Kök bölgeden kaldırılmış uzantıları ele
$active = array_flip($tlds);
$keep = function($suffix) use ($active) { $labels = explode('.', $suffix); return isset($active[end($labels)]); };
$whois = array_filter($whois, $keep, ARRAY_FILTER_USE_KEY);
$rdap = array_filter($rdap, $keep, ARRAY_FILTER_USE_KEY);
if(count($whois) < 1000 || count($rdap) < 1000) { fwrite(STDERR, "Liste beklenenden kısa, dosya değiştirilmedi\n"); exit(1); }
ksort($whois);
ksort($rdap);

$out = "<?php\n// tools/update-servers.php tarafından üretildi (" . gmdate('Y-m-d') . "); elle düzenlemeyin.\n"
    . "// Kaynaklar: https://data.iana.org ve https://github.com/rfc1036/whois\n"
    . "// whois değeri null ise o uzantının whois sunucusu yoktur.\nreturn array(\n";
foreach(array('whois' => $whois, 'rdap' => $rdap) as $name => $list) {
    $out .= "'$name' => array(\n";
    foreach($list as $suffix => $server) $out .= var_export((string)$suffix, true) . ' => ' . ($server === null ? 'null' : var_export($server, true)) . ",\n";
    $out .= "),\n";
}
file_put_contents(dirname(__DIR__) . '/servers.php', $out . ");\n");
echo count(array_filter($whois)) . " whois, " . count($rdap) . " rdap kaydı yazıldı\n";
