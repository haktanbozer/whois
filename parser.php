<?php
// Ham whois/RDAP metninden ekranda gösterilecek alanları çıkarır.
// Kayıt kuruluşlarının biçimleri farklıdır; tanınmayan satırlar atlanır, ham yanıt her zaman ayrıca gösterilir.

const WHOIS_KEYS = array(
    'registrar' => array('registrar', 'registrar name', 'sponsoring registrar'),
    'created' => array('creation date', 'created', 'created on', 'registered', 'registered on', 'registration date', 'registration time', 'domain registration date'),
    'expires' => array('registry expiry date', 'registrar registration expiration date', 'expiry date', 'expiration date', 'expiration time', 'expires', 'expires on', 'expire', 'expire date', 'paid-till', 'renewal date'),
    'updated' => array('updated date', 'updated', 'last updated', 'last-update', 'last updated on', 'last modified', 'modified', 'changed'),
    'registrant' => array('registrant organization', 'registrant', 'registrant name'),
    'status' => array('domain status', 'status'),
    'nameservers' => array('name server', 'name servers', 'nameserver', 'nameservers', 'nserver', 'domain servers', 'domain nameservers', 'domain servers in listed order')
);

const IP_KEYS = array(
    'range' => array('netrange', 'inetnum', 'inet6num'),
    'name' => array('netname'),
    'org' => array('orgname', 'org-name', 'owner', 'organization', 'descr'),
    'country' => array('country')
);

const STATUS_NAMES = array(
    'ok' => 'Etkin', 'active' => 'Etkin', 'connect' => 'Etkin', 'inactive' => 'Etkin değil',
    'clienttransferprohibited' => 'Transfer kilitli', 'servertransferprohibited' => 'Transfer kayıt kuruluşunca kilitli',
    'clientupdateprohibited' => 'Güncelleme kilitli', 'serverupdateprohibited' => 'Güncelleme kayıt kuruluşunca kilitli',
    'clientdeleteprohibited' => 'Silme kilitli', 'serverdeleteprohibited' => 'Silme kayıt kuruluşunca kilitli',
    'clientrenewprohibited' => 'Yenileme kilitli', 'serverrenewprohibited' => 'Yenileme kayıt kuruluşunca kilitli',
    'clienthold' => 'Askıda', 'serverhold' => 'Kayıt kuruluşunca askıda',
    'redemptionperiod' => 'Geri alma süresinde', 'pendingdelete' => 'Silinmeyi bekliyor',
    'pendingtransfer' => 'Transfer bekliyor', 'autorenewperiod' => 'Otomatik yenileme süresinde', 'addperiod' => 'Yeni kaydedildi'
);

// Metni anahtar => değerler dizisine çevirir. "Anahtar:" satırının altındaki değerleri de o anahtara ekler.
function WhoisPairs($text) {
    $pairs = array();
    $section = null;
    foreach(explode("\n", $text) as $line) {
        $line = trim($line);
        if($line === '') { $section = null; continue; }
        if(preg_match('/^(?:\*\* ?)?([\pL][\pL0-9 \/_()-]{1,48}?)[ .\t]*:(?:\s+(.*))?$/u', $line, $m)) {
            $key = strtolower($m[1]);
            $value = trim($m[2] ?? '');
            // .tr yanıtında kayıt firmasının adı kendi bölümünün içindedir
            if($section === 'registrar' && $key === 'organization name') $key = 'registrar';
            elseif($value === '') $section = $key;
            if($value !== '') $pairs[$key][] = $value;
        }
        elseif($section !== null) $pairs[$section][] = $line;
    }
    return $pairs;
}

function PickValues($pairs, $keys) {
    foreach($keys as $key) {
        if(!empty($pairs[$key])) return $pairs[$key];
    }
    return array();
}

// Yalnızca gün/ay sırası belirsiz olmayan biçimleri tarihe çevirir, diğerlerinde null döner
function ParseWhoisDate($text) {
    $text = trim($text, " .\t");
    if(preg_match('~^(\d{4})[-./]?(\d{2})[-./]?(\d{2})(?!\d)~', $text, $m)) list(, $y, $mo, $d) = $m;
    elseif(preg_match('~^(\d{1,2})\.\s?(\d{1,2})\.\s?(\d{4})\b~', $text, $m)) list(, $d, $mo, $y) = $m;
    elseif(preg_match('~\b(\d{4})[- ]([a-z]{3})[a-z]*[- ](\d{1,2})\b~i', $text, $m)) list(, $y, $mo, $d) = $m;
    elseif(preg_match('~\b(\d{1,2})[- ]([a-z]{3})[a-z]*[- ](\d{4})\b~i', $text, $m)) list(, $d, $mo, $y) = $m;
    else return null;
    if(!is_numeric($mo)) {
        $mo = array_search(strtolower($mo), array(1 => 'jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'), true);
        if(!$mo) return null;
    }
    return checkdate((int)$mo, (int)$d, (int)$y) ? gmmktime(0, 0, 0, (int)$mo, (int)$d, (int)$y) : null;
}

function ParseDomainResult($raw) {
    $pairs = WhoisPairs($raw);
    $fields = array();
    foreach(WHOIS_KEYS as $name => $keys) $fields[$name] = PickValues($pairs, $keys);
    foreach(array('registrar', 'created', 'expires', 'updated', 'registrant') as $name) $fields[$name] = $fields[$name][0] ?? '';

    $servers = array();
    foreach($fields['nameservers'] as $value) {
        $host = strtolower(rtrim(preg_split('/[\s,]+/', $value)[0], '.'));
        if(preg_match('/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/D', $host) && !filter_var($host, FILTER_VALIDATE_IP)) $servers[$host] = $host;
    }
    $fields['nameservers'] = array_values($servers);

    $statuses = array();
    foreach($fields['status'] as $value) {
        $value = trim(preg_replace('~\s*\(?https?://\S+~', '', $value));
        $code = strtolower(str_replace(' ', '', $value));
        if($value !== '') $statuses[STATUS_NAMES[$code] ?? $value] = true;
    }
    $fields['status'] = array_keys($statuses);

    // "Bulunamadı" kararı yalnızca kayda ait hiçbir bilgi yokken verilir
    $registered = $fields['created'] !== '' || $fields['expires'] !== '' || $fields['registrar'] !== '' || $fields['nameservers'];
    $missing = preg_match('/^\W*(no match|not found|no data found|no entries found|no object found|nothing found|domain not found|no information|kayıt bulunamadı|(domain )?status:\s*(free|available)\b)|\b(no match for|is available for registration|was not found|not registered|no match found|no found)\b/imu', $raw);
    $fields['state'] = $registered ? 'registered' : ($missing ? 'missing' : 'unknown');
    return $fields;
}

function ParseIPResult($raw) {
    $pairs = WhoisPairs($raw);
    $fields = array();
    foreach(IP_KEYS as $name => $keys) $fields[$name] = PickValues($pairs, $keys)[0] ?? '';
    return $fields;
}

function FormatDate($time) {
    $months = array(1 => 'Ocak', 'Şubat', 'Mart', 'Nisan', 'Mayıs', 'Haziran', 'Temmuz', 'Ağustos', 'Eylül', 'Ekim', 'Kasım', 'Aralık');
    return gmdate('j ', $time) . $months[(int)gmdate('n', $time)] . gmdate(' Y', $time);
}

function DescribeDate($text) {
    $time = ParseWhoisDate($text);
    return $time === null ? $text : FormatDate($time);
}

// Kayıt süresi çubuğu; tarihlerden biri okunamıyorsa null
function RegistrationSpan($fields, $now) {
    $start = ParseWhoisDate($fields['created']);
    $end = ParseWhoisDate($fields['expires']);
    if($start === null || $end === null || $end <= $start) return null;
    $today = (int)floor($now / 86400) * 86400;
    $days = (int)round(($end - $today) / 86400);
    if($days > 0) $text = 'Süresinin dolmasına ' . number_format($days, 0, ',', '.') . ' gün var';
    elseif($days === 0) $text = 'Süresi bugün doluyor';
    else $text = 'Süresi ' . number_format(-$days, 0, ',', '.') . ' gün önce doldu';
    return array(
        'start' => FormatDate($start), 'end' => FormatDate($end), 'text' => $text,
        'percent' => round(max(0, min(100, ($today - $start) / ($end - $start) * 100)), 1)
    );
}
