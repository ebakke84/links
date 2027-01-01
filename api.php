<?php
// Link Portal – JSON-API for lenker, status og nettverksverktøy
require __DIR__ . '/lib.php';

const MAX_PORTS_PER_REQUEST = 50;        // 50 × 0,5 s = maks ~25 s per kall
const MAX_BODY_BYTES        = 2000000;   // 2 MB

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function fail(int $code, string $msg): never {
    http_response_code($code);
    echo json_encode(['error' => $msg], JSON_UNESCAPED_UNICODE);
    exit;
}
function out(array $data): never {
    // Delvis utdata heller enn et tomt svar (f.eks. NaN fra en enhet), men si fra i systemloggen så feilen ikke skjules
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
    if (json_last_error() !== JSON_ERROR_NONE) json_partial_log('api ' . (string)($_GET['a'] ?? '?'));
    echo $json;
    exit;
}

// CSRF-sperre: en fremmed nettside kan ikke sende egendefinerte headere på tvers
// av domener uten preflight, så kall uten denne avvises.
if (($_SERVER['HTTP_X_PORTAL'] ?? '') !== '1') fail(403, 'Missing X-Portal header');

// Gyldig IP eller hostnavn. Avviser ledende '-' (argument-injeksjon) og
// prefiks som udp:// eller unix://. Tillater '_' (f.eks. _dmarc.domene.no).
function validHost(string $h): bool {
    if ($h === '' || strlen($h) > 253) return false;
    if (filter_var($h, FILTER_VALIDATE_IP) !== false) return true;
    return (bool)preg_match('/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.?$/i', $h);
}

// IPv6 må ha klammer i socket-/URL-sammenheng
function sockHost(string $h): string {
    return strpos($h, ':') !== false ? "[$h]" : $h;
}



// TXT-records som strenger (delstrenger slått sammen)
function txtRecords(string $name): array {
    $recs = @dns_get_record($name, DNS_TXT);
    if (!$recs) return [];
    return array_map(fn($r) => isset($r['entries']) ? implode('', $r['entries']) : ($r['txt'] ?? ''), $recs);
}

// Teller DNS-oppslag i SPF rekursivt (include, redirect, a, mx, ptr, exists) — grense er 10
function spfLookups(string $record, int $depth, array &$seen): int {
    $count = 0;
    foreach (preg_split('/\s+/', trim($record)) as $term) {
        $t = strtolower(ltrim($term, '+-~?'));
        if (preg_match('/^(include:|redirect=)(.+)$/', $t, $m)) {
            $count++;
            $target = $m[2];
            if ($depth < 10 && !isset($seen[$target])) {
                $seen[$target] = true;
                foreach (txtRecords($target) as $txt) {
                    if (stripos($txt, 'v=spf1') === 0) { $count += spfLookups($txt, $depth + 1, $seen); break; }
                }
            }
        } elseif (preg_match('/^(a|mx|ptr|exists)(?:[:\/]|$)/', $t)) {
            $count++;
        }
    }
    return $count;
}

$api    = $_GET['a'] ?? '';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

// ---------------------------------------------------------------------
//  Lenker
// ---------------------------------------------------------------------
if ($api === 'links') {
    if ($method === 'GET') out(['links' => load_links(), 'rev' => json_rev('links.json')]);
    if ($method !== 'POST') fail(405, 'Only GET and POST');

    $raw = (string)file_get_contents('php://input');
    if (strlen($raw) > MAX_BODY_BYTES) fail(413, 'Too much data');
    $in = json_decode($raw, true);
    if (!is_array($in) || !isset($in['links']) || !is_array($in['links']) || !is_list_array($in['links'])) {
        fail(400, 'Invalid format – nothing was saved');
    }
    $links = [];
    foreach ($in['links'] as $l) {
        if (is_array($l) && ($c = clean_link($l))) $links[] = $c;
    }
    // Konfliktsjekk: er lista endret (i en annen fane/av en annen) siden den ble lastet, avvises lagringen
    try {
        $rev = with_lock(function () use ($in, $links) {
            if (isset($in['rev']) && is_string($in['rev']) && $in['rev'] !== json_rev('links.json')) {
                fail(409, 'The links were changed elsewhere after the page was loaded. The list has been refreshed – make the change again.');
            }
            write_json('links.json', ['links' => $links], true);
            return json_rev('links.json');
        });
    } catch (RuntimeException $e) {
        fail(500, $e->getMessage());
    }
    out(['status' => 'ok', 'links' => $links, 'rev' => $rev]);
}

// ---------------------------------------------------------------------
//  Oppsett av forsiden (widgets)
// ---------------------------------------------------------------------
if ($api === 'layout') {
    if ($method === 'GET') out(['layout' => setting('dashboard')]);
    if ($method !== 'POST') fail(405, 'Only GET and POST');
    $raw = (string)file_get_contents('php://input');
    if (strlen($raw) > 65536) fail(413, 'Too much data');
    $in = json_decode($raw, true);
    if (!is_array($in) || !array_key_exists('layout', $in)) fail(400, 'Invalid format');
    $layout = $in['layout'] === null ? null : dash_clean($in['layout']);
    if ($in['layout'] !== null && $layout === null) fail(400, 'Invalid layout');
    try { save_settings(['dashboard' => $layout]); } catch (RuntimeException $e) { fail(500, $e->getMessage()); }
    out(['status' => 'ok', 'layout' => $layout]);
}

// ---------------------------------------------------------------------
//  FortiGate (SNMPv3) – live status til forsiden
// ---------------------------------------------------------------------
// ---------------------------------------------------------------------
//  Overvåking (Monitor-fanen): status fra serveren (bin/mon-check.php) og historikk
// ---------------------------------------------------------------------
if ($api === 'mon_incidents') {   // hendelser med rotårsak (samme innsyn som Monitor: navn og mål på sjekkene)
    require_once __DIR__ . '/vuln.php';
    require_once __DIR__ . '/incidents.php';
    if (is_file(__DIR__ . '/sec_core.php')) require_once __DIR__ . '/sec_core.php';
    $range = (string)($_GET['range'] ?? '30d');
    if (!isset(INC_RANGES[$range])) $range = '30d';
    out(inc_cached($range));
}

if ($api === 'mon' || $api === 'mon_hist') {
    require_once __DIR__ . '/vuln.php';
    require_once __DIR__ . '/monitor.php';
    if (is_file(__DIR__ . '/sec_core.php')) require_once __DIR__ . '/sec_core.php';
    if ($api === 'mon') {
        $st = mon_state();
        $last = max([0, ...array_map(fn($s) => (int)($s['last'] ?? 0), $st)]);
        $br = ($_GET['bars'] ?? '24h') === '14d' ? '14d' : '24h';
        out(['checks' => mon_public(), 'maint' => mon_active_maint(), 'last_run' => $last, 'now' => time(), 'running' => $last > time() - 600, 'bars' => mon_bars($br) + ['range' => $br]]);
    }
    $id = (string)($_GET['id'] ?? '');
    $mons = mon_all();
    if (!isset($mons[$id])) fail(404, 'Unknown check');
    $range = in_array($_GET['range'] ?? '', ['1h', '6h', '24h', '7d'], true) ? $_GET['range'] : '24h';
    $pub = array_values(array_filter(mon_public(), fn($x) => $x['id'] === $id))[0] ?? null;
    out(['check' => $pub, 'hist' => mon_history($id, $range), 'events' => mon_events($id, 30), 'range' => $range]);
}

if ($api === 'mon_mute') {
    if ($method !== 'POST') fail(405, 'Only POST');
    admin_session_start();
    if (empty($_SESSION['admin'])) fail(401, 'Admin login required');
    $in = json_decode((string)file_get_contents('php://input'), true) ?: [];
    if (!hash_equals($_SESSION['csrf'] ?? '', (string)($in['csrf'] ?? ''))) fail(403, 'Invalid CSRF token');
    require_once __DIR__ . '/vuln.php';
    require_once __DIR__ . '/monitor.php';
    $mid = (string)($in['maint_id'] ?? '');
    if ($mid !== '' && !empty($in['unmute'])) {
        $conf = mon_conf();
        $w = array_values(array_filter((array)($conf['maint'] ?? []), fn($x) => (string)($x['id'] ?? '') === $mid))[0] ?? null;
        if (!$w) fail(404, 'Unknown maintenance window');
        mon_maint_delete($mid);
        lplog('monitor', 'info', 'Maintenance ended early: ' . ($w['name'] ?? $mid));
        out(['status' => 'ok', 'muted' => false]);
    }
    $id = (string)($in['id'] ?? '');
    $mons = mon_all();
    if (!isset($mons[$id])) fail(404, 'Unknown check');
    $m = $mons[$id];
    $conf = mon_conf();
    $cur = mon_in_maint($m, $conf, time());
    if (!empty($in['unmute']) && $cur && !empty($cur['id'])) {
        mon_maint_delete((string)$cur['id']);
        lplog('monitor', 'info', 'Maintenance ended early: ' . ($cur['name'] ?? $m['name']));
        out(['status' => 'ok', 'muted' => false]);
    }
    $mins = max(15, min(1440, (int)($in['minutes'] ?? 60)));
    $scope = in_array($m['src'] ?? '', ['unifi', 'meraki', 'fortinet', 'snmp', 'agent'], true) && $m['name'] !== '' ? $m['name'] : ($m['host'] !== '' ? $m['host'] : $m['name']);
    $label = $m['name'] !== '' ? $m['name'] : mon_target($m);
    $from = date('Y-m-d H:i', time() - 30);
    $to = date('Y-m-d H:i', time() + $mins * 60);
    mon_maint_save(['kind' => 'once', 'name' => "Quick mute: $label ({$mins}m)", 'scope' => $scope, 'from' => $from, 'to' => $to]);
    lplog('monitor', 'info', "Quick mute ({$mins} min) for $label ($scope)");
    out(['status' => 'ok', 'muted' => true, 'minutes' => $mins]);
}

// Kjent feil: kvitter ut sjekker som er nede (Incidents / Monitor). Krever admin, som rask demping.
if ($api === 'mon_ack') {
    if ($method !== 'POST') fail(405, 'Only POST');
    admin_session_start();
    if (empty($_SESSION['admin'])) fail(401, 'Admin login required');
    $in = json_decode((string)file_get_contents('php://input'), true) ?: [];
    if (!hash_equals($_SESSION['csrf'] ?? '', (string)($in['csrf'] ?? ''))) fail(403, 'Invalid CSRF token');
    require_once __DIR__ . '/vuln.php';
    require_once __DIR__ . '/monitor.php';
    $ids = array_slice(array_values(array_filter((array)($in['ids'] ?? []), 'is_string')), 0, 200);
    if (!$ids) fail(400, 'No checks');
    $mons = mon_all(true);
    $names = array_map(fn($id) => isset($mons[$id]) ? ($mons[$id]['name'] !== '' ? $mons[$id]['name'] : mon_target($mons[$id])) : $id, $ids);
    if (!empty($in['clear'])) {
        mon_ack_clear($ids);
        lplog('monitor', 'info', 'Acknowledgement removed: ' . implode(', ', $names));
        out(['status' => 'ok', 'acked' => 0]);
    }
    $days = (int)($in['days'] ?? 0);
    if (!in_array($days, [0, 1, 7, 30, 90], true)) fail(400, 'Invalid duration');
    $note = trim((string)($in['note'] ?? ''));
    $n = mon_ack_set($ids, $note, $days ? time() + $days * 86400 : 0);
    lplog('monitor', 'info', 'Acknowledged (' . ($days ? "$days day" . ($days > 1 ? 's' : '') : 'until back up') . '): ' . implode(', ', $names) . ($note !== '' ? " – $note" : ''));
    out(['status' => 'ok', 'acked' => $n]);
}

// Ping og traceroute fra en maskin med agent (agent_diag.php). Krever admin, siden testene går inn i nettene maskinene står i.
if ($api === 'diag') {
    admin_session_start();
    if (empty($_SESSION['admin'])) fail(401, 'Admin login required');
    require_once __DIR__ . '/agent_pull.php'; require_once __DIR__ . '/sec_core.php';
    $id = (string)($_GET['id'] ?? '');
    if ($method === 'POST') {
        $in = json_decode((string)file_get_contents('php://input'), true) ?: [];
        if (!hash_equals($_SESSION['csrf'] ?? '', (string)($in['csrf'] ?? ''))) fail(403, 'Invalid CSRF token');
        $id = (string)($in['id'] ?? ''); $who = sec_who(); session_write_close();
        try { $tid = diag_order($id, (string)($in['kind'] ?? ''), (string)($in['target'] ?? ''), (int)($in['count'] ?? 10), $who); } catch (RuntimeException $e) { fail(400, $e->getMessage()); }
        agent_wake([$id]);
        out(['status' => 'ok', 'test' => $tid]);
    }
    session_write_close();   // siden spør hvert andre sekund; ikke hold igjen andre kall
    if ($id === '') out(['agents' => diag_agents()]);
    $a = agents_conf()['agents'][$id] ?? null; if (!$a) fail(404, 'Unknown machine');
    // Portalen må selv hente resultatet når det er den som kobler til
    if (agent_is_pull($a) && array_filter(diag_get($id)['l'], 'diag_busy')) {
        set_time_limit(60); $lk = fopen(data_file('agents/' . $id . '.diag.lock'), 'c');
        if ($lk && flock($lk, LOCK_EX | LOCK_NB)) { try { pull_collect($id); } catch (Throwable) { } }
    }
    $d = diag_get($id);
    out(['live' => $d['live'] > time() || live_quick($id), 'pull' => agent_is_pull($a), 'win' => ($a['os_family'] ?? '') === 'windows', 'tests' => array_map('diag_view', $d['l'])]);
}

if ($api === 'sl_calendar') {   // Starlink-kalender: utfall og hindringer per time, siste 30/90 dager
    require __DIR__ . '/fortigate.php';
    $id = (string)($_GET['id'] ?? '');
    $d = null;
    foreach (fgt_devices() as $x) if ($x['id'] === $id) $d = $x;
    if (!$d || !fgt_starlink($d)) fail(404, 'Unknown device or no Starlink');
    $days = (int)($_GET['days'] ?? 30) === 90 ? 90 : 30;
    out(['id' => $d['id'], 'range' => $days] + sl_calendar($d['id'], $days));
}

if ($api === 'fgt_detail') {
    require __DIR__ . '/fortigate.php';
    $id = (string)($_GET['id'] ?? '');
    $dev = null;
    foreach (fgt_devices() as $d) if ($d['id'] === $id) $dev = $d;
    if (!$dev) fail(404, 'Unknown device');
    $ranges = ['1h' => 3600, '6h' => 21600, '24h' => 86400, '7d' => 7 * 86400];
    $sec = $ranges[$_GET['range'] ?? '24h'] ?? 86400;
    $view = fgt_status($dev);
    $det = fgt_detail_cached($dev);
    $slc = fgt_starlink($dev);
    $fab = fgt_fabric($id); unset($fab['seen'], $fab['empty']);
    out(['dev' => $view, 'ifs' => $det['ifs'] ?? [], 'vpn' => $det['vpn'] ?? [], 'fabric' => $fab ?: null, 'hist' => fgt_history($id, $sec), 'events' => fgt_events($id, time() - $sec),
         'range' => $sec, 'skymap' => $slc && ($_GET['map'] ?? '') === '1' ? sl_obstruction_map($slc) : null]);
}

if ($api === 'unifi') {
    require __DIR__ . '/unifi.php';
    out(['ctrls' => unifi_settings()['front'] ? unifi_public() : [], 'interval' => unifi_settings()['interval']]);
}

if ($api === 'unifi_site') {
    require __DIR__ . '/unifi.php';
    if (!unifi_settings()['front']) fail(404, 'Not shown on the front page');
    $range = in_array($_GET['range'] ?? '', array_keys(UNIFI_HIST_RANGES), true) ? $_GET['range'] : '24h';
    $d = unifi_site_detail((string)($_GET['ctrl'] ?? ''), (string)($_GET['site'] ?? ''), $range);
    if (!$d) fail(404, 'Unknown site');
    out($d);
}

if ($api === 'meraki') {
    require __DIR__ . '/meraki.php';
    out(['accts' => meraki_settings()['front'] ? meraki_public() : [], 'interval' => meraki_settings()['interval']]);
}

if ($api === 'meraki_net') {
    require __DIR__ . '/meraki.php';
    if (!meraki_settings()['front']) fail(404, 'Not shown on the front page');
    $d = meraki_net_detail((string)($_GET['acct'] ?? ''), (string)($_GET['net'] ?? ''));
    if (!$d) fail(404, 'Unknown Meraki network');
    out($d);
}

// ---------------------------------------------------------------------
//  Fleet: alt utstyr fra alle plattformer (fra bufferne), og stjerner til forsiden
// ---------------------------------------------------------------------
if ($api === 'fleet') {
    require_once __DIR__ . '/sec_core.php';
    require_once __DIR__ . '/fleet.php';
    out(['rows' => fleet_rows(), 'ts' => time()]);
}
if ($api === 'search') {   // hurtigsøket: maskiner med agent bare for innloggede (search.php)
    $adm = admin_session_active();
    if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
    require_once __DIR__ . '/search.php';
    out(search_items($adm) + ['expired' => !$adm && isset($_GET['admin'])]);
}
if ($api === 'satmap') {   // banedata til Starlink-kartet: ferdig pakket CSV (satmap.php). Hentes av bakgrunnsjobben, aldri herfra
    require_once __DIR__ . '/satmap.php';
    if (!sat_settings()['on']) fail(404, 'The Starlink map is turned off.');
    $f = data_file(SAT_FILE); $s = sat_state();
    if (!is_file($f)) fail(503, $s['error'] !== '' ? 'No orbital data yet: ' . $s['error'] . '. The portal tries again by itself.' : 'No orbital data yet. The portal fetches them in the background, usually within an hour.');
    $tag = '"' . $s['t'] . '-' . filesize($f) . '"';
    header('ETag: ' . $tag); header('X-Satmap-Time: ' . (int)$s['t']);
    if ($s['error'] !== '') header('X-Satmap-Error: ' . rawurlencode($s['error']));
    if (str_replace('W/', '', $_SERVER['HTTP_IF_NONE_MATCH'] ?? '') === $tag) { http_response_code(304); exit; }
    header('Content-Type: text/csv; charset=utf-8');
    if (str_contains($_SERVER['HTTP_ACCEPT_ENCODING'] ?? '', 'gzip') && !ini_get('zlib.output_compression')) { header('Content-Encoding: gzip'); header('Content-Length: ' . filesize($f)); readfile($f); }
    else readgzfile($f);
    exit;
}
if ($api === 'attention') {   // øverst på forsiden: bare navn og feil som også vises i Fleet og Monitor
    require_once __DIR__ . '/vuln.php';
    require_once __DIR__ . '/sec_core.php';
    require_once __DIR__ . '/attention.php';
    out(['items' => array_slice(attention_list(), 0, 100), 'ts' => time()]);
}
if ($api === 'pin') {
    if ($method !== 'POST') fail(405, 'Only POST');
    require_once __DIR__ . '/fleet.php';
    $in = json_decode((string)file_get_contents('php://input'), true);
    if (!is_array($in) || !is_string($in['id'] ?? null)) fail(400, 'Invalid format');
    try { $p = pins_set($in['id'], !empty($in['on'])); } catch (InvalidArgumentException $e) { fail(400, $e->getMessage()); }
    out(['status' => 'ok', 'pinned' => isset($p[$in['id']]), 'count' => count($p)]);
}

// ---------------------------------------------------------------------
//  Synology / Proxmox – fra bufferen til linkportal-snmp.timer (ingen SNMP herfra)
// ---------------------------------------------------------------------
if ($api === 'snmphosts') {
    require_once __DIR__ . '/fleet.php';
    $pins = pins_all();
    out(['hosts' => array_values(array_map('snmph_view', array_filter(snmph_hosts(), fn($h) => isset($pins['snmp:' . $h['id']]))))]);
}
if ($api === 'snmp_detail') {
    require __DIR__ . '/snmphost.php';
    $h = snmph_hosts()[(string)($_GET['id'] ?? '')] ?? null;
    if (!$h) fail(404, 'Unknown host');
    $ranges = ['1h' => 3600, '6h' => 21600, '24h' => 86400, '7d' => 7 * 86400];
    $sec = $ranges[$_GET['range'] ?? '24h'] ?? 86400;
    out(['host' => snmph_view($h), 'hist' => snmph_history($h['id'], $sec), 'events' => snmph_events($h['id'], time() - $sec), 'range' => $sec]);
}

if ($api === 'fgt') {
    require __DIR__ . '/fortigate.php';
    require_once __DIR__ . '/fleet.php';
    // Forsiden: bare stjernemerkede (hver av dem spørres over SNMP). Starlink-visningen: alle med Starlink.
    $pins = pins_all();
    $devs = ($_GET['scope'] ?? '') === 'starlink'
        ? array_values(array_filter(fgt_devices(), fn($d) => (bool)fgt_starlink($d)))
        : array_values(array_filter(fgt_devices(), fn($d) => isset($pins['fgt:' . $d['id']])));
    out(['devices' => fgt_front_views($devs), 'interval' => max(5, (int)setting('fgt_interval', 10))]);
}

// ---------------------------------------------------------------------
//  Nettverksverktøy
// ---------------------------------------------------------------------
if ($api === 'tools') {
    $action = $_GET['action'] ?? '';

    // Portskanner
    if ($action === 'port_scan') {
        $target = trim($_GET['target'] ?? '');
        if (!validHost($target)) fail(400, 'Invalid target');

        $ports = array_map('intval', explode(',', $_GET['ports'] ?? ''));
        $ports = array_values(array_unique(array_filter($ports, fn($p) => $p > 0 && $p <= 65535)));
        if (!$ports) fail(400, 'Missing ports');
        if (count($ports) > MAX_PORTS_PER_REQUEST) fail(400, 'Max ' . MAX_PORTS_PER_REQUEST . ' ports per request');

        // Alle portene kobles opp samtidig (ikke-blokkerende), og svarene samles med
        // stream_select – en hel batch er ferdig på maks ~1 s i stedet for 0,5 s per port.
        set_time_limit(30);
        // Slå opp vertsnavn én gang før port-løkken (ellers blokkerer DNS per port).
        $resolved = $target;
        if (filter_var($target, FILTER_VALIDATE_IP) === false) {
            $ip = gethostbyname($target);
            if ($ip !== $target) {
                $resolved = $ip;
            } else {
                $aaaa = @dns_get_record($target, DNS_AAAA);
                if ($aaaa && !empty($aaaa[0]['ipv6'])) $resolved = $aaaa[0]['ipv6'];
                else fail(502, "Could not resolve “{$target}”");
            }
        }
        $host = sockHost($resolved);
        $results = []; $socks = [];
        $start = microtime(true);
        foreach ($ports as $port) {
            $s = @stream_socket_client("tcp://$host:$port", $errno, $errstr, 0, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
            if ($s) { stream_set_blocking($s, false); $socks[$port] = $s; }
            else    $results[$port] = ['status' => 'closed'];
        }
        $deadline = $start + 1.0;
        while ($socks && ($left = $deadline - microtime(true)) > 0) {
            $r = null; $w = array_values($socks); $e = null;
            if (!@stream_select($r, $w, $e, 0, (int)($left * 1000000))) break;
            foreach ($w as $s) {
                $port = array_search($s, $socks, true);
                // Skrivbar betyr ferdig: tilkoblet hvis motparten har et navn, ellers avvist
                $results[$port] = @stream_socket_get_name($s, true) !== false
                    ? ['status' => 'open', 'ms' => (int)round((microtime(true) - $start) * 1000)]
                    : ['status' => 'closed'];
                fclose($s);
                unset($socks[$port]);
            }
        }
        foreach ($socks as $port => $s) { fclose($s); $results[$port] = ['status' => 'closed']; }
        ksort($results);
        out($results);
    }

    // DNS-oppslag
    if ($action === 'dns') {
        $domain = trim($_GET['domain'] ?? '');
        $type   = strtoupper(trim($_GET['type'] ?? 'A'));
        $server = trim($_GET['server'] ?? '');
        $types  = ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA', 'PTR', 'SRV', 'CAA', 'ANY'];

        if (!validHost($domain))                    fail(400, 'Invalid domain');
        if (!in_array($type, $types, true))         fail(400, 'Invalid record type');
        if ($server !== '' && !validHost($server))  fail(400, 'Invalid DNS server');

        if (!function_exists('exec')) fail(500, 'exec() is disabled on the server');
        $cmd = 'nslookup -timeout=3 -type=' . $type . ' ' . escapeshellarg($domain)
             . ($server !== '' ? ' ' . escapeshellarg($server) : '') . ' 2>&1';
        exec($cmd, $out);
        out(['output' => implode("\n", $out)]);
    }

    // SSL-sertifikat (host eller host:port)
    if ($action === 'ssl') {
        $target = trim($_GET['target'] ?? '');
        $port   = 443;
        if (preg_match('/^\[([^\]]+)\]:(\d{1,5})$/', $target, $m)) {          // [IPv6]:port
            $target = $m[1];
            $port   = (int)$m[2];
        } elseif (preg_match('/^(.+):(\d{1,5})$/', $target, $m) && strpos($m[1], ':') === false) {
            $target = $m[1];
            $port   = (int)$m[2];
        }
        $target = trim($target, '[]');
        if (!validHost($target) || $port < 1 || $port > 65535) fail(400, 'Invalid target');

        $context = stream_context_create(['ssl' => [
            'capture_peer_cert' => true,
            'verify_peer'       => false,
            'verify_peer_name'  => false,
            'peer_name'         => $target,   // SNI
        ]]);
        $client = @stream_socket_client('ssl://' . sockHost($target) . ":$port", $errno, $errstr, 3, STREAM_CLIENT_CONNECT, $context);
        if (!$client) fail(502, "No connection, or no SSL on port $port");

        $params   = stream_context_get_params($client);
        $certinfo = @openssl_x509_parse($params['options']['ssl']['peer_certificate'] ?? '');
        fclose($client);
        if (!$certinfo) fail(502, 'Could not read the certificate');

        $cn = $certinfo['subject']['CN'] ?? '';
        if (is_array($cn)) $cn = implode(', ', $cn);
        $san = [];
        foreach (explode(',', $certinfo['extensions']['subjectAltName'] ?? '') as $e) {
            $e = trim($e);
            if (stripos($e, 'DNS:') === 0)            $san[] = strtolower(substr($e, 4));
            elseif (stripos($e, 'IP Address:') === 0) $san[] = strtolower(trim(substr($e, 11)));
        }
        $issuer = $certinfo['issuer']['O'] ?? $certinfo['issuer']['CN'] ?? 'Unknown issuer';
        if (is_array($issuer)) $issuer = implode(', ', $issuer);

        $validTo = $certinfo['validTo_time_t'];
        echo json_encode([
            'status'      => 'success',
            'subject'     => $cn,
            'issuer'      => $issuer,
            'san'         => $san,
            'name_match'  => cert_name_match($target, $san ?: ($cn !== '' ? [$cn] : [])),
            'self_signed' => ($certinfo['issuer'] ?? null) == ($certinfo['subject'] ?? null),
            'valid_from'  => date('Y-m-d', $certinfo['validFrom_time_t']),
            'valid_to'    => date('Y-m-d', $validTo),
            'days_left'   => (int)floor(($validTo - time()) / 86400),
        ]);
        exit;
    }

    // Ping med tap, min/avg/max og jitter
    if ($action === 'ping') {
        $target = trim($_GET['target'] ?? '');
        $count  = max(1, min(50, (int)($_GET['count'] ?? 10)));
        if (!validHost($target)) fail(400, 'Invalid target');
        if (!function_exists('exec')) fail(500, 'exec() is disabled on the server');

        $deadline = (int)ceil($count * 0.2) + 2;
        set_time_limit($deadline + 15);
        exec(sprintf('ping -n -c %d -i 0.2 -W 1 -w %d %s 2>&1', $count, $deadline, escapeshellarg($target)), $out);
        $raw = implode("\n", $out);

        require_once __DIR__ . '/agent_diag.php';
        $p = ping_parse($raw);
        if (!$p || !$p['done']) fail(502, trim($raw) ?: 'Ping failed');
        echo json_encode($p + ['raw' => $raw]);
        exit;
    }

    // E-postsjekk: MX, SPF, DMARC, DKIM
    if ($action === 'mail') {
        $domain = strtolower(rtrim(trim($_GET['domain'] ?? ''), '.'));
        if (!validHost($domain) || filter_var($domain, FILTER_VALIDATE_IP) !== false) fail(400, 'Invalid domain');
        set_time_limit(60);

        $checks = [];
        $add = function (string $level, string $area, string $text) use (&$checks) {
            $checks[] = ['level' => $level, 'area' => $area, 'text' => $text];
        };

        // MX
        $mx = @dns_get_record($domain, DNS_MX) ?: [];
        usort($mx, fn($a, $b) => $a['pri'] <=> $b['pri']);
        $mx = array_map(fn($r) => ['pri' => $r['pri'], 'target' => $r['target']], $mx);
        if (!$mx) $add('warn', 'MX', 'No MX – mail falls back to the A record, or the domain does not accept mail');
        elseif (count($mx) === 1 && in_array($mx[0]['target'], ['', '.'], true)) $add('info', 'MX', 'Null MX (RFC 7505) – the domain explicitly accepts no mail');
        else $add('ok', 'MX', count($mx) . ' MX-post(er) funnet');

        // SPF
        $spfRecords = array_values(array_filter(txtRecords($domain), fn($t) => stripos($t, 'v=spf1') === 0));
        $spf = ['records' => $spfRecords, 'lookups' => null, 'includes' => [], 'all' => null];
        if (!$spfRecords) {
            $add('error', 'SPF', 'No SPF record');
        } elseif (count($spfRecords) > 1) {
            $add('error', 'SPF', 'Multiple SPF records – receivers treat this as permerror');
        } else {
            $seen = [];
            $n = spfLookups($spfRecords[0], 0, $seen);
            $spf['lookups']  = $n;
            $spf['includes'] = array_keys($seen);
            if (preg_match('/(?:^|\s)([+\-~?]?)all\b/i', $spfRecords[0], $m)) $spf['all'] = ($m[1] ?: '+') . 'all';

            if ($n > 10)     $add('error', 'SPF', "$n DNS lookups – over the limit of 10 (permerror)");
            elseif ($n >= 8) $add('warn', 'SPF', "$n DNS lookups – close to the limit of 10");
            else             $add('ok', 'SPF', "$n DNS-oppslag av maks 10");

            switch ($spf['all']) {
                case '-all': $add('ok', 'SPF', 'Ends with -all (hard fail)'); break;
                case '~all': $add('ok', 'SPF', 'Ends with ~all (soft fail)'); break;
                case '?all': $add('warn', 'SPF', 'Ends with ?all (neutral) – gives no protection'); break;
                case '+all': $add('error', 'SPF', 'Ends with +all – anyone can send as the domain'); break;
                default:
                    if (stripos($spfRecords[0], 'redirect=') === false) $add('warn', 'SPF', 'Missing “all” and redirect');
            }
        }

        // DMARC
        $dmRecords = array_values(array_filter(txtRecords("_dmarc.$domain"), fn($t) => stripos($t, 'v=DMARC1') === 0));
        $dmarc = ['records' => $dmRecords, 'tags' => []];
        if (!$dmRecords) {
            $add('error', 'DMARC', "No DMARC record at _dmarc.$domain");
        } elseif (count($dmRecords) > 1) {
            $add('error', 'DMARC', 'Multiple DMARC records – DMARC is ignored');
        } else {
            foreach (explode(';', $dmRecords[0]) as $part) {
                $kv = array_map('trim', explode('=', $part, 2));
                if (count($kv) === 2 && $kv[0] !== '') $dmarc['tags'][strtolower($kv[0])] = $kv[1];
            }
            $p = strtolower($dmarc['tags']['p'] ?? '');
            if ($p === 'reject')         $add('ok', 'DMARC', 'Policy p=reject');
            elseif ($p === 'quarantine') $add('ok', 'DMARC', 'Policy p=quarantine');
            elseif ($p === 'none')       $add('warn', 'DMARC', 'Policy p=none – monitoring only, no enforcement');
            else                         $add('error', 'DMARC', 'Missing or invalid p=');
            if (isset($dmarc['tags']['pct']) && (int)$dmarc['tags']['pct'] < 100) $add('info', 'DMARC', 'pct=' . (int)$dmarc['tags']['pct'] . ' – the policy applies to only part of the mail');
            if (empty($dmarc['tags']['rua'])) $add('warn', 'DMARC', 'Missing rua= – you get no aggregate reports');
            if (isset($dmarc['tags']['sp'])) $add('info', 'DMARC', 'Policy for subdomains sp=' . $dmarc['tags']['sp']);
        }

        // DKIM — vanlige selectorer + egne
        $extra = array_filter(array_map('trim', explode(',', $_GET['selectors'] ?? '')),
            fn($s) => (bool)preg_match('/^[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*$/i', $s));
        $common = ['selector1', 'selector2', 'google', 'default', 'k1', 'k2', 'k3', 's1', 's2', 'dkim', 'mail',
                   'smtp', 'mandrill', 'mxvault', 'zoho', 'protonmail', 'protonmail2', 'fm1', 'fm2', 'everlytickey1', 'key1', 'sig1'];
        $dkim = [];
        foreach (array_unique(array_merge(array_values($extra), $common)) as $sel) {
            $txt = implode('', txtRecords("$sel._domainkey.$domain"));
            if ($txt === '' || (stripos($txt, 'p=') === false && stripos($txt, 'v=DKIM1') === false)) continue;
            $info = ['selector' => $sel, 'record' => $txt, 'key' => null];
            if (preg_match('/(?:^|;)\s*k\s*=\s*ed25519/i', $txt)) {
                $info['key'] = 'ed25519';
            } elseif (preg_match('/(?:^|;)\s*p\s*=\s*([A-Za-z0-9+\/=\s]*)/', $txt, $m)) {
                $b = strlen(base64_decode(preg_replace('/\s+/', '', $m[1])) ?: '');
                $info['key'] = $b === 0 ? 'revoked' : ($b <= 170 ? 'RSA ~1024' : ($b <= 310 ? 'RSA ~2048' : 'RSA ~4096'));
            }
            $dkim[] = $info;
        }
        if (!$dkim) $add('warn', 'DKIM', 'No DKIM key found on common selectors – enter your selector');
        foreach ($dkim as $d) {
            if ($d['key'] === 'revoked')       $add('info', 'DKIM', "Selector {$d['selector']}: empty p= (key revoked)");
            elseif ($d['key'] === 'RSA ~1024') $add('warn', 'DKIM', "Selector {$d['selector']}: 1024-bit key – 2048 recommended");
            else                               $add('ok', 'DKIM', "Selector {$d['selector']}: " . ($d['key'] ?? 'key found'));
        }

        out(compact('domain', 'mx', 'spf', 'dmarc', 'dkim', 'checks'));
    }

    // MAC-produsent fra IEEE-lista oui.csv i datamappen (lastes ned av install.sh / admin)
    if ($action === 'oui') {
        $file = data_file('oui.csv');
        $want = [];
        foreach (array_slice(explode(',', $_GET['macs'] ?? ''), 0, 500) as $mac) {
            $hex = strtoupper(preg_replace('/[^0-9a-f]/i', '', $mac));
            if (strlen($hex) >= 6) $want[substr($hex, 0, 6)] = true;
        }
        if (!is_file($file)) out(['available' => false, 'vendors' => (object)[]]);

        $found = [];
        if ($want && ($fh = @fopen($file, 'r'))) {
            while (($row = fgetcsv($fh, 0, ',', '"', '\\')) !== false) {
                $oui = strtoupper($row[1] ?? '');
                if (isset($want[$oui])) {
                    $found[$oui] = trim($row[2] ?? '');
                    if (count($found) === count($want)) break;
                }
            }
            fclose($fh);
        }
        out(['available' => true, 'vendors' => (object)$found]);
    }
}

// ---------------------------------------------------------------------
//  Status for én lenke (Monitor og statusprikker)
// ---------------------------------------------------------------------
if ($api === 'status') {
    error_reporting(0);
    $url    = $_GET['target'] ?? '';
    $parsed = parse_url($url) ?: [];
    $host   = $parsed['host'] ?? '';
    if (!$host && preg_match('/(?:https?|ssh|rdp):\/\/(?:[^@\/]+@)?([^\/:]+)/i', $url, $mm)) $host = $mm[1];
    elseif (!$host && preg_match('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $url, $mm))           $host = $mm[0];
    $host = trim($host, '[]');

    if (!validHost($host)) out(['up' => false, 'latency' => 0]);

    // Lenker med en tjeneste (https://, ssh://, port …) sjekkes på tjenesten. Ping brukes bare
    // for rene IP-adresser/vertsnavn, eller når brukeren eksplisitt har valgt check=ping på lenken.
    $chk     = strtolower((string)($_GET['check'] ?? ''));
    $cport   = (int)($_GET['port'] ?? 0);
    $scheme  = strtolower($parsed['scheme'] ?? '');
    $ports   = ['http' => 80, 'https' => 443, 'ssh' => 22, 'sftp' => 22, 'rdp' => 3389, 'vnc' => 5900,
                'telnet' => 23, 'ftp' => 21, 'smb' => 445, 'winbox' => 8291];
    $port    = isset($parsed['port']) ? (int)$parsed['port'] : ($ports[$scheme] ?? 0);
    $service = $port > 0;
    $isWeb   = $scheme === 'http' || $scheme === 'https';
    $pingOnly = false;
    if ($chk === 'ping') {
        $service = false; $isWeb = false; $port = 0; $pingOnly = true;
    } elseif ($chk === 'tcp') {
        $port = ($cport >= 1 && $cport <= 65535) ? $cport : $port;
        $service = $port > 0; $isWeb = false;
    } elseif ($chk === 'http' || $chk === 'https') {
        $scheme = $chk;
        $port = ($cport >= 1 && $cport <= 65535) ? $cport : ($chk === 'https' ? 443 : 80);
        $service = true; $isWeb = true;
    }

    $tcp = function (int $port, float $timeout) use ($host): ?float {
        $start = microtime(true);
        $fp = @fsockopen('tcp://' . sockHost($host), $port, $errno, $errstr, $timeout);
        if (!$fp) return null;
        fclose($fp);
        return round((microtime(true) - $start) * 1000, 1);
    };
    $ping = function () use ($host): ?float {
        if (!function_exists('exec')) return null;
        exec('ping -c 1 -W 1 ' . escapeshellarg($host) . ' 2>/dev/null', $out, $rc);
        if ($rc !== 0) return null;
        foreach ($out as $line) if (preg_match('/time=([\d.]+)\s*ms/', $line, $m)) return (float)$m[1];
        return 0.1;
    };

    $latency = null; $via = '';
    if ($service) {
        if ($isWeb && function_exists('curl_init')) {
            $start = microtime(true);
            $ch = curl_init(($scheme === 'https' ? 'https' : 'http') . '://' . sockHost($host) . ":$port/");
            curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 2, CURLOPT_CONNECTTIMEOUT => 1,
                CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_NOBODY => true,
                CURLOPT_NOPROXY => '*']);   // sjekk direkte, ikke via evt. proxy i miljøet
            curl_exec($ch);
            if (!curl_errno($ch)) { $latency = round((microtime(true) - $start) * 1000, 1); $via = 'http'; }
        }
        if ($latency === null && ($latency = $tcp($port, 1.0)) !== null) $via = 'tcp';
    } else {
        if (($latency = $ping()) !== null) $via = 'ping';
        elseif (!$pingOnly && (($latency = $tcp(443, 1.0)) !== null || ($latency = $tcp(80, 1.0)) !== null)) $via = 'tcp';
    }

    $up = $latency !== null;
    $res = ['up' => $up, 'latency' => $latency ?? 0, 'via' => $via, 'port' => $port];
    if (!$up && $service) $res['host_up'] = $ping() !== null;   // tjenesten er nede – svarer verten?
    out($res);
}

fail(404, 'Unknown API call');
