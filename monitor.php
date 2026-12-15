<?php
// Link Portal – overvåking av tjenester (ping, TCP-port, HTTP/HTTPS) fra serveren.
//
// Sjekkene kjøres av bin/mon-check.php (systemd: linkportal-mon.timer, hvert minutt) – ikke av nettleseren,
// så de går også når ingen har siden åpen, og historikken lagres.
//
// Hva som overvåkes:
//   - alle lenker (automatisk – kan slås av per lenke eller samlet)
//   - tjenester valgt fra nettverksskannet (Admin → Overvåking → Fra nettverksskann)
//   - egne sjekker lagt til for hånd
// Feltet «via» er klart for collectorer senere (i dag alltid «portal»).
declare(strict_types=1);

const MON_TYPES     = ['ping' => 'Ping', 'tcp' => 'TCP port', 'http' => 'HTTP', 'https' => 'HTTPS'];
const MON_INTERVALS = [30 => '30 s', 60 => '1 min', 120 => '2 min', 300 => '5 min'];
const MON_HIST_DAYS = 14;
const MON_CERT_WARN = 14 * 86400;
const MON_STATE_NO  = ['up' => 'Oppe', 'down' => 'Nede', 'warn' => 'Advarsel', 'unknown' => 'Venter', 'off' => 'Av'];
const MON_STATE_EN  = ['up' => 'Up', 'down' => 'Down', 'warn' => 'Warning', 'unknown' => 'Pending', 'off' => 'Off'];   // forsiden og hendelser
const MON_WEB_PORTS = [80 => 'http', 8080 => 'http', 8000 => 'http', 8008 => 'http', 443 => 'https', 8443 => 'https', 4443 => 'https', 9443 => 'https', 10443 => 'https'];

// ---------------------------------------------------------------------
//  Oppsett
// ---------------------------------------------------------------------
function mon_conf(): array {
    $c = (array)read_json('monitors.json', []);
    return ['monitors' => (array)($c['monitors'] ?? []), 'link_off' => (array)($c['link_off'] ?? []),
            'settings' => array_merge(['links' => true, 'fails' => 2, 'notify' => true, 'timeout' => 5], (array)($c['settings'] ?? []))];
}
function mon_update(callable $fn): void {
    update_json('monitors.json', fn($d) => $fn(['monitors' => (array)($d['monitors'] ?? []), 'link_off' => (array)($d['link_off'] ?? []), 'settings' => (array)($d['settings'] ?? [])]));
}

function mon_valid_host(string $h): bool {
    return filter_var($h, FILTER_VALIDATE_IP) !== false || (bool)preg_match('/^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/', $h);
}
/** Rens en sjekk fra skjema/skann */
function mon_clean(array $in): array {
    $type = isset(MON_TYPES[$in['type'] ?? '']) ? $in['type'] : 'tcp';
    $host = strtolower(trim((string)($in['host'] ?? '')));
    if (!mon_valid_host($host)) throw new RuntimeException('Invalid host or IP.');
    $port = (int)($in['port'] ?? 0);
    if ($type === 'ping') $port = 0;
    elseif ($port < 1 || $port > 65535) $port = $type === 'https' ? 443 : ($type === 'http' ? 80 : 0);
    if ($type !== 'ping' && $port < 1) throw new RuntimeException('Port missing.');
    $path = '/' . ltrim(trim((string)($in['path'] ?? '/')), '/');
    if (!preg_match('#^/[\x21-\x7e]{0,200}$#', $path)) $path = '/';
    $iv = (int)($in['interval'] ?? 60);
    return [
        'name' => str_cut(trim(preg_replace('/[\x00-\x1f]/', '', (string)($in['name'] ?? '')) ?? ''), 80),
        'host' => $host, 'type' => $type, 'port' => $port, 'path' => in_array($type, ['http', 'https'], true) ? $path : '/',
        'expect' => ($in['expect'] ?? 'any') === 'ok' ? 'ok' : 'any',
        'interval' => isset(MON_INTERVALS[$iv]) ? $iv : 60,
        'enabled' => !isset($in['enabled']) || (bool)$in['enabled'],
        'src' => in_array($in['src'] ?? '', ['manual', 'scan'], true) ? $in['src'] : 'manual',
        'via' => 'portal',
    ];
}
function mon_key(array $m): string { return $m['type'] . '|' . $m['host'] . '|' . (int)$m['port']; }

function mon_add(array $in): string {
    $m = mon_clean($in);
    $id = '';
    mon_update(function ($c) use ($m, &$id) {
        foreach ($c['monitors'] as $x) if (mon_key($x) === mon_key($m)) throw new RuntimeException('Already monitored: ' . mon_target($m) . '.');
        $id = bin2hex(random_bytes(4));
        $c['monitors'][$id] = $m + ['id' => $id, 'created' => time()];
        return $c;
    });
    return $id;
}
function mon_save(string $id, array $in): void {
    $m = mon_clean($in);
    mon_update(function ($c) use ($id, $m) {
        if (!isset($c['monitors'][$id])) throw new RuntimeException('Unknown check.');
        $c['monitors'][$id] = array_merge($c['monitors'][$id], $m, ['src' => $c['monitors'][$id]['src'] ?? 'manual']);
        return $c;
    });
}
function mon_delete(string $id): void {
    mon_update(function ($c) use ($id) { unset($c['monitors'][$id]); return $c; });
    $dir = data_file('mon-hist/' . $id);
    foreach (glob("$dir/*") ?: [] as $f) @unlink($f);
    @rmdir($dir);
    update_json('mon-state.json', function ($s) use ($id) { unset($s[$id]); return $s; });
}
function mon_toggle(string $id): void {
    mon_update(function ($c) use ($id) {
        if (str_starts_with($id, 'l')) {
            $lid = substr($id, 1);
            if (isset($c['link_off'][$lid])) unset($c['link_off'][$lid]); else $c['link_off'][$lid] = true;
        } elseif (isset($c['monitors'][$id])) {
            $c['monitors'][$id]['enabled'] = empty($c['monitors'][$id]['enabled']);
        }
        return $c;
    });
}

/** Sjekk for en lenke: tjeneste-URL (https://, ssh:// …) → porten, ren adresse → ping. Gjelder både IP og vertsnavn. */
function mon_from_link(array $l): ?array {
    $url = trim((string)($l['url'] ?? ''));
    if ($url === '') return null;
    $p = parse_url($url) ?: [];
    $host = trim((string)($p['host'] ?? ''), '[]');
    if ($host === '' && preg_match('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $url, $ip)) $host = $ip[0];
    if ($host === '' && preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/i', $url)) $host = $url;   // bare et navn, f.eks. www.vg.no → ping
    $host = strtolower($host);
    if ($host === '' || !mon_valid_host($host)) return null;
    $scheme = strtolower((string)($p['scheme'] ?? ''));
    $ports = ['http' => 80, 'https' => 443, 'ssh' => 22, 'sftp' => 22, 'rdp' => 3389, 'vnc' => 5900, 'telnet' => 23, 'ftp' => 21, 'smb' => 445, 'winbox' => 8291];
    $port = isset($p['port']) ? (int)$p['port'] : ($ports[$scheme] ?? 0);
    $type = $port ? (in_array($scheme, ['http', 'https'], true) ? $scheme : 'tcp') : 'ping';
    return ['id' => 'l' . $l['id'], 'name' => (string)($l['title'] ?? $host), 'host' => $host, 'type' => $type, 'port' => $port,
            'path' => $type === 'ping' || $type === 'tcp' ? '/' : (($p['path'] ?? '') !== '' ? (string)$p['path'] : '/'),
            'expect' => 'any', 'interval' => 60, 'src' => 'link', 'via' => 'portal', 'client' => (string)($l['client'] ?? ''), 'link_url' => $url];
}

/** Alle sjekker: egne + lenker (lenker kan slås av hver for seg) */
function mon_all(bool $withOff = true): array {
    $c = mon_conf();
    $out = [];
    foreach ($c['monitors'] as $id => $m) {
        $m['id'] = (string)$id;
        if (!$withOff && empty($m['enabled'])) continue;
        $out[(string)$id] = $m;
    }
    if ($c['settings']['links']) {
        $seen = [];
        foreach (function_exists('load_links') ? load_links() : [] as $l) {
            $m = mon_from_link($l);
            if (!$m || isset($seen[mon_key($m)])) continue;
            $seen[mon_key($m)] = true;
            $m['enabled'] = !isset($c['link_off'][(string)$l['id']]);
            if (!$withOff && !$m['enabled']) continue;
            $out[$m['id']] = $m;
        }
    }
    return $out;
}

function mon_target(array $m): string {
    return match ($m['type']) {
        'ping' => $m['host'],
        'tcp' => $m['host'] . ':' . $m['port'],
        default => $m['type'] . '://' . (str_contains($m['host'], ':') ? "[{$m['host']}]" : $m['host']) . ((int)$m['port'] === ($m['type'] === 'https' ? 443 : 80) ? '' : ':' . $m['port']) . ($m['path'] !== '/' ? $m['path'] : ''),
    };
}
/** Navn på enheten en sjekk hører til (gruppering i Monitor) */
function mon_group(array $m): string {
    if (function_exists('device_name') && ($n = device_name($m['host'])) !== '') return $n;
    if (function_exists('sec_assets')) foreach (sec_assets() as $a) if (isset($a['ips'][$m['host']])) return sec_asset_label($a);
    return $m['src'] === 'link' ? ($m['client'] !== '' ? $m['client'] : $m['host']) : $m['host'];
}

/** Forslag til sjekker for en vert fra nettverksskannet */
function mon_suggest(string $ip, array $ports): array {
    $out = [['type' => 'ping', 'host' => $ip, 'port' => 0, 'label' => 'Ping']];
    foreach ($ports as $p) {
        if (($p['proto'] ?? 'tcp') !== 'tcp') continue;
        $port = (int)$p['port'];
        $svc = strtolower((string)($p['service'] ?? ''));
        $type = MON_WEB_PORTS[$port] ?? (str_contains($svc, 'https') || str_contains($svc, 'ssl/http') ? 'https' : (str_starts_with($svc, 'http') ? 'http' : 'tcp'));
        $out[] = ['type' => $type, 'host' => $ip, 'port' => $port, 'label' => strtoupper($type === 'tcp' ? (string)$port : $type) . ($type === 'tcp' ? '' : " $port"),
                  'svc' => trim(($p['service'] ?? '') . ' ' . ($p['version'] ?? ''))];
    }
    return $out;
}

// ---------------------------------------------------------------------
//  Status og historikk
// ---------------------------------------------------------------------
function mon_state(): array { static $c = null; return $c ??= (array)read_json('mon-state.json', []); }
function mon_hist_dir(string $id): string { return data_file('mon-hist/' . preg_replace('/[^a-z0-9]/', '', $id)); }

/** Oppetid i % for de siste $days dagene ut fra døgntellerne i state */
function mon_uptime(array $st, int $days): ?float {
    $ok = 0; $tot = 0;
    for ($i = 0; $i < $days; $i++) { $d = $st['days'][date('Ymd', time() - $i * 86400)] ?? null; if ($d) { $ok += $d[0]; $tot += $d[1]; } }
    return $tot ? round(100 * $ok / $tot, 2) : null;
}

/** Historikk til grafen: ≤ 360 punkter med snitt-svartid og andel oppe */
function mon_history(string $id, string $range): array {
    $span = ['1h' => 3600, '6h' => 21600, '24h' => 86400, '7d' => 604800][$range] ?? 86400;
    $from = time() - $span;
    $rows = [];
    for ($t = $from - 86400; $t <= time() + 60; $t += 86400) {
        $f = mon_hist_dir($id) . '/' . date('Ymd', $t) . '.jsonl';
        if (!is_readable($f)) continue;
        foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) {
            $r = json_decode($l, true);
            if (is_array($r) && $r[0] >= $from) $rows[] = $r;
        }
    }
    $b = max(60, (int)ceil($span / 360));
    $buckets = [];
    foreach ($rows as [$t, $ms]) {
        $k = intdiv((int)$t, $b) * $b;
        $buckets[$k] ??= [0, 0, 0.0, 0];
        $buckets[$k][1]++;
        if ($ms !== null) { $buckets[$k][0]++; $buckets[$k][2] += (float)$ms; $buckets[$k][3]++; }
    }
    ksort($buckets);
    $out = ['t' => [], 'ms' => [], 'ok' => []];
    foreach ($buckets as $k => [$ok, $tot, $sum, $n]) {
        $out['t'][] = $k; $out['ms'][] = $n ? round($sum / $n, 1) : null; $out['ok'][] = $tot ? round($ok / $tot, 3) : null;
    }
    return $out;
}
function mon_events(?string $id = null, int $max = 50): array {
    $f = data_file('mon-events.jsonl');
    if (!is_readable($f)) return [];
    $out = [];
    foreach (array_reverse(file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []) as $l) {
        $e = json_decode($l, true);
        if (!is_array($e) || ($id !== null && $e['id'] !== $id)) continue;
        $out[] = $e;
        if (count($out) >= $max) break;
    }
    return $out;
}

/** Til Monitor-fanen (forsiden): status, svartid, oppetid og de siste målingene */
function mon_public(): array {
    $st = mon_state();
    $out = [];
    foreach (mon_all() as $id => $m) {
        $s = $st[$id] ?? [];
        $state = empty($m['enabled']) ? 'off' : (string)($s['st'] ?? 'unknown');
        $out[] = ['id' => (string)$id, 'name' => $m['name'] !== '' ? $m['name'] : mon_target($m), 'type' => $m['type'], 'target' => mon_target($m),
                  'host' => $m['host'], 'group' => mon_group($m), 'src' => $m['src'], 'st' => $state, 'since' => (int)($s['since'] ?? 0),
                  'ms' => $s['ms'] ?? null, 'err' => (string)($s['err'] ?? ''), 'code' => (int)($s['code'] ?? 0), 'last' => (int)($s['last'] ?? 0),
                  'cert_end' => $s['cert_end'] ?? null, 'up24' => mon_uptime($s, 1), 'up7' => mon_uptime($s, 7),
                  'hist' => array_values((array)($s['hist'] ?? [])), 'interval' => (int)$m['interval'],
                  'url' => $m['src'] === 'link' ? $m['link_url'] : (in_array($m['type'], ['http', 'https'], true) ? mon_target($m) : '')];
    }
    usort($out, fn($a, $b) => [strtolower($a['group']), $a['host'], $a['type'] !== 'ping', $a['name']] <=> [strtolower($b['group']), $b['host'], $b['type'] !== 'ping', $b['name']]);
    return $out;
}

// ---------------------------------------------------------------------
//  Kjøring av sjekker (fra bin/mon-check.php)
// ---------------------------------------------------------------------
/** Kjør sjekkene parallelt. @return array<id, array{ok:bool, ms:?float, err:string, code:int, cert_end:?int}> */
function mon_run(array $mons, int $timeout = 5): array {
    $res = [];
    // HTTP/HTTPS: curl_multi
    $mh = curl_multi_init(); $handles = [];
    foreach ($mons as $id => $m) {
        if (!in_array($m['type'], ['http', 'https'], true)) continue;
        $host = str_contains($m['host'], ':') ? "[{$m['host']}]" : $m['host'];
        $ch = curl_init("{$m['type']}://$host:{$m['port']}{$m['path']}");
        $got = 0;
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => false, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => min(3, $timeout),
            CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_FOLLOWLOCATION => false, CURLOPT_NOPROXY => '*',
            CURLOPT_USERAGENT => 'LinkPortal-Monitor/1', CURLOPT_CERTINFO => $m['type'] === 'https', CURLOPT_HEADER => false,
            CURLOPT_WRITEFUNCTION => function ($c, $data) use (&$got) { $got += strlen($data); return $got > 65536 ? 0 : strlen($data); }]);
        curl_multi_add_handle($mh, $ch);
        $handles[$id] = $ch;
    }
    // TCP: asynkron tilkobling
    $socks = []; $t0 = [];
    foreach ($mons as $id => $m) {
        if ($m['type'] !== 'tcp') continue;
        $host = str_contains($m['host'], ':') ? "[{$m['host']}]" : $m['host'];
        $t0[$id] = microtime(true);
        $s = @stream_socket_client("tcp://$host:{$m['port']}", $en, $es, $timeout, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
        if ($s) { stream_set_blocking($s, false); $socks[$id] = $s; }
        else $res[$id] = ['ok' => false, 'ms' => null, 'err' => $es ?: 'could not connect', 'code' => 0, 'cert_end' => null];
    }
    // Ping: én prosess per vert, parallelt. I PHP-FPM er proc_open slått av (bare exec er tillatt) –
    // da pinges det etter hverandre med kort tidsavbrudd («Kjør alle nå» i admin).
    $procs = [];
    $canProc = function_exists('proc_open') && !in_array('proc_open', array_map('trim', explode(',', (string)ini_get('disable_functions'))), true);
    foreach ($mons as $id => $m) {
        if ($m['type'] !== 'ping') continue;
        if (!$canProc) {
            $t0p = microtime(true);
            $out = []; $rc = 1;
            @exec(escapeshellarg(mon_ping_bin()) . ' -n -c 1 -W 1 ' . escapeshellarg($m['host']) . ' 2>/dev/null', $out, $rc);
            $ms = preg_match('/time[=<]([\d.]+)\s*ms/', implode("\n", $out), $mm) ? (float)$mm[1] : round((microtime(true) - $t0p) * 1000, 1);
            $res[$id] = ['ok' => $rc === 0, 'ms' => $rc === 0 ? $ms : null, 'err' => $rc === 0 ? '' : 'no ping reply', 'code' => 0, 'cert_end' => null];
            continue;
        }
        $p = @proc_open([mon_ping_bin(), '-n', '-c', '1', '-W', (string)min(3, $timeout), $m['host']], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($p)) { $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'ping could not be started', 'code' => 0, 'cert_end' => null]; continue; }
        stream_set_blocking($pipes[1], false);
        $procs[$id] = [$p, $pipes, ''];
    }

    $deadline = microtime(true) + $timeout + 0.5;
    do {
        if ($handles) { curl_multi_exec($mh, $running); curl_multi_select($mh, 0.05); }
        if ($socks) {
            $w = $socks; $r = null; $e = null;
            if (@stream_select($r, $w, $e, 0, 50000)) foreach ($w as $s) {
                $id = array_search($s, $socks, true);
                $ok = stream_socket_get_name($s, true) !== false;
                $res[$id] = ['ok' => $ok, 'ms' => $ok ? round((microtime(true) - $t0[$id]) * 1000, 1) : null, 'err' => $ok ? '' : 'connection refused', 'code' => 0, 'cert_end' => null];
                fclose($s); unset($socks[$id]);
            }
        }
        foreach ($procs as $id => [$p, $pipes, $buf]) {
            $procs[$id][2] .= (string)stream_get_contents($pipes[1]);
            $stt = proc_get_status($p);
            if ($stt['running']) continue;
            $procs[$id][2] .= (string)stream_get_contents($pipes[1]);
            $ms = preg_match('/time[=<]([\d.]+)\s*ms/', $procs[$id][2], $mm) ? (float)$mm[1] : null;
            $ok = $stt['exitcode'] === 0;
            $res[$id] = ['ok' => $ok, 'ms' => $ok ? ($ms ?? 0.1) : null, 'err' => $ok ? '' : 'no ping reply', 'code' => 0, 'cert_end' => null];
            fclose($pipes[1]); fclose($pipes[2]); proc_close($p); unset($procs[$id]);
        }
        $busy = ($handles && ($running ?? 0) > 0) || $socks || $procs;
        if ($busy && !$handles) usleep(20000);
    } while ($busy && microtime(true) < $deadline);

    foreach ($socks as $id => $s) { fclose($s); $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'timeout', 'code' => 0, 'cert_end' => null]; }
    foreach ($procs as $id => [$p, $pipes]) { proc_terminate($p); fclose($pipes[1]); fclose($pipes[2]); proc_close($p); $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'no ping reply', 'code' => 0, 'cert_end' => null]; }
    foreach ($handles as $id => $ch) {
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        $ms = round((float)curl_getinfo($ch, CURLINFO_STARTTRANSFER_TIME) * 1000, 1);
        $cert = null;
        $ci = $mons[$id]['type'] === 'https' ? curl_getinfo($ch, CURLINFO_CERTINFO) : [];
        if (!empty($ci[0]['Expire date'])) $cert = strtotime((string)$ci[0]['Expire date']) ?: null;
        $answered = $code > 0 && ($errno === 0 || $errno === CURLE_WRITE_ERROR);
        $ok = $answered && ($mons[$id]['expect'] === 'any' || $code < 400);
        $err = $ok ? '' : ($answered ? "HTTP $code" : (curl_error($ch) ?: 'not responding'));
        $res[$id] = ['ok' => $ok, 'ms' => $ok ? $ms : null, 'err' => str_cut($err, 160), 'code' => $code, 'cert_end' => $cert];
        curl_multi_remove_handle($mh, $ch);
        curl_close($ch);
    }
    curl_multi_close($mh);
    return $res;
}

/** Kjør sjekkene som er forfalt, lagre historikk og status, logg og varsle endringer. Returnerer antall kjørt. */
function mon_tick(bool $all = false): int {
    $conf = mon_conf();
    $mons = mon_all(false);
    $state = mon_state();
    $now = time();
    $due = array_filter($mons, fn($m) => $all || ($state[$m['id']]['last'] ?? 0) + (int)$m['interval'] - 5 <= $now);
    if (!$due) return 0;
    $res = mon_run($due, max(2, min(15, (int)$conf['settings']['timeout'])));
    $failsDown = max(1, min(5, (int)$conf['settings']['fails']));
    $events = [];
    update_json('mon-state.json', function ($all) use ($res, $due, $now, $failsDown, &$events, $mons) {
        foreach ($res as $id => $r) {
            $m = $due[$id];
            $s = $all[$id] ?? ['st' => 'unknown', 'since' => $now, 'fails' => 0, 'hist' => [], 'days' => []];
            $prev = $s['st'];
            $certWarn = $r['ok'] && $r['cert_end'] && $r['cert_end'] < $now + MON_CERT_WARN;
            if ($r['ok']) { $s['fails'] = 0; $new = $certWarn ? 'warn' : 'up'; }
            else { $s['fails'] = (int)$s['fails'] + 1; $new = $s['fails'] >= $failsDown ? 'down' : ($prev === 'unknown' ? 'unknown' : $prev); }
            if ($new !== $prev && !($prev === 'unknown' && $new === 'up')) {
                $name = $m['name'] !== '' ? $m['name'] : mon_target($m);
                $msg = match ($new) {
                    'down' => 'Down – ' . ($r['err'] ?: 'not responding'),
                    'up'   => 'Up again' . ($prev === 'down' && $s['since'] ? ' after ' . mon_fmt_dur($now - (int)$s['since']) : ''),
                    'warn' => $r['cert_end'] < $now ? 'Certificate has expired' : 'Certificate expires ' . date('d.m.Y', (int)$r['cert_end']),
                    default => MON_STATE_EN[$new] ?? $new,
                };
                $events[] = ['t' => $now, 'id' => $id, 'name' => $name, 'target' => mon_target($m), 'st' => $new, 'prev' => $prev, 'msg' => $msg];
            }
            if ($new !== $prev) $s['since'] = $now;
            $s['st'] = $new;
            $s['last'] = $now; $s['ms'] = $r['ms']; $s['err'] = $r['err']; $s['code'] = $r['code'];
            if ($m['type'] === 'https') $s['cert_end'] = $r['cert_end'];
            $s['hist'] = array_slice(array_merge((array)$s['hist'], [$r['ok'] ? $r['ms'] : null]), -60);
            $day = date('Ymd', $now);
            $s['days'][$day] = [($s['days'][$day][0] ?? 0) + ($r['ok'] ? 1 : 0), ($s['days'][$day][1] ?? 0) + 1];
            $s['days'] = array_slice((array)$s['days'], -31, null, true);
            $all[$id] = $s;
            $dir = mon_hist_dir($id);
            if (!is_dir($dir)) @mkdir($dir, 0750, true);
            @file_put_contents("$dir/$day.jsonl", json_encode([$now, $r['ok'] ? $r['ms'] : null]) . "\n", FILE_APPEND | LOCK_EX);
        }
        // Sjekker som er fjernet eller slått av, glemmes i status
        foreach (array_keys($all) as $id) if (!isset($mons[$id])) unset($all[$id]);
        return $all;
    });
    if ($events) {
        file_put_contents(data_file('mon-events.jsonl'), implode("\n", array_map(fn($e) => json_encode($e, JSON_UNESCAPED_UNICODE), $events)) . "\n", FILE_APPEND | LOCK_EX);
        foreach ($events as $e) lplog('monitor', ['down' => 'err', 'up' => 'ok', 'warn' => 'warn'][$e['st']] ?? 'info', "{$e['name']} ({$e['target']}): {$e['msg']}");
        if ($conf['settings']['notify']) mon_notify($events);
    }
    return count($due);
}

function mon_fmt_dur(int $s): string {
    return $s < 90 ? "$s s" : ($s < 5400 ? round($s / 60) . ' min' : ($s < 172800 ? round($s / 3600, 1) . ' h' : round($s / 86400) . ' d'));
}

/** Varsle med samme webhook som Sikkerhet (Sikkerhet → Innstillinger → Varsling) – med en gang, ikke i timen-jobben */
function mon_notify(array $events): void {
    try {
        require_once __DIR__ . '/sec_core.php';
        if ((sec_settings()['notify']['url'] ?? '') === '') return;
        $lines = array_map(fn($e) => (['down' => '🔴', 'up' => '🟢', 'warn' => '🟡'][$e['st']] ?? '•') . " {$e['name']} ({$e['target']}): {$e['msg']}", $events);
        $down = count(array_filter($events, fn($e) => $e['st'] === 'down'));
        sec_notify_send($down ? "Link Portal: $down service" . ($down > 1 ? 's' : '') . ' down' : 'Link Portal: monitoring change', $lines, $events);
    } catch (Throwable $e) {
        lplog('monitor', 'warn', 'Notification could not be sent: ' . $e->getMessage());
    }
}

function mon_prune(): void {
    $cut = date('Ymd', time() - MON_HIST_DAYS * 86400);
    foreach (glob(data_file('mon-hist') . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
        foreach (glob("$dir/*.jsonl") ?: [] as $f) if (basename($f, '.jsonl') < $cut) @unlink($f);
    }
    $f = data_file('mon-events.jsonl');
    if (is_file($f) && filesize($f) > 1_000_000) {
        $all = file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        file_put_contents($f, implode("\n", array_slice($all, -3000)) . "\n", LOCK_EX);
    }
}

function mon_ping_bin(): string {
    foreach (['/usr/bin/ping', '/bin/ping', '/usr/sbin/ping'] as $p) if (is_executable($p)) return $p;
    return 'ping';
}
