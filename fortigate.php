<?php
// Link Portal – live data fra FortiGate via SNMPv3 (authPriv).
// Enhetene og påloggingen lagres i datamappen (fortigate.json, bare lesbar for appen).
// Målingene caches per enhet, så flere faner/brukere ikke spør brannmuren oftere enn nødvendig.
declare(strict_types=1);
require_once __DIR__ . '/starlink.php';

const FGT_CACHE_SECONDS = 8;     // nye målinger hentes maks så ofte
const FGT_HISTORY       = 60;    // antall punkter i trafikkgrafen
const FGT_AUTH_PROTOS   = ['SHA256', 'SHA512', 'SHA', 'MD5'];
const FGT_PRIV_PROTOS   = ['AES128', 'AES256', 'DES'];

// FORTINET-FORTIGATE-MIB / FORTINET-CORE-MIB / MIB-II
const OID_SYSNAME   = '1.3.6.1.2.1.1.5.0';
const OID_UPTIME    = '1.3.6.1.2.1.1.3.0';
const OID_SERIAL    = '1.3.6.1.4.1.12356.100.1.1.1.0';
const OID_VERSION   = '1.3.6.1.4.1.12356.101.4.1.1.0';
const OID_CPU       = '1.3.6.1.4.1.12356.101.4.1.3.0';
const OID_MEM       = '1.3.6.1.4.1.12356.101.4.1.4.0';
const OID_MEMCAP    = '1.3.6.1.4.1.12356.101.4.1.5.0';     // KB
const OID_DISK      = '1.3.6.1.4.1.12356.101.4.1.6.0';     // MB
const OID_DISKCAP   = '1.3.6.1.4.1.12356.101.4.1.7.0';     // MB
const OID_SESSIONS  = '1.3.6.1.4.1.12356.101.4.1.8.0';
const OID_SESRATE   = '1.3.6.1.4.1.12356.101.4.1.11.0';    // nye sesjoner/s (snitt 1 min)
const OID_HAMODE    = '1.3.6.1.4.1.12356.101.13.1.1.0';    // 1 standalone, 2 a-a, 3 a-p
const OID_HA_NAME   = '1.3.6.1.4.1.12356.101.13.2.1.1.11'; // fgHaStatsHostname
const OID_HA_SYNC   = '1.3.6.1.4.1.12356.101.13.2.1.1.12'; // fgHaStatsSyncStatus 0/1
const OID_HA_CPU    = '1.3.6.1.4.1.12356.101.13.2.1.1.3';
const OID_HA_MEM    = '1.3.6.1.4.1.12356.101.13.2.1.1.4';
const OID_VPN_P1    = '1.3.6.1.4.1.12356.101.12.2.2.1.2';  // fgVpnTunEntPhase1Name
const OID_VPN_STAT  = '1.3.6.1.4.1.12356.101.12.2.2.1.20'; // fgVpnTunEntStatus 1 down, 2 up
const OID_IF_NAME   = '1.3.6.1.2.1.31.1.1.1.1';
const OID_IF_ALIAS  = '1.3.6.1.2.1.31.1.1.1.18';
const OID_IF_IN     = '1.3.6.1.2.1.31.1.1.1.6';            // ifHCInOctets
const OID_IF_OUT    = '1.3.6.1.2.1.31.1.1.1.10';           // ifHCOutOctets
const OID_IF_SPEED  = '1.3.6.1.2.1.31.1.1.1.15';           // ifHighSpeed (Mbit/s)
const OID_IF_OPER   = '1.3.6.1.2.1.2.2.1.8';               // 1 up, 2 down
// SD-WAN-helsesjekker (fgVWLHealthCheckLinkTable) – én rad per sjekk × medlem
const OID_SLA       = '1.3.6.1.4.1.12356.101.4.9.2.1';
const OID_SLA_NAME  = OID_SLA . '.2';    // navn på helsesjekken
const OID_SLA_STATE = OID_SLA . '.4';    // 0 = oppe, 1 = nede
const OID_SLA_LAT   = OID_SLA . '.5';    // ms (tekst)
const OID_SLA_JIT   = OID_SLA . '.6';    // ms (tekst)
const OID_SLA_LOSS  = OID_SLA . '.9';    // % (tekst)
const OID_SLA_IF    = OID_SLA . '.14';   // grensesnitt

function fgt_devices(): array {
    $d = read_json('fortigate.json', []);
    return array_values(array_filter($d['devices'] ?? [], 'is_array'));
}
function fgt_save_devices(array $devices): void {
    update_json('fortigate.json', fn($d) => array_merge($d, ['devices' => array_values($devices)]));
    @chmod(data_file('fortigate.json'), 0600);   // SNMP-passord: bare portalens egen bruker
}
/** Starlink-oppsett for enheten, eller null */
function fgt_starlink(array $d): ?array {
    $sl = $d['sl'] ?? null;
    return is_array($sl) && !empty($sl['on']) ? ['host' => $sl['host'] ?: $d['host'], 'port' => (int)($sl['port'] ?: 9201), 'if' => (string)($sl['if'] ?? '')] : null;
}

/** Validerer og rydder en enhet fra skjema. Tomme passord betyr «behold eksisterende». */
function fgt_clean(array $in, ?array $old): array {
    $s = fn($k, $max) => str_cut(trim((string)($in[$k] ?? '')), $max);
    $d = [
        'id'         => $old['id'] ?? bin2hex(random_bytes(5)),
        'name'       => $s('name', 60),
        'site'       => $s('site', 60),
        'host'       => strtolower($s('host', 253)),
        'port'       => (int)($in['port'] ?? 161) ?: 161,
        'user'       => $s('user', 64),
        'auth_proto' => strtoupper($s('auth_proto', 10)),
        'auth_pass'  => (string)($in['auth_pass'] ?? '') !== '' ? (string)$in['auth_pass'] : (string)($old['auth_pass'] ?? ''),
        'priv_proto' => strtoupper($s('priv_proto', 10)),
        'priv_pass'  => (string)($in['priv_pass'] ?? '') !== '' ? (string)$in['priv_pass'] : (string)($old['priv_pass'] ?? ''),
        'interfaces' => implode(',', array_filter(array_map('trim', preg_split('/[\s,]+/', $s('interfaces', 300)) ?: []))),
        'sl'         => ['on' => !empty($in['sl_on']), 'host' => strtolower($s('sl_host', 253)), 'port' => (int)($in['sl_port'] ?? 9201) ?: 9201, 'if' => $s('sl_if', 30)],
    ];
    if ($d['sl']['host'] !== '' && !filter_var($d['sl']['host'], FILTER_VALIDATE_IP) && !preg_match('/^[a-z0-9.-]+$/', $d['sl']['host'])) throw new RuntimeException('Invalid Starlink address.');
    if ($d['sl']['port'] < 1 || $d['sl']['port'] > 65535) throw new RuntimeException('Invalid Starlink port.');
    if ($d['sl']['if'] !== '' && !preg_match('/^[\w.-]+$/', $d['sl']['if'])) throw new RuntimeException('Invalid interface name for Starlink.');
    if ($d['name'] === '') $d['name'] = $d['host'];
    if (!filter_var($d['host'], FILTER_VALIDATE_IP) && !preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $d['host'])) {
        throw new RuntimeException('Invalid FortiGate address.');
    }
    if ($d['port'] < 1 || $d['port'] > 65535) throw new RuntimeException('Invalid port.');
    if ($d['user'] === '' || !preg_match('/^[\w.@-]+$/', $d['user'])) throw new RuntimeException('Invalid SNMPv3 user name.');
    if (!in_array($d['auth_proto'], FGT_AUTH_PROTOS, true)) throw new RuntimeException('Unknown authentication protocol.');
    if (!in_array($d['priv_proto'], FGT_PRIV_PROTOS, true)) throw new RuntimeException('Unknown encryption protocol.');
    if (strlen($d['auth_pass']) < 8 || strlen($d['priv_pass']) < 8) throw new RuntimeException('The authentication and encryption passwords must be at least 8 characters (SNMPv3 requirement).');
    return $d;
}

// ---------------------------------------------------------------------
//  SNMP
// ---------------------------------------------------------------------

/** Testmodus for utvikling uten FortiGate: LINKPORTAL_FGT_MOCK=1 (kan ikke slås på fra nett) */
function fgt_mock(): bool { return getenv('LINKPORTAL_FGT_MOCK') === '1'; }

function fgt_session(array $d) {
    if (!class_exists('SNMP')) throw new RuntimeException('The PHP extension snmp is missing (php-snmp). Run install.sh again.');
    $host = (strpos($d['host'], ':') !== false ? '[' . $d['host'] . ']' : $d['host']) . ':' . (int)$d['port'];
    $s = new SNMP(SNMP::VERSION_3, $host, $d['user'], 1000000, 1);   // 1 s timeout, 1 nytt forsøk
    $s->setSecurity('authPriv', $d['auth_proto'], $d['auth_pass'], $d['priv_proto'], $d['priv_pass']);
    $s->valueretrieval = SNMP_VALUE_PLAIN;
    $s->oid_output_format = SNMP_OID_OUTPUT_NUMERIC;
    $s->quick_print = true;
    $s->exceptions_enabled = 0;
    return $s;
}

/** Hent skalarer: [oid => verdi] (manglende OID-er blir null) */
function fgt_get($s, array $oids): array {
    $r = @$s->get($oids);
    if ($r === false) throw new RuntimeException('No response: ' . ($s->getError() ?: 'check the address, the SNMPv3 user and that SNMP is allowed on the interface'));
    $out = [];
    foreach ((array)$r as $k => $v) $out[ltrim((string)$k, '.')] = $v;
    $res = [];
    foreach ($oids as $o) {
        $v = $out[$o] ?? null;
        $res[$o] = (is_string($v) && preg_match('/^No Such|^NULL/i', $v)) ? null : $v;
    }
    return $res;
}

/** Hent en kolonne: [indeks => verdi] */
function fgt_walk($s, string $oid): array {
    $r = @$s->walk($oid);
    if (!is_array($r)) return [];
    $res = [];
    foreach ($r as $k => $v) {
        $k = ltrim((string)$k, '.');
        if (strpos($k, $oid . '.') === 0) $res[substr($k, strlen($oid) + 1)] = $v;
    }
    return $res;
}

/** Én måling fra enheten (rådata; rater regnes ut i fgt_status) */
function fgt_poll(array $d): array {
    if (fgt_mock()) return fgt_mock_poll($d);
    $s = fgt_session($d);
    $g = fgt_get($s, [OID_SYSNAME, OID_UPTIME, OID_SERIAL, OID_VERSION, OID_CPU, OID_MEM, OID_MEMCAP, OID_DISK, OID_DISKCAP, OID_SESSIONS, OID_SESRATE, OID_HAMODE]);
    $m = [
        'sysname'  => (string)($g[OID_SYSNAME] ?? ''),
        'uptime'   => (int)floor(((int)($g[OID_UPTIME] ?? 0)) / 100),
        'serial'   => (string)($g[OID_SERIAL] ?? ''),
        'version'  => (string)($g[OID_VERSION] ?? ''),
        'cpu'      => $g[OID_CPU] === null ? null : (int)$g[OID_CPU],
        'mem'      => $g[OID_MEM] === null ? null : (int)$g[OID_MEM],
        'mem_mb'   => (int)round(((int)($g[OID_MEMCAP] ?? 0)) / 1024),
        'disk'     => ($g[OID_DISKCAP] ?? 0) ? (int)round(100 * (int)$g[OID_DISK] / max(1, (int)$g[OID_DISKCAP])) : null,
        'sessions' => $g[OID_SESSIONS] === null ? null : (int)$g[OID_SESSIONS],
        'ses_rate' => $g[OID_SESRATE] === null ? null : (int)$g[OID_SESRATE],
        'ha_mode'  => (int)($g[OID_HAMODE] ?? 1),
    ];
    // HA-medlemmer
    $m['ha'] = [];
    if ($m['ha_mode'] > 1) {
        $names = fgt_walk($s, OID_HA_NAME); $sync = fgt_walk($s, OID_HA_SYNC);
        $cpu = fgt_walk($s, OID_HA_CPU); $mem = fgt_walk($s, OID_HA_MEM);
        foreach ($names as $i => $n) $m['ha'][] = ['name' => (string)$n, 'sync' => (int)($sync[$i] ?? 0) === 1, 'cpu' => (int)($cpu[$i] ?? 0), 'mem' => (int)($mem[$i] ?? 0)];
    }
    // IPsec-tunneler (fase 2); grupperes på fase 1-navn
    $p1 = fgt_walk($s, OID_VPN_P1); $st = fgt_walk($s, OID_VPN_STAT);
    $tun = [];
    foreach ($p1 as $i => $n) { $n = (string)$n; $tun[$n] = ($tun[$n] ?? false) || (int)($st[$i] ?? 1) === 2; }
    $m['vpn'] = $tun;
    // Grensesnitt
    $names = fgt_walk($s, OID_IF_NAME);
    $ifs = [];
    if ($names) {
        $alias = fgt_walk($s, OID_IF_ALIAS); $in = fgt_walk($s, OID_IF_IN); $out = fgt_walk($s, OID_IF_OUT);
        $speed = fgt_walk($s, OID_IF_SPEED); $oper = fgt_walk($s, OID_IF_OPER);
        foreach ($names as $i => $n) {
            $ifs[(string)$n] = ['alias' => (string)($alias[$i] ?? ''), 'in' => (string)($in[$i] ?? '0'), 'out' => (string)($out[$i] ?? '0'),
                'speed' => (int)($speed[$i] ?? 0), 'up' => (int)($oper[$i] ?? 2) === 1];
        }
    }
    $m['ifs'] = $ifs;
    // SD-WAN-helsesjekker (tom hvis SD-WAN ikke er i bruk)
    $m['sla'] = [];
    $sn = fgt_walk($s, OID_SLA_NAME);
    if ($sn) {
        $st = fgt_walk($s, OID_SLA_STATE); $lat = fgt_walk($s, OID_SLA_LAT); $jit = fgt_walk($s, OID_SLA_JIT);
        $loss = fgt_walk($s, OID_SLA_LOSS); $sif = fgt_walk($s, OID_SLA_IF);
        foreach ($sn as $i => $n) {
            $m['sla'][] = ['check' => (string)$n, 'if' => (string)($sif[$i] ?? ''), 'up' => (int)($st[$i] ?? 1) === 0,
                           'lat' => is_numeric($lat[$i] ?? null) ? round((float)$lat[$i], 1) : null, 'jit' => is_numeric($jit[$i] ?? null) ? round((float)$jit[$i], 1) : null,
                           'loss' => is_numeric($loss[$i] ?? null) ? round((float)$loss[$i], 2) : null];
        }
    }
    return $m;
}

/** Simulerte data for utvikling/test (LINKPORTAL_FGT_MOCK=1) */
function fgt_mock_poll(array $d): array {
    $t = microtime(true);
    $seed = crc32($d['id']);
    $wave = fn($p, $a) => (sin($t / $p + $seed) + 1) / 2 * $a;
    // Tellere som øker jevnt med litt variasjon (byte): rate = a + b·cos(t/p)
    $ctr = fn($a, $b, $p) => (string)(int)($a * $t + $b * $p * sin($t / $p + $seed));
    return [
        'sysname' => strtoupper($d['name']) . '-FW01', 'uptime' => 3456000 + (int)$t % 1000, 'serial' => 'FG70GTK25000' . ($seed % 1000),
        'version' => 'v7.4.' . ($seed % 6), 'cpu' => (int)(8 + $wave(17, 30)), 'mem' => (int)(41 + $wave(60, 8)), 'mem_mb' => 3968,
        'disk' => 12, 'sessions' => (int)(1800 + $wave(23, 900)), 'ses_rate' => (int)(20 + $wave(11, 60)), 'ha_mode' => 3,
        'ha' => [['name' => strtoupper($d['name']) . '-FW01', 'sync' => true, 'cpu' => 12, 'mem' => 43], ['name' => strtoupper($d['name']) . '-FW02', 'sync' => true, 'cpu' => 3, 'mem' => 38]],
        'vpn' => ['Site-Oslo' => true, 'Site-Bergen' => true, 'Azure' => $seed % 2 === 0, 'Advania' => true],
        'ifs' => [
            'wan1' => ['alias' => 'Telia 1G', 'in' => $ctr(6e6, 4e6, 9), 'out' => $ctr(1.5e6, 1e6, 13), 'speed' => 1000, 'up' => true],
            'wan2' => ['alias' => 'Starlink', 'in' => $ctr(4e4, 3e4, 5), 'out' => $ctr(2e4, 1e4, 7), 'speed' => 1000, 'up' => true],
            'internal' => ['alias' => 'LAN', 'in' => $ctr(8e6, 1e6, 11), 'out' => $ctr(7e6, 1e6, 11), 'speed' => 1000, 'up' => true],
        ],
        'sla' => [
            ['check' => 'ping-google', 'if' => 'wan1', 'up' => true, 'lat' => round(4 + $wave(13, 3), 1), 'jit' => round(0.3 + $wave(7, 0.5), 1), 'loss' => 0.0],
            ['check' => 'ping-google', 'if' => 'wan2', 'up' => true, 'lat' => round(27 + $wave(19, 25), 1), 'jit' => round(2 + $wave(5, 6), 1), 'loss' => round($wave(29, 3) > 2.6 ? $wave(3, 4) : 0, 2)],
        ],
    ];
}

/** Hvilke grensesnitt som vises: valgt i admin, ellers alle som heter wan* */
function fgt_pick_ifs(array $d, array $ifs): array {
    $want = array_filter(array_map('trim', explode(',', (string)($d['interfaces'] ?? ''))));
    if ($want) return array_values(array_filter($want, fn($n) => isset($ifs[$n])));
    $wan = array_values(array_filter(array_keys($ifs), fn($n) => preg_match('/^wan\d*$/i', (string)$n)));
    return $wan ?: array_slice(array_keys($ifs), 0, 2);
}

/** Bit/s mellom to tellere (håndterer omstart/telleroverløp) */
function fgt_rate(string $now, string $prev, float $dt): ?int {
    if ($dt <= 0) return null;
    $diff = (float)$now - (float)$prev;
    return $diff < 0 ? null : (int)round($diff * 8 / $dt);
}

/** Status for én enhet, med cache og trafikk-historikk */
/** Siste status fra bufferen, uten å spørre enheten ([] når den aldri er lest) */
function fgt_cache_view(string $id): array {
    $c = (array)json_decode((string)@file_get_contents(data_file('fgt-cache-' . preg_replace('/[^a-z0-9]/', '', $id) . '.json')), true);
    return (array)($c['view'] ?? []);
}
/**
 * Status for flere FortiGate-er til en nettside: spørres live, eldste først, men bare innenfor et tidsbudsjett.
 * Resten – og enheter som nettopp ikke svarte – vises fra bufferen (fgt-collect fornyer den hvert minutt),
 * så én død enhet eller en lang liste ikke gjør forsiden treg.
 */
const FGT_FRONT_BUDGET = 3.0;   // sekunder
const FGT_FRONT_RETRY  = 45;    // en enhet som ikke svarer, prøves ikke på nytt fra forsiden før det er gått så lenge
function fgt_front_views(array $devs, ?callable $poll = null): array {
    $poll ??= 'fgt_status';
    $cached = []; $out = [];
    foreach ($devs as $k => $d) $cached[$k] = fgt_cache_view((string)$d['id']);
    $order = array_keys($devs);
    usort($order, fn($a, $b) => ($cached[$a]['ts'] ?? 0) <=> ($cached[$b]['ts'] ?? 0));
    $end = microtime(true) + FGT_FRONT_BUDGET;
    foreach ($order as $k) {
        $v = $cached[$k]; $d = $devs[$k];
        $dead = $v && empty($v['ok']) && ($v['ts'] ?? 0) > time() - FGT_FRONT_RETRY;
        if (!$dead && microtime(true) < $end) { $out[$k] = $poll($d); continue; }
        $out[$k] = $v ?: ['id' => $d['id'], 'name' => $d['name'], 'site' => (string)($d['site'] ?? ''), 'host' => $d['host'], 'ok' => false, 'ts' => 0, 'error' => 'Waiting for the first reading'];
    }
    ksort($out);
    return array_values($out);
}

function fgt_status(array $d): array {
    $file = data_file('fgt-cache-' . preg_replace('/[^a-z0-9]/', '', $d['id']) . '.json');
    $lock = @fopen($file . '.lock', 'c');
    if ($lock) flock($lock, LOCK_EX);
    try {
        $c = is_file($file) ? (json_decode((string)file_get_contents($file), true) ?: []) : [];
        $now = microtime(true);
        if (($c['ts'] ?? 0) > $now - FGT_CACHE_SECONDS && isset($c['view'])) return $c['view'];

        $view = ['id' => $d['id'], 'name' => $d['name'], 'site' => (string)($d['site'] ?? ''), 'host' => $d['host'], 'ok' => false, 'ts' => (int)$now];
        try {
            $m = fgt_poll($d);
            $dt = $now - (float)($c['raw_ts'] ?? 0);
            $prevIfs = $c['raw']['ifs'] ?? [];
            $ifs = [];
            $totIn = 0; $totOut = 0; $haveRate = false;
            foreach (fgt_pick_ifs($d, $m['ifs']) as $n) {
                $i = $m['ifs'][$n];
                $in = isset($prevIfs[$n]) && $dt < 300 ? fgt_rate($i['in'], $prevIfs[$n]['in'], $dt) : null;
                $out = isset($prevIfs[$n]) && $dt < 300 ? fgt_rate($i['out'], $prevIfs[$n]['out'], $dt) : null;
                if ($in !== null || $out !== null) { $haveRate = true; $totIn += (int)$in; $totOut += (int)$out; }
                $ifs[] = ['name' => $n, 'alias' => $i['alias'], 'up' => $i['up'], 'speed' => $i['speed'], 'in' => $in, 'out' => $out];
            }
            // Alle grensesnitt med rate – til detaljvinduet og historikken (ikke sendt til forsiden hvert 10. s)
            $all = [];
            foreach ($m['ifs'] as $n => $i) {
                $ok = isset($prevIfs[$n]) && $dt < 300;
                $all[] = ['name' => (string)$n, 'alias' => $i['alias'], 'up' => $i['up'], 'speed' => $i['speed'],
                          'in' => $ok ? fgt_rate($i['in'], $prevIfs[$n]['in'], $dt) : null, 'out' => $ok ? fgt_rate($i['out'], $prevIfs[$n]['out'], $dt) : null];
            }
            $hist = $c['hist'] ?? [];
            if ($haveRate) { $hist[] = [(int)$now, $totIn, $totOut]; $hist = array_slice($hist, -FGT_HISTORY); }
            $vpnUp = count(array_filter($m['vpn'])); $vpnDown = array_keys(array_filter($m['vpn'], fn($u) => !$u));
            $view = array_merge($view, [
                'ok' => true, 'sysname' => $m['sysname'], 'version' => $m['version'], 'serial' => $m['serial'], 'uptime' => $m['uptime'],
                'cpu' => $m['cpu'], 'mem' => $m['mem'], 'mem_mb' => $m['mem_mb'], 'disk' => $m['disk'],
                'sessions' => $m['sessions'], 'ses_rate' => $m['ses_rate'],
                'ha_mode' => $m['ha_mode'], 'ha' => $m['ha'],
                'vpn_up' => $vpnUp, 'vpn_total' => count($m['vpn']), 'vpn_down' => $vpnDown, 'vpn' => $m['vpn'],
                'ifs' => $ifs, 'hist' => $hist, 'sla' => $m['sla'] ?? [],
            ]);
            if ($fab = fgt_fabric_summary(fgt_fabric($d['id']))) $view['fab'] = $fab;
            if ($slc = fgt_starlink($d)) {
                try {
                    $view['starlink'] = sl_status($slc) + ['if' => $slc['if']];
                    if ($mini = sl_obstruction_mini($slc, (string)$d['id'])) $view['starlink'] += ['map' => $mini['m'], 'map_n' => $mini['n'], 'map_theta' => $mini['theta'] ?? 80, 'map_frame' => $mini['frame'] ?? 0, 'clear' => $mini['clear']];
                }
                catch (Throwable $e) { $view['starlink'] = ['ok' => false, 'error' => $e->getMessage(), 'if' => $slc['if'], 'state' => 'No contact', 'level' => 'dn']; }
            }
            $c = ['ts' => $now, 'raw_ts' => $now, 'raw' => ['ifs' => array_map(fn($i) => ['in' => $i['in'], 'out' => $i['out']], $m['ifs'])], 'hist' => $hist, 'view' => $view,
                  'detail' => ['ifs' => $all, 'vpn' => $m['vpn'], 'mem_mb' => $m['mem_mb']]];
        } catch (Throwable $e) {
            $view['error'] = $e->getMessage();
            $c['ts'] = $now; $c['view'] = $view;            // feil caches også, så en død enhet ikke bremser hver forespørsel
        }
        $tmp = $file . '.tmp.' . getmypid();
        $enc = json_encode($c, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        if (json_last_error() !== JSON_ERROR_NONE) json_partial_log('FortiGate cache ' . $d['id']);
        if ($enc !== false && @file_put_contents($tmp, $enc) !== false) { @chmod($tmp, 0640); @rename($tmp, $file); }
        return $view;
    } finally {
        if ($lock) { flock($lock, LOCK_UN); fclose($lock); }
    }
}

/** Siste fulle måling (alle grensesnitt og tunneler) fra cachen */
function fgt_detail_cached(array $d): array {
    $file = data_file('fgt-cache-' . preg_replace('/[^a-z0-9]/', '', $d['id']) . '.json');
    $c = is_file($file) ? (json_decode((string)file_get_contents($file), true) ?: []) : [];
    return (array)($c['detail'] ?? []);
}

// =====================================================================
//  Historikk (7 dager, ett punkt i minuttet) og hendelser
//  Skrives av bin/fgt-collect.php (systemd-timer), leses av detaljvinduet.
// =====================================================================
const FGT_HIST_DAYS = 7;
function fgt_hist_dir(string $id): string {
    $dir = data_file('fgt-hist/' . preg_replace('/[^a-z0-9]/', '', $id));
    if (!is_dir($dir)) @mkdir($dir, 0750, true);
    return $dir;
}

/** Les historikk for et tidsrom og slå sammen til maks $points punkter (snitt per bøtte) */
function fgt_history(string $id, int $seconds, int $points = 360): array {
    $dir = fgt_hist_dir($id);
    $now = time(); $from = $now - $seconds;
    $rows = [];
    for ($day = strtotime('today', $from); $day <= $now; $day += 86400) {
        $f = $dir . '/' . date('Ymd', $day) . '.jsonl';
        if (!is_file($f)) continue;
        foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $r = json_decode($line, true);
            if (is_array($r) && ($r['t'] ?? 0) >= $from) $rows[] = $r;
        }
    }
    $step = max(60, (int)ceil($seconds / $points / 60) * 60);
    $keys = ['cpu', 'mem', 'ses', 'sr', 'in', 'out', 'vu', 'vt'];
    $b = [];
    foreach ($rows as $r) {
        $k = intdiv((int)$r['t'], $step) * $step;
        $x = &$b[$k];
        $x['n'] = ($x['n'] ?? 0) + 1;
        $x['ok'] = min($x['ok'] ?? 1, (int)($r['ok'] ?? 0));
        foreach ($keys as $kk) if (isset($r[$kk]) && $r[$kk] !== null) { $x[$kk][0] = ($x[$kk][0] ?? 0) + $r[$kk]; $x[$kk][1] = ($x[$kk][1] ?? 0) + 1; }
        foreach ((array)($r['sla'] ?? []) as $n => $q) {
            foreach ([0 => 'lat', 1 => 'jit', 2 => 'loss'] as $qi => $qk) if ($q[$qi] !== null) { $x['sla'][$n][$qk][0] = ($x['sla'][$n][$qk][0] ?? 0) + $q[$qi]; $x['sla'][$n][$qk][1] = ($x['sla'][$n][$qk][1] ?? 0) + 1; }
            $x['sla'][$n]['dn'] = max($x['sla'][$n]['dn'] ?? 0, $q[3] ? 0 : 1);
        }
        if (isset($r['sl'])) {
            $x['sl']['ok'] = min($x['sl']['ok'] ?? 1, (int)($r['sl']['ok'] ?? 0) && !($r['sl']['out'] ?? 0) ? 1 : 0);
            foreach (['lat', 'drop', 'down', 'up', 'obs'] as $qk) if (isset($r['sl'][$qk])) { $x['sl'][$qk][0] = ($x['sl'][$qk][0] ?? 0) + $r['sl'][$qk]; $x['sl'][$qk][1] = ($x['sl'][$qk][1] ?? 0) + 1; }
        }
        foreach ((array)($r['if'] ?? []) as $n => $io) {
            if ($io[0] !== null) { $x['if'][$n][0] = ($x['if'][$n][0] ?? 0) + $io[0]; $x['if'][$n][2] = ($x['if'][$n][2] ?? 0) + 1; }
            if ($io[1] !== null) { $x['if'][$n][1] = ($x['if'][$n][1] ?? 0) + $io[1]; }
        }
        unset($x);
    }
    ksort($b);
    // Fyll hull med null, så grafene viser brudd når enheten ikke svarte eller innsamleren sto
    $out = ['t' => [], 'ok' => []] + array_fill_keys($keys, []);
    $ifs = [];
    foreach ($b as $x) foreach (array_keys($x['if'] ?? []) as $n) $ifs[$n] = true;
    $ifOut = array_fill_keys(array_keys($ifs), ['in' => [], 'out' => []]);
    $slaKeys = [];
    foreach ($b as $x) foreach (array_keys($x['sla'] ?? []) as $n) $slaKeys[$n] = true;
    $slaOut = array_fill_keys(array_keys($slaKeys), ['lat' => [], 'jit' => [], 'loss' => [], 'dn' => []]);
    $hasSl = (bool)array_filter($b, fn($x) => isset($x['sl']));
    $slOut = $hasSl ? ['ok' => [], 'lat' => [], 'drop' => [], 'down' => [], 'up' => [], 'obs' => []] : null;
    $start = intdiv($from, $step) * $step + $step;
    for ($t = $start; $t <= $now; $t += $step) {
        $x = $b[$t] ?? null;
        $out['t'][] = $t;
        $out['ok'][] = $x ? $x['ok'] : null;
        foreach ($keys as $kk) $out[$kk][] = isset($x[$kk]) ? round($x[$kk][0] / $x[$kk][1], $kk === 'cpu' || $kk === 'mem' ? 1 : 0) : null;
        foreach ($slaOut as $n => $_) {
            $q = $x['sla'][$n] ?? null;
            foreach (['lat', 'jit', 'loss'] as $qk) $slaOut[$n][$qk][] = isset($q[$qk]) ? round($q[$qk][0] / $q[$qk][1], 2) : null;
            $slaOut[$n]['dn'][] = $q ? $q['dn'] : null;
        }
        if ($slOut !== null) {
            $q = $x['sl'] ?? null;
            $slOut['ok'][] = $q ? $q['ok'] : null;
            foreach (['lat', 'drop', 'down', 'up', 'obs'] as $qk) $slOut[$qk][] = isset($q[$qk]) ? round($q[$qk][0] / $q[$qk][1], 2) : null;
        }
        foreach ($ifOut as $n => $_) {
            $io = $x['if'][$n] ?? null;
            $ifOut[$n]['in'][] = $io && ($io[2] ?? 0) ? (int)round($io[0] / $io[2]) : null;
            $ifOut[$n]['out'][] = $io && ($io[2] ?? 0) ? (int)round(($io[1] ?? 0) / $io[2]) : null;
        }
    }
    return ['step' => $step, 'series' => $out, 'ifs' => $ifOut, 'sla' => $slaOut, 'starlink' => $slOut, 'samples' => count($rows)];
}

function fgt_events(string $id, int $since, int $max = 300): array {
    $f = fgt_hist_dir($id) . '/events.jsonl';
    if (!is_file($f)) return [];
    $out = [];
    foreach (array_reverse(file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []) as $line) {
        $e = json_decode($line, true);
        if (!is_array($e) || ($e['t'] ?? 0) < $since) break;
        $out[] = $e;
        if (count($out) >= $max) break;
    }
    return $out;
}

/** Én måling: lagre punkt, sammenlign med forrige tilstand og logg hendelser */
function fgt_collect(array $d): array {
    $v = fgt_status($d);
    $det = fgt_detail_cached($d);
    $dir = fgt_hist_dir($d['id']);
    $now = time();
    $row = ['t' => $now, 'ok' => $v['ok'] ? 1 : 0];
    if ($v['ok']) {
        $in = 0; $out = 0; $have = false;
        foreach ($v['ifs'] as $i) if ($i['in'] !== null) { $have = true; $in += $i['in']; $out += (int)$i['out']; }
        $row += ['cpu' => $v['cpu'], 'mem' => $v['mem'], 'disk' => $v['disk'], 'ses' => $v['sessions'], 'sr' => $v['ses_rate'],
                 'in' => $have ? $in : null, 'out' => $have ? $out : null, 'vu' => $v['vpn_up'], 'vt' => $v['vpn_total']];
        $ifs = [];
        $ranked = $det['ifs'] ?? [];
        usort($ranked, fn($a, $b) => ((int)$b['in'] + (int)$b['out']) <=> ((int)$a['in'] + (int)$a['out']));
        $picked = array_column($v['ifs'], 'name');
        foreach ($ranked as $i) {
            if ($i['in'] === null) continue;
            if (count($ifs) >= 16 && !in_array($i['name'], $picked, true)) continue;
            $ifs[$i['name']] = [$i['in'], $i['out']];
        }
        if ($ifs) $row['if'] = $ifs;
        foreach ($v['sla'] ?? [] as $x) $row['sla'][$x['if'] . '|' . $x['check']] = [$x['lat'], $x['jit'], $x['loss'], $x['up'] ? 1 : 0];
        if (!empty($v['starlink'])) {
            $sl = $v['starlink'];
            $row['sl'] = $sl['ok'] ? ['ok' => 1, 'lat' => $sl['lat'] !== null ? round($sl['lat'], 1) : null, 'drop' => $sl['drop'] !== null ? round($sl['drop'] * 100, 2) : null,
                'down' => $sl['down'] !== null ? (int)$sl['down'] : null, 'up' => $sl['up'] !== null ? (int)$sl['up'] : null,
                'obs' => $sl['obs'] !== null ? round($sl['obs'] * 100, 2) : null, 'cob' => $sl['cob'] ? 1 : 0, 'out' => $sl['outage'] ? 1 : 0] : ['ok' => 0];
        }
    }
    file_put_contents($dir . '/' . date('Ymd', $now) . '.jsonl', json_encode($row) . "\n", FILE_APPEND | LOCK_EX);
    if (isset($row['sl'])) { try { sl_hourly_add($d['id'], [$row]); } catch (Throwable $e) { error_log('linkportal sl-hourly: ' . $e->getMessage()); } }

    // --- Hendelser ---
    $sf = $dir . '/state.json';
    $old = is_file($sf) ? (json_decode((string)file_get_contents($sf), true) ?: []) : [];
    $new = ['ok' => $v['ok']];
    $ev = [];
    $log = function (string $level, string $text) use (&$ev, $now) { $ev[] = ['t' => $now, 'l' => $level, 'm' => $text]; };
    if ($old && ($old['ok'] ?? null) !== $v['ok']) $log($v['ok'] ? 'ok' : 'dn', $v['ok'] ? 'Responding to SNMP again' : 'Not responding to SNMP: ' . ($v['error'] ?? ''));
    if ($v['ok']) {
        $new += ['vpn' => $det['vpn'] ?? [], 'ifs' => array_column($det['ifs'] ?? [], 'up', 'name'), 'uptime' => $v['uptime'], 'version' => $v['version'],
                 'ha_sync' => $v['ha_mode'] > 1 ? count(array_filter($v['ha'], fn($m) => $m['sync'])) : null, 'ha_n' => count($v['ha']),
                 'cpu_high' => ($old['cpu_high'] ?? false) ? (int)$v['cpu'] >= 80 : (int)$v['cpu'] >= 90];
        if (isset($old['vpn'])) {
            foreach ($new['vpn'] as $n => $up) if (isset($old['vpn'][$n]) && $old['vpn'][$n] !== $up) $log($up ? 'ok' : 'dn', "VPN “{$n}” " . ($up ? 'is up' : 'went down'));
            foreach (array_diff_key($old['vpn'], $new['vpn']) as $n => $_) $log('info', "VPN “{$n}” was removed");
            foreach (array_diff_key($new['vpn'], $old['vpn']) as $n => $up) $log('info', "New VPN tunnel “{$n}”");
        }
        if (isset($old['ifs'])) foreach ($new['ifs'] as $n => $up) if (isset($old['ifs'][$n]) && $old['ifs'][$n] !== $up) $log($up ? 'ok' : 'wn', "Interface {$n} " . ($up ? 'is up' : 'went down'));
        if (isset($old['uptime']) && $v['uptime'] + 120 < $old['uptime']) $log('wn', 'The device has restarted');
        if (!empty($old['version']) && $old['version'] !== $v['version']) $log('info', 'New FortiOS version: ' . $v['version']);
        if (isset($old['ha_sync']) && $new['ha_sync'] !== null && $new['ha_sync'] < $new['ha_n'] && ($old['ha_sync'] ?? 0) >= ($old['ha_n'] ?? 0)) $log('dn', 'HA is not in sync');
        if (isset($old['ha_sync']) && $new['ha_sync'] !== null && $new['ha_sync'] >= $new['ha_n'] && ($old['ha_sync'] ?? 0) < ($old['ha_n'] ?? 0)) $log('ok', 'HA is in sync again');
        if (isset($old['ha_n']) && $old['ha_n'] !== $new['ha_n']) $log('wn', "Number of HA members changed: {$old['ha_n']} → {$new['ha_n']}");
        // SD-WAN-medlemmer: nede/oppe og pakketap
        $new['sla'] = [];
        foreach ($v['sla'] ?? [] as $x) {
            $k = $x['if'] . '|' . $x['check'];
            $lossHigh = ($old['sla'][$k]['loss_high'] ?? false) ? ($x['loss'] ?? 0) >= 2 : ($x['loss'] ?? 0) >= 5;
            $new['sla'][$k] = ['up' => $x['up'], 'loss_high' => $lossHigh];
            $o = $old['sla'][$k] ?? null;
            if ($o && $o['up'] !== $x['up']) $log($x['up'] ? 'ok' : 'dn', "SD-WAN: {$x['if']} " . ($x['up'] ? 'is up again' : 'is down') . " (health check {$x['check']})");
            if ($o && $o['loss_high'] !== $lossHigh) $log($lossHigh ? 'wn' : 'ok', "SD-WAN: {$x['if']} " . ($lossHigh ? "packet loss {$x['loss']} %" : 'packet loss normal again'));
        }
        // Starlink
        if (!empty($v['starlink'])) {
            $sl = $v['starlink'];
            $new['sl'] = $sl['ok'] ? ['ok' => true, 'out' => $sl['outage']['cause'] ?? null, 'cob' => $sl['cob'], 'alerts' => $sl['alerts'], 'sw' => $sl['sw'], 'up' => $sl['uptime']] : ['ok' => false];
            $o = $old['sl'] ?? null;
            if ($o) {
                if ($o['ok'] !== $new['sl']['ok']) $log($new['sl']['ok'] ? 'ok' : 'dn', $new['sl']['ok'] ? 'Starlink: responding again' : 'Starlink: no contact (' . ($sl['error'] ?? '') . ')');
                if ($new['sl']['ok'] && $o['ok']) {
                    if (($o['out'] ?? null) !== $new['sl']['out']) $log($new['sl']['out'] ? 'dn' : 'ok', $new['sl']['out'] ? "Starlink: outage – {$new['sl']['out']}" : 'Starlink: connected again');
                    if (($o['cob'] ?? false) !== $new['sl']['cob']) $log($new['sl']['cob'] ? 'wn' : 'ok', $new['sl']['cob'] ? 'Starlink: obstructed (something is in the way)' : 'Starlink: clear view again');
                    foreach (array_diff($new['sl']['alerts'], (array)($o['alerts'] ?? [])) as $a) $log('wn', "Starlink: $a");
                    foreach (array_diff((array)($o['alerts'] ?? []), $new['sl']['alerts']) as $a) $log('ok', "Starlink: “{$a}” cleared");
                    if (!empty($o['sw']) && $o['sw'] !== $new['sl']['sw']) $log('info', "Starlink: new software {$new['sl']['sw']}");
                    if (isset($o['up']) && $new['sl']['up'] + 120 < $o['up']) $log('wn', 'Starlink: the dish has restarted');
                }
            }
        }
        if (isset($old['cpu_high']) && $old['cpu_high'] !== $new['cpu_high']) $log($new['cpu_high'] ? 'wn' : 'ok', $new['cpu_high'] ? "High CPU: {$v['cpu']} %" : "CPU normal again: {$v['cpu']} %");
    } else {
        $new = array_merge($old, ['ok' => false]);
    }
    if (!$old) $log('info', 'History started');
    foreach (fgt_fabric_collect($d, (bool)$v['ok']) as $e) $ev[] = $e;
    if ($ev) file_put_contents($dir . '/events.jsonl', implode("\n", array_map('json_encode', $ev)) . "\n", FILE_APPEND | LOCK_EX);
    foreach ($ev as $e) lplog('fortigate', ['ok' => 'ok', 'dn' => 'err', 'wn' => 'warn'][$e['l']] ?? 'info', $d['name'] . ': ' . $e['m'], ['device' => $d['id']]);
    file_put_contents($sf, json_encode($new));
    return $ev;
}

// ---------------------------------------------------------------------
//  Starlink per time (til kalenderen): minutthistorikken lagres bare i 7 dager, så et kompakt
//  sammendrag per time tas vare på i 90 dager. Per time: [målinger, minutter ute, ping-sum, ping-antall,
//  hindring-sum, hindring-antall, minutter blokkert nå, tap-sum, tap-antall]. «Ute» = ingen kontakt med
//  parabolen eller utfall (outage).
// ---------------------------------------------------------------------
const SL_HOURLY_DAYS = 90;
function sl_hourly_file(string $id): string { return 'fgt-hist/' . preg_replace('/[^a-z0-9]/', '', $id) . '/sl-hourly.json'; }

/** Legg minuttrader (med 'sl') inn i timessammendraget */
function sl_hourly_add(string $id, array $rows): void {
    update_json(sl_hourly_file($id), function ($c) use ($rows) {
        $h = (array)($c['h'] ?? []);
        foreach ($rows as $r) {
            if (!isset($r['sl'], $r['t'])) continue;
            $k = (string)(intdiv((int)$r['t'], 3600) * 3600);
            $x = $h[$k] ?? [0, 0, 0, 0, 0, 0, 0, 0, 0];
            $s = $r['sl'];
            $x[0]++;
            if (empty($s['ok']) || !empty($s['out'])) $x[1]++;
            if (isset($s['lat'])) { $x[2] += (float)$s['lat']; $x[3]++; }
            if (isset($s['obs'])) { $x[4] += (float)$s['obs']; $x[5]++; }
            if (!empty($s['cob'])) $x[6]++;
            if (isset($s['drop'])) { $x[7] += (float)$s['drop']; $x[8]++; }
            $h[$k] = array_map(fn($v) => is_float($v) ? round($v, 2) : $v, $x);
        }
        $cut = time() - SL_HOURLY_DAYS * 86400;
        foreach (array_keys($h) as $k) if ((int)$k < $cut) unset($h[$k]);
        ksort($h);
        return ['bf' => (int)($c['bf'] ?? 0), 'h' => $h];
    });
}

/** Første gang: fyll inn fra minutthistorikken (de 7 dagene som finnes) for timene før sammendraget startet */
function sl_hourly_backfill(string $id): void {
    $c = (array)read_json(sl_hourly_file($id), []);
    if (!empty($c['bf'])) return;
    $first = !empty($c["h"]) ? min(array_map("intval", array_keys((array)$c["h"]))) : PHP_INT_MAX;
    $rows = [];
    foreach (glob(fgt_hist_dir($id) . '/2*.jsonl') ?: [] as $f) {
        foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $r = json_decode($line, true);
            if (is_array($r) && isset($r['sl']) && intdiv((int)($r['t'] ?? 0), 3600) * 3600 < $first) $rows[] = $r;
        }
    }
    sl_hourly_add($id, $rows);
    update_json(sl_hourly_file($id), fn($c) => ['bf' => 1] + $c);
}

/**
 * Kalender: én rad per dag (nyeste først), 24 timer. Hver time: [minutter målt, minutter ute, snitt-ping,
 * snitt-hindring %, minutter blokkert, snitt-tap %] eller null. Pluss døgnprofil (sum per time) og totaler.
 */
function sl_calendar(string $id, int $days): array {
    sl_hourly_backfill($id);
    $h = (array)(read_json(sl_hourly_file($id), [])['h'] ?? []);
    $today = strtotime('today');
    $out = []; $prof = array_fill(0, 24, [0, 0, 0.0, 0]); $tot = ['n' => 0, 'bad' => 0, 'cob' => 0];
    for ($i = 0; $i < $days; $i++) {
        $day = strtotime("-$i days", $today);
        $row = ['d' => date('Y-m-d', $day), 'h' => array_fill(0, 24, null), 'n' => 0, 'bad' => 0];
        foreach ($h as $k => $x) {
            $k = (int)$k;
            if ($k < $day || $k >= strtotime('+1 day', $day)) continue;
            $hr = (int)date('G', $k);
            $row['h'][$hr] = [$x[0], $x[1], $x[3] ? round($x[2] / $x[3], 1) : null, $x[5] ? round($x[4] / $x[5], 2) : null, $x[6], $x[8] ? round($x[7] / $x[8], 2) : null];
            $row['n'] += $x[0]; $row['bad'] += $x[1];
            $prof[$hr][0] += $x[0]; $prof[$hr][1] += $x[1]; $prof[$hr][2] += $x[5] ? $x[4] / $x[5] : 0; $prof[$hr][3] += $x[5] ? 1 : 0;
            $tot['n'] += $x[0]; $tot['bad'] += $x[1]; $tot['cob'] += $x[6];
        }
        $out[] = $row;
    }
    return ['days' => $out, 'profile' => array_map(fn($p) => ['n' => $p[0], 'bad' => $p[1], 'obs' => $p[3] ? round($p[2] / $p[3], 2) : null], $prof), 'total' => $tot,
            'since' => $h ? (int)min(array_map('intval', array_keys($h))) : null];
}

/** Slett historikk eldre enn 7 dager */
function fgt_prune(string $id): void {
    $dir = fgt_hist_dir($id);
    $limit = date('Ymd', strtotime('-' . FGT_HIST_DAYS . ' days'));
    foreach (glob($dir . '/2*.jsonl') ?: [] as $f) if (basename($f, '.jsonl') < $limit) @unlink($f);
    $ef = $dir . '/events.jsonl';
    if (is_file($ef) && filesize($ef) > 400000) {
        $keep = array_filter(file($ef, FILE_IGNORE_NEW_LINES) ?: [], fn($l) => (json_decode($l, true)['t'] ?? 0) > time() - FGT_HIST_DAYS * 86400);
        file_put_contents($ef, implode("\n", array_slice($keep, -3000)) . "\n", LOCK_EX);
    }
}

/** Test fra admin: sysName + versjon */
function fgt_test(array $d): string {
    $m = fgt_poll($d);
    return trim(($m['sysname'] ?: 'Unknown name') . ' · FortiOS ' . ($m['version'] ?: '?') . ' · ' . count($m['ifs']) . ' interfaces · ' . count($m['vpn']) . ' IPsec tunnels');
}

// =====================================================================
//  FortiSwitch og FortiAP styrt av FortiGate (FortiLink / CAPWAP)
//  Leses over den samme SNMPv3-tilkoblingen, én gang i minuttet av bin/fgt-collect.php,
//  og lagres i fgt-hist/<id>/fabric.json. Forsiden leser bare filen (ingen ekstra SNMP hvert 10. sekund).
// =====================================================================
const OID_SW_DEV  = '1.3.6.1.4.1.12356.101.24.1.1.1';   // fgSwDeviceEntry (FortiOS 6.4+)
const OID_SW_PORT = '1.3.6.1.4.1.12356.101.24.2.1.1';   // fgSwPortEntry (FortiOS 7.0.1+)
const OID_AP_CFG  = '1.3.6.1.4.1.12356.101.14.4.3.1';   // fgWcWtpConfigWtpEntry
const OID_AP_SES  = '1.3.6.1.4.1.12356.101.14.4.4.1';   // fgWcWtpSessionEntry
const FGT_AP_STATE = [0 => 'unknown', 1 => 'offline', 2 => 'online', 3 => 'upgrading', 4 => 'upgrading', 5 => 'standby'];

function fgt_fabric_file(string $id): string { return fgt_hist_dir($id) . '/fabric.json'; }
function fgt_fabric(string $id): array {
    $f = fgt_fabric_file($id);
    return is_file($f) ? ((array)json_decode((string)file_get_contents($f), true)) : [];
}

/** SNMP-verdier som kan komme som rå byte eller hex-tekst: IP-adresse */
function fgt_snmp_ip($v): string {
    $v = (string)$v;
    if (filter_var($v, FILTER_VALIDATE_IP)) return $v;
    if (preg_match('/^(?:[0-9a-f]{2}[ :]?){4}$|^(?:[0-9a-f]{2}[ :]?){16}$/i', trim($v))) $v = (string)hex2bin(preg_replace('/[^0-9a-f]/i', '', $v));
    if (strlen($v) === 4 || strlen($v) === 16) return (string)@inet_ntop($v);
    return '';
}
function fgt_snmp_str($v): string {
    $v = trim((string)$v, "\" \0");
    return preg_match('//u', $v) ? $v : '';
}

/** Én kolonne i en tabell: [indeks-suffiks => verdi] */
function fgt_col($s, string $entry, int $col): array { return fgt_walk($s, "$entry.$col"); }

/** Les FortiSwitch- og FortiAP-tabellene. Tomt resultat når FortiGate ikke styrer noen. */
function fgt_fabric_poll(array $d): array {
    if (fgt_mock()) return fgt_fabric_mock($d);
    $s = fgt_session($d);
    $sw = [];
    $names = fgt_col($s, OID_SW_DEV, 4);
    if ($names) {
        $serial = fgt_col($s, OID_SW_DEV, 3); $ver = fgt_col($s, OID_SW_DEV, 5); $auth = fgt_col($s, OID_SW_DEV, 6);
        $st = fgt_col($s, OID_SW_DEV, 7); $ip = fgt_col($s, OID_SW_DEV, 9); $flag = fgt_col($s, OID_SW_DEV, 10);
        $cpu = fgt_col($s, OID_SW_DEV, 11); $mem = fgt_col($s, OID_SW_DEV, 12);
        foreach ($names as $i => $n) {
            $sn = fgt_snmp_str($serial[$i] ?? '');
            $sw[$sn !== '' ? $sn : fgt_snmp_str($n)] = ['name' => fgt_snmp_str($n), 'serial' => $sn, 'ver' => fgt_snmp_str($ver[$i] ?? ''),
                'auth' => (int)($auth[$i] ?? 2), 'up' => (int)($st[$i] ?? 0) === 1, 'ip' => fgt_snmp_ip($ip[$i] ?? ''),
                'flag' => fgt_snmp_str($flag[$i] ?? ''), 'cpu' => is_numeric($cpu[$i] ?? null) ? (int)$cpu[$i] : null, 'mem' => is_numeric($mem[$i] ?? null) ? (int)$mem[$i] : null, 'ports' => []];
        }
        // Porter (FortiOS 7.0.1+): navn, oppe/nede, hastighet og PoE (mW)
        $psn = fgt_col($s, OID_SW_PORT, 4);
        if ($psn) {
            $pn = fgt_col($s, OID_SW_PORT, 5); $pst = fgt_col($s, OID_SW_PORT, 6); $psp = fgt_col($s, OID_SW_PORT, 7); $ppw = fgt_col($s, OID_SW_PORT, 14);
            foreach ($psn as $i => $sn) {
                $sn = fgt_snmp_str($sn);
                if (!isset($sw[$sn])) continue;
                $sw[$sn]['ports'][] = [fgt_snmp_str($pn[$i] ?? ''), (int)($pst[$i] ?? 0) === 1 ? 1 : 0, fgt_snmp_str($psp[$i] ?? ''), is_numeric($ppw[$i] ?? null) ? (int)$ppw[$i] : 0];
            }
        }
    }
    $ap = [];
    $cfgId = fgt_col($s, OID_AP_CFG, 1);
    $sesId = fgt_col($s, OID_AP_SES, 1);
    if ($cfgId || $sesId) {
        $cName = fgt_col($s, OID_AP_CFG, 3); $cLoc = fgt_col($s, OID_AP_CFG, 4);
        foreach ($cfgId as $i => $wid) {
            $wid = fgt_snmp_str($wid);
            if ($wid === '') continue;
            $ap[$wid] = ['serial' => $wid, 'name' => fgt_snmp_str($cName[$i] ?? ''), 'loc' => fgt_snmp_str($cLoc[$i] ?? ''), 'state' => 'offline', 'session' => false,
                         'ip' => '', 'model' => '', 'ver' => '', 'clients' => null, 'uptime' => null, 'cpu' => null, 'mem' => null, 'profile' => ''];
        }
        if ($sesId) {
            $ip = fgt_col($s, OID_AP_SES, 3); $state = fgt_col($s, OID_AP_SES, 7); $up = fgt_col($s, OID_AP_SES, 8); $prof = fgt_col($s, OID_AP_SES, 11);
            $model = fgt_col($s, OID_AP_SES, 12); $sw = fgt_col($s, OID_AP_SES, 14); $cl = fgt_col($s, OID_AP_SES, 17);
            $cpu = fgt_col($s, OID_AP_SES, 20); $mem = fgt_col($s, OID_AP_SES, 21);
            foreach ($sesId as $i => $wid) {
                $wid = fgt_snmp_str($wid);
                if ($wid === '') continue;
                $ap[$wid] = array_merge($ap[$wid] ?? ['serial' => $wid, 'name' => '', 'loc' => ''], [
                    'state' => FGT_AP_STATE[(int)($state[$i] ?? 0)] ?? 'unknown', 'session' => true, 'ip' => fgt_snmp_ip($ip[$i] ?? ''),
                    'model' => fgt_snmp_str($model[$i] ?? ''), 'ver' => fgt_snmp_str($sw[$i] ?? ''), 'profile' => fgt_snmp_str($prof[$i] ?? ''),
                    'clients' => is_numeric($cl[$i] ?? null) ? (int)$cl[$i] : null, 'uptime' => is_numeric($up[$i] ?? null) ? (int)floor((int)$up[$i] / 100) : null,
                    'cpu' => is_numeric($cpu[$i] ?? null) ? (int)$cpu[$i] : null, 'mem' => is_numeric($mem[$i] ?? null) ? (int)$mem[$i] : null]);
            }
        }
        // Kortere visningsnavn i sesjonstabellen? Rader uten bunnlinje (aldri koblet til) beholdes, men regnes ikke som nede før de er sett.
        // Sorter på navn
    }
    $sw = array_values($sw); $ap = array_values($ap);
    usort($sw, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
    usort($ap, fn($a, $b) => strnatcasecmp($a['name'] ?: $a['serial'], $b['name'] ?: $b['serial']));
    return ['sw' => $sw, 'ap' => $ap];
}

/** Simulerte svitsjer og AP-er (LINKPORTAL_FGT_MOCK=1) */
function fgt_fabric_mock(array $d): array {
    $seed = crc32($d['id']); $t = time();
    if ($seed % 3 === 2) return ['sw' => [], 'ap' => []];
    $ports = fn(int $n, int $upN, bool $poe) => array_map(fn($i) => ['port' . $i, $i <= $upN ? 1 : 0, $i <= $upN ? ($i % 5 === 0 ? '100full' : '1000full') : '', $poe && $i <= $upN && $i % 2 ? 3500 + 700 * ($i % 4) : 0], range(1, $n));
    $sw = [
        ['name' => 'S124FPTF23000' . ($seed % 90 + 10), 'serial' => 'S124FPTF23000' . ($seed % 90 + 10), 'ver' => 'S124FP-v7.4.4-build0838,240618 (GA)', 'auth' => 2, 'up' => true, 'ip' => '10.255.1.2', 'flag' => '', 'cpu' => 4, 'mem' => 31, 'ports' => $ports(28, 17, true)],
        ['name' => 'S108FFTF23001' . ($seed % 90 + 10), 'serial' => 'S108FFTF23001' . ($seed % 90 + 10), 'ver' => 'S108FF-v7.4.4-build0838,240618 (GA)', 'auth' => 2, 'up' => ($t / 600) % 7 !== 3, 'ip' => '10.255.1.3', 'flag' => '', 'cpu' => 2, 'mem' => 28, 'ports' => $ports(10, 5, true)],
    ];
    $ap = [];
    foreach ([['Office', 'FP231G'], ['Warehouse', 'FP431G'], ['Meeting room', 'FP231G']] as $k => [$n, $m]) {
        $on = !($k === 2 && ($t / 900) % 5 === 2);
        $ap[] = ['serial' => $m . 'TF2400' . (1000 + $k + $seed % 50), 'name' => $n, 'loc' => '', 'state' => $on ? 'online' : 'offline', 'session' => true, 'ip' => '10.255.2.' . (10 + $k),
                 'model' => $m, 'ver' => 'FP231G-v7.4.3-build0712', 'profile' => $m . '-default', 'clients' => $on ? 3 + ($seed + $k * 7 + (int)($t / 300)) % 19 : 0,
                 'uptime' => $on ? 860000 + $k * 3600 : null, 'cpu' => $on ? 3 + $k : null, 'mem' => $on ? 40 + $k : null];
    }
    return ['sw' => $sw, 'ap' => $ap];
}

/** Er svitsjen/AP-en oppe? null = ukjent / ikke i bruk (overvåkes ikke) */
function fgt_fab_up(string $kind, array $x): ?bool {
    if ($kind === 'sw') return (int)($x['auth'] ?? 2) === 2 ? (bool)$x['up'] : null;
    return match ($x['state'] ?? '') { 'online', 'upgrading' => true, 'offline', 'standby' => false, default => null };
}

/** Kort sammendrag til brannmurkortet */
function fgt_fabric_summary(array $f): ?array {
    if (empty($f['sw']) && empty($f['ap'])) return null;
    $seen = (array)($f['seen'] ?? []);
    $sw = array_filter((array)$f['sw'], fn($x) => (int)$x['auth'] === 2);
    $ap = array_filter((array)$f['ap'], fn($x) => !empty($x['session']) || isset($seen['ap:' . $x['serial']]));
    return ['sw' => count($sw), 'sw_up' => count(array_filter($sw, fn($x) => $x['up'])),
            'ap' => count($ap), 'ap_up' => count(array_filter($ap, fn($x) => fgt_fab_up('ap', $x))),
            'clients' => array_sum(array_map(fn($x) => (int)($x['clients'] ?? 0), $ap)), 'ts' => (int)($f['ts'] ?? 0), 'err' => (string)($f['err'] ?? '')];
}

/** Hent og lagre (fra fgt_collect). Returnerer [hendelser]. Ved SNMP-feil beholdes forrige liste, merket med feilen. */
function fgt_fabric_collect(array $d, bool $fgtOk): array {
    $file = fgt_fabric_file($d['id']);
    $old = fgt_fabric($d['id']);
    $now = time(); $ev = [];
    if (!$fgtOk) return [];
    try { $new = fgt_fabric_poll($d); }
    catch (Throwable $e) {
        $old['err'] = $e->getMessage();
        @file_put_contents($file, json_encode($old, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
        return [];
    }
    if (!$new['sw'] && !$new['ap'] && !$old) return [];   // ingen FortiSwitch/FortiAP – ingen fil
    // En SNMP-walk som får tidsavbrudd gir en tom liste. For ikke å melde alt som fjernet etter ett glipp,
    // godtas en tom tabell først etter 5 målinger på rad; frem til da beholdes forrige liste.
    $empty = (array)($old['empty'] ?? []);
    foreach (['sw', 'ap'] as $k) {
        if (!$new[$k] && !empty($old[$k])) {
            $empty[$k] = (int)($empty[$k] ?? 0) + 1;
            if ($empty[$k] < 5) $new[$k] = (array)$old[$k];
        } else unset($empty[$k]);
    }
    $seen = (array)($old['seen'] ?? []);
    $label = fn($k, $x) => ($k === 'sw' ? 'FortiSwitch ' : 'FortiAP ') . (($x['name'] ?? '') !== '' ? $x['name'] : $x['serial']);
    $prev = [];
    foreach (['sw', 'ap'] as $k) foreach ((array)($old[$k] ?? []) as $x) $prev["$k:{$x['serial']}"] = $x;
    foreach (['sw', 'ap'] as $k) foreach ($new[$k] as $x) {
        $key = "$k:{$x['serial']}"; $up = fgt_fab_up($k, $x);
        if ($up === null) continue;
        if (!isset($seen[$key])) { if ($up) { $seen[$key] = $now; if ($old) $ev[] = ['t' => $now, 'l' => 'info', 'm' => 'New ' . $label($k, $x) . ($x['ip'] !== '' ? " ({$x['ip']})" : '')]; } continue; }
        $seen[$key] = $up ? $now : $seen[$key];
        $o = $prev[$key] ?? null;
        $ou = $o ? fgt_fab_up($k, $o) : null;
        if ($ou !== null && $ou !== $up) $ev[] = ['t' => $now, 'l' => $up ? 'ok' : 'dn', 'm' => $label($k, $x) . ($up ? ' is online again' : ' went offline')];
        if ($o && ($o['ver'] ?? '') !== '' && $x['ver'] !== '' && $o['ver'] !== $x['ver']) $ev[] = ['t' => $now, 'l' => 'info', 'm' => $label($k, $x) . ' firmware: ' . fgt_fab_fw($x['ver'])];
    }
    // Forsvunnet helt fra FortiGate (fjernet eller avautorisert)
    $nowKeys = [];
    foreach (['sw', 'ap'] as $k) foreach ($new[$k] as $x) $nowKeys["$k:{$x['serial']}"] = true;
    foreach ($seen as $key => $_) if (!isset($nowKeys[$key])) { $x = $prev[$key] ?? ['serial' => substr($key, 3), 'name' => '']; $ev[] = ['t' => $now, 'l' => 'wn', 'm' => $label(substr($key, 0, 2), $x) . ' was removed from the FortiGate']; unset($seen[$key]); }
    $out = ['ts' => $now, 'err' => $empty ? 'Empty switch/AP table from the FortiGate – keeping the previous list' : '', 'sw' => $new['sw'], 'ap' => $new['ap'], 'seen' => $seen, 'empty' => $empty];
    @file_put_contents($file, json_encode($out, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX);
    @chmod($file, 0640);
    return $ev;
}
/** «S124FP-v7.4.4-build0838,240618 (GA)» → «v7.4.4 build 838» */
function fgt_fab_fw(string $v): string {
    return preg_match('/v(\d+\.\d+\.\d+)(?:-build0*(\d+))?/', $v, $m) ? 'v' . $m[1] . (isset($m[2]) ? ' build ' . $m[2] : '') : $v;
}
/** Plattform/modell fra versjonsstrengen («S124FP-v7…» → «FS-124F-POE»-lignende kode vises som S124FP) */
function fgt_fab_platform(string $v): string { return preg_match('/^([A-Z0-9]+)-v\d/', $v, $m) ? $m[1] : ''; }
