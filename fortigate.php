<?php
// Link Portal – live data fra FortiGate via SNMPv3 (authPriv).
// Enhetene og påloggingen lagres i datamappen (fortigate.json, bare lesbar for appen).
// Målingene caches per enhet, så flere faner/brukere ikke spør brannmuren oftere enn nødvendig.
declare(strict_types=1);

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

function fgt_devices(): array {
    $d = read_json('fortigate.json', []);
    return array_values(array_filter($d['devices'] ?? [], 'is_array'));
}
function fgt_save_devices(array $devices): void {
    update_json('fortigate.json', fn($d) => array_merge($d, ['devices' => array_values($devices)]));
    @chmod(data_file('fortigate.json'), 0600);   // SNMP-passord: bare portalens egen bruker
}
function fgt_public(array $d): array {   // uten passord
    return array_intersect_key($d, array_flip(['id', 'name', 'host', 'port', 'user', 'auth_proto', 'priv_proto', 'interfaces']));
}

/** Validerer og rydder en enhet fra skjema. Tomme passord betyr «behold eksisterende». */
function fgt_clean(array $in, ?array $old): array {
    $s = fn($k, $max) => str_cut(trim((string)($in[$k] ?? '')), $max);
    $d = [
        'id'         => $old['id'] ?? bin2hex(random_bytes(5)),
        'name'       => $s('name', 60),
        'host'       => strtolower($s('host', 253)),
        'port'       => (int)($in['port'] ?? 161) ?: 161,
        'user'       => $s('user', 64),
        'auth_proto' => strtoupper($s('auth_proto', 10)),
        'auth_pass'  => (string)($in['auth_pass'] ?? '') !== '' ? (string)$in['auth_pass'] : (string)($old['auth_pass'] ?? ''),
        'priv_proto' => strtoupper($s('priv_proto', 10)),
        'priv_pass'  => (string)($in['priv_pass'] ?? '') !== '' ? (string)$in['priv_pass'] : (string)($old['priv_pass'] ?? ''),
        'interfaces' => implode(',', array_filter(array_map('trim', preg_split('/[\s,]+/', $s('interfaces', 300)) ?: []))),
    ];
    if ($d['name'] === '') $d['name'] = $d['host'];
    if (!filter_var($d['host'], FILTER_VALIDATE_IP) && !preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $d['host'])) {
        throw new RuntimeException('Ugyldig adresse til FortiGate.');
    }
    if ($d['port'] < 1 || $d['port'] > 65535) throw new RuntimeException('Ugyldig port.');
    if ($d['user'] === '' || !preg_match('/^[\w.@-]+$/', $d['user'])) throw new RuntimeException('Ugyldig SNMPv3-brukernavn.');
    if (!in_array($d['auth_proto'], FGT_AUTH_PROTOS, true)) throw new RuntimeException('Ukjent autentiseringsprotokoll.');
    if (!in_array($d['priv_proto'], FGT_PRIV_PROTOS, true)) throw new RuntimeException('Ukjent krypteringsprotokoll.');
    if (strlen($d['auth_pass']) < 8 || strlen($d['priv_pass']) < 8) throw new RuntimeException('Passord for autentisering og kryptering må ha minst 8 tegn (krav i SNMPv3).');
    return $d;
}

// ---------------------------------------------------------------------
//  SNMP
// ---------------------------------------------------------------------

/** Testmodus for utvikling uten FortiGate: LINKPORTAL_FGT_MOCK=1 (kan ikke slås på fra nett) */
function fgt_mock(): bool { return getenv('LINKPORTAL_FGT_MOCK') === '1'; }

function fgt_session(array $d) {
    if (!class_exists('SNMP')) throw new RuntimeException('PHP-utvidelsen snmp mangler (php-snmp). Kjør install.sh på nytt.');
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
    if ($r === false) throw new RuntimeException('Ingen svar: ' . ($s->getError() ?: 'sjekk adresse, SNMPv3-bruker og at SNMP er tillatt på grensesnittet'));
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
            'wan2' => ['alias' => 'Telenor 4G', 'in' => $ctr(4e4, 3e4, 5), 'out' => $ctr(2e4, 1e4, 7), 'speed' => 100, 'up' => true],
            'internal' => ['alias' => 'LAN', 'in' => $ctr(8e6, 1e6, 11), 'out' => $ctr(7e6, 1e6, 11), 'speed' => 1000, 'up' => true],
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
function fgt_status(array $d): array {
    $file = data_file('fgt-cache-' . preg_replace('/[^a-z0-9]/', '', $d['id']) . '.json');
    $lock = @fopen($file . '.lock', 'c');
    if ($lock) flock($lock, LOCK_EX);
    try {
        $c = is_file($file) ? (json_decode((string)file_get_contents($file), true) ?: []) : [];
        $now = microtime(true);
        if (($c['ts'] ?? 0) > $now - FGT_CACHE_SECONDS && isset($c['view'])) return $c['view'];

        $view = ['id' => $d['id'], 'name' => $d['name'], 'host' => $d['host'], 'ok' => false, 'ts' => (int)$now];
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
            $hist = $c['hist'] ?? [];
            if ($haveRate) { $hist[] = [(int)$now, $totIn, $totOut]; $hist = array_slice($hist, -FGT_HISTORY); }
            $vpnUp = count(array_filter($m['vpn'])); $vpnDown = array_keys(array_filter($m['vpn'], fn($u) => !$u));
            $view = array_merge($view, [
                'ok' => true, 'sysname' => $m['sysname'], 'version' => $m['version'], 'serial' => $m['serial'], 'uptime' => $m['uptime'],
                'cpu' => $m['cpu'], 'mem' => $m['mem'], 'mem_mb' => $m['mem_mb'], 'disk' => $m['disk'],
                'sessions' => $m['sessions'], 'ses_rate' => $m['ses_rate'],
                'ha_mode' => $m['ha_mode'], 'ha' => $m['ha'],
                'vpn_up' => $vpnUp, 'vpn_total' => count($m['vpn']), 'vpn_down' => $vpnDown,
                'ifs' => $ifs, 'hist' => $hist,
            ]);
            $c = ['ts' => $now, 'raw_ts' => $now, 'raw' => ['ifs' => array_map(fn($i) => ['in' => $i['in'], 'out' => $i['out']], $m['ifs'])], 'hist' => $hist, 'view' => $view];
        } catch (Throwable $e) {
            $view['error'] = $e->getMessage();
            $c['ts'] = $now; $c['view'] = $view;            // feil caches også, så en død enhet ikke bremser hver forespørsel
        }
        $tmp = $file . '.tmp.' . getmypid();
        if (@file_put_contents($tmp, json_encode($c)) !== false) { @chmod($tmp, 0640); @rename($tmp, $file); }
        return $view;
    } finally {
        if ($lock) { flock($lock, LOCK_UN); fclose($lock); }
    }
}

/** Test fra admin: sysName + versjon */
function fgt_test(array $d): string {
    $m = fgt_poll($d);
    return trim(($m['sysname'] ?: 'Ukjent navn') . ' · FortiOS ' . ($m['version'] ?: '?') . ' · ' . count($m['ifs']) . ' grensesnitt · ' . count($m['vpn']) . ' IPsec-tunneler');
}
