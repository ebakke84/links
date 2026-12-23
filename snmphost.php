<?php
// Link Portal – Synology NAS og Proxmox VE over SNMP (v3 anbefalt, v2c støttes), og valgfritt
// Proxmox-API med en skrivebeskyttet token (PVEAuditor) for VM-er, versjon, oppdateringer og ZFS.
//
// Alt hentes av bin/snmp-collect.php (systemd: linkportal-snmp.timer, hvert minutt) som portalens bruker.
// Nettsidene leser bare filene i snmp-hosts/<id>/ – ingen SNMP eller API-kall fra en nettforespørsel,
// bortsett fra «Test» i admin.
//
// Passord, community og API-token ligger bare i snmphosts.json (0600) og sendes aldri til nettleseren.
declare(strict_types=1);
require_once __DIR__ . '/tlspin.php';
require_once __DIR__ . '/fortigate.php';   // FGT_AUTH_PROTOS / FGT_PRIV_PROTOS og fgt_get/fgt_walk

const SNMPH_FILE  = 'snmphosts.json';
const SNMPH_TYPES = ['synology' => 'Synology NAS', 'proxmox' => 'Proxmox VE'];
const SNMPH_DAYS  = 7;     // minutthistorikk

// Felles (net-snmp / HOST-RESOURCES / IF-MIB)
const OIDH_SYSNAME  = '1.3.6.1.2.1.1.5.0';
const OIDH_SYSDESCR = '1.3.6.1.2.1.1.1.0';
const OIDH_SYSUP    = '1.3.6.1.2.1.1.3.0';
const OIDH_HRUP     = '1.3.6.1.2.1.25.1.1.0';            // hrSystemUptime (vertens oppetid, ikke agentens)
const OIDH_CPUIDLE  = '1.3.6.1.4.1.2021.11.11.0';        // ssCpuIdle (%)
const OIDH_LOAD1    = '1.3.6.1.4.1.2021.10.1.3.1';       // laLoad 1 min (tekst)
const OIDH_LOAD5    = '1.3.6.1.4.1.2021.10.1.3.2';
const OIDH_MEMTOT   = '1.3.6.1.4.1.2021.4.5.0';          // memTotalReal (kB)
const OIDH_MEMAVAIL = '1.3.6.1.4.1.2021.4.6.0';          // memAvailReal (kB)
const OIDH_MEMBUF   = '1.3.6.1.4.1.2021.4.14.0';
const OIDH_MEMCACHE = '1.3.6.1.4.1.2021.4.15.0';
const OIDH_HRST     = '1.3.6.1.2.1.25.2.3.1';            // hrStorageEntry: .2 type, .3 descr, .4 units, .5 size, .6 used
const OIDH_HRST_FIXED = '1.3.6.1.2.1.25.2.1.4';          // hrStorageFixedDisk
// Synology (SYNOLOGY-SYSTEM-MIB / -DISK-MIB / -RAID-MIB)
const OIDS_SYSSTATUS = '1.3.6.1.4.1.6574.1.1.0';          // 1 normal, 2 failed
const OIDS_TEMP      = '1.3.6.1.4.1.6574.1.2.0';          // °C
const OIDS_POWER     = '1.3.6.1.4.1.6574.1.3.0';          // 1 normal, 2 failed
const OIDS_FANSYS    = '1.3.6.1.4.1.6574.1.4.1.0';
const OIDS_FANCPU    = '1.3.6.1.4.1.6574.1.4.2.0';
const OIDS_MODEL     = '1.3.6.1.4.1.6574.1.5.1.0';
const OIDS_SERIAL    = '1.3.6.1.4.1.6574.1.5.2.0';
const OIDS_VERSION   = '1.3.6.1.4.1.6574.1.5.3.0';
const OIDS_UPGRADE   = '1.3.6.1.4.1.6574.1.5.4.0';        // 1 = ny versjon klar
const OIDS_DISK      = '1.3.6.1.4.1.6574.2.1.1';          // .2 id, .3 modell, .5 status, .6 temp, .12 navn
const OIDS_RAID      = '1.3.6.1.4.1.6574.3.1.1';          // .2 navn, .3 status, .4 ledig, .5 total (byte)
const SYNO_DISK = [1 => 'normal', 2 => 'initialized', 3 => 'not initialized', 4 => 'system partition failed', 5 => 'crashed'];
const SYNO_RAID = [1 => 'normal', 2 => 'repairing', 3 => 'migrating', 4 => 'expanding', 5 => 'deleting', 6 => 'creating', 7 => 'syncing',
                   8 => 'parity checking', 9 => 'assembling', 10 => 'canceling', 11 => 'degraded', 12 => 'crashed'];

// ---------------------------------------------------------------------
//  Oppsett
// ---------------------------------------------------------------------
function snmph_hosts(): array {
    $c = (array)read_json(SNMPH_FILE, []);
    return array_column(array_values(array_filter((array)($c['hosts'] ?? []), 'is_array')), null, 'id');
}
function snmph_settings(): array {
    $c = (array)read_json(SNMPH_FILE, []);
    $s = (array)($c['settings'] ?? []);
    return ['monitor' => in_array($s['monitor'] ?? '', ['all', 'hosts', 'off'], true) ? $s['monitor'] : 'hosts'];
}
function snmph_save_settings(array $in): void {
    update_json(SNMPH_FILE, function ($d) use ($in) {
        $d['settings'] = ['monitor' => in_array($in['monitor'] ?? '', ['all', 'hosts', 'off'], true) ? $in['monitor'] : 'hosts'];
        return $d;
    });
}

/** Valider og lagre. Tomme passordfelt ved endring = behold de gamle. */
function snmph_save(array $in): string {
    $s = fn($k, $max) => str_cut(trim((string)($in[$k] ?? '')), $max);
    $id = preg_replace('/[^a-z0-9]/', '', (string)($in['id'] ?? ''));
    $old = $id !== '' ? (snmph_hosts()[$id] ?? null) : null;
    $h = [
        'id' => $old['id'] ?? bin2hex(random_bytes(5)),
        'type' => array_key_exists($in['type'] ?? '', SNMPH_TYPES) ? (string)$in['type'] : 'synology',
        'name' => $s('name', 60), 'site' => $s('site', 60), 'host' => strtolower($s('host', 253)),
        'port' => (int)($in['port'] ?? 161) ?: 161,
        'ver' => ($in['ver'] ?? 'v3') === 'v2c' ? 'v2c' : 'v3',
        'user' => $s('user', 64), 'auth_proto' => strtoupper($s('auth_proto', 10)), 'priv_proto' => strtoupper($s('priv_proto', 10)),
        'auth_pass' => (string)($in['auth_pass'] ?? '') !== '' ? (string)$in['auth_pass'] : (string)($old['auth_pass'] ?? ''),
        'priv_pass' => (string)($in['priv_pass'] ?? '') !== '' ? (string)$in['priv_pass'] : (string)($old['priv_pass'] ?? ''),
        'community' => (string)($in['community'] ?? '') !== '' ? str_cut((string)$in['community'], 64) : (string)($old['community'] ?? ''),
        'api_id' => $s('api_id', 120),
        'api_secret' => (string)($in['api_secret'] ?? '') !== '' ? trim((string)$in['api_secret']) : (string)($old['api_secret'] ?? ''),
        'api_port' => (int)($in['api_port'] ?? 8006) ?: 8006,
        'api_verify' => !empty($in['api_verify']),
    ];
    if (!empty($in['api_clear'])) { $h['api_id'] = ''; $h['api_secret'] = ''; }
    if ($h['name'] === '') $h['name'] = $h['host'];
    if (!filter_var($h['host'], FILTER_VALIDATE_IP) && !preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $h['host'])) throw new RuntimeException('Invalid address.');
    if ($h['port'] < 1 || $h['port'] > 65535 || $h['api_port'] < 1 || $h['api_port'] > 65535) throw new RuntimeException('Invalid port.');
    if ($h['ver'] === 'v3') {
        if ($h['user'] === '' || !preg_match('/^[\w.@-]+$/', $h['user'])) throw new RuntimeException('Invalid SNMPv3 user name.');
        if (!in_array($h['auth_proto'], FGT_AUTH_PROTOS, true) || !in_array($h['priv_proto'], FGT_PRIV_PROTOS, true)) throw new RuntimeException('Unknown SNMPv3 protocol.');
        if (strlen($h['auth_pass']) < 8 || strlen($h['priv_pass']) < 8) throw new RuntimeException('The SNMPv3 passwords must be at least 8 characters.');
        $h['community'] = '';
    } else {
        if ($h['community'] === '' || !preg_match('/^[\x21-\x7e]{1,64}$/', $h['community'])) throw new RuntimeException('Enter the SNMP v2c community (printable characters, no spaces).');
        $h['auth_pass'] = $h['priv_pass'] = '';
    }
    if ($h['type'] !== 'proxmox') { $h['api_id'] = ''; $h['api_secret'] = ''; }
    if ($h['api_id'] !== '' && !preg_match('/^[\w.\-]+@[\w.\-]+![\w.\-]+$/', $h['api_id'])) throw new RuntimeException('The API token ID must look like user@realm!tokenname (e.g. linkportal@pve!monitor).');
    if ($h['api_id'] !== '' && !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $h['api_secret'])) throw new RuntimeException('The API token secret must be the UUID Proxmox showed when the token was created.');
    update_json(SNMPH_FILE, function ($d) use ($h) {
        $list = array_values(array_filter((array)($d['hosts'] ?? []), fn($x) => is_array($x) && ($x['id'] ?? '') !== $h['id']));
        if (count($list) >= 200) throw new RuntimeException('Too many hosts.');
        $list[] = $h;
        usort($list, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        $d['hosts'] = $list;
        return $d;
    });
    return $h['id'];
}
function snmph_delete(string $id): void {
    update_json(SNMPH_FILE, function ($d) use ($id) {
        $d['hosts'] = array_values(array_filter((array)($d['hosts'] ?? []), fn($x) => is_array($x) && ($x['id'] ?? '') !== $id));
        return $d;
    });
    $dir = snmph_dir($id, false);
    if (is_dir($dir)) { foreach (glob($dir . '/*') ?: [] as $f) @unlink($f); @rmdir($dir); }
}

function snmph_dir(string $id, bool $create = true): string {
    $dir = data_file('snmp-hosts/' . preg_replace('/[^a-z0-9]/', '', $id));
    if ($create && !is_dir($dir)) @mkdir($dir, 0750, true);
    return $dir;
}
function snmph_mock(): bool { return getenv('LINKPORTAL_SNMP_MOCK') === '1'; }

// ---------------------------------------------------------------------
//  SNMP
// ---------------------------------------------------------------------
function snmph_session(array $h) {
    if (!class_exists('SNMP')) throw new RuntimeException('The PHP extension snmp is missing (php-snmp). Run install.sh again.');
    $host = (strpos($h['host'], ':') !== false ? '[' . $h['host'] . ']' : $h['host']) . ':' . (int)$h['port'];
    if ($h['ver'] === 'v2c') $s = new SNMP(SNMP::VERSION_2c, $host, $h['community'], 1000000, 1);
    else {
        $s = new SNMP(SNMP::VERSION_3, $host, $h['user'], 1000000, 1);
        $s->setSecurity('authPriv', $h['auth_proto'], $h['auth_pass'], $h['priv_proto'], $h['priv_pass']);
    }
    $s->valueretrieval = SNMP_VALUE_PLAIN;
    $s->oid_output_format = SNMP_OID_OUTPUT_NUMERIC;
    $s->quick_print = true;
    $s->exceptions_enabled = 0;
    return $s;
}
/**
 * Som fgt_get, men tåler OID-er som agenten ikke har. Når én OID i en samlet GET mangler
 * (noSuchObject/noSuchInstance), avviser enkelte agenter hele pakken. Da spørres hver OID for seg,
 * og de som mangler blir null. Feiler den første (sysName) også, svarer ikke verten i det hele tatt.
 */
function snmph_get($s, array $oids): array {
    $r = @$s->get($oids);
    if ($r !== false) {
        $out = [];
        foreach ((array)$r as $k => $v) $out[ltrim((string)$k, '.')] = $v;
        $res = [];
        foreach ($oids as $o) { $v = $out[$o] ?? null; $res[$o] = (is_string($v) && preg_match('/^No Such|^NULL/i', $v)) ? null : $v; }
        return $res;
    }
    $err = (string)$s->getError();
    if (!preg_match('/No Such (Object|Instance)|noSuch/i', $err)) throw new RuntimeException('No response: ' . ($err ?: 'check the address, the SNMP credentials and that UDP 161 is allowed'));
    $res = [];
    foreach ($oids as $o) {
        $v = @$s->get($o);
        $res[$o] = ($v === false || (is_string($v) && preg_match('/^No Such|^NULL/i', $v))) ? null : $v;
    }
    return $res;
}
function snmph_num($v): ?float { return is_numeric($v) ? (float)$v : null; }

/** Én måling. Kaster unntak hvis verten ikke svarer. */
function snmph_poll(array $h): array {
    if (snmph_mock()) return snmph_mock_poll($h);
    $s = snmph_session($h);
    $num = 'snmph_num';
    // Alt hentes OID for OID ved behov: en agent som skjuler noe (view i snmpd.conf), skal ikke stoppe resten.
    $g = snmph_get($s, [OIDH_SYSNAME, OIDH_SYSDESCR, OIDH_SYSUP]);
    $o = snmph_get($s, [OIDH_HRUP, OIDH_CPUIDLE, OIDH_LOAD1, OIDH_LOAD5, OIDH_MEMTOT, OIDH_MEMAVAIL, OIDH_MEMBUF, OIDH_MEMCACHE]);
    if (count(array_filter($g, fn($x) => $x !== null)) + count(array_filter($o, fn($x) => $x !== null)) === 0)
        throw new RuntimeException('The agent answers, but shows nothing to this user – check the view (-V) for the user/community in snmpd.conf.');
    $memTot = $num($o[OIDH_MEMTOT]); $memAv = $num($o[OIDH_MEMAVAIL]);
    // «Brukt» minne = totalt − ledig − buffer − cache (som free/htop viser det)
    $memUsed = $memTot ? max(0, $memTot - (float)$memAv - (float)$num($o[OIDH_MEMBUF]) - (float)$num($o[OIDH_MEMCACHE])) : null;
    $m = [
        'sysname' => fgt_snmp_str($g[OIDH_SYSNAME] ?? ''), 'descr' => str_cut(fgt_snmp_str($g[OIDH_SYSDESCR] ?? ''), 200),
        'uptime' => (int)floor(((int)($o[OIDH_HRUP] ?? $g[OIDH_SYSUP] ?? 0)) / 100),
        'cpu' => $num($o[OIDH_CPUIDLE]) !== null ? (int)max(0, min(100, 100 - (int)$o[OIDH_CPUIDLE])) : null,
        'load' => $num($o[OIDH_LOAD1]) !== null ? round((float)$o[OIDH_LOAD1], 2) : null,
        'load5' => $num($o[OIDH_LOAD5]) !== null ? round((float)$o[OIDH_LOAD5], 2) : null,
        'mem_mb' => $memTot ? (int)round($memTot / 1024) : null, 'mem' => $memTot ? (int)round(100 * $memUsed / $memTot) : null,
    ];
    // Disker / filsystemer (bare faste disker; hopp over små systemmonteringer)
    $vols = [];
    $types = fgt_walk($s, OIDH_HRST . '.2');
    if ($types) {
        $descr = fgt_walk($s, OIDH_HRST . '.3'); $units = fgt_walk($s, OIDH_HRST . '.4'); $size = fgt_walk($s, OIDH_HRST . '.5'); $used = fgt_walk($s, OIDH_HRST . '.6');
        foreach ($types as $i => $t) {
            if (ltrim((string)$t, '.') !== OIDH_HRST_FIXED) continue;
            $u = (float)($units[$i] ?? 0); $sz = (float)($size[$i] ?? 0) * $u; $us = (float)($used[$i] ?? 0) * $u;
            $d = fgt_snmp_str($descr[$i] ?? '');
            if ($sz < 2 * 1024 ** 3 || preg_match('#^/(boot|run|dev|sys|proc|snap)|^/etc/|/docker/|^/var/lib/(docker|lxcfs)#', $d)) continue;
            $vols[] = ['name' => $d, 'size' => (int)$sz, 'used' => (int)$us];
        }
    }
    $m['vols'] = array_slice($vols, 0, 24);
    // Nettverk: sum av fysiske grensesnitt (lo, bro-/tap-/veth-grensesnitt for VM-er og containere telles ikke)
    $names = fgt_walk($s, OID_IF_NAME);
    $in = 0.0; $out = 0.0; $ifs = [];
    if ($names) {
        $ii = fgt_walk($s, OID_IF_IN); $io = fgt_walk($s, OID_IF_OUT); $op = fgt_walk($s, OID_IF_OPER);
        foreach ($names as $i => $n) {
            $n = (string)$n;
            if (preg_match('/^(lo|veth|tap|fwbr|fwln|fwpr|fwtap|docker|br-|virbr|vmbr\d+v|sit|tun|bond\d+\.|vmbr)/', $n)) continue;
            $ifs[$n] = ['up' => (int)($op[$i] ?? 2) === 1, 'in' => (string)($ii[$i] ?? '0'), 'out' => (string)($io[$i] ?? '0')];
        }
    }
    $m['ifs'] = $ifs;
    // Svarer bare på systemgruppen (navn, oppetid)? Da begrenser agenten hva brukeren får se – typisk
    // «view systemonly» i Debians standard-snmpd.conf. Meld det tydelig i stedet for tomme grafer.
    $m['limited'] = $m['cpu'] === null && $m['mem_mb'] === null && !$vols && !$ifs;
    if ($h['type'] === 'synology') $m += snmph_poll_synology($s);
    if ($h['type'] === 'proxmox' && preg_match('/(\d+\.\d+\.\d+-\d+-pve)/', $m['descr'], $k)) $m['kernel'] = $k[1];
    return $m;
}

function snmph_poll_synology($s): array {
    $g = snmph_get($s, [OIDS_SYSSTATUS, OIDS_TEMP, OIDS_POWER, OIDS_FANSYS, OIDS_FANCPU, OIDS_MODEL, OIDS_SERIAL, OIDS_VERSION, OIDS_UPGRADE]);
    $ok = fn($v) => $v === null ? null : (int)$v === 1;
    $r = ['syno' => [
        'status' => $ok($g[OIDS_SYSSTATUS]), 'power' => $ok($g[OIDS_POWER]), 'fan_sys' => $ok($g[OIDS_FANSYS]), 'fan_cpu' => $ok($g[OIDS_FANCPU]),
        'temp' => is_numeric($g[OIDS_TEMP]) ? (int)$g[OIDS_TEMP] : null,
        'model' => fgt_snmp_str($g[OIDS_MODEL] ?? ''), 'serial' => fgt_snmp_str($g[OIDS_SERIAL] ?? ''), 'dsm' => fgt_snmp_str($g[OIDS_VERSION] ?? ''),
        'upgrade' => $ok($g[OIDS_UPGRADE]),
    ]];
    $disks = [];
    $id = fgt_walk($s, OIDS_DISK . '.2');
    if ($id) {
        $model = fgt_walk($s, OIDS_DISK . '.3'); $st = fgt_walk($s, OIDS_DISK . '.5'); $tmp = fgt_walk($s, OIDS_DISK . '.6'); $nm = fgt_walk($s, OIDS_DISK . '.12');
        foreach ($id as $i => $x) $disks[] = ['id' => fgt_snmp_str($x), 'name' => fgt_snmp_str($nm[$i] ?? ''), 'model' => fgt_snmp_str($model[$i] ?? ''),
            'st' => (int)($st[$i] ?? 0), 'temp' => is_numeric($tmp[$i] ?? null) ? (int)$tmp[$i] : null];
    }
    $raids = [];
    $rn = fgt_walk($s, OIDS_RAID . '.2');
    if ($rn) {
        $rs = fgt_walk($s, OIDS_RAID . '.3'); $rf = fgt_walk($s, OIDS_RAID . '.4'); $rt = fgt_walk($s, OIDS_RAID . '.5');
        foreach ($rn as $i => $x) $raids[] = ['name' => fgt_snmp_str($x), 'st' => (int)($rs[$i] ?? 0), 'free' => (int)(float)($rf[$i] ?? 0), 'total' => (int)(float)($rt[$i] ?? 0)];
    }
    $r['syno']['disks'] = $disks; $r['syno']['raids'] = $raids;
    return $r;
}

// ---------------------------------------------------------------------
//  Proxmox API (valgfritt, skrivebeskyttet token)
// ---------------------------------------------------------------------
function pve_get(array $h, string $path) {
    $host = strpos($h['host'], ':') !== false ? '[' . $h['host'] . ']' : $h['host'];
    // Uten sertifikatkontroll låses forbindelsen til nøkkelen vi så første gang (tlspin.php)
    $pin = $h['api_verify'] ? [] : tls_pin_opts('pve:' . $h['id'], $h['host'], (int)$h['api_port']);
    $ch = curl_init("https://$host:{$h['api_port']}/api2/json$path");
    curl_setopt_array($ch, $pin + [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10, CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYPEER => (bool)$h['api_verify'], CURLOPT_SSL_VERIFYHOST => $h['api_verify'] ? 2 : 0, CURLOPT_NOPROXY => '*',
        CURLOPT_HTTPHEADER => ['Authorization: PVEAPIToken=' . $h['api_id'] . '=' . $h['api_secret'], 'Accept: application/json'],
        CURLOPT_USERAGENT => 'LinkPortal/1', CURLOPT_PROTOCOLS => CURLPROTO_HTTPS]);
    $body = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err = curl_error($ch); $errno = curl_errno($ch);
    curl_close($ch);
    if ($body === false && $pin) tls_pin_failed('pve:' . $h['id'], $errno, $h['name']);
    if ($body !== false && $pin) tls_pin_ok('pve:' . $h['id']);
    if ($body === false) throw new RuntimeException('Proxmox API unreachable: ' . $err);
    if ($code === 401) throw new RuntimeException('Proxmox API: token rejected (401) – check the token ID and secret.');
    if ($code === 403) throw new RuntimeException("Proxmox API: no permission for $path (403) – give the token the PVEAuditor role on /.");
    if ($code >= 400) throw new RuntimeException("Proxmox API: HTTP $code for $path");
    $j = json_decode((string)$body, true);
    return is_array($j) ? ($j['data'] ?? null) : null;
}

function pve_poll(array $h): array {
    if (snmph_mock()) return snmph_mock_pve($h);
    $ver = (array)pve_get($h, '/version');
    $nodes = [];
    foreach (array_slice((array)pve_get($h, '/nodes'), 0, 32) as $n) {
        $name = (string)($n['node'] ?? '');
        if ($name === '' || !preg_match('/^[\w.\-]+$/', $name)) continue;
        $node = ['name' => $name, 'online' => ($n['status'] ?? '') === 'online', 'cpu' => isset($n['cpu']) ? (int)round(100 * (float)$n['cpu']) : null,
                 'mem' => !empty($n['maxmem']) ? (int)round(100 * (float)$n['mem'] / (float)$n['maxmem']) : null, 'uptime' => (int)($n['uptime'] ?? 0),
                 'updates' => null, 'zfs' => [], 'pve' => ''];
        if ($node['online']) {
            try { $node['updates'] = count((array)pve_get($h, "/nodes/$name/apt/update")); } catch (Throwable $e) { /* mangler Sys.Audit eller ingen repo-tilgang */ }
            try { foreach ((array)pve_get($h, "/nodes/$name/disks/zfs") as $z) $node['zfs'][] = ['name' => (string)($z['name'] ?? ''), 'health' => strtoupper((string)($z['health'] ?? '')), 'size' => (int)($z['size'] ?? 0), 'alloc' => (int)($z['alloc'] ?? 0)]; } catch (Throwable $e) { /* ingen ZFS */ }
            try { $st = (array)pve_get($h, "/nodes/$name/status"); $node['pve'] = (string)($st['pveversion'] ?? ''); } catch (Throwable $e) { }
        }
        $nodes[] = $node;
    }
    $vms = [];
    foreach ((array)pve_get($h, '/cluster/resources?type=vm') as $v) {
        if (!empty($v['template'])) continue;
        $vms[] = ['id' => (int)($v['vmid'] ?? 0), 'name' => str_cut((string)($v['name'] ?? ''), 80), 'type' => ($v['type'] ?? '') === 'lxc' ? 'lxc' : 'qemu',
                  'node' => (string)($v['node'] ?? ''), 'status' => (string)($v['status'] ?? 'unknown'),
                  'cpu' => isset($v['cpu']) ? round(100 * (float)$v['cpu'], 1) : null, 'mem' => !empty($v['maxmem']) ? (int)round(100 * (float)$v['mem'] / (float)$v['maxmem']) : null,
                  'maxmem' => (int)($v['maxmem'] ?? 0), 'uptime' => (int)($v['uptime'] ?? 0)];
    }
    usort($vms, fn($a, $b) => $a['id'] <=> $b['id']);
    // Hvilken klynge og hvilken node er dette? (brukes når flere noder i samme klynge er lagt til)
    $cluster = ''; $local = '';
    try {
        foreach ((array)pve_get($h, '/cluster/status') as $c) {
            if (($c['type'] ?? '') === 'cluster') $cluster = (string)($c['name'] ?? '');
            if (($c['type'] ?? '') === 'node' && !empty($c['local'])) $local = (string)($c['name'] ?? '');
        }
    } catch (Throwable $e) { /* uten tilgang: behandles som en enkelt vert */ }
    return ['cluster' => $cluster, 'local' => $local, 'version' => (string)($ver['version'] ?? ''), 'release' => (string)($ver['release'] ?? ''), 'nodes' => $nodes, 'vms' => array_slice($vms, 0, 500)];
}

// ---------------------------------------------------------------------
//  Simulerte data (LINKPORTAL_SNMP_MOCK=1, kan ikke slås på fra nett)
// ---------------------------------------------------------------------
function snmph_mock_poll(array $h): array {
    $t = microtime(true); $seed = crc32($h['id']);
    $wave = fn($p, $a) => (sin($t / $p + $seed) + 1) / 2 * $a;
    $ctr = fn($a) => (string)(int)($a * $t);
    $m = ['sysname' => strtoupper($h['name']), 'uptime' => 1900000 + $seed % 100000, 'cpu' => (int)(4 + $wave(30, 25)), 'load' => round(0.3 + $wave(40, 1.5), 2), 'load5' => 0.6,
          'mem_mb' => $h['type'] === 'proxmox' ? 128 * 1024 : 8192, 'mem' => (int)($h['type'] === 'proxmox' ? 61 + $wave(90, 6) : 34 + $wave(90, 5)),
          'ifs' => ['eth0' => ['up' => true, 'in' => $ctr(2.1e6), 'out' => $ctr(6e5)], 'eth1' => ['up' => true, 'in' => $ctr(4e5), 'out' => $ctr(9e5)]]];
    if ($h['type'] === 'synology') {
        $m['descr'] = 'Linux ' . $h['name'] . ' 4.4.302+ #72806 SMP x86_64';
        $m['vols'] = [['name' => '/volume1', 'size' => 16 * 1024 ** 4, 'used' => (int)(11.2 * 1024 ** 4)], ['name' => '/volume2', 'size' => 4 * 1024 ** 4, 'used' => (int)(1.1 * 1024 ** 4)]];
        $degr = $seed % 2 === 0;
        $m['syno'] = ['status' => true, 'power' => true, 'fan_sys' => true, 'fan_cpu' => true, 'temp' => 41 + $seed % 5, 'model' => 'DS923+', 'serial' => '22A0PDN' . ($seed % 9000 + 1000),
            'dsm' => 'DSM 7.2-64570 Update 3', 'upgrade' => true,
            'disks' => [['id' => 'Disk 1', 'name' => 'sata1', 'model' => 'HAT5300-8T', 'st' => 1, 'temp' => 36], ['id' => 'Disk 2', 'name' => 'sata2', 'model' => 'HAT5300-8T', 'st' => 1, 'temp' => 37],
                        ['id' => 'Disk 3', 'name' => 'sata3', 'model' => 'HAT5300-8T', 'st' => $degr ? 5 : 1, 'temp' => 38], ['id' => 'Disk 4', 'name' => 'sata4', 'model' => 'HAT5300-4T', 'st' => 1, 'temp' => 35]],
            'raids' => [['name' => 'Volume 1', 'st' => $degr ? 11 : 1, 'free' => (int)(4.8 * 1024 ** 4), 'total' => 16 * 1024 ** 4], ['name' => 'Volume 2', 'st' => 1, 'free' => (int)(2.9 * 1024 ** 4), 'total' => 4 * 1024 ** 4]]];
    } else {
        $m['descr'] = 'Linux ' . $h['name'] . ' 6.8.12-4-pve #1 SMP PREEMPT_DYNAMIC PMX 6.8.12-4 x86_64';
        $m['kernel'] = '6.8.12-4-pve';
        $m['vols'] = [['name' => '/', 'size' => 94 * 1024 ** 3, 'used' => 21 * 1024 ** 3], ['name' => '/rpool/data', 'size' => 1800 * 1024 ** 3, 'used' => 730 * 1024 ** 3]];
    }
    return $m;
}
function snmph_mock_pve(array $h): array {
    $vm = fn($id, $n, $type, $st, $cpu, $mem) => ['id' => $id, 'name' => $n, 'type' => $type, 'node' => strtolower($h['name']), 'status' => $st, 'cpu' => $st === 'running' ? $cpu : null, 'mem' => $st === 'running' ? $mem : null, 'maxmem' => 8 * 1024 ** 3, 'uptime' => $st === 'running' ? 600000 + $id * 100 : 0];
    return ['version' => '8.3.2', 'release' => '8.3', 'nodes' => [['name' => strtolower($h['name']), 'online' => true, 'cpu' => 14, 'mem' => 63, 'uptime' => 1900000, 'updates' => 17,
            'zfs' => [['name' => 'rpool', 'health' => 'ONLINE', 'size' => 1900 * 1024 ** 3, 'alloc' => 750 * 1024 ** 3]], 'pve' => 'pve-manager/8.3.2/3e76eec21c4a14a7']],
            'vms' => [$vm(100, 'scrypted', 'lxc', 'running', 6.2, 41), $vm(101, 'unifi-protect', 'qemu', 'running', 11.5, 72), $vm(102, 'homeassistant', 'qemu', 'running', 2.1, 38),
                      $vm(110, 'win11-lab', 'qemu', 'stopped', 0, 0), $vm(120, 'pihole', 'lxc', 'running', 0.4, 22)]];
}

// ---------------------------------------------------------------------
//  Innsamling (fra bin/snmp-collect.php)
// ---------------------------------------------------------------------
function snmph_state(string $id): array {
    $f = snmph_dir($id, false) . '/state.json';
    return is_file($f) ? (array)json_decode((string)file_get_contents($f), true) : [];
}

/** Er DSM-/RAID-/disk-/vifte-status i orden? Liste med problemer (tekst, nivå) */
function snmph_problems(array $v): array {
    $p = [];
    if (empty($v['ok'])) return [['No answer over SNMP' . (!empty($v['error']) ? ': ' . $v['error'] : ''), 'dn']];
    if ($sy = $v['syno'] ?? null) {
        if ($sy['status'] === false) $p[] = ['System status: failed', 'dn'];
        if ($sy['power'] === false) $p[] = ['Power supply failed', 'dn'];
        if ($sy['fan_sys'] === false || $sy['fan_cpu'] === false) $p[] = ['Fan failed', 'dn'];
        foreach ($sy['raids'] ?? [] as $r) if ($r['st'] === 11 || $r['st'] === 12) $p[] = [$r['name'] . ': ' . SYNO_RAID[$r['st']], 'dn'];
            elseif ($r['st'] !== 1 && isset(SYNO_RAID[$r['st']])) $p[] = [$r['name'] . ': ' . SYNO_RAID[$r['st']], 'wn'];
        foreach ($sy['disks'] ?? [] as $d) if (in_array($d['st'], [4, 5], true)) $p[] = [$d['id'] . ': ' . SYNO_DISK[$d['st']], 'dn'];
        if ($sy['upgrade']) $p[] = ['DSM update available', 'wn'];
    }
    if ($pv = $v['pve'] ?? null) {
        foreach ($pv['nodes'] as $n) {
            if (!$n['online']) $p[] = ["Node {$n['name']} offline", 'dn'];
            foreach ($n['zfs'] as $z) if ($z['health'] !== '' && $z['health'] !== 'ONLINE') $p[] = ["ZFS {$z['name']}: {$z['health']}", 'dn'];
            if ($n['updates']) $p[] = ["{$n['updates']} package updates on {$n['name']}", 'wn'];
        }
    }
    if (!empty($v['limited'])) $p[] = ['SNMP only shows the system group – CPU, memory, disks and network are hidden by the agent (snmpd view “systemonly”)', 'wn'];
    if (!empty($v['pve_error'])) $p[] = ['Proxmox API: ' . $v['pve_error'], 'wn'];
    foreach ($v['vols'] ?? [] as $x) if ($x['size'] > 0 && $x['used'] / $x['size'] >= 0.9) $p[] = [$x['name'] . ' is ' . (int)round(100 * $x['used'] / $x['size']) . ' % full', $x['used'] / $x['size'] >= 0.95 ? 'dn' : 'wn'];
    return $p;
}

/**
 * En lesing som får tidsavbrudd midt i, gir tomme tabeller eller verdier. Det betyr ikke at en degradert RAID er
 * i orden igjen. Mangler noe som fantes sist, beholdes forrige verdi i inntil SNMPH_HOLD målinger på rad.
 */
const SNMPH_HOLD = 5;
function snmph_hold(array $new, array $old): array {
    $was = (array)($old['hold'] ?? []); $hold = [];
    $keep = function (string $k) use ($was, &$hold): bool { $hold[$k] = (int)($was[$k] ?? 0) + 1; return $hold[$k] < SNMPH_HOLD; };
    if (!empty($old['vols']) && empty($new['vols']) && $keep('vols')) $new['vols'] = $old['vols'];
    if (isset($new['syno'], $old['syno'])) {
        $n = &$new['syno']; $o = $old['syno'];
        foreach (['raids' => 'name', 'disks' => 'id'] as $k => $key) {
            if (empty($o[$k])) continue;
            $known = array_column($o[$k], 'st', $key);
            // Tom tabell, eller en rad som har mistet statusen sin (statuskolonnen fikk tidsavbrudd)
            $lost = empty($n[$k]) || array_filter($n[$k], fn($r) => $r['st'] === 0 && !empty($known[$r[$key]]));
            if ($lost && $keep($k)) $n[$k] = $o[$k];
        }
        foreach (['status', 'power', 'fan_sys', 'fan_cpu', 'upgrade', 'temp'] as $k) if (($o[$k] ?? null) !== null && $n[$k] === null && $keep($k)) $n[$k] = $o[$k];
        foreach (['model', 'serial', 'dsm'] as $k) if (($o[$k] ?? '') !== '' && $n[$k] === '') $n[$k] = $o[$k];
        unset($n);
    }
    $new['hold'] = $hold;
    return $new;
}

/**
 * Proxmox-klynge der flere noder er lagt til: API-et på hver node viser hele klyngen, så hver vert her får bare
 * sin egen node. Noder som ikke er lagt til, vises under den første verten («owner»). Ellers: alt.
 */
function snmph_scope(array $h, array $pve): array {
    $nodes = (array)($pve['nodes'] ?? []); $vms = (array)($pve['vms'] ?? []);
    $r = ['owner' => $h['id'], 'nodes' => $nodes, 'vms' => $vms];
    $cl = (string)($pve['cluster'] ?? ''); $me = (string)($pve['local'] ?? '');
    if ($cl === '' || $me === '') return $r;
    $names = array_column($nodes, 'name'); $claimed = [$h['id'] => $me];
    foreach (snmph_hosts() as $id => $x) {
        if ($id === $h['id'] || $x['type'] !== 'proxmox') continue;
        $p = snmph_state((string)$id)['pve'] ?? null;
        // Samme klynge = samme navn og kjenner hverandres node (to klynger kan hete det samme)
        if (!$p || ($p['cluster'] ?? '') !== $cl || !in_array($p['local'] ?? '', $names, true) || !in_array($me, array_column((array)$p['nodes'], 'name'), true)) continue;
        $claimed[(string)$id] = (string)$p['local'];
    }
    if (count($claimed) < 2) return $r;
    $first = [];   // node → verten som viser den (laveste id hvis samme node er lagt til to ganger)
    ksort($claimed, SORT_STRING);
    foreach ($claimed as $id => $n) $first[$n] ??= (string)$id;
    $owner = (string)array_key_first($claimed);
    $mine = fn(string $n) => ($first[$n] ?? $owner) === $h['id'];
    return ['owner' => $owner, 'nodes' => array_values(array_filter($nodes, fn($n) => $mine($n['name']))), 'vms' => array_values(array_filter($vms, fn($v) => $mine($v['node'])))];
}

/** Hent én vert, skriv state/historikk/hendelser. Returnerer hendelsene. */
function snmph_collect(array $h): array {
    $dir = snmph_dir($h['id']);
    $old = snmph_state($h['id']);
    $now = time();
    $v = ['id' => $h['id'], 'ts' => $now, 'ok' => false];
    try {
        $m = snmph_hold(snmph_poll($h), $old);
        $dt = $now - (int)($old['ts'] ?? 0);
        $in = null; $out = null;
        if (!empty($old['raw']) && $dt > 0 && $dt < 600) {
            foreach ($m['ifs'] as $n => $i) {
                if (!isset($old['raw'][$n])) continue;
                $a = fgt_rate($i['in'], (string)$old['raw'][$n][0], (float)$dt); $b = fgt_rate($i['out'], (string)$old['raw'][$n][1], (float)$dt);
                if ($a !== null) $in = (int)$in + $a;
                if ($b !== null) $out = (int)$out + $b;
            }
        }
        $v = array_merge($v, $m, ['ok' => true, 'in' => $in, 'out' => $out, 'raw' => array_map(fn($i) => [$i['in'], $i['out']], $m['ifs'])]);
        unset($v['ifs']);
        $v['if_up'] = count(array_filter($m['ifs'], fn($i) => $i['up'])); $v['if_n'] = count($m['ifs']);
    } catch (Throwable $e) {
        $v['error'] = $e->getMessage();
    }
    if ($v['ok'] && $h['type'] === 'proxmox' && $h['api_id'] !== '') {
        // API-et hentes hvert 5. minutt (oppdateringslisten er tung); ellers brukes forrige svar
        if (empty($old['pve']) || ($old['pve_ts'] ?? 0) < $now - 290 || snmph_mock()) {
            try { $v['pve'] = pve_poll($h); $v['pve_ts'] = $now; }
            catch (Throwable $e) { $v['pve_error'] = $e->getMessage(); if (!empty($old['pve'])) { $v['pve'] = $old['pve']; $v['pve_ts'] = (int)($old['pve_ts'] ?? 0); } }
        } else { $v['pve'] = $old['pve']; $v['pve_ts'] = $old['pve_ts']; }
    }
    if (!$v['ok']) {   // svarer ikke: husk det som var kjent (VM-listen til overvåkingen, versjon og modell)
        foreach (['syno', 'kernel', 'hold'] as $k) if (isset($old[$k])) $v[$k] = $old[$k];
        if ($h['api_id'] !== '' && !empty($old['pve'])) { $v['pve'] = $old['pve']; $v['pve_ts'] = (int)($old['pve_ts'] ?? 0); }
    }
    // VM-er som har vært i gang minst én gang (bare de overvåkes – maler og maskiner som alltid står av, gir ikke alarm)
    $v['vm_seen'] = (array)($old['vm_seen'] ?? []);
    if (isset($v['pve'])) {
        $ids = array_column($v['pve']['vms'], 'id');
        foreach ($v['pve']['vms'] as $x) if ($x['status'] === 'running') $v['vm_seen'][(string)$x['id']] = 1;
        $v['vm_seen'] = array_intersect_key($v['vm_seen'], array_flip(array_map('strval', $ids)));
    }
    // Historikk: ett punkt i minuttet
    $row = ['t' => $now, 'ok' => $v['ok'] ? 1 : 0];
    if ($v['ok']) $row += ['cpu' => $v['cpu'], 'mem' => $v['mem'], 'load' => $v['load'], 'in' => $v['in'], 'out' => $v['out'], 'temp' => $v['syno']['temp'] ?? null,
                           'vr' => isset($v['pve']) ? count(array_filter($v['pve']['vms'], fn($x) => $x['status'] === 'running')) : null];
    file_put_contents($dir . '/' . date('Ymd', $now) . '.jsonl', json_encode($row) . "\n", FILE_APPEND | LOCK_EX);

    // Hendelser
    $ev = [];
    $log = function (string $l, string $m) use (&$ev, $now) { $ev[] = ['t' => $now, 'l' => $l, 'm' => $m]; };
    if ($old) {
        if (($old['ok'] ?? null) !== $v['ok']) $log($v['ok'] ? 'ok' : 'dn', $v['ok'] ? 'Responding to SNMP again' : 'Not responding to SNMP: ' . ($v['error'] ?? ''));
        if ($v['ok'] && !empty($old['ok'])) {
            if (isset($old['uptime']) && $v['uptime'] + 120 < $old['uptime']) $log('wn', 'The host has restarted');
            $so = $old; $sv = $v;
            foreach ([&$so, &$sv] as &$x) if (isset($x['pve'])) { $sc = snmph_scope($h, $x['pve']); $x['pve']['nodes'] = $sc['nodes']; $x['pve']['vms'] = $sc['vms']; }
            unset($x);
            $was = array_column(snmph_problems($so), 1, 0); $is = array_column(snmph_problems($sv), 1, 0);
            foreach ($is as $t => $l) if (!isset($was[$t]) && !str_starts_with($t, 'Proxmox API')) $log($l, $t);
            foreach ($was as $t => $l) if (!isset($is[$t]) && !str_starts_with($t, 'Proxmox API') && !preg_match('/ package updates on | % full$/', $t)) $log('ok', "Cleared: $t");
            $ov = $old['syno']['dsm'] ?? ($old['pve']['version'] ?? ''); $nv = $v['syno']['dsm'] ?? ($v['pve']['version'] ?? '');
            if ($ov !== '' && $nv !== '' && $ov !== $nv) $log('info', 'New version: ' . $nv);
            if (isset($old['pve'], $v['pve'])) {
                $os = array_column($so['pve']['vms'], 'status', 'id'); $names = array_column($sv['pve']['vms'], 'name', 'id');
                foreach (array_column($sv['pve']['vms'], 'status', 'id') as $vid => $st) if (isset($os[$vid]) && $os[$vid] !== $st) $log($st === 'running' ? 'ok' : 'wn', "VM $vid {$names[$vid]}: {$os[$vid]} → $st");
            }
        }
    } else $log('info', 'History started');
    if ($ev) file_put_contents($dir . '/events.jsonl', implode("\n", array_map('json_encode', $ev)) . "\n", FILE_APPEND | LOCK_EX);
    foreach ($ev as $e) lplog('snmp', ['ok' => 'ok', 'dn' => 'err', 'wn' => 'warn'][$e['l']] ?? 'info', $h['name'] . ': ' . $e['m'], ['host' => $h['id']]);
    // Rydd
    $limit = date('Ymd', $now - SNMPH_DAYS * 86400);
    foreach (glob($dir . '/2*.jsonl') ?: [] as $f) if (basename($f, '.jsonl') < $limit) @unlink($f);
    $ef = $dir . '/events.jsonl';
    if (is_file($ef) && filesize($ef) > 300000) file_put_contents($ef, implode("\n", array_slice(file($ef, FILE_IGNORE_NEW_LINES) ?: [], -2000)) . "\n", LOCK_EX);
    $tmp = $dir . '/state.json.tmp';
    file_put_contents($tmp, json_encode($v, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR));
    @chmod($tmp, 0640); @rename($tmp, $dir . '/state.json');
    return $ev;
}

// ---------------------------------------------------------------------
//  Til nettsiden
// ---------------------------------------------------------------------
/** Kort oversikt for forsiden og Fleet (ingen hemmeligheter, ingen rådata) */
function snmph_view(array $h): array {
    $v = snmph_state($h['id']);
    if (isset($v['pve'])) { $sc = snmph_scope($h, $v['pve']); $v['pve']['nodes'] = $sc['nodes']; $v['pve']['vms'] = $sc['vms']; }
    $probs = $v ? snmph_problems($v) : [];
    $lvl = !$v ? 'unknown' : (in_array('dn', array_column($probs, 1), true) ? 'dn' : ($probs ? 'wn' : 'ok'));
    $out = ['id' => $h['id'], 'type' => $h['type'], 'name' => $h['name'], 'site' => (string)($h['site'] ?? ''), 'host' => $h['host'],
            'ok' => !empty($v['ok']), 'ts' => (int)($v['ts'] ?? 0), 'stale' => ($v['ts'] ?? 0) < time() - 300, 'error' => (string)($v['error'] ?? ''),
            'level' => $lvl, 'problems' => array_map(fn($p) => ['t' => $p[0], 'l' => $p[1]], $probs),
            'cpu' => $v['cpu'] ?? null, 'mem' => $v['mem'] ?? null, 'mem_mb' => $v['mem_mb'] ?? null, 'load' => $v['load'] ?? null, 'uptime' => $v['uptime'] ?? null,
            'in' => $v['in'] ?? null, 'out' => $v['out'] ?? null, 'sysname' => $v['sysname'] ?? '', 'vols' => $v['vols'] ?? [], 'api' => $h['type'] === 'proxmox' && $h['api_id'] !== ''];
    if ($sy = $v['syno'] ?? null) {
        $out['model'] = $sy['model']; $out['version'] = $sy['dsm']; $out['serial'] = $sy['serial']; $out['temp'] = $sy['temp']; $out['upgrade'] = $sy['upgrade'];
        $out['raids'] = array_map(fn($r) => ['name' => $r['name'], 'st' => SYNO_RAID[$r['st']] ?? 'unknown', 'ok' => $r['st'] === 1, 'free' => $r['free'], 'total' => $r['total']], $sy['raids']);
        $out['disks'] = array_map(fn($d) => ['id' => $d['id'], 'model' => $d['model'], 'st' => SYNO_DISK[$d['st']] ?? 'unknown', 'ok' => in_array($d['st'], [1, 2], true), 'temp' => $d['temp']], $sy['disks']);
    }
    if ($pv = $v['pve'] ?? null) {
        $out['version'] = $pv['version'] !== '' ? 'Proxmox VE ' . $pv['version'] : '';
        $out['model'] = count($pv['nodes']) > 1 ? count($pv['nodes']) . '-node cluster' : (($pv['cluster'] ?? '') !== '' ? 'Cluster ' . $pv['cluster'] : '');
    }
    if (($pv = $v['pve'] ?? null) && !empty($v['ok'])) {   // gamle VM-tall vises ikke som om de er ferske
        $out['nodes'] = $pv['nodes'];
        $out['vms'] = $pv['vms'];
        $out['vm_run'] = count(array_filter($pv['vms'], fn($x) => $x['status'] === 'running'));
        $out['vm_n'] = count($pv['vms']);
        $out['updates'] = array_sum(array_map(fn($n) => (int)$n['updates'], $pv['nodes']));
    }
    if (!isset($v['pve']) && $h['type'] === 'proxmox') {
        $out['model'] = 'Proxmox VE'; $out['version'] = !empty($v['kernel']) ? 'kernel ' . $v['kernel'] : '';
    }
    return $out;
}

/** Historikk til detaljvinduet (samme form som fgt_history: series med t og verdier) */
function snmph_history(string $id, int $seconds, int $points = 360): array {
    $dir = snmph_dir($id, false); $since = time() - $seconds; $rows = [];
    for ($t = $since - 86400; $t <= time() + 60; $t += 86400) {
        $f = $dir . '/' . date('Ymd', $t) . '.jsonl';
        if (!is_file($f)) continue;
        foreach (file($f, FILE_IGNORE_NEW_LINES) ?: [] as $l) { $r = json_decode($l, true); if (is_array($r) && $r['t'] >= $since) $rows[] = $r; }
    }
    $step = max(60, (int)ceil($seconds / $points / 60) * 60);
    $b = [];
    foreach ($rows as $r) $b[intdiv($r['t'], $step)][] = $r;
    $keys = ['cpu', 'mem', 'load', 'in', 'out', 'temp', 'vr'];
    $s = ['t' => [], 'ok' => []] + array_fill_keys($keys, []);
    for ($k = intdiv($since, $step) + 1; $k <= intdiv(time(), $step); $k++) {
        $s['t'][] = $k * $step;
        $g = $b[$k] ?? [];
        $s['ok'][] = $g ? (int)min(array_column($g, 'ok')) : null;
        foreach ($keys as $key) {
            $vals = array_filter(array_column($g, $key), fn($x) => $x !== null);
            $s[$key][] = $vals ? round(array_sum($vals) / count($vals), 2) : null;
        }
    }
    return ['series' => $s, 'step' => $step, 'samples' => count($rows)];
}
function snmph_events(string $id, int $since, int $max = 200): array {
    $f = snmph_dir($id, false) . '/events.jsonl';
    if (!is_file($f)) return [];
    $out = [];
    foreach (array_reverse(file($f, FILE_IGNORE_NEW_LINES) ?: []) as $l) {
        $e = json_decode($l, true);
        if (!is_array($e)) continue;
        if ($e['t'] < $since || count($out) >= $max) break;
        $out[] = $e;
    }
    return $out;
}

/** Test fra admin: ett SNMP-kall (og API-et for Proxmox) */
function snmph_test(array $h): string {
    $m = snmph_poll($h);
    $txt = ($m['sysname'] ?: 'Unknown name') . ' · ' . ($m['syno']['model'] ?? '') . ' ' . ($m['syno']['dsm'] ?? ($m['kernel'] ?? '')) . ' · CPU ' . ($m['cpu'] ?? '–') . ' % · ' . count($m['vols']) . ' volumes';
    if (!empty($m['limited'])) $txt .= ' · NOTE: the agent only answers for the system group (name and uptime). Give the SNMP user the full tree in snmpd.conf – see “Set up SNMP” below.';
    $isPve = (bool)preg_match('/-pve\b/', $m['descr'] ?? '');
    if ($h['type'] === 'synology' && $isPve) $txt .= ' · NOTE: this host runs a Proxmox kernel – change the type to Proxmox VE.';
    elseif ($h['type'] === 'synology' && empty($m['syno']['model'])) $txt .= ' · NOTE: no Synology MIB values – is this a Synology with SNMP enabled in DSM?';
    if ($h['type'] === 'proxmox' && !$isPve && !empty($m['descr'])) $txt .= ' · NOTE: the kernel does not look like Proxmox (' . str_cut((string)$m['descr'], 60) . ').';
    if ($h['type'] === 'proxmox' && $h['api_id'] !== '') {
        try { $p = pve_poll($h); $txt .= ' · API: Proxmox VE ' . $p['version'] . ', ' . count($p['nodes']) . ' node(s), ' . count($p['vms']) . ' VMs/containers'; }
        catch (Throwable $e) { $txt .= ' · API failed: ' . $e->getMessage(); }
    }
    return trim(preg_replace('/\s+/', ' ', $txt));
}
