<?php
// Kilde: nettverksskann (nmap + Nuclei, bin/scan.php)
declare(strict_types=1);
require_once __DIR__ . '/../scanner.php';

/** Åpne porter som i seg selv er et funn (klartekst/fjernstyring uten kryptering) */
const NET_RISKY_PORTS = [
    23 => ['high', 'Telnet is open', 'Telnet sends passwords in clear text. Turn it off and use SSH.'],
    21 => ['medium', 'FTP is open', 'FTP sends passwords in clear text. Use SFTP/FTPS.'],
    512 => ['high', 'rexec is open', 'Old service without encryption. Turn it off.'],
    513 => ['high', 'rlogin is open', 'Old service without encryption. Turn it off.'],
    514 => ['medium', 'rsh/syslog is open', 'Check whether rsh is running – if so, turn it off.'],
    5900 => ['medium', 'VNC is open', 'VNC should only be reachable via VPN and with a strong password.'],
    161 => ['low', 'SNMP responds', 'Use SNMPv3 and restrict who can query.'],
    1900 => ['low', 'UPnP/SSDP is open', 'UPnP should be off on servers and network equipment.'],
];

sec_register_source([
    'id' => 'net', 'label' => 'Network scan', 'icon' => 'pulse',
    'enabled' => fn() => scan_enabled(),
    'version' => fn() => (int)@filemtime(scan_dir() . '/latest.json'),
    'status' => function () {
        $s = scan_summary();
        if (!$s) return [];
        return ['text' => $s['running'] ? 'Scanning now' : ($s['finished'] ? 'Last ' . scan_fmt_time($s['finished']) . ' · ' . (int)$s['hosts'] . ' hosts' : 'Not scanned yet'),
                'level' => $s['running'] ? 'wn' : ($s['finished'] && $s['finished'] > time() - 3 * 86400 ? 'ok' : 'wn'), 'link' => 'security.php?t=net'];
    },
    'collect' => function (?string $only) {
        $l = scan_read('latest.json');
        if (!$l) return null;
        $assets = []; $findings = [];
        foreach ((array)$l['hosts'] as $ip => $h) {
            $assets[] = ['ref' => (string)$ip, 'ips' => [(string)$ip], 'hostnames' => $h['name'] !== '' ? [$h['name']] : [],
                         'data' => ['ports' => $h['ports'], 'target' => $h['target']], 'seen' => (int)$l['finished']];
            foreach ($h['ports'] as $p) {
                if (!isset(NET_RISKY_PORTS[(int)$p['port']]) || ($p['proto'] ?? 'tcp') !== 'tcp') continue;
                [$sev, $title, $fix] = NET_RISKY_PORTS[(int)$p['port']];
                $findings[] = ['key' => "port:$ip:{$p['port']}", 'ref' => (string)$ip, 'title' => $title, 'severity' => $sev, 'kind' => 'port',
                               'detail' => trim("Port {$p['port']}/tcp · {$p['service']} {$p['version']}"), 'fix' => $fix, 'where' => "$ip:{$p['port']}"];
            }
        }
        foreach ((array)$l['findings'] as $f) {
            $findings[] = ['key' => $f['key'], 'ref' => $f['ip'] !== '' ? $f['ip'] : (string)parse_url('x://' . preg_replace('#^\w+://#', '', $f['matched']), PHP_URL_HOST),
                           'title' => $f['name'], 'severity' => $f['severity'], 'cves' => $f['cve'], 'detail' => $f['description'], 'fix' => $f['remediation'],
                           'kind' => 'net', 'where' => $f['matched'], 'refs' => $f['refs']];
        }
        $ranges = array_filter(array_map(fn($t) => scan_cidr_range((string)$t['cidr']), (array)$l['targets']));
        return ['ran' => (int)$l['finished'], 'assets' => $assets, 'findings' => $findings,
                'covers' => function (string $ref) use ($ranges) {   // funn forsvinner bare for adresser som ble skannet nå
                    $n = ip2long($ref);
                    if ($n === false) return false;
                    foreach ($ranges as $r) if ($n >= $r[0] && $n <= $r[1]) return true;
                    return false;
                }];
    },
]);
