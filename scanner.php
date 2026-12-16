<?php
// Link Portal – sårbarhetsskanner: felles for admin (PHP-FPM) og kjøringen (bin/scan.php).
// Skanningen kjører ALDRI i PHP-FPM: admin skriver bare oppsett og en trigger-fil, og en egen
// systemd-tjeneste (linkportal-scan) med egen bruker gjør jobben med nmap og Nuclei.
declare(strict_types=1);
require_once __DIR__ . '/vuln.php';

const SCAN_SEVERITIES  = ['critical', 'high', 'medium', 'low'];
const SCAN_MAX_ADDRS   = 4096;      // største mål: /20
const SCAN_KEEP_RUNS   = 20;
const SCAN_SEV_NO      = ['critical' => 'Critical', 'high' => 'High', 'medium' => 'Medium', 'low' => 'Low', 'info' => 'Info'];
const SCAN_WEEKDAYS    = [1 => 'Monday', 2 => 'Tuesday', 3 => 'Wednesday', 4 => 'Thursday', 5 => 'Friday', 6 => 'Saturday', 7 => 'Sunday'];

/** Oppsett skrevet av install.sh (finnes bare når skanneren er installert) */
function scan_install(): ?array {
    $c = read_json('scanner.json', []);
    return empty($c['dir']) ? null : $c;
}
function scan_enabled(): bool { return scan_install() !== null; }
function scan_dir(): string { return rtrim((string)(scan_install()['dir'] ?? '/var/lib/linkportal-scan'), '/'); }

function scan_read(string $file): ?array {
    $f = scan_dir() . '/' . $file;
    if (!is_file($f)) return null;
    $d = json_decode((string)@file_get_contents($f), true);
    return is_array($d) ? $d : null;
}

function scan_config(): array {
    $c = read_json('scan.json', []);
    return [
        'targets'  => array_values(array_filter($c['targets'] ?? [], 'is_array')),
        'schedule' => array_merge(['mode' => 'daily', 'hour' => 2, 'weekday' => 7, 'set_at' => time()], (array)($c['schedule'] ?? [])),
        'options'  => array_merge(['rate' => 300, 'top_ports' => 1000, 'default_login' => false, 'scope' => 'known'], (array)($c['options'] ?? [])),
    ];
}
function scan_save_config(array $c): void { write_json('scan.json', $c); }
/** Stopp en skanning som kjører: runneren ser etter denne filen og avslutter nmap/Nuclei */
function scan_stop(): void {
    $f = data_file('scan-stop.trigger');
    file_put_contents($f, (string)time());
    @chmod($f, 0640);
}
const SCAN_SCOPES = [
    'known' => ['Known vulnerabilities (recommended)', 'CVEs, CISA KEV, vulnerabilities, exposed files and misconfiguration. Typically 5–20 min.'],
    'smart' => ['Smart (fastest)', 'Detects the technology on each web port and only runs templates for it (Nuclei -as). Often under 5 min, but checks fewer things.'],
    'all'   => ['Everything (thorough)', 'All templates from low severity and up. Can take several hours on many ports.'],
];

function scan_trigger(): void { @file_put_contents(data_file('scan-now.trigger'), date('c') . "\n"); }

/** IPv4 CIDR → [start, slutt] som heltall */
function scan_cidr_range(string $cidr): ?array {
    if (!preg_match('#^(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?$#', trim($cidr), $m)) return null;
    $ip = ip2long($m[1]);
    $p = isset($m[2]) && $m[2] !== '' ? (int)$m[2] : 32;
    if ($ip === false || $p > 32) return null;
    $size = 2 ** (32 - $p);
    $start = intdiv($ip, $size) * $size;
    return [$start, $start + $size - 1];
}

function scan_clean_target(array $in): array {
    $name = str_cut(trim((string)($in['name'] ?? '')), 60);
    $cidr = trim((string)($in['cidr'] ?? ''));
    $r = scan_cidr_range($cidr);
    if ($r === null) throw new RuntimeException('Enter the network as IPv4 CIDR, e.g. 192.168.10.0/24.');
    if ($r[1] - $r[0] + 1 > SCAN_MAX_ADDRS) throw new RuntimeException('The network is too large (max /20 = 4,096 addresses per target). Split it up.');
    [$s] = $r;
    $p = (int)(explode('/', $cidr)[1] ?? 32);
    $cidr = long2ip($s) . '/' . $p;
    $ex = [];
    foreach (preg_split('/[\s,]+/', trim((string)($in['exclude'] ?? ''))) ?: [] as $x) {
        if ($x === '') continue;
        if (scan_cidr_range($x) === null) throw new RuntimeException("Invalid exclusion: “{$x}”. Use an IP or CIDR.");
        $ex[] = $x;
    }
    return ['id' => $in['id'] ?? bin2hex(random_bytes(4)), 'name' => $name !== '' ? $name : $cidr, 'cidr' => $cidr,
            'exclude' => implode(',', $ex), 'enabled' => !empty($in['enabled'])];
}

/** Siste planlagte tidspunkt (≤ nå) for tidsplanen, eller null hvis av */
function scan_last_slot(array $sch, int $now): ?int {
    if (($sch['mode'] ?? 'off') === 'off') return null;
    $slot = (int)strtotime(date('Y-m-d', $now) . sprintf(' %02d:00:00', (int)$sch['hour']));
    if ($sch['mode'] === 'weekly') $slot = (int)strtotime(sprintf('%+d days', (int)$sch['weekday'] - (int)date('N', $now)), $slot);
    if ($slot > $now) $slot = (int)strtotime($sch['mode'] === 'weekly' ? '-7 days' : '-1 day', $slot);
    return $slot;
}
function scan_next_slot(array $sch, int $now): ?int {
    $last = scan_last_slot($sch, $now);
    if ($last === null) return null;
    return (int)strtotime($sch['mode'] === 'weekly' ? '+7 days' : '+1 day', $last);
}
/** Skal tidsplanen starte en skanning nå? (aldri før første tidspunkt etter at planen ble satt) */
function scan_is_due(array $cfg, int $lastStart, int $now): bool {
    $slot = scan_last_slot($cfg['schedule'], $now);
    return $slot !== null && max($lastStart, (int)$cfg['schedule']['set_at']) < $slot;
}

function scan_fmt_time(?int $ts, bool $en = true): string {
    if (!$ts) return '–';
    $d = date('Y-m-d', $ts);
    $w = $en ? ['today', 'yesterday', 'tomorrow'] : ['i dag', 'i går', 'i morgen'];
    $day = $d === date('Y-m-d') ? $w[0] : ($d === date('Y-m-d', strtotime('-1 day')) ? $w[1] : ($d === date('Y-m-d', strtotime('+1 day')) ? $w[2] : date('d.m.Y', $ts)));
    return $day . ' ' . date('H:i', $ts);
}
function scan_fmt_dur(int $s): string {
    return $s < 60 ? "{$s} s" : ($s < 3600 ? intdiv($s, 60) . ' min ' . ($s % 60) . ' s' : intdiv($s, 3600) . ' h ' . intdiv($s % 3600, 60) . ' min');
}

/** Kort sammendrag til forsiden */
function scan_summary(): ?array {
    if (!scan_enabled()) return null;
    $l = scan_read('latest.json');
    $st = scan_read('status.json') ?? [];
    // Tellinger uten funn som er godkjent
    $counts = array_fill_keys(SCAN_SEVERITIES, 0);
    foreach ((array)($l['findings'] ?? []) as $f) if (!is_accepted('net:' . $f['key']) && isset($counts[$f['severity']])) $counts[$f['severity']]++;
    return [
        'running'  => ($st['state'] ?? '') === 'running',
        'finished' => $l['finished'] ?? null,
        'counts'   => $counts,
        'hosts'    => isset($l['hosts']) ? count($l['hosts']) : null,
        'new'      => count(array_filter($l['changes']['new_findings'] ?? [], fn($k) => !is_accepted('net:' . $k))),
        'ports'    => $l['ports'] ?? null,
        'phase'    => (string)($st['phase'] ?? ''),
        'next'     => scan_config()['schedule']['mode'] === 'off' ? null : scan_next_slot(scan_config()['schedule'], time()),
    ];
}

// ---------- Tidligere kjøringer og sammenligning ----------
/** @return array<string,int> filnavn (uten .json) → tidspunkt, nyeste først */
function scan_runs(): array {
    $out = [];
    foreach (glob(scan_dir() . '/runs/*.json') ?: [] as $f) {
        $n = basename($f, '.json');
        if (preg_match('/^\d{8}-\d{6}$/', $n)) $out[$n] = (int)strtotime(substr($n, 0, 8) . 'T' . substr($n, 9));
    }
    arsort($out);
    return $out;
}
function scan_run(string $n): ?array {
    if (!preg_match('/^\d{8}-\d{6}$/', $n)) return null;
    $j = json_decode((string)@file_get_contents(scan_dir() . "/runs/$n.json"), true);
    return is_array($j) ? $j : null;
}
/** Forskjell mellom to kjøringer: verter, porter og funn som kom til eller forsvant */
function scan_compare(array $old, array $new): array {
    $ports = fn($r) => array_merge(...array_map(fn($ip, $h) => array_map(fn($p) => "$ip:{$p['port']}/" . ($p['proto'] ?? 'tcp') . ' ' . $p['service'], (array)$h['ports']),
                                                array_keys((array)$r['hosts']), array_values((array)$r['hosts'])) ?: [[]]);
    $finds = fn($r) => array_column(array_map(fn($f) => ['k' => $f['key'], 'v' => $f], (array)$r['findings']), 'v', 'k');
    $oh = array_keys((array)$old['hosts']); $nh = array_keys((array)$new['hosts']);
    $op = $ports($old); $np = $ports($new);
    $of = $finds($old); $nf = $finds($new);
    return ['new_hosts' => array_values(array_diff($nh, $oh)), 'gone_hosts' => array_values(array_diff($oh, $nh)),
            'new_ports' => array_values(array_diff($np, $op)), 'closed_ports' => array_values(array_diff($op, $np)),
            'new_findings' => array_values(array_diff_key($nf, $of)), 'resolved' => array_values(array_diff_key($of, $nf))];
}
