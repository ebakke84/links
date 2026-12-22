<?php
declare(strict_types=1);
// Link Portal – leser status for jobbene og tjenestene (systemd) til Admin → Status.
// Kjøres hvert minutt av linkportal-status.timer som portalbrukeren (ikke root). systemctl show bare leser
// over D-Bus; PHP-FPM får ikke kjøre kommandoer, så siden viser det som ble skrevet hit (sys-status.json).
//
// Test uten systemd: LINKPORTAL_STATUS_MOCK=mappe med list.txt (list-unit-files) og show.txt (systemctl show).
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../status.php';

$mock = (string)getenv('LINKPORTAL_STATUS_MOCK');
$run = function (array $cmd) use ($mock): array {
    if ($mock !== '') {
        $f = $mock . '/' . ($cmd[1] === 'list-unit-files' ? 'list.txt' : 'show.txt');
        return ['code' => is_file($f) ? 0 : 1, 'out' => (string)@file_get_contents($f), 'err' => ''];
    }
    $r = run_parallel(['x' => $cmd], 1, 25)['x'];
    return ['code' => (int)($r['code'] ?? 1), 'out' => (string)$r['out'], 'err' => trim((string)$r['err'])];
};

$out = ['t' => time(), 'host' => (string)gethostname(), 'units' => [], 'err' => ''];
try {
    // Alle enhetene installasjonen har laget, pluss webserveren og PHP-FPM (og PowerDNS fra distribusjonen hvis den kjører)
    $l = $run(['systemctl', 'list-unit-files', '--no-legend', '--plain', '--no-pager', 'linkportal-*']);
    if ($l['code'] !== 0) throw new RuntimeException('systemctl list-unit-files: ' . ($l['err'] ?: 'exit ' . $l['code']));
    $units = [];
    foreach (explode("\n", $l['out']) as $line) {
        $u = strtok(trim($line), " \t");
        if ($u && preg_match('/^linkportal-[a-z0-9-]+\.(service|timer|path)$/', $u)) $units[] = $u;
    }
    $units = array_merge($units, ['nginx.service', 'php' . PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '-fpm.service', 'pdns.service', 'pdns-recursor.service']);
    $cmd = array_merge(['systemctl', 'show', '--no-pager', '--timestamp=utc', '-p', implode(',', STATUS_PROPS)], array_values(array_unique($units)));
    $s = $run($cmd);
    if ($s['code'] !== 0 && str_contains($s['err'], 'timestamp')) {   // eldre systemd uten --timestamp
        $s = $run(array_values(array_filter($cmd, fn($a) => $a !== '--timestamp=utc')));
    }
    if ($s['code'] !== 0 && trim($s['out']) === '') throw new RuntimeException('systemctl show: ' . ($s['err'] ?: 'exit ' . $s['code']));
    $out['units'] = status_parse_show($s['out']);
} catch (Throwable $e) {
    $out['err'] = substr($e->getMessage(), 0, 300);
}
write_json('sys-status.json', $out);
try { status_watch(); } catch (Throwable $e) { fwrite(STDERR, 'watch: ' . $e->getMessage() . "\n"); }
