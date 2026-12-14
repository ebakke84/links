<?php
// Link Portal – logger FortiGate-data hvert minutt (systemd: linkportal-fgt.timer).
// Kjører som portalens egen bruker; lagrer 7 dager med historikk og hendelser i datamappa.
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../fortigate.php';

$lock = fopen(data_file('fgt-collect.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);     // forrige kjøring henger fortsatt

$devs = fgt_devices();
if (!$devs) exit(0);
foreach ($devs as $d) {
    try {
        foreach (fgt_collect($d) as $e) fwrite(STDOUT, "{$d['name']}: {$e['m']}\n");
        if ((int)date('i') === 7) fgt_prune($d['id']);   // en gang i timen
    } catch (Throwable $e) {
        fwrite(STDERR, "{$d['name']}: " . $e->getMessage() . "\n");
    }
}
// Rydd historikk for enheter som er slettet
if ((int)date('i') === 7) {
    $ids = array_map(fn($d) => preg_replace('/[^a-z0-9]/', '', $d['id']), $devs);
    foreach (glob(data_file('fgt-hist') . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
        if (in_array(basename($dir), $ids, true)) continue;
        array_map('unlink', glob($dir . '/*') ?: []);
        @rmdir($dir);
    }
}
