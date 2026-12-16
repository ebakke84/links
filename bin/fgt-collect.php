<?php
// Link Portal – logger FortiGate-data hvert minutt (systemd: linkportal-fgt.timer).
// Kjører som portalens egen bruker; lagrer 7 dager med historikk og hendelser i datamappa.
//
// Hver FortiGate hentes i sin egen prosess, parallelt (maks 8 samtidig), så noen få brannmurer som ikke svarer
// ikke spiser opp hele minuttet for de andre. Alt som skrives, er per enhet (fgt-hist/<id>/), så de går ikke i beina på hverandre.
//   php bin/fgt-collect.php            alle (fra timeren)
//   php bin/fgt-collect.php --one ID   én enhet (brukes av hovedprosessen)
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../fortigate.php';

const FGT_PARALLEL = 8;
const FGT_DEADLINE = 48;   // sekunder – timeren gir 55 s

/** Hent én enhet og skriv hendelsene til stdout */
function collect_one(array $d): int {
    try {
        foreach (fgt_collect($d) as $e) fwrite(STDOUT, "{$d['name']}: {$e['m']}\n");
        return 0;
    } catch (Throwable $e) {
        fwrite(STDERR, "{$d['name']}: " . $e->getMessage() . "\n");
        return 1;
    }
}

$devs = fgt_devices();
$i = array_search('--one', $argv, true);
if ($i !== false) {
    $id = (string)($argv[$i + 1] ?? '');
    foreach ($devs as $d) if ((string)$d['id'] === $id) exit(collect_one($d));
    exit(2);
}

$lock = fopen(data_file('fgt-collect.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);     // forrige kjøring henger fortsatt
if (!$devs) exit(0);

if (count($devs) === 1) {
    collect_one($devs[0]);
} else {
    $jobs = [];
    foreach ($devs as $d) $jobs[(string)$d['id']] = [PHP_BINARY, __FILE__, '--one', (string)$d['id']];
    $names = array_column($devs, 'name', 'id');
    foreach (run_parallel($jobs, FGT_PARALLEL, FGT_DEADLINE) as $id => $r) {
        fwrite(STDOUT, $r['out']);
        fwrite(STDERR, $r['err']);
        if ($r['killed']) {
            fwrite(STDERR, ($names[$id] ?? $id) . ": stopped after {$r['ms']} ms (took too long)\n");
            lplog('fortigate', 'warn', ($names[$id] ?? $id) . ': collection took too long and was stopped');
        }
    }
}

if ((int)date('i') === 7) {   // en gang i timen
    foreach ($devs as $d) { try { fgt_prune($d['id']); } catch (Throwable) {} }
    // Rydd historikk for enheter som er slettet
    $ids = array_map(fn($d) => preg_replace('/[^a-z0-9]/', '', $d['id']), $devs);
    foreach (glob(data_file('fgt-hist') . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
        if (in_array(basename($dir), $ids, true)) continue;
        array_map('unlink', glob($dir . '/*') ?: []);
        @rmdir($dir);
    }
}
