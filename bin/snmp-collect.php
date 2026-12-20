<?php
// Link Portal – Synology NAS og Proxmox VE over SNMP (og valgfritt Proxmox-API) hvert minutt
// (systemd: linkportal-snmp.timer). Kjører som portalens egen bruker; skriver til snmp-hosts/<id>/.
// Hver vert hentes i sin egen prosess, parallelt (maks 8), så en som ikke svarer ikke holder igjen de andre.
//   php bin/snmp-collect.php            alle (fra timeren)
//   php bin/snmp-collect.php --one ID   én vert (brukes av hovedprosessen)
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../snmphost.php';

const SNMPH_PARALLEL = 8;
const SNMPH_DEADLINE = 50;

function collect_host(array $h): int {
    try {
        foreach (snmph_collect($h) as $e) fwrite(STDOUT, "{$h['name']}: {$e['m']}\n");
        return 0;
    } catch (Throwable $e) {
        fwrite(STDERR, "{$h['name']}: " . $e->getMessage() . "\n");
        return 1;
    }
}

$hosts = array_values(snmph_hosts());
$i = array_search('--one', $argv, true);
if ($i !== false) {
    $id = (string)($argv[$i + 1] ?? '');
    foreach ($hosts as $h) if ($h['id'] === $id) exit(collect_host($h));
    exit(2);
}

$lock = fopen(data_file('snmp-collect.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);
if (!$hosts) exit(0);

if (count($hosts) === 1) collect_host($hosts[0]);
else {
    $jobs = [];
    foreach ($hosts as $h) $jobs[$h['id']] = [PHP_BINARY, __FILE__, '--one', $h['id']];
    $names = array_column($hosts, 'name', 'id');
    foreach (run_parallel($jobs, SNMPH_PARALLEL, SNMPH_DEADLINE) as $id => $r) {
        fwrite(STDOUT, $r['out']); fwrite(STDERR, $r['err']);
        if ($r['killed']) lplog('snmp', 'warn', ($names[$id] ?? $id) . ': collection took too long and was stopped');
    }
}

if ((int)date('i') === 9) {   // en gang i timen: rydd mapper for verter som er slettet
    $ids = array_map(fn($h) => preg_replace('/[^a-z0-9]/', '', $h['id']), $hosts);
    foreach (glob(data_file('snmp-hosts') . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
        if (in_array(basename($dir), $ids, true)) continue;
        array_map('unlink', glob($dir . '/*') ?: []);
        @rmdir($dir);
    }
}
