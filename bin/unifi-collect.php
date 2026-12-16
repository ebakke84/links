<?php
// Link Portal – leser UniFi-kontrollerne (systemd: linkportal-unifi.timer, hvert minutt, som linkportal).
// Selve hentingen skjer bare når bufferen er eldre enn intervallet i Admin → UniFi (standard 2 min).
// Hver kontroller hentes i sin egen prosess, parallelt, så en kontroller som ikke svarer ikke holder igjen de andre.
//   php bin/unifi-collect.php [--force] [-v]   alle som skal hentes
//   php bin/unifi-collect.php --one ID         én kontroller (brukes av hovedprosessen)
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../unifi.php';

const UNIFI_PARALLEL = 6;
const UNIFI_DEADLINE = 150;   // sekunder – timeren gir 170 s

$verbose = in_array('-v', $argv, true);
$one = function (string $id) use ($verbose): int {
    try { $r = unifi_refresh(true, $id); if ($verbose) echo $r, "\n"; return 0; }
    catch (Throwable $e) { if ($verbose) echo 'ERROR – ', $e->getMessage(), "\n"; return 1; }
};

$i = array_search('--one', $argv, true);
if ($i !== false) {
    $id = (string)($argv[$i + 1] ?? '');
    exit(isset(unifi_controllers()[$id]) ? $one($id) : 2);
}

$lock = fopen(data_file('unifi-collect.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);
if (!unifi_controllers()) exit(0);
$force = in_array('--force', $argv, true);
$iv = unifi_settings()['interval'];
$cache = unifi_cache();
$due = [];
foreach (unifi_controllers() as $id => $c) {
    $last = max((int)($cache[$id]['fetched'] ?? 0), (int)($cache[$id]['error_at'] ?? 0));
    if ($force || $last <= time() - $iv + 20) $due[] = (string)$id;
}
if (count($due) === 1) exit($one($due[0]));

$jobs = [];
foreach ($due as $id) $jobs[$id] = array_merge([PHP_BINARY, __FILE__, '--one', $id], $verbose ? ['-v'] : []);
$names = array_column(unifi_controllers(), 'name', 'id');
foreach (run_parallel($jobs, UNIFI_PARALLEL, UNIFI_DEADLINE) as $id => $r) {
    echo $r['out'];
    if ($r['killed']) {
        $msg = 'Took too long and was stopped';
        update_json(UNIFI_CACHE, function ($d) use ($id, $msg) { $d[$id] = ($d[$id] ?? ['fetched' => 0, 'sites' => []]); $d[$id]['error'] = $msg; $d[$id]['error_at'] = time(); return $d; });
        lplog('unifi', 'warn', ($names[$id] ?? $id) . ': ' . strtolower($msg));
    }
}
