<?php
// Link Portal – leser Cisco Meraki-kontoene (systemd: linkportal-meraki.timer, hvert minutt, som linkportal).
// Selve hentingen skjer bare når bufferen er eldre enn intervallet i Admin → Meraki (standard 5 min).
// Hver konto hentes i sin egen prosess, parallelt, så én konto som feiler ikke holder igjen de andre.
//   php bin/meraki-collect.php [--force] [-v]   alle som skal hentes
//   php bin/meraki-collect.php --one ID         én konto (brukes av hovedprosessen)
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../meraki.php';

const MERAKI_PARALLEL = 4;
const MERAKI_DEADLINE = 150;   // sekunder – timeren gir 170 s

$verbose = in_array('-v', $argv, true);
$one = function (string $id) use ($verbose): int {
    try { $r = meraki_refresh(true, $id); if ($verbose) echo $r, "\n"; return 0; }
    catch (Throwable $e) { if ($verbose) echo 'ERROR – ', $e->getMessage(), "\n"; return 1; }
};

$i = array_search('--one', $argv, true);
if ($i !== false) {
    $id = (string)($argv[$i + 1] ?? '');
    exit(isset(meraki_accounts()[$id]) ? $one($id) : 2);
}

$lock = fopen(data_file('meraki-collect.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);
if (!meraki_accounts()) exit(0);
$force = in_array('--force', $argv, true);
$iv = meraki_settings()['interval'];
$cache = meraki_cache();
$due = [];
foreach (meraki_accounts() as $id => $a) {
    $last = max((int)($cache[$id]['fetched'] ?? 0), (int)($cache[$id]['error_at'] ?? 0));
    if ($force || $last <= time() - $iv + 20) $due[] = (string)$id;
}
if (!$due) exit(0);
if (count($due) === 1) exit($one($due[0]));

$jobs = [];
foreach ($due as $id) $jobs[$id] = array_merge([PHP_BINARY, __FILE__, '--one', $id], $verbose ? ['-v'] : []);
$names = array_column(meraki_accounts(), 'name', 'id');
foreach (run_parallel($jobs, MERAKI_PARALLEL, MERAKI_DEADLINE) as $id => $r) {
    echo $r['out'];
    if ($r['killed']) {
        $msg = 'Took too long and was stopped';
        update_json(MERAKI_CACHE, function ($d) use ($id, $msg) { $d[$id] = ($d[$id] ?? ['fetched' => 0, 'orgs' => []]); $d[$id]['error'] = $msg; $d[$id]['error_at'] = time(); return $d; });
        lplog('meraki', 'warn', ($names[$id] ?? $id) . ': ' . strtolower($msg));
    }
}
