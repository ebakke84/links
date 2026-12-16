<?php
// Link Portal – leser UniFi-kontrollerne (systemd: linkportal-unifi.timer, hvert minutt, som linkportal).
// Selve hentingen skjer bare når bufferen er eldre enn intervallet i Admin → UniFi (standard 2 min).
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../unifi.php';

$lock = fopen(data_file('unifi-collect.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);
if (!unifi_controllers()) exit(0);
$force = in_array('--force', $argv, true);
$iv = unifi_settings()['interval'];
$cache = unifi_cache();
$due = [];
foreach (unifi_controllers() as $id => $c) {
    $last = max((int)($cache[$id]['fetched'] ?? 0), (int)($cache[$id]['error_at'] ?? 0));
    if ($force || $last <= time() - $iv + 20) $due[] = $id;
}
foreach ($due as $id) {
    try { $r = unifi_refresh(true, $id); if (in_array('-v', $argv, true)) echo $r, "\n"; }
    catch (Throwable $e) { if (in_array('-v', $argv, true)) echo 'ERROR – ', $e->getMessage(), "\n"; }
}
