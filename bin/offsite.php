<?php
// Link Portal – send backupen til en annen maskin og test at den kan leses tilbake
// (systemd: linkportal-offsite.timer hver natt, linkportal-offsite.path når admin ber om det). Kjører som portalbrukeren.
//   php bin/offsite.php         kjør hvis det er slått på
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../offsite.php';

umask(0077);
$lock = fopen(data_file('offsite.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);
if (!offsite_conf()['enabled']) exit(0);
$st = offsite_run();
echo $st['ok'] ? "{$st['file']}: sent and tested\n" : "failed: {$st['msg']}\n";
exit($st['ok'] ? 0 : 1);
