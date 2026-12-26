<?php
// Link Portal – kjører overvåkingen (systemd: linkportal-mon.timer, hvert minutt, som linkportal).
// Sjekker med 30 s intervall kjøres også en gang til midt i minuttet.
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../vuln.php';
require __DIR__ . '/../monitor.php';

$lock = fopen(data_file('mon-check.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);
$start = time();
$all = in_array('--all', $argv, true);
$n = mon_tick($all);
if (in_array('-v', $argv, true)) echo "$n checks run\n";

// Halvminutt-runde for sjekker med 30 s intervall
if (!$all && array_filter(mon_all(false), fn($m) => (int)$m['interval'] === 30)) {
    $wait = $start + 30 - time();
    if ($wait > 0 && $wait <= 30) sleep($wait);
    mon_tick();
}
// Passer på de andre bakgrunnsjobbene (og statusinnsamlingen passer på denne)
try { require_once __DIR__ . '/../status.php'; status_watch(); } catch (Throwable $e) { fwrite(STDERR, 'watch: ' . $e->getMessage() . "\n"); }

// Drift på maskinene med agent: disk, minne, tjenester og containere
try { require_once __DIR__ . '/../agents.php'; health_tick(); } catch (Throwable $e) { fwrite(STDERR, 'health: ' . $e->getMessage() . "\n"); }

// Push som ventet på at de stille timene skulle ta slutt. Feiler det, ligger køen til neste minutt (logges bare hver halvtime)
try { require_once __DIR__ . '/../sec_core.php'; require_once __DIR__ . '/../push.php'; push_flush(); }
catch (Throwable $e) { fwrite(STDERR, 'push: ' . $e->getMessage() . "\n"); if ((int)date('i') % 30 === 0) lplog('monitor', 'warn', 'Push from the quiet hours could not be sent: ' . $e->getMessage()); }

if ((int)date('i') === 13 && (int)date('G') === 3) mon_prune();
if ((int)date('i') === 17 && (int)date('G') === 3) { try { wt_prune(); } catch (Throwable $e) { lplog('monitor', 'warn', 'Old web traffic data could not be deleted: ' . $e->getMessage()); } }
