<?php
// Link Portal – vedlikehold av sikkerhetsoversikten (systemd: linkportal-sec.timer, hver time)
//   synk av alle kilder · CISA KEV og EPSS · utløpte godkjenninger · agenter som er borte · varsler
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../sec_core.php';

$lock = fopen(data_file('sec-maint.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);
$force = in_array('--force', $argv, true);
$log = fn(string $m) => fwrite(STDOUT, $m . "\n");

$step = function (string $name, callable $fn) use ($log) {
    try {
        $r = $fn(); $txt = is_array($r) ? count($r) . ' hendelser' : (string)$r;
        $log("$name: $txt");
        // Bare det som faktisk skjedde, havner i systemloggen
        if (!in_array($txt, ['0 hendelser', 'ok', 'fersk', 'ikke satt opp', 'ingenting å sende', '0 CVE-er oppdatert'], true) && $name !== 'Synk') lplog('sikkerhet', 'info', "$name: $txt");
    } catch (Throwable $e) { $log("$name: FEIL – " . $e->getMessage()); lplog('sikkerhet', 'err', "$name feilet: " . $e->getMessage()); }
};
$feeds = sec_settings()['feeds'];
if ($feeds['kev'])  $step('KEV', fn() => sec_kev_refresh($force));
$step('Synk', fn() => sec_sync(null, null, $force));
if ($feeds['epss']) $step('EPSS', fn() => sec_epss_refresh());
$step('Utløpte godkjenninger', fn() => sec_expire());
$step('Agenter borte', fn() => sec_offline_events());
$step('Trend', function () { sec_trend_update(); return 'ok'; });
$step('Varsler', fn() => sec_notify_run());
