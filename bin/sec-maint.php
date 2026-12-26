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
        $r = $fn(); $txt = is_array($r) ? count($r) . ' events' : (string)$r;
        $log("$name: $txt");
        // Bare det som faktisk skjedde, havner i systemloggen
        if (!in_array($txt, ['0 events', 'ok', 'fresh', 'not set up', 'nothing to send', '0 CVEs updated'], true) && $name !== 'Sync') lplog('sikkerhet', 'info', "$name: $txt");
    } catch (Throwable $e) { $log("$name: ERROR – " . $e->getMessage()); lplog('sikkerhet', 'err', "$name failed: " . $e->getMessage()); }
};
// Én gang etter oppgradering til engelsk (1.15): regn ut agentfunnene på nytt fra lagrede rapporter,
// så titler og tiltak i funndatabasen blir engelske uten å vente på neste agentrapport
const SEC_TEXT_VER = 2;
if ((int)setting('sec_text_ver', 0) < SEC_TEXT_VER) {
    require_once __DIR__ . '/../agents.php';
    $step('Re-process agent reports', function () {
        $n = 0;
        foreach (array_keys(agents_conf()['agents']) as $id) { @set_time_limit(120); agent_process((string)$id); $n++; }
        return "$n agents";
    });
    $force = true;
    save_settings(['sec_text_ver' => SEC_TEXT_VER]);
}

$feeds = sec_settings()['feeds'];
if ($feeds['kev'])  $step('KEV', fn() => sec_kev_refresh($force));
if ($feeds['fortios'] && is_file(dirname(__DIR__) . '/fgt_vulns.php')) {
    require_once dirname(__DIR__) . '/fgt_vulns.php';
    if (fgt_devices()) $step('FortiOS CVEs', fn() => fgtv_refresh($force));
}
if ($feeds['eol'] ?? true) {   // livssyklus fra endoflife.date, ukentlig
    require_once dirname(__DIR__) . '/eol.php';
    $step('End of life', fn() => eol_refresh($force));
    // Nye datoer: regn ut agentfunnene på nytt fra lagrede rapporter (ellers skjer det først ved neste rapport)
    $eolAt = (int)(eol_data()['fetched'] ?? 0);
    if ($eolAt > (int)setting('eol_applied', 0)) {
        require_once dirname(__DIR__) . '/agents.php';
        $step('Agents (end of life)', function () use ($eolAt) {
            $n = 0;
            foreach (array_keys(agents_conf()['agents']) as $id) { @set_time_limit(120); try { agent_process((string)$id); $n++; } catch (Throwable) {} }
            save_settings(['eol_applied' => $eolAt]);
            return "$n agents";
        });
    }
}
require_once dirname(__DIR__) . '/webcheck.php';
$step('Web services', fn() => webc_run());
require_once dirname(__DIR__) . '/agents.php';
$step('Container images', fn() => img_run());
$step('Geo database', fn() => wt_geo_run());
$step('Sync', fn() => sec_sync(null, null, $force));
if ($feeds['epss']) $step('EPSS', fn() => sec_epss_refresh());
$step('Expired acceptances', fn() => sec_expire());
$step('Agents missing', fn() => sec_offline_events());
$step('Trend', function () { sec_trend_update(); return 'ok'; });
$step('Notifications', fn() => sec_notify_run());
