<?php
// Link Portal – automatiske oppdateringer på maskinene med agent.
// Agenten (v15+) sender innstillingene rått i @auto; her tolkes de: er det på, hva dekkes, installeres det faktisk,
// og starter maskinen på nytt av seg selv. Ingen av delene endrer noe på maskinen.
declare(strict_types=1);

const AUTO_WU_DAYS = ['every day', 'Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const AUTO_TAG     = ['on' => 'ok-t', 'warn' => 'warn', 'notify' => 'warn', 'off' => 'gone', 'unknown' => ''];

/** Slik leser apt ja/nei */
function auto_yes(string $v, bool $default = false): bool {
    $v = strtolower(trim($v));
    if ($v === '') return $default;
    return in_array($v, ['yes', 'true', 'with', 'on', 'enable', '1'], true) || (ctype_digit($v) && (int)$v > 0);
}
/** Intervall i apt (dager, eller 12h/30m/always) → sekunder. 0 = av */
function auto_interval(string $v): int {
    if ($v === 'always') return 1;
    if (!preg_match('/^(\d+)([smhd]?)$/', $v, $m)) return 0;
    return (int)$m[1] * ['s' => 1, 'm' => 60, 'h' => 3600, 'd' => 86400, '' => 86400][$m[2]];
}
function auto_hour(string $v): string { return ctype_digit($v) && (int)$v < 24 ? sprintf('%02d:00', (int)$v) : $v; }

/** Kildene unattended-upgrades får bruke → [sikkerhet?, vanlige oppdateringer?, andre kilder] */
function auto_origins(array $origins): array {
    $sec = $reg = false; $other = [];
    foreach ($origins as $o) {
        $p = [];
        if (str_contains($o, '=')) {
            foreach (preg_split('/(?<!\\\\),/', $o) as $x) if (str_contains($x, '=')) { [$k, $v] = explode('=', trim($x), 2); $p[['o' => 'origin', 'l' => 'label', 'a' => 'suite', 'n' => 'codename', 'archive' => 'suite'][$k] ?? $k] = $v; }
        } else { [$a, $b] = preg_split('/(?<!\\\\):/', $o, 2) + [1 => '']; $p = ['origin' => $a, 'suite' => $b]; }
        $org = str_replace('\\', '', $p['origin'] ?? ($p['site'] ?? ($p['label'] ?? $o)));
        $all = implode(' ', $p); $rest = ($p['suite'] ?? '') . ($p['codename'] ?? '');
        if ($org === '*') { $sec = $reg = true; continue; }
        if (!preg_match('/^(Ubuntu|Debian|UbuntuESM|Raspbian|Linuxmint)/i', $org)) { $other[$org] = 1; continue; }
        if (preg_match('/security/i', $all)) $sec = true;
        elseif (preg_match('/-(updates|proposed|backports)/', $rest)) $reg = true;
        // Debian (stable) får punktoppdateringer i selve hovedarkivet; hos Ubuntu endres ikke det etter lansering
        elseif (stripos($org, 'Debian') === 0) $reg = true;
    }
    return [$sec, $reg, array_map('strval', array_keys($other))];
}

/**
 * Tolket status, eller null når agenten er eldre enn v15.
 * state: on | warn (på, men noe er galt) | notify (laster ned/varsler) | off | unknown
 */
function agent_auto(array $rep, ?int $now = null): ?array {
    $rows = $rep['auto'] ?? [];
    if (!$rows) return null;
    $now ??= time();
    $v = []; $l = []; $done = []; $raw = [];
    foreach ($rows as $r) {
        $k = $r['key'];
        if ($k === 'done' || $k === 'failed') {
            // Agenten kutter lange lister; ta bort den halve siste
            if (mb_strlen($r['title']) >= 285 && ($cut = max((int)strrpos($r['title'], ', '), (int)strrpos($r['title'], ' | ')))) $r['title'] = substr($r['title'], 0, $cut) . ' …';
            $x = ['ts' => (int)$r['value'], 'n' => (int)$r['count'], 'by' => $r['by'], 'text' => $r['title'], 'ok' => $k === 'done'];
            $done[] = $x; continue;
        }
        $v[$k] ??= $r['value']; $l[$k][] = $r['value']; $raw[] = [$k, $r['value']];
    }
    usort($done, fn($x, $y) => $y['ts'] <=> $x['ts']);
    $g = fn(string $k): string => $v[$k] ?? '';
    $a = ['tool' => $g('tool'), 'state' => 'on', 'label' => 'On', 'why' => [], 'notes' => [], 'what' => '', 'what_list' => [], 'when' => '', 'reboot' => 'unknown', 'reboot_text' => '', 'reboot_short' => '',
          'last' => (int)$g('last_run'), 'next' => (int)$g('next'), 'reboot_at' => (int)$g('reboot_at'), 'exclude' => $l['exclude'] ?? [], 'only' => $l['only'] ?? [], 'only_strict' => auto_yes($g('only_strict')), 'mail' => '', 'done' => $done, 'raw' => $raw];
    $set = function (string $state, string $why) use (&$a) {
        $rank = ['on' => 0, 'warn' => 1, 'notify' => 2, 'off' => 3];
        if ($rank[$state] > $rank[$a['state']]) $a['state'] = $state;
        $a['why'][] = $why;
    };
    $win = $a['tool'] === 'windows-update';

    if ($win) auto_windows($a, $g, $set, $now);
    elseif ($a['tool'] === 'unattended-upgrades') {
        $every = auto_interval($g('every') ?: '0');
        if ($g('installed') !== '1') $set('off', 'The package unattended-upgrades is not installed.');
        else {
            if (preg_match('/^0+$/', $g('enable'))) $set('off', 'APT::Periodic::Enable is 0, which turns off all automatic apt jobs.');
            if (!$every) $set('off', 'APT::Periodic::Unattended-Upgrade is 0 or not set.');
            if ($g('timer_enabled') !== '' && !in_array($g('timer_enabled'), ['enabled', 'static'], true)) $set('off', "{$g('timer')} is {$g('timer_enabled')}, so nothing starts it.");
            elseif ($g('timer_active') !== '' && $g('timer_active') !== 'active') $set('off', "{$g('timer')} is {$g('timer_active')}, so nothing starts it.");
        }
        [$sec, $reg, $other] = auto_origins($l['origin'] ?? []);
        $a['what_list'] = $l['origin'] ?? [];
        $a['what'] = ($sec && $reg ? 'Security and regular updates' : ($sec ? 'Security updates only' : ($reg ? 'Regular updates, not security' : ($other ? 'Only other sources' : 'Nothing'))))
            . ($other ? ($sec || $reg ? ', and ' : ': ') . implode(', ', $other) : '');
        if ($a['state'] === 'on' && !$sec) $set(($l['origin'] ?? []) ? 'warn' : 'off', ($l['origin'] ?? []) ? 'The security updates are not among the allowed sources.' : 'No sources are allowed, so nothing is installed.');
        $a['when'] = $every ? ($every <= 1 ? 'Every time the timer runs' : ($every === 86400 ? 'Every day' : 'Every ' . ($every % 86400 ? round($every / 3600, 1) . ' hours' : $every / 86400 . ' days'))) : 'Never';
        if (auto_yes($g('on_shutdown'))) $a['when'] .= ', installed when the machine shuts down';
        auto_ran($a, $set, max(86400, $every), $now);
        $t = $g('reboot_time') ?: 'now';
        if (auto_yes($g('reboot'))) {
            $a['reboot'] = 'yes'; $at = $t === 'now' ? '' : ltrim($t, '+');
            $a['reboot_short'] = $t === 'now' ? 'reboots itself' : (str_starts_with($t, '+') ? "reboots after $at min" : "reboots $at");
            $a['reboot_text'] = 'Yes, ' . ($t === 'now' ? 'right after the installation' : (str_starts_with($t, '+') ? "$at minutes after the installation" : "at $at")) . ' when an update needs it'
                . (auto_yes($g('reboot_users'), true) ? ', also when someone is logged in.' : ', but not while someone is logged in.');
        } else { $a['reboot'] = 'no'; $a['reboot_short'] = 'no reboot'; $a['reboot_text'] = 'No. Updates that need a restart, such as the kernel, take effect when you restart the machine yourself.'; }
    } elseif (in_array($a['tool'], ['dnf-automatic', 'dnf5-automatic', 'yum-cron'], true)) {
        if ($g('installed') !== '1') $set('off', 'dnf-automatic is not installed.');
        else {
            if ($g('timer') === '') $set('off', "{$a['tool']} is installed, but no timer is enabled.");
            elseif ($g('timer_active') !== '' && $g('timer_active') !== 'active') $set('off', "{$g('timer')} is {$g('timer_active')}, so nothing starts it.");
            elseif (!auto_yes($g('apply'))) $set('notify', 'apply_updates is no, so updates are ' . (auto_yes($g('download'), true) ? 'downloaded, but' : 'only reported and') . ' not installed.');
        }
        $a['what'] = $g('installed') !== '1' ? 'Nothing' : (['security' => 'Security updates only', 'default' => 'All updates'][$g('type')] ?? 'Updates of type “' . $g('type') . '”');
        $a['when'] = $g('timer') !== '' ? 'When ' . $g('timer') . ' runs' : 'Never';
        $a['last'] = (int)$g('triggered');
        auto_ran($a, $set, 86400, $now);
        $r = $g('reboot') ?: 'never';
        $a['reboot'] = $r === 'never' ? 'no' : 'yes'; $a['reboot_short'] = $r === 'never' ? 'no reboot' : 'reboots itself';
        $a['reboot_text'] = ['never' => 'No. Updates that need a restart, such as the kernel, take effect when you restart the machine yourself.', 'when-changed' => 'Yes, after every installation of updates.', 'when-needed' => 'Yes, after the installation when an update needs it.'][$r] ?? $r;
    } else { $a['state'] = 'unknown'; $a['why'][] = 'The agent does not know the update tool on this system.'; }

    if ($g('mail') !== '') $a['mail'] = $g('mail') . ($g('mail_when') !== '' ? ' (' . $g('mail_when') . ')' : '');
    if ($g('error') !== '' && in_array($a['state'], ['on', 'warn'], true)) $set('warn', 'The last run had an error: ' . $g('error'));
    if ($a['state'] === 'off') $a['when'] = 'Never';
    $a['label'] = ['on' => 'On', 'warn' => 'On, check', 'notify' => 'Not installed automatically', 'off' => 'Off', 'unknown' => 'Unknown'][$a['state']];
    if (in_array($a['state'], ['off', 'notify', 'unknown'], true)) $a['reboot_short'] = '';   // ingen installasjon → ingen omstart
    return $a;
}

/** Er det på, må det også ha kjørt: over to døgn på overtid er et problem */
function auto_ran(array &$a, callable $set, int $every, int $now): void {
    if ($a['state'] !== 'on') return;
    if (!$a['last']) $a['notes'][] = 'No completed run yet. That is normal if it was just turned on.';
    elseif ($a['last'] < $now - $every - 2 * 86400) $set('warn', 'It has not completed a run since ' . date('d.m.Y H:i', $a['last']) . '.');
}

/** Windows Update. Rekkefølge: avslått tjeneste/policy, MDM (Intune), gruppepolicy, ellers det Windows selv oppgir */
function auto_windows(array &$a, callable $g, callable $set, int $now): void {
    $mdm = $g('MDM.AllowAutoUpdate'); $opt = (int)$g('AUOptions'); $lvl = (int)$g('level'); $srv = $g('server') === '1';
    $src = 'policy'; $auto = false;
    if ($g('service') === 'Disabled') $set('off', 'The Windows Update service (wuauserv) is disabled.');
    if ($g('DisableWindowsUpdateAccess') === '1') $set('off', 'A policy blocks access to Windows Update.');
    if ($g('NoAutoUpdate') === '1') $set('off', 'A policy has turned automatic updates off (NoAutoUpdate = 1).');
    if ($a['state'] === 'off') $src = '';
    elseif ($mdm !== '') {
        $src = 'MDM (Intune)';
        if ($mdm === '5') $set('off', 'MDM has turned automatic updates off (AllowAutoUpdate = 5).');
        elseif ($mdm === '0') $set('notify', 'MDM only notifies about updates (AllowAutoUpdate = 0).');
        else $auto = true;
    } elseif ($opt) {
        if ($opt === 2) $set('notify', 'The policy only notifies, before downloading (AUOptions = 2).');
        elseif ($opt === 3) $set('notify', 'The policy downloads updates, but does not install them (AUOptions = 3).');
        elseif ($opt === 7) $set('notify', 'The policy downloads updates and notifies, but does not install them (AUOptions = 7).');
        elseif ($opt === 5) { $a['notes'][] = 'The policy lets the local administrator choose (AUOptions = 5).'; $auto = true; }
        else $auto = true;
    } else {
        $src = 'the machine itself';
        if ($lvl === 1) $set('off', 'Automatic updates are turned off on the machine.');
        elseif ($lvl === 2) $set('notify', 'The machine only notifies, before downloading.');
        elseif ($lvl === 3) $set('notify', 'The machine downloads updates, but does not install them' . ($srv ? ' (the default on Windows Server).' : '.'));
        elseif ($lvl === 4) $auto = true;
        elseif (!$srv) { $auto = true; $a['notes'][] = 'No policy is set, so Windows’ default applies: updates are installed automatically.'; }
        else { $a['state'] = 'unknown'; $a['why'][] = 'Windows does not say how automatic updates are set on this server.'; }
    }
    $a['what'] = 'Windows updates' . (($g('AllowMUUpdateService') ?: $g('UX.AllowMUUpdateService')) === '1' ? ' and other Microsoft products' : '') . ($g('ExcludeWUDriversInQualityUpdate') === '1' ? ', without drivers' : '');
    $wsus = $g('UseWUServer') === '1' && $g('WUServer') !== '';
    $a['what_list'] = [$wsus ? 'From WSUS: ' . $g('WUServer') . ' – only what is approved there' : 'From Microsoft'];
    $def = $g('MDM.DeferQualityUpdatesPeriodInDays') ?: ($g('DeferQualityUpdates') !== '0' ? $g('DeferQualityUpdatesPeriodInDays') : '');
    if ((int)$def) $a['what_list'][] = "Security updates wait $def days after release";
    if ((int)$g('DeferFeatureUpdatesPeriodInDays') && $g('DeferFeatureUpdates') !== '0') $a['what_list'][] = 'Feature updates wait ' . $g('DeferFeatureUpdatesPeriodInDays') . ' days after release';
    if ($g('TargetReleaseVersionInfo') !== '') $a['what_list'][] = 'Stays on version ' . $g('TargetReleaseVersionInfo');
    $sched = $mdm !== '' ? ($mdm === '3' ? 'MDM.' : null) : ($opt === 4 ? '' : null);
    if ($auto && $sched !== null && $g($sched . 'ScheduledInstallTime') !== '') $a['when'] = ucfirst(AUTO_WU_DAYS[(int)$g($sched . 'ScheduledInstallDay')] ?? 'every day') . ' at ' . auto_hour($g($sched . 'ScheduledInstallTime'));
    else $a['when'] = $auto ? 'When Windows finds updates' : 'Only when someone starts it';
    if ($src !== '') $a['when'] .= " · set by $src";
    if (($p = strtotime($g('UX.PauseUpdatesExpiryTime'))) && $p > $now && $a['state'] === 'on') $set('warn', 'Updates are paused until ' . date('d.m.Y', $p) . '.');
    if ($a['state'] === 'on') {
        if (($ls = (int)$g('last_search')) && $ls < $now - 7 * 86400) $set('warn', 'Windows has not searched for updates since ' . date('d.m.Y', $ls) . '.');
        // Nye oppdateringer kommer hver måned
        if ($a['last'] && $a['last'] < $now - 45 * 86400) $set('warn', 'Nothing has been installed since ' . date('d.m.Y', $a['last']) . '.');
    }
    // Aktive timer: policyen bare når den er slått på, ellers maskinens egne
    $ah = $g('SetActiveHours') === '1' ? [$g('ActiveHoursStart'), $g('ActiveHoursEnd')] : [$g('UX.ActiveHoursStart'), $g('UX.ActiveHoursEnd')];
    $hours = $ah[0] !== '' && $ah[1] !== '' ? auto_hour($ah[0]) . '–' . auto_hour($ah[1]) : '';
    if (!$auto) { $a['reboot'] = 'no'; $a['reboot_text'] = 'Not by itself, since nothing is installed automatically.'; }
    elseif ($g('AlwaysAutoRebootAtScheduledTime') === '1' && $mdm === '') { $a['reboot'] = 'yes'; $a['reboot_short'] = 'reboots itself'; $a['reboot_text'] = 'Yes, ' . ($g('AlwaysAutoRebootAtScheduledTimeMinutes') ?: '15') . ' minutes after the installation, also when someone is logged in.'; }
    elseif ($mdm === '1') { $a['reboot'] = 'cond'; $a['reboot_short'] = 'asks to reboot'; $a['reboot_text'] = 'Windows asks the user to choose a time.'; }
    elseif ($g('NoAutoRebootWithLoggedOnUsers') === '1' && $opt === 4 && $mdm === '') { $a['reboot'] = 'cond'; $a['reboot_short'] = 'reboots when nobody is logged in'; $a['reboot_text'] = 'Yes, but not while someone is logged in.'; }
    else { $a['reboot'] = 'yes'; $a['reboot_short'] = 'reboots itself'; $a['reboot_text'] = 'Yes, by itself after the installation' . ($hours !== '' ? ", outside the active hours $hours." : ', outside the active hours.'); }
    if ($auto && ($dl = $g('ConfigureDeadlineForQualityUpdates')) !== '' && $g('SetComplianceDeadline') !== '0') $a['reboot_text'] .= " A deadline forces it $dl days after release" . ($g('ConfigureDeadlineGracePeriod') !== '' ? " (at least {$g('ConfigureDeadlineGracePeriod')} days’ grace)" : '') . '.';
}
