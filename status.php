<?php
declare(strict_types=1);
// Link Portal – status for jobbene og tjenestene under panseret (Admin → Status).
// Dataene samles hvert minutt av bin/status-collect.php (linkportal-status.timer) til sys-status.json.

const STATUS_FILE  = 'sys-status.json';
const STATUS_STALE = 180;   // eldre enn dette: innsamleren går ikke
const STATUS_PROPS = ['Id', 'Description', 'LoadState', 'ActiveState', 'SubState', 'Result', 'UnitFileState',
    'ActiveEnterTimestamp', 'InactiveEnterTimestamp', 'ExecMainStartTimestamp', 'ExecMainExitTimestamp', 'ExecMainStatus',
    'ExecMainCode', 'NextElapseUSecRealtime', 'LastTriggerUSec', 'Triggers', 'TriggeredBy', 'NRestarts', 'MemoryCurrent',
    'TimersCalendar', 'Type'];

/**
 * Hva hver enhet gjør, på engelsk (beskrivelsene i enhetsfilene er norske), og hvilken kilde i systemloggen den skriver til.
 * Nøkkel = enhetsnavn uten .service. Enheter som ikke står her, vises med navnet og beskrivelsen fra systemd.
 */
const STATUS_UNITS = [
    'linkportal-mon'       => ['Monitoring', 'Checks links and services (ping, TCP, HTTP/HTTPS)', 'monitor'],
    'linkportal-fgt'       => ['FortiGate collector', 'Logs CPU, memory, traffic, SD-WAN, VPN and Starlink (SNMPv3)', 'fortigate'],
    'linkportal-unifi'     => ['UniFi collector', 'Reads the UniFi controllers (Integration API / Site Manager)', 'unifi'],
    'linkportal-meraki'    => ['Meraki collector', 'Reads Cisco Meraki organizations (Dashboard API v1)', 'meraki'],
    'linkportal-agent-pull' => ['Agent connections', 'Connects to the agents that cannot contact the portal themselves', 'agent'],
    'linkportal-wait' => ['Agent live line', 'Holds a connection open to every agent, so they answer at once', 'agent'],
    'linkportal-snmp'      => ['Synology & Proxmox collector', 'Reads Synology NAS and Proxmox VE over SNMP (and the Proxmox API)', 'snmp'],
    'linkportal-sec'       => ['Security maintenance', 'Syncs findings, CISA KEV/EPSS, deadlines and alerts', 'sikkerhet'],
    'linkportal-scan'      => ['Network scan', 'nmap + Nuclei on the schedule in Security → Settings, or Scan now', 'skann'],
    'linkportal-scan-stop' => ['Stop scan', 'Stops a running scan (Stop in Security)', 'skann'],
    'linkportal-backup'    => ['Backup', 'Full backup of the data folder', 'system:backup'],
    'linkportal-offsite'   => ['Off-site backup', 'Sends the backup to another machine over SFTP and tests that it can be read back', 'system:off-site'],
    'linkportal-tls-renew' => ['Certificate renewal', 'Renews the self-signed certificate when needed', ''],
    'linkportal-dns-sync'  => ['DNS sync', 'Reloads the resolver after a change in Admin → DNS', 'dns'],
    'linkportal-dns'       => ['DNS resolver', 'PowerDNS Recursor for the VPN clients', 'dns'],
    'linkportal-dns-auth'  => ['DNS zones', 'PowerDNS Authoritative with the internal zones', 'dns'],
    'linkportal-status'    => ['Status collector', 'Collects the status on this page', ''],
    'nginx'                => ['Web server', 'nginx', ''],
    'pdns'                 => ['PowerDNS Authoritative', 'From the distribution', 'dns'],
    'pdns-recursor'        => ['PowerDNS Recursor', 'From the distribution', 'dns'],
];

/** Tidspunkt fra systemctl show («Thu 2026-12-17 22:20:11 UTC»), 0 når tomt/n/a */
function status_ts(?string $v): int {
    $v = trim((string)$v);
    if ($v === '' || $v === 'n/a' || $v === '0') return 0;
    $t = strtotime($v);
    return $t === false ? 0 : $t;
}

/** systemctl show for flere enheter: blokker skilt med tom linje → [Id => [prop => verdi]] (bare innlastede enheter) */
function status_parse_show(string $raw): array {
    $out = [];
    foreach (preg_split("/\n\s*\n/", str_replace("\r", '', $raw)) as $blk) {
        $p = [];
        foreach (explode("\n", $blk) as $line) {
            $i = strpos($line, '=');
            if ($i) $p[substr($line, 0, $i)] = substr($line, $i + 1);
        }
        if (($p['Id'] ?? '') === '' || ($p['LoadState'] ?? '') !== 'loaded') continue;
        $out[$p['Id']] = array_intersect_key($p, array_flip(STATUS_PROPS));
    }
    return $out;
}

function status_data(): array {
    return (array)read_json(STATUS_FILE, []) + ['t' => 0, 'units' => [], 'err' => '', 'host' => ''];
}

/** OnCalendar-uttrykk → kort tekst («every minute», «hourly», «daily 02:47», «every 15 min», «weekly») */
function status_schedule(string $cal): string {
    if (!preg_match('/OnCalendar=([^;]+?)\s*;/', $cal, $m)) return '';
    $c = trim($m[1]);
    if (preg_match('/^\*-\*-\* \*:\*:\d\d$/', $c)) return 'every minute';
    if (preg_match('/^\*-\*-\* \*:00\/(\d+):\d\d$/', $c, $x) || preg_match('/^\*-\*-\* \*:0\/(\d+):\d\d$/', $c, $x)) return 'every ' . (int)$x[1] . ' min';
    if (preg_match('/^\*-\*-\* \*:00:00$/', $c)) return 'hourly';
    if (preg_match('/^\*-\*-\* (\d\d):(\d\d):\d\d$/', $c, $x)) return 'daily ' . $x[1] . ':' . $x[2];
    if (preg_match('/^Mon \*-\*-\* 00:00:00$/', $c)) return 'weekly';
    return $c;
}

/**
 * Radene på statussiden. Én rad per .service:
 *  - jobber (startes av en timer og/eller en path-enhet): siste kjøring, varighet, resultat, neste kjøring
 *  - tjenester som kjører hele tiden: tilstand, siden, minne, omstarter
 * lvl: ok | warn | fail | run | idle
 */
function status_model(?array $d = null): array {
    $d ??= status_data();
    $u = (array)$d['units']; $now = time();
    $jobs = []; $svcs = [];
    foreach ($u as $id => $p) {
        if (!str_ends_with($id, '.service')) continue;
        $key = substr($id, 0, -8);
        if (str_starts_with($key, 'php') && str_ends_with($key, '-fpm')) $meta = ['PHP-FPM', 'Runs the portal (PHP ' . substr($key, 3, -4) . ')', ''];
        else $meta = STATUS_UNITS[$key] ?? [$key, (string)($p['Description'] ?? ''), ''];
        $trig = array_values(array_filter(preg_split('/\s+/', trim((string)($p['TriggeredBy'] ?? ''))), fn($x) => $x !== '' && isset($u[$x])));
        $timers = array_values(array_filter($trig, fn($x) => str_ends_with($x, '.timer')));
        $paths  = array_values(array_filter($trig, fn($x) => str_ends_with($x, '.path')));
        $act = (string)($p['ActiveState'] ?? ''); $sub = (string)($p['SubState'] ?? '');
        $row = ['id' => $id, 'name' => $meta[0], 'what' => $meta[1], 'src' => $meta[2], 'active' => $act, 'sub' => $sub,
                'enabled' => (string)($p['UnitFileState'] ?? '')];
        $issues = [];

        if ($timers || $paths) {   // jobb
            $start = status_ts($p['ExecMainStartTimestamp'] ?? ''); $end = status_ts($p['ExecMainExitTimestamp'] ?? '');
            $res = (string)($p['Result'] ?? ''); $code = (string)($p['ExecMainStatus'] ?? '');
            $next = 0; $sched = [];
            foreach ($timers as $t) {
                $tp = $u[$t];
                $n = status_ts($tp['NextElapseUSecRealtime'] ?? '');
                if ($n && (!$next || $n < $next)) $next = $n;
                $sched[] = status_schedule((string)($tp['TimersCalendar'] ?? '')) ?: 'timer';
                if (($tp['ActiveState'] ?? '') !== 'active') $issues[] = ['fail', "$t is " . ($tp['ActiveState'] ?? '?') . ' – the job does not run'];
                elseif (($tp['UnitFileState'] ?? '') !== 'enabled') $issues[] = ['warn', "$t is not enabled – it stops after a reboot"];
            }
            foreach ($paths as $pp) {
                $sched[] = 'on demand';
                if (($u[$pp]['ActiveState'] ?? '') !== 'active') $issues[] = ['fail', "$pp is " . ($u[$pp]['ActiveState'] ?? '?') . ' – the button in the portal does nothing'];
            }
            $running = in_array($act, ['activating', 'active', 'reloading'], true) && $sub !== 'exited' && $sub !== 'dead';
            if ($running) $lvl = 'run';
            elseif ($res !== '' && $res !== 'success') { $lvl = 'fail'; array_unshift($issues, ['fail', 'Last run failed: ' . $res . ($code !== '' && $code !== '0' ? ' (exit status ' . $code . ')' : '')]); }
            elseif (!$start) $lvl = 'idle';
            else $lvl = 'ok';
            if ($next && $next < $now - 300 && !$running) $issues[] = ['warn', 'Overdue – it should have run ' . date('H:i', $next)];
            $row += ['job' => true, 'sched' => implode(' + ', array_unique($sched)), 'start' => $start,
                     'dur' => $start && $end >= $start ? $end - $start : null, 'next' => $next, 'result' => $res, 'code' => $code, 'lvl' => $lvl];
            if ($running) $row['since'] = $start ?: status_ts($p['ActiveEnterTimestamp'] ?? '');
        } else {   // tjeneste som kjører hele tiden
            if ($key === 'pdns' || $key === 'pdns-recursor') { if ($act !== 'active') continue; }   // distribusjonens, slått av av install.sh
            $mem = (string)($p['MemoryCurrent'] ?? '');
            $row += ['job' => false, 'since' => status_ts($p['ActiveEnterTimestamp'] ?? ''), 'restarts' => (int)($p['NRestarts'] ?? 0),
                     'mem' => ctype_digit($mem) && strlen($mem) < 18 ? (int)$mem : null,
                     'lvl' => $act === 'active' ? 'ok' : ($act === 'failed' ? 'fail' : ($act === 'activating' || $act === 'reloading' ? 'run' : 'warn'))];
            if ($act === 'failed') $issues[] = ['fail', 'Stopped with an error (' . ($p['Result'] ?? '?') . ')'];
            elseif ($act !== 'active') $issues[] = ['warn', 'Not running (' . $act . ')'];
            if ($row['enabled'] !== '' && !in_array($row['enabled'], ['enabled', 'static', 'alias', 'indirect', 'generated'], true)) $issues[] = ['warn', 'Not enabled – it does not start after a reboot'];
        }
        foreach ($issues as [$l]) if ($l === 'fail' || ($l === 'warn' && in_array($row['lvl'], ['ok', 'idle'], true))) $row['lvl'] = $l === 'fail' ? 'fail' : 'warn';
        $row['issues'] = $issues;
        if ($row['job']) $jobs[] = $row; else $svcs[] = $row;
    }
    $ord = fn($a, $b) => [$a['lvl'] === 'fail' ? 0 : ($a['lvl'] === 'warn' ? 1 : 2), $a['name']] <=> [$b['lvl'] === 'fail' ? 0 : ($b['lvl'] === 'warn' ? 1 : 2), $b['name']];
    usort($jobs, $ord); usort($svcs, $ord);
    $stale = !$d['t'] || $now - (int)$d['t'] > STATUS_STALE;
    $cnt = ['fail' => 0, 'warn' => 0, 'run' => 0, 'ok' => 0];
    foreach (array_merge($jobs, $svcs) as $r) { $k = $r['lvl'] === 'idle' ? 'ok' : $r['lvl']; $cnt[$k] = ($cnt[$k] ?? 0) + 1; }
    return ['jobs' => $jobs, 'svcs' => $svcs, 't' => (int)$d['t'], 'stale' => $stale, 'err' => (string)$d['err'], 'host' => (string)$d['host'], 'count' => $cnt];
}

/** Til prikken i admin-menyen: 'fail' | 'warn' | '' */
function status_badge(): string {
    $m = status_model();
    if ($m['stale'] && $m['t']) return 'warn';
    return $m['count']['fail'] ? 'fail' : ($m['count']['warn'] ? 'warn' : '');
}

// ---- Vakthund: si fra når en bakgrunnsjobb stopper ----
const WATCH_UNITS = ['linkportal-mon', 'linkportal-fgt', 'linkportal-unifi', 'linkportal-meraki', 'linkportal-snmp', 'linkportal-agent-pull', 'linkportal-sec', 'linkportal-backup', 'linkportal-offsite'];
const WATCH_AFTER = 300;   // må ha vart så lenge, så én mislykket kjøring eller en oppgradering ikke varsler

/** Det som er galt nå: [nøkkel => tekst]. Bare stoppet, feilet eller forsinket – ikke utstyr som er nede. */
function status_watch_problems(array $m): array {
    if (!$m['t']) return [];   // aldri kjørt (ny installasjon)
    if ($m['stale']) return ['linkportal-status' => 'Status collector has stopped – last run ' . date('d.m.Y H:i', $m['t'])];   // resten er da ukjent
    $out = [];
    foreach ($m['jobs'] as $j) {
        $key = substr($j['id'], 0, -8);
        if (!in_array($key, WATCH_UNITS, true)) continue;
        foreach ($j['issues'] as [$l, $txt]) if ($l === 'fail' || str_starts_with($txt, 'Overdue')) { $out[$key] = $j['name'] . ': ' . $txt; break; }
    }
    // Tjenesten som holder linjen til agentene: uten den tar kontakten hvert minutt over
    foreach ($m['svcs'] ?? [] as $j) if ($j['id'] === 'linkportal-wait.service' && $j['issues']) $out['linkportal-wait'] = $j['name'] . ': ' . $j['issues'][0][1];
    return $out;
}

/**
 * Kalles både fra overvåkingen og statusinnsamlingen (de passer på hverandre). Varsler én gang når noe har vært galt
 * i WATCH_AFTER sekunder, og én gang når det er i orden igjen. Returnerer linjene som ble varslet.
 */
function status_watch(?array $m = null, ?callable $send = null, ?int $now = null): array {
    $m ??= status_model(); $now ??= time();
    $bad = status_watch_problems($m); $lines = [];
    $old = (array)read_json('watch-state.json', []);
    if (!$bad && !$old) return [];
    // Er selve statusen gammel, vet vi ikke om de andre er i orden igjen
    $blind = isset($bad['linkportal-status']);
    update_json('watch-state.json', function ($s) use ($bad, $blind, $now, &$lines) {
        foreach ($bad as $k => $txt) {
            $s[$k] ??= ['t' => $now, 'sent' => false];
            $s[$k]['txt'] = $txt;
            if (!$s[$k]['sent'] && $now - $s[$k]['t'] >= WATCH_AFTER) { $s[$k]['sent'] = true; $lines[] = '🔴 ' . $txt; }
        }
        foreach ($s as $k => $x) if (!isset($bad[$k]) && !$blind) { if (!empty($x['sent'])) $lines[] = '🟢 Running again – ' . strtok((string)$x['txt'], ':'); unset($s[$k]); }
        return $s;
    });
    if (!$lines) return [];
    foreach ($lines as $l) lplog('system', str_starts_with($l, '🔴') ? 'err' : 'ok', trim(substr($l, strlen('🔴'))));
    if (((array)(read_json('monitors.json', [])['settings'] ?? []))['notify'] ?? true) {
        try {
            $send ??= function (array $lines) {
                require_once __DIR__ . '/vuln.php';
                require_once __DIR__ . '/sec_core.php';
                if (sec_notify_configured()) sec_notify_send('Link Portal: background jobs', $lines, [], null, preg_grep('/^🔴/u', $lines) ? 'high' : 'normal');
            };
            $send($lines);
        } catch (Throwable $e) { lplog('system', 'warn', 'Notification could not be sent: ' . $e->getMessage()); }
    }
    return $lines;
}

// ---- Visning ----
function status_dur(int $s): string {
    if ($s < 60) return $s . ' s';
    if ($s < 3600) return intdiv($s, 60) . ' min' . ($s % 60 && $s < 600 ? ' ' . ($s % 60) . ' s' : '');
    if ($s < 86400) return intdiv($s, 3600) . ' h' . (intdiv($s % 3600, 60) ? ' ' . intdiv($s % 3600, 60) . ' min' : '');
    return intdiv($s, 86400) . ' d' . (intdiv($s % 86400, 3600) ? ' ' . intdiv($s % 86400, 3600) . ' h' : '');
}
function status_ago(int $t): string { if (!$t) return 'never'; $d = time() - $t; return $d < 5 ? 'just now' : status_dur(max(0, $d)) . ' ago'; }
function status_in(int $t): string { if (!$t) return '–'; $d = $t - time(); return $d <= 0 ? 'now' : 'in ' . status_dur($d); }
function status_bytes(?int $b): string {
    if ($b === null) return '–';
    foreach (['B', 'KB', 'MB', 'GB', 'TB'] as $i => $u) if ($b < 1024 ** ($i + 1) || $u === 'TB') return ($i ? round($b / 1024 ** $i, $b < 10 * 1024 ** $i ? 1 : 0) : $b) . ' ' . $u;
    return '';
}
/**
 * Siste advarsel/feil i systemloggen det siste døgnet for jobben (kilde + valgfritt tekstfilter for kilder som deles,
 * f.eks. «system» for backup). Leser loggen én gang per sidevisning.
 */
function status_last_problem(string $src, string $match = ''): ?array {
    static $rows = null;
    if ($src === '') return null;
    $rows ??= lplog_read(['lvl' => 'warn', 'since' => time() - 86400], 400);
    foreach ($rows as $r) if ($r['src'] === $src && ($match === '' || stripos($r['msg'], $match) !== false)) return $r;
    return null;
}
