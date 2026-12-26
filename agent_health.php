<?php
// Link Portal – drift på maskinene med agent (v16+): disk, minne, last, tjenester som har feilet og containere med problemer.
// Tallene følger med i livstegnet hvert minutt. Her lagres historikk, regnes det ut når en disk blir full, og varsles det.
declare(strict_types=1);

const HEALTH_EVERY   = 600;          // sekunder mellom hver måling som lagres
const HEALTH_SAMPLES = 1008;         // 7 døgn
const HEALTH_DAYS    = 90;           // ett tall per dag, til prognosen
const HEALTH_HOLD    = 300;          // et problem må ha vart så lenge før det varsles
const HEALTH_CLEAR   = 600;          // … og vært borte så lenge før det regnes som løst
const HEALTH_FULL_DAYS = 14;         // varsle når disken blir full innen så mange dager

/** Tolk linjene i livstegnet. null når agenten er eldre enn v16. */
function health_parse(string $raw): ?array {
    $h = ['load' => null, 'cpu' => null, 'mem' => null, 'disks' => [], 'failed' => [], 'cbad' => [], 'ctr' => null]; $any = false;
    foreach (explode("\n", $raw) as $l) {
        if (!preg_match('/^(load|cpu|mem|disk|failed|cbad|ctr)=(.*)$/', trim($l), $m)) continue;
        $any = true; $v = (string)preg_replace('/[\x00-\x1f\x7f]/', '', $m[2]);
        switch ($m[1]) {
            case 'load': $p = explode(',', $v); if (count($p) === 3) $h['load'] = [round((float)$p[0], 2), round((float)$p[1], 2), max(1, (int)$p[2])]; break;
            case 'cpu':  $h['cpu'] = max(0, min(100, (int)$v)); break;
            case 'mem':  $p = array_map('intval', explode(',', $v)); if (count($p) === 3) $h['mem'] = [max(0, min(100, $p[0])), $p[1], max(0, min(100, $p[2]))]; break;
            case 'disk': $p = explode('|', $v); if (count($p) === 4 && count($h['disks']) < 12 && (float)$p[1] > 0) $h['disks'][] = [str_cut($p[0], 100), (int)$p[1], min((int)$p[1], max(0, (int)$p[2])), max(0, min(100, (int)$p[3]))]; break;
            case 'failed': $h['failed'] = array_slice(array_values(array_filter(array_map(fn($x) => str_cut(trim($x), 100), explode(',', $v)))), 0, 15); break;
            case 'cbad': $p = explode('|', $v); if (count($p) === 2 && count($h['cbad']) < 15) $h['cbad'][] = [str_cut($p[0], 100), str_cut($p[1], 20)]; break;
            case 'ctr':  $p = array_map('intval', explode(',', $v)); if (count($p) === 2) $h['ctr'] = $p; break;
        }
    }
    return $any ? $h : null;
}
function health_pct(array $disk): float { return $disk[1] > 0 ? $disk[2] * 100 / $disk[1] : 0.0; }
function health_size(int|float $kb): string {
    foreach (['KB', 'MB', 'GB', 'TB'] as $u) { if ($kb < 1000 || $u === 'TB') return ($kb < 10 && $u !== 'KB' ? round($kb, 1) : round($kb)) . " $u"; $kb /= 1024; }
    return '';
}

// ---------- Historikk ----------
function health_hist(string $id): array { return (array)read_json(health_file($id, 'hist'), []) + ['s' => [], 'd' => []]; }
/** Utregnet sammen med målingene, så jobben hvert minutt slipper å lese hele historikken: prognose per disk og vedvarende høy last */
function health_calc(string $id): array { return (array)read_json(health_file($id, 'calc'), []) + ['full' => [], 'mem' => false, 'cpu' => false]; }
function health_file(string $id, string $kind): string {
    if (!preg_match('/^[a-f0-9]{12}$/', $id)) throw new RuntimeException('Invalid agent id');
    return "agents/$id.$kind.json";
}
function health_sample(string $id, array $h, ?int $now = null): void {
    $now ??= time();
    $x = health_hist($id); $last = $x['s'] ? (int)end($x['s'])[0] : 0;
    if ($last > $now - HEALTH_EVERY + 20 && $last <= $now) return;
    $disks = []; foreach ($h['disks'] as $d) $disks[$d[0]] = round(health_pct($d), 1);
    $x['s'][] = [$now, $h['cpu'] ?? ($h['load'] ? $h['load'][1] : null), $h['mem'][0] ?? null, (object)$disks];
    $x['s'] = array_slice($x['s'], -HEALTH_SAMPLES);
    $day = date('Y-m-d', $now); foreach ($h['disks'] as $d) $x['d'][$day][$d[0]] = [$d[2], $d[1]];
    ksort($x['d']); $x['d'] = array_slice($x['d'], -HEALTH_DAYS, null, true);
    write_json(health_file($id, 'hist'), $x);
    $full = [];
    foreach ($h['disks'] as $d) if (($n = health_forecast($x['d'], $d[0], $d[1])) !== null) $full[$d[0]] = round($n, 1);
    // Tre målinger på rad (en halvtime) over grensen
    $l3 = array_slice($x['s'], -3); $lim = $h['cpu'] !== null ? 95 : 2 * ($h['load'][2] ?? 1);
    $all = fn(int $i, float $max) => count($l3) === 3 && !array_filter($l3, fn($s) => ($s[$i] ?? 0) < $max);
    write_json(health_file($id, 'calc'), ['full' => $full, 'mem' => $all(2, 95), 'cpu' => $all(1, $lim)]);
}
/** Dager til disken er full med samme økning som nå (minste kvadraters metode over inntil 30 dager), eller null når den ikke vokser */
function health_forecast(array $days, string $mount, int $size): ?float {
    $p = [];
    foreach (array_slice($days, -30, null, true) as $day => $m) if (isset($m[$mount])) {
        [$used, $sz] = $m[$mount]; $t = intdiv((int)strtotime($day . ' 12:00 UTC'), 86400);
        // Ryddet eller utvidet: begynn på nytt derfra
        if ($p && (end($p)[1] - $used > $size * .05 || abs($sz - $size) > $size * .02)) $p = [];
        $p[] = [$t, $used];
    }
    $n = count($p);
    if ($n < 4 || $p[$n - 1][0] - $p[0][0] < 3 || $p[$n - 1][1] - $p[0][1] < $size * .01) return null;
    $mx = array_sum(array_column($p, 0)) / $n; $my = array_sum(array_column($p, 1)) / $n; $a = $b = 0.0;
    foreach ($p as [$x, $y]) { $a += ($x - $mx) * ($y - $my); $b += ($x - $mx) ** 2; }
    $k = $b ? $a / $b : 0;
    return $k > 0 ? max(0.0, ($size - $p[$n - 1][1]) / $k) : null;
}

// ---------- Problemer ----------
/** [['k' => fast nøkkel, 'l' => dn|wn, 't' => tekst, 'mute' => bool], …] */
function health_problems(array $a, ?array $contact, ?array $calc = null): array {
    $h = $contact['h'] ?? null; $out = [];
    if (!$h) return [];
    if ($g = live_gone((string)$a['id'], $contact)) return [['k' => 'offline', 'l' => 'dn', 't' => health_offline($g), 'mute' => isset($a['mute']['offline'])]];   // resten er ukjent
    $calc ??= health_calc((string)$a['id']);
    $add = function (string $k, string $l, string $t) use (&$out, $a) { $out[] = ['k' => $k, 'l' => $l, 't' => $t, 'mute' => isset($a['mute'][$k])]; };
    foreach ($h['disks'] as $d) {
        $p = health_pct($d); $free = $d[1] - $d[2]; $left = health_size($free) . ' left'; $days = $calc['full'][$d[0]] ?? null;
        // Store disker: 90 % er ikke et problem når det er mye igjen
        if ($p >= 97 || ($p >= 95 && $free < 20 << 20)) $add("disk:{$d[0]}", 'dn', "Disk {$d[0]} is " . floor($p) . "% full ($left)");
        elseif ($p >= 90 && $free < 50 << 20) $add("disk:{$d[0]}", 'wn', "Disk {$d[0]} is " . floor($p) . "% full ($left)");
        elseif ($days !== null && $days <= HEALTH_FULL_DAYS) $add("disk:{$d[0]}", 'wn', "Disk {$d[0]} is full in about " . max(1, (int)round($days)) . ' day' . ((int)round($days) > 1 ? 's' : '') . " ($left)");
        if ($d[3] >= 90) $add("inode:{$d[0]}", $d[3] >= 97 ? 'dn' : 'wn', "Disk {$d[0]} has used {$d[3]}% of its inodes (too many small files)");
    }
    foreach ($h['failed'] as $s) $add("svc:$s", 'wn', "Service $s has failed");
    foreach ($h['cbad'] as [$n, $why]) $add("ctr:$n", $why === 'unhealthy' ? 'wn' : 'dn', "Container $n is $why");
    foreach (wt_problems((string)$a['id']) as [$k, $l, $t]) $add($k, $l, $t);
    if ($calc['mem'] && ($h['mem'][0] ?? 0) >= 95) $add('mem', 'wn', "Memory has been over 95% used for half an hour");
    if ($calc['cpu'] && ($h['cpu'] !== null ? $h['cpu'] >= 95 : ($h['load'][1] ?? 0) >= 2 * ($h['load'][2] ?? 1))) $add('cpu', 'wn', $h['cpu'] !== null ? 'The CPU has been fully used for half an hour' : 'The load has been over twice the number of cores for half an hour');
    return $out;
}
/** Maskiner som skal varsles når de blir borte: ikke vanlige PC-er med Windows, de slås av */
function health_server(array $a): bool { return ($a['os_family'] ?? '') !== 'windows' || stripos((string)($a['os'] ?? ''), 'server') !== false; }
function health_offline(int $since): string { return 'No contact with the machine since ' . date($since > time() - 72000 ? 'H:i' : 'd.m H:i', $since); }
function health_mute(string $id, string $key, bool $on): void {
    agents_update(function ($d) use ($id, $key, $on) {
        if (!isset($d['agents'][$id])) return $d;
        if ($on) { $d['agents'][$id]['mute'][str_cut($key, 150)] = time(); $d['agents'][$id]['mute'] = array_slice($d['agents'][$id]['mute'], -100, null, true); }
        else unset($d['agents'][$id]['mute'][$key]);
        return $d;
    });
}

// ---------- Varsler (bin/mon-check.php, hvert minutt) ----------
/** Problemer som har vart lenge nok, på tvers av maskinene: [[agent-id, problem, siden], …] */
function health_active(?int $now = null): array {
    $now ??= time(); $out = [];
    foreach ((array)read_json('agent-alerts.json', []) as $id => $ks) foreach ((array)$ks as $k => $x) if (!empty($x['on']) && empty($x['gone'])) $out[] = [(string)$id, ['k' => (string)$k] + $x, (int)$x['t']];
    return $out;
}
/** Sammenlign med forrige minutt og varsle om nytt og løst. $send brukes i testene. */
function health_tick(?int $now = null, ?callable $send = null): int {
    $now ??= time(); $st = $old = (array)read_json('agent-alerts.json', []); $new = $fixed = []; $ags = agents_conf()['agents']; $high = false;
    require_once __DIR__ . '/sec_core.php'; $min = (int)sec_settings()['notify']['offline_min'];
    foreach (array_diff_key($st, $ags) as $id => $_) unset($st[$id]);
    foreach ($ags as $id => $a) {
        $id = (string)$id; $a['id'] = $id; $c = agent_contact($id);
        // Borte fra linjen (v19+): varsles etter noen minutter, uten det som er bestilt omstart. Kommer den tilbake, sies det med en gang.
        $gone = $c ? live_gone($id, $c, $now) : 0; $x = $st[$id]['offline'] ?? null;
        if ($gone && $min && !isset($a['mute']['offline']) && health_server($a) && !(($r = (int)($c['reboot_at'] ?? 0)) && $gone > $r - 120 && $now < $r + 900)) {
            $x ??= ['t' => $gone, 'l' => 'dn', 'on' => false]; $x['txt'] = health_offline($gone);
            if (empty($x['on']) && $gone <= $now - $min * 60) { $x['on'] = true; $new[] = '🔴 ' . agent_display($a) . ": {$x['txt']}"; $high = true; }
            $st[$id]['offline'] = $x;
        } elseif ($x && !$gone && ($c['t'] ?? 0) > $x['t']) {
            unset($st[$id]['offline']); if (!empty($x['on']) && !isset($a['mute']['offline'])) $fixed[] = '🟢 ' . agent_display($a) . ': in contact again after ' . max(1, (int)round(($now - $x['t']) / 60)) . ' min';
        } elseif ($x && ($gone && (!$min || isset($a['mute']['offline'])))) unset($st[$id]['offline']);
        if (empty($st[$id])) unset($st[$id]);
        if ($gone || isset($st[$id]['offline'])) continue;
        if (!$c || !isset($c['h']) || $c['t'] < $now - AGENT_CONTACT_SEC) continue;   // uten kontakt vet vi ikke; behold det vi hadde
        $cur = [];
        foreach (health_problems($a, $c) as $p) if (!$p['mute']) $cur[$p['k']] = $p;
        foreach ($cur as $k => $p) {
            $x = $st[$id][$k] ?? ['t' => $now, 'l' => $p['l'], 'on' => false];
            $worse = !empty($x['on']) && $x['l'] === 'wn' && $p['l'] === 'dn';
            $x['txt'] = $p['t']; $x['l'] = $p['l']; unset($x['gone']);
            if ((empty($x['on']) && $x['t'] <= $now - HEALTH_HOLD) || $worse) { $x['on'] = true; $new[] = ($p['l'] === 'dn' ? '🔴 ' : '🟡 ') . agent_display($a) . ": {$p['t']}"; $high = $high || $p['l'] === 'dn'; }
            $st[$id][$k] = $x;
        }
        foreach (array_diff_key((array)($st[$id] ?? []), $cur) as $k => $x) {
            if (empty($x['on']) || isset($a['mute'][$k])) { unset($st[$id][$k]); continue; }
            $x['gone'] ??= $now;
            if ($x['gone'] <= $now - HEALTH_CLEAR) { unset($st[$id][$k]); $fixed[] = '🟢 ' . agent_display($a) . ': solved – ' . $x['txt']; } else $st[$id][$k] = $x;
        }
        if (empty($st[$id])) unset($st[$id]);
    }
    if ($st !== $old) write_json('agent-alerts.json', $st);
    $lines = array_merge($new, $fixed);
    if (!$lines) return 0;
    foreach ($lines as $l) lplog('agent', str_starts_with($l, '🟢') ? 'ok' : 'warn', trim(mb_substr($l, 1)));
    try {
        if ($send) $send($lines, $high);
        else { require_once __DIR__ . '/sec_core.php'; if (sec_notify_configured()) sec_notify_send('Link Portal: ' . (count($lines) === 1 ? 'server health' : count($lines) . ' changes in server health'), array_slice($lines, 0, 40), [], null, $high ? 'high' : ($new ? 'normal' : 'low')); }
    } catch (Throwable $e) { lplog('agent', 'warn', 'Notification about server health could not be sent: ' . $e->getMessage()); }
    return count($lines);
}
