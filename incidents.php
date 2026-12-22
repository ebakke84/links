<?php
declare(strict_types=1);
// Link Portal – hendelser (incidents) med rotårsak, bygget av statusendringene i overvåkingen.
//
// Ingen ny lagring: hendelsene regnes ut fra overvåkingshendelsene (events-strømmen «mon») og avhengighetene
// mellom sjekkene. Sjekker som går ned samtidig, eller som henger sammen (avhengighet eller samme gruppe), samles
// til én hendelse. Rotårsaken er sjekken i hendelsen som ikke selv avhenger av en annen sjekk i den – den som
// «tok med seg» resten. FortiGate-hendelser (SD-WAN, Starlink, VPN, grensesnitt) i samme tidsrom vises som kontekst.

require_once __DIR__ . '/monitor.php';
require_once __DIR__ . '/store.php';

const INC_JOIN_SEC   = 180;   // ned innen så mange sekunder etter forrige nedgang i en åpen hendelse → samme hendelse
const INC_REOPEN_SEC = 300;   // går noe ned igjen så kort tid etter at hendelsen ble løst, gjenåpnes den (flapping)
const INC_RANGES     = ['24h' => 86400, '7d' => 604800, '30d' => 2592000, '90d' => 7776000];

/** Alle sjekkene i en kjede oppover (forelder, besteforelder …) */
function inc_ancestors(string $id, array $mons): array {
    $out = []; $cur = $id;
    for ($i = 0; $i < 8 && isset($mons[$cur]) && ($p = mon_parent($mons[$cur], $mons)) !== null && !isset($out[$p]); $i++) { $out[$p] = true; $cur = $p; }
    return $out;
}

/**
 * Bygg hendelsene fra og med $since. Returnerer ['incidents' => [...nyeste først], 'stats' => [...]].
 * Hver hendelse: id, start, end (null = pågår), dur, members (id, name, group, down, up, st, msg, flaps),
 * root (medlemmet som tok med seg resten), severity (major/minor), maint (alle nedganger i vedlikehold), log (tidslinje), ctx (FortiGate).
 */
function inc_build(int $since): array {
    $now = time();
    $mons = mon_all(true);
    $pub = [];
    foreach (mon_public() as $p) $pub[(string)$p['id']] = $p;
    $grp = fn(string $id, array $e) => (string)($pub[$id]['group'] ?? ($e['target'] ?? ''));
    $anc = [];
    $ancOf = function (string $id) use (&$anc, $mons) { return $anc[$id] ??= inc_ancestors($id, $mons); };

    // Overvåkingshendelser fra litt før perioden (så hendelser som startet før, blir hele), eldste først
    // og helt tilbake til det som fortsatt er nede: et utfall som har vart lenger enn perioden, pågår like fullt.
    $conf = mon_conf();
    $downNow = [];
    foreach (mon_state() as $id => $s) {
        if (in_array($s['st'] ?? '', ['down', 'unreach'], true) && isset($mons[$id]) && !empty($mons[$id]['enabled'])) $downNow[(string)$id] = (int)($s['since'] ?? $now) ?: $now;
    }
    $from = min([$since - 86400, ...array_map(fn($t) => $t - 86400, array_values($downNow))]);
    $evs = array_reverse(ev_get('mon', $from, 20000));
    // Er hendelsen ryddet bort fra loggen (den holder 5000), brukes «nede siden» fra status
    $last = [];
    foreach ($evs as $e) $last[(string)($e['id'] ?? '')] = (string)($e['st'] ?? '');
    $added = false;
    foreach ($downNow as $id => $t) {
        $id = (string)$id;
        if (in_array($last[$id] ?? '', ['down', 'unreach'], true)) continue;
        $m = $mons[$id];
        $evs[] = ['t' => $t, 'id' => $id, 'name' => $m['name'] !== '' ? $m['name'] : mon_target($m), 'target' => mon_target($m), 'st' => (string)mon_state()[$id]['st'], 'prev' => 'up',
                  'msg' => (string)(mon_state()[$id]['err'] ?? '') ?: 'Down', 'maint' => mon_in_maint($m, $conf, $now) !== null];
        $added = true;
    }
    if ($added) usort($evs, fn($a, $b) => $a['t'] <=> $b['t']);
    $incs = [];       // alle hendelser (indeks)
    $open = [];       // indekser til hendelser som ikke er løst
    $memberInc = [];  // sjekk-id → indeks til hendelsen den er nede i nå

    $related = function (array $inc, string $id, int $t, string $g) use ($ancOf, $conf): bool {
        if ($t - $inc['last_down'] <= INC_JOIN_SEC) return true;
        $a = $ancOf($id);
        foreach ($inc['members'] as $mid => $m) {
            if (isset($a[$mid]) || isset($ancOf((string)$mid)[$id])) return true;   // avhengighet begge veier
            // samme enhet/gruppe, fortsatt nede – men et nytt utfall skal ikke gjemmes i en kjent feil som er kvittert
            if ($g !== '' && $m['group'] === $g && $m['up'] === null && (($ak = mon_ack_of((string)$mid, $conf)) === null || $t < $ak['t'])) return true;
        }
        return false;
    };

    foreach ($evs as $e) {
        $id = (string)($e['id'] ?? ''); $t = (int)($e['t'] ?? 0); $st = (string)($e['st'] ?? ''); $prev = (string)($e['prev'] ?? '');
        if ($id === '' || !$t) continue;
        $isDown = in_array($st, ['down', 'unreach'], true);
        $wasDown = in_array($prev, ['down', 'unreach'], true);
        if ($isDown && !$wasDown) {
            $g = $grp($id, $e);
            $hit = null;
            foreach ($open as $k) if ($related($incs[$k], $id, $t, $g)) { $hit = $k; break; }
            if ($hit === null) {   // nylig løst hendelse med samme sjekk eller nær i tid → gjenåpne (flapping)
                foreach (array_reverse(array_keys($incs)) as $k) {
                    $inc = $incs[$k];
                    if ($inc['end'] === null || $t - $inc['end'] > INC_REOPEN_SEC) continue;
                    if (isset($inc['members'][$id]) || $related(['last_down' => $inc['end']] + $inc, $id, $t, $g)) { $hit = $k; $incs[$k]['end'] = null; $open[] = $k; $incs[$k]['reopened'] = ($incs[$k]['reopened'] ?? 0) + 1; break; }
                }
            }
            if ($hit === null) {
                $incs[] = ['start' => $t, 'end' => null, 'last_down' => $t, 'members' => [], 'log' => [], 'maint_all' => true];
                $hit = array_key_last($incs); $open[] = $hit;
            }
            $inc = &$incs[$hit];
            $m = $inc['members'][$id] ?? ['id' => $id, 'name' => (string)($e['name'] ?? $id), 'target' => (string)($e['target'] ?? ''), 'group' => $g,
                                         'down' => $t, 'up' => null, 'st' => $st, 'msg' => (string)($e['msg'] ?? ''), 'flaps' => 0];
            if ($m['up'] !== null) { $m['flaps']++; $m['up'] = null; }
            $m['st'] = $st; $m['msg'] = (string)($e['msg'] ?? $m['msg']);
            $inc['members'][$id] = $m;
            $inc['last_down'] = $t;
            if (empty($e['maint'])) $inc['maint_all'] = false;
            $inc['log'][] = ['t' => $t, 'id' => $id, 'name' => $m['name'], 'st' => $st, 'msg' => (string)($e['msg'] ?? '')];
            $memberInc[$id] = $hit;
            unset($inc);
        } elseif ($wasDown && !$isDown && isset($memberInc[$id])) {
            $k = $memberInc[$id]; unset($memberInc[$id]);
            $inc = &$incs[$k];
            if (isset($inc['members'][$id])) $inc['members'][$id]['up'] = $t;
            $inc['log'][] = ['t' => $t, 'id' => $id, 'name' => $inc['members'][$id]['name'] ?? $id, 'st' => $st, 'msg' => (string)($e['msg'] ?? '')];
            if (!array_filter($inc['members'], fn($m) => $m['up'] === null)) { $inc['end'] = $t; $open = array_values(array_diff($open, [$k])); }
            unset($inc);
        }
    }

    // Åpne hendelser: sjekk mot status nå (en sjekk som er slettet, slått av eller oppe uten hendelse, regnes som løst)
    $state = mon_state();
    foreach ($open as $k) {
        $inc = &$incs[$k];
        foreach ($inc['members'] as $mid => &$m) {
            if ($m['up'] !== null) continue;
            $cur = (string)($state[$mid]['st'] ?? '');
            if (!isset($mons[$mid]) || empty($mons[$mid]['enabled']) || !in_array($cur, ['down', 'unreach'], true)) $m['up'] = max($m['down'], (int)($state[$mid]['since'] ?? $now));
        }
        unset($m);
        if (!array_filter($inc['members'], fn($m) => $m['up'] === null)) $inc['end'] = max(array_column($inc['members'], 'up'));
        unset($inc);
    }

    $ctxAll = inc_fgt_context($since - 86400);
    $out = [];
    foreach ($incs as $inc) {
        if (($inc['end'] ?? $now) < $since) continue;
        $members = $inc['members'];
        // Rotårsak: medlem uten forelder i hendelsen; «down» foran «unreach», så flest avhengige, så tidligst
        $cand = [];
        foreach ($members as $mid => $m) {
            $a = $ancOf((string)$mid);
            if (array_intersect_key($a, $members)) continue;
            $deps = 0;
            foreach ($members as $oid => $_) if ($oid !== $mid && isset($ancOf((string)$oid)[$mid])) $deps++;
            $cand[] = [$m['st'] === 'down' ? 0 : 1, -$deps, $m['down'], $mid, $deps];
        }
        sort($cand);
        $rootId = $cand ? (string)$cand[0][3] : (string)array_key_first($members);
        $root = $members[$rootId] + ['deps' => $cand ? $cand[0][4] : 0];
        $end = $inc['end'];
        $dur = ($end ?? $now) - $inc['start'];
        $groups = array_values(array_unique(array_filter(array_column($members, 'group'))));
        // Kontekst fra FortiGate i samme tidsrom (litt før start til litt etter slutt)
        $ctx = array_values(array_filter($ctxAll, fn($c) => $c['t'] >= $inc['start'] - 300 && $c['t'] <= ($end ?? $now) + 120));
        usort($members, fn($a, $b) => [$a['id'] === $rootId ? 0 : 1, $a['down']] <=> [$b['id'] === $rootId ? 0 : 1, $b['down']]);
        // Kjent feil: en pågående hendelse der alle som fortsatt er nede, er kvittert
        $ack = null;
        if ($end === null) {
            $still = array_filter($members, fn($m) => $m['up'] === null);
            $acks = array_map(fn($m) => mon_ack_of((string)$m['id'], $conf), $still);
            if ($still && !in_array(null, $acks, true)) $ack = mon_ack_of($rootId, $conf) ?? reset($acks);
            foreach ($members as &$mm) $mm['ack'] = $mm['up'] === null && mon_ack_of((string)$mm['id'], $conf) !== null; unset($mm);
        }
        $out[] = [
            'id' => substr(sha1($inc['start'] . '|' . $rootId), 0, 10),
            'start' => $inc['start'], 'end' => $end, 'dur' => $dur, 'ongoing' => $end === null,
            'root' => $root, 'members' => array_values($members), 'count' => count($members), 'groups' => $groups,
            'severity' => (count($members) >= 3 || $root['deps'] > 0) ? 'major' : 'minor',
            'maint' => $inc['maint_all'], 'reopened' => (int)($inc['reopened'] ?? 0), 'ack' => $ack,
            'log' => array_slice($inc['log'], 0, 200), 'ctx' => array_slice($ctx, 0, 40),
        ];
    }
    usort($out, fn($a, $b) => [$b['ongoing'] && !$b['ack'] ? 1 : 0, $b['ongoing'] ? 1 : 0, $b['start']] <=> [$a['ongoing'] && !$a['ack'] ? 1 : 0, $a['ongoing'] ? 1 : 0, $a['start']]);
    return ['incidents' => $out, 'stats' => inc_stats($out, $since, $now)];
}

/** Nøkkeltall: antall, nedetid, MTTR (median), lengste, mest ustabile steder og hyppigste rotårsaker – vedlikehold telles ikke */
function inc_stats(array $incs, int $since, int $now): array {
    $real = array_values(array_filter($incs, fn($i) => !$i['maint']));
    $closed = array_map(fn($i) => $i['dur'], array_filter($real, fn($i) => !$i['ongoing']));
    sort($closed);
    $med = $closed ? ($closed[intdiv(count($closed) - 1, 2)] + $closed[intdiv(count($closed), 2)]) / 2 : null;
    $groups = []; $roots = []; $days = [];
    foreach ($real as $i) {
        $from = max($i['start'], $since); $to = $i['end'] ?? $now;
        foreach ($i['groups'] ?: ['–'] as $g) { $groups[$g] ??= ['name' => $g, 'n' => 0, 'down' => 0]; $groups[$g]['n']++; $groups[$g]['down'] += max(0, $to - $from); }
        $rk = $i['root']['id'];
        $roots[$rk] ??= ['id' => $rk, 'name' => $i['root']['name'], 'n' => 0, 'down' => 0];
        $roots[$rk]['n']++; $roots[$rk]['down'] += max(0, $to - $from);
        $d = date('Y-m-d', $i['start']); $days[$d] = ($days[$d] ?? 0) + 1;
    }
    usort($groups, fn($a, $b) => [$b['n'], $b['down']] <=> [$a['n'], $a['down']]);
    usort($roots, fn($a, $b) => [$b['n'], $b['down']] <=> [$a['n'], $a['down']]);
    return [
        'count' => count($real), 'ongoing' => count(array_filter($real, fn($i) => $i['ongoing'] && !$i['ack'])),
        'acked' => count(array_filter($real, fn($i) => $i['ongoing'] && $i['ack'])),
        'major' => count(array_filter($real, fn($i) => $i['severity'] === 'major')),
        'maint' => count($incs) - count($real),
        'downtime' => array_sum(array_map(fn($i) => max(0, ($i['end'] ?? $now) - max($i['start'], $since)), $real)),
        'mttr' => $med !== null ? (int)round($med) : null, 'longest' => $closed ? max($closed) : null,
        'groups' => array_slice($groups, 0, 6), 'roots' => array_slice($roots, 0, 6), 'days' => $days,
    ];
}

/** FortiGate-hendelser som forklarer nedetid: SD-WAN, Starlink, VPN, grensesnitt, omstart, SNMP borte */
function inc_fgt_context(int $since): array {
    if (!is_file(__DIR__ . '/fortigate.php')) return [];
    require_once __DIR__ . '/fortigate.php';
    $out = [];
    try {
        foreach (fgt_devices() as $d) {
            foreach (fgt_events((string)$d['id'], $since, 2000) as $e) {
                $m = (string)($e['m'] ?? '');
                if (($e['l'] ?? '') === 'info' && !str_contains($m, 'restart')) continue;
                if (!preg_match('/SD-WAN|Starlink|VPN|Interface|restarted|SNMP|HA |FortiSwitch|FortiAP/', $m)) continue;
                $out[] = ['t' => (int)$e['t'], 'dev' => (string)$d['name'], 'l' => (string)($e['l'] ?? 'info'), 'm' => $m];
            }
        }
    } catch (Throwable $e) { error_log('linkportal incidents ctx: ' . $e->getMessage()); }
    usort($out, fn($a, $b) => $a['t'] <=> $b['t']);
    return $out;
}

/** Til API-et (bufres 30 s, så mange faner ikke regner det samme) */
function inc_cached(string $range): array {
    $span = INC_RANGES[$range] ?? INC_RANGES['30d'];
    $f = data_file('tmp/incidents-' . preg_replace('/[^a-z0-9]/', '', $range) . '.json');
    $c = is_file($f) ? json_decode((string)file_get_contents($f), true) : null;
    if (is_array($c) && ($c['made'] ?? 0) > time() - 30) return $c;
    $c = inc_build(time() - $span) + ['made' => time(), 'range' => $range];
    if (!is_dir(dirname($f))) @mkdir(dirname($f), 0700, true);
    @file_put_contents($f, json_encode($c, JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR), LOCK_EX);
    return $c;
}
