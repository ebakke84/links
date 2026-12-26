<?php
// Link Portal – nettverkstester via agentene (v18+): ping og traceroute fra en valgt maskin.
//
// Bestilles i Tools → Ping & traceroute via agent (krever innlogging). Agenten kjører bare disse to testene mot én adresse eller
// ett navn, og de endrer ingenting, så de krever ikke «--actions on». De krever HTTPS med sjekket sertifikat, eller signert når
// portalen kobler til, og kan sperres på maskinen med «linkportal-agent --tests block».
//
//   Bestilling:  «ID ping|trace antall mål utløper» i svaret på agentens spørring (diag=…), eller signert som LPC1
//   Svar:        POST agent.php?a=diag  «ID running|done|failed» + teksten så langt, eller «-» når økten bare venter på neste test
//   Portalen kobler til:  @diag ID tilstand økt-til \n tekst \n @enddiag  i livstegnet
declare(strict_types=1);

const DIAG_AGENT = 18;
const DIAG_TTL   = 300;      // hentes ikke testen innen dette, blir den ikke kjørt
const DIAG_RUN   = 150;      // uten nytt så lenge etter start: gi opp
const DIAG_KEEP  = 15;
const DIAG_KINDS = ['ping' => 'Ping', 'trace' => 'Traceroute'];
const DIAG_COUNT = [5, 10, 20, 50];

function diag_file(string $id): string {
    if (!preg_match('/^[a-f0-9]{12}$/', $id)) throw new RuntimeException('Invalid agent id');
    return "agents/$id.diag.json";
}
/** ['live' => økten på maskinen er åpen til, 'l' => tester, nyeste først]. Tilstand: queued | sent | running | done | failed */
function diag_get(string $id, ?int $now = null): array {
    $d = (array)read_json(diag_file($id), []) + ['live' => 0, 'l' => []]; $now ??= time();
    foreach ($d['l'] as &$x) {
        if (in_array($x['state'], ['queued', 'sent'], true) && $x['exp'] < $now) { $x['state'] = 'failed'; $x['txt'] = 'The machine did not pick up the test within 5 minutes.'; }
        if ($x['state'] === 'running' && $x['t2'] < $now - DIAG_RUN) { $x['state'] = 'failed'; $x['txt'] = rtrim($x['txt'] . "\n(the machine stopped answering before the test was finished)"); }
    }
    return $d;
}
function diag_busy(array $x): bool { return in_array($x['state'], ['queued', 'sent', 'running'], true); }
/** Hvorfor testen ikke kan kjøres fra maskinen, eller '' */
function diag_why(array $a, ?array $c): string {
    if (!agent_online($a)) return 'offline';
    if ((int)($c['version'] ?? 0) < DIAG_AGENT) return 'needs agent v' . DIAG_AGENT;
    return ['on' => '', 'block' => 'blocked on the machine', 'unsafe' => 'needs verified HTTPS'][$c['diag'] ?? ''] ?? 'not ready';
}
function diag_target(string $t): string {
    $t = rtrim(trim($t, " \t\r\n[]"), '.');
    if (filter_var($t, FILTER_VALIDATE_IP)) return $t;
    if (strlen($t) > 253 || !preg_match('/^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i', $t) || str_contains($t, '..') || preg_match('/^[\d.]+$/', $t)) throw new RuntimeException('Enter an IP address or a hostname, without https:// and port.');
    return $t;
}
function diag_order(string $id, string $kind, string $target, int $n, string $by): string {
    $a = agents_conf()['agents'][$id] ?? null;
    if (!$a) throw new RuntimeException('Unknown machine');
    if (!isset(DIAG_KINDS[$kind])) throw new RuntimeException('Unknown test');
    $target = diag_target($target); if ($kind !== 'ping' || !in_array($n, DIAG_COUNT, true)) $n = 10;
    if (($why = diag_why($a + ['id' => $id], agent_contact($id))) !== '') throw new RuntimeException(agent_display($a) . " cannot run tests now: $why.");
    $x = ['id' => bin2hex(random_bytes(8)), 'kind' => $kind, 'target' => $target, 'n' => $n, 't' => time(), 't2' => time(), 'exp' => time() + DIAG_TTL, 'by' => str_cut($by, 60), 'state' => 'queued', 'txt' => ''];
    with_lock(function () use ($id, $x) {
        $d = diag_get($id);
        if (array_filter($d['l'], 'diag_busy')) throw new RuntimeException('Another test is already running on this machine. Wait until it is finished.');
        array_unshift($d['l'], $x); $d['l'] = array_slice($d['l'], 0, DIAG_KEEP); write_json(diag_file($id), $d);
    });
    lplog('agent', 'info', DIAG_KINDS[$kind] . " to $target from " . agent_display($a) . ($by !== '' ? " (by $by)" : ''), ['id' => $id]);
    return $x['id'];
}
/** Linjen agenten får: «ID test antall mål utløper», eller tomt */
function diag_line(string $id): string {
    $w = fn(array $d) => current(array_filter($d['l'], fn($x) => in_array($x['state'], ['queued', 'sent'], true))) ?: null;
    if (!is_file(data_file(diag_file($id))) || !($x = $w(diag_get($id)))) return '';
    if ($x['state'] === 'queued') diag_update($id, fn($d) => ['l' => array_map(fn($y) => $y['id'] === $x['id'] && $y['state'] === 'queued' ? ['state' => 'sent'] + $y : $y, $d['l'])] + $d);
    return "{$x['id']} {$x['kind']} {$x['n']} {$x['target']} {$x['exp']}";
}
function diag_update(string $id, callable $f): void { with_lock(function () use ($id, $f) { write_json(diag_file($id), $f(diag_get($id))); }); }
/** Samme linje signert, til agenter portalen kobler til (agent_pull.php) */
function diag_pull_body(string $id, ?array $c, string $secret): string {
    if ((int)($c['version'] ?? 0) < DIAG_AGENT || ($c['diag'] ?? '') !== 'on' || ($l = diag_line($id)) === '') return '';
    return "LPC1 $l " . hash_hmac('sha256', "LPC1 $l", pull_key($secret, 'act')) . "\n";
}
/** Ta imot tekst fra agenten. Bare for en test som er bestilt på denne maskinen og ikke er ferdig. */
function diag_result(string $id, string $tid, string $state, string $txt, int $live): void {
    if (!in_array($state, ['running', 'done', 'failed'], true)) return;
    $txt = (string)preg_replace('/[^\P{C}\n\t]/u', '', mb_scrub(substr($txt, 0, 16000), 'UTF-8'));
    diag_update($id, function ($d) use ($tid, $state, $txt, $live) {
        foreach ($d['l'] as &$x) if ($x['id'] === $tid && diag_busy($x)) $x = ['state' => $state, 'txt' => trim($txt, "\n"), 't2' => time()] + $x;
        $d['live'] = max($d['live'], min($live, time() + 600)); return $d;
    });
}
/** agent.php?a=diag: resultat inn, neste test ut */
function diag_talk(array $a, string $raw): string {
    $id = (string)$a['id']; [$h, $txt] = explode("\n", $raw, 2) + ['', ''];
    if (preg_match('/^([a-f0-9]{16}) (running|done|failed)$/', trim($h), $m)) diag_result($id, $m[1], $m[2], $txt, time() + 15);
    else { $d = diag_get($id); if ($d['live'] < time() + 8) diag_update($id, fn($d) => ['live' => time() + 15] + $d); }
    return ($l = diag_line($id)) !== '' ? "diag=$l" : 'ok';
}
/** Ta testen ut av livstegnet når portalen kobler til: [resten, [id, tilstand, tekst, økt-til] | null] */
function diag_split(string $raw): array {
    if (($p = strpos($raw, "\n@diag ")) === false || ($e = strpos($raw, "\n@enddiag", $p)) === false) return [$raw, null];
    $b = substr($raw, $p + 7, $e - $p - 7); $rest = substr($raw, 0, $p + 1) . ltrim(substr($raw, $e + 10), "\r\n");
    [$h, $txt] = explode("\n", $b, 2) + ['', ''];
    return [$rest, preg_match('/^([a-f0-9]{16}) (running|done|failed) (\d{10})\s*$/', $h, $m) ? [$m[1], $m[2], $txt, (int)$m[3]] : null];
}

// ---------- Tolking ----------
/** Tallene fra ping (iputils, også slik Windows-agenten skriver dem). Underveis telles bare svarene. */
function ping_parse(string $raw): ?array {
    $re = []; foreach (explode("\n", $raw) as $l) if (preg_match('/icmp_seq=(\d+).*time=([\d.]+)\s*ms/', $l, $m)) $re[(int)$m[1]] ??= (float)$m[2];
    $done = (bool)preg_match('/(\d+) packets transmitted, (\d+) (?:packets )?received/', $raw, $m);
    if (!$done && !$re) return null;
    $sent = $done ? (int)$m[1] : max(array_keys($re)); $recv = $done ? (int)$m[2] : count($re);
    $seq = []; for ($i = 1; $i <= min($sent, 500); $i++) $seq[] = $re[$i] ?? null;
    ksort($re); $t = array_values($re); $j = 0; for ($i = 1; $i < count($t); $i++) $j += abs($t[$i] - $t[$i - 1]);
    return ['sent' => $sent, 'received' => $recv, 'loss' => $sent ? round(100 * max(0, $sent - $recv) / $sent, 1) : 100,
            'min' => $t ? min($t) : null, 'avg' => $t ? round($v = array_sum($t) / count($t), $v < 1 ? 3 : 2) : null, 'max' => $t ? max($t) : null,
            'jitter' => count($t) > 1 ? round($j / (count($t) - 1), 2) : 0, 'seq' => $seq, 'done' => $done];
}
/** Leddene fra traceroute eller tracepath: ['dst' => adresse, 'reached' => bool, 'hops' => [['n', 'ip' => […], 'ms' => […], 'lost', 'note'], …]] */
function trace_parse(string $raw): array {
    $dst = preg_match('/^traceroute to \S+ \(([0-9a-f.:]+)\)/mi', $raw, $m) ? $m[1] : ''; $hops = []; $end = false;
    foreach (explode("\n", $raw) as $l) {
        if (!preg_match('/^\s*(\d{1,2})(\?)?:?\s+(.*)$/', $l, $m) || $m[2] === '?' || (int)$m[1] < 1) continue;
        $n = (int)$m[1]; $h = $hops[$n] ?? ['n' => $n, 'ip' => [], 'ms' => [], 'lost' => 0, 'note' => ''];
        if (str_contains($m[3], 'no reply')) { $h['lost']++; $hops[$n] = $h; continue; }
        foreach (preg_split('/\s+/', (string)preg_replace('/\b(asymm|pmtu)\s+\d+/', '', trim($m[3]))) as $w) {
            $w = trim($w, '()');
            if ($w === '*') $h['lost']++;
            elseif (filter_var($w, FILTER_VALIDATE_IP)) { if (!in_array($w, $h['ip'], true) && count($h['ip']) < 6) $h['ip'][] = $w; }
            elseif (preg_match('/^(\d+(?:\.\d+)?)(ms)?$/', $w, $k)) $h['ms'][] = (float)$k[1];
            elseif (preg_match('/^!(.*)$/', $w, $k)) $h['note'] = ['H' => 'Host unreachable', 'N' => 'Network unreachable', 'X' => 'Blocked by a filter', 'P' => 'Protocol unreachable'][$k[1]] ?? 'Unreachable';
            elseif ($w === 'reached') $end = true;
        }
        $h['ms'] = array_slice($h['ms'], 0, 6); $hops[$n] = $h;
    }
    ksort($hops); $hops = array_values($hops);
    foreach ($hops as $h) if ($dst !== '' && in_array($dst, $h['ip'], true) && $h['note'] === '') $end = true;
    return ['dst' => $dst, 'reached' => $end, 'hops' => $hops];
}
/** Én test slik siden viser den */
function diag_view(array $x): array {
    $o = array_intersect_key($x, array_flip(['id', 'kind', 'target', 'n', 't', 't2', 'state'])) + ['raw' => $x['txt'], 'busy' => diag_busy($x)];
    if ($x['kind'] === 'ping') $o['ping'] = ping_parse($x['txt']);
    else {
        $o['trace'] = trace_parse($x['txt']);
        // Eier av nettet, når databasen alt er lastet ned (geoip.php). Slås opp lokalt.
        if (geo_ready()) foreach ($o['trace']['hops'] as &$h) if ($h['ip']) { $g = geo_ip($h['ip'][0]); $h['net'] = $g['cc'] === 'LAN' ? '' : $g['org']; $h['cc'] = $g['cc'] === 'LAN' ? '' : $g['cc']; }
    }
    return $o;
}
/** Maskinene det kan testes fra */
function diag_agents(): array {
    $l = [];
    foreach (agents_conf()['agents'] as $id => $a) $l[] = ['id' => (string)$id, 'name' => agent_display($a), 'why' => diag_why($a + ['id' => (string)$id], agent_contact((string)$id)), 'win' => ($a['os_family'] ?? '') === 'windows'];
    usort($l, fn($p, $q) => [$p['why'] !== '', strtolower($p['name'])] <=> [$q['why'] !== '', strtolower($q['name'])]);
    return $l;
}
