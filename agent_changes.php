<?php
// Link Portal – «What changed»: forskjellen mellom to rapporter fra samme maskin, som en tidslinje.
// Pakker, åpne porter, brukere, containere, herding og OS fra rapportene; omstarter og tjenester som feiler fra livstegnet.
declare(strict_types=1);

const CHG_KEEP  = 500;
const CHG_KINDS = ['pkg' => 'Packages', 'port' => 'Ports', 'user' => 'Users', 'ctr' => 'Containers', 'svc' => 'Services', 'boot' => 'Restarts', 'os' => 'System', 'check' => 'Hardening', 'act' => 'Actions'];

function chg_file(string $id): string {
    if (!preg_match('/^[a-f0-9]{12}$/', $id)) throw new RuntimeException('Invalid agent id');
    return "agents/$id.changes.json";
}
/** @param array $ev [[type, tekst, detaljer, viktig?], …] */
function chg_add(string $id, array $ev, ?int $now = null): void {
    if (!$ev) return;
    $now ??= time();
    $rows = array_map(fn($e) => ['t' => $now, 'k' => $e[0], 'm' => str_cut($e[1], 300), 'd' => str_cut((string)($e[2] ?? ''), 4000)] + (empty($e[3]) ? [] : ['i' => 1]), $ev);
    update_json(chg_file($id), fn($d) => array_slice(array_merge(array_values($d), $rows), -CHG_KEEP));
}
/** Nyeste først */
function chg_list(string $id, string $kind = '', int $since = 0): array {
    $l = array_filter((array)read_json(chg_file($id), []), fn($e) => ($kind === '' || $e['k'] === $kind) && $e['t'] >= $since);
    return array_reverse(array_values($l));
}
/** På tvers av alle maskinene, nyeste først */
function chg_all(string $kind, int $since, int $max = 300): array {
    $out = [];
    foreach (agents_conf()['agents'] as $id => $a) foreach (chg_list((string)$id, $kind, $since) as $e) $out[] = $e + ['id' => (string)$id, 'name' => agent_display($a)];
    usort($out, fn($a, $b) => $b['t'] <=> $a['t']);
    return array_slice($out, 0, $max);
}

/** Forskjellen mellom to rapporter */
function chg_diff(array $old, array $new): array {
    $ev = []; $om = $old['meta'] ?? []; $nm = $new['meta'] ?? []; $win = ($nm['os_family'] ?? '') === 'windows';
    $list = function (array $x, int $max = 200): string { $n = count($x); return implode("\n", array_slice($x, 0, $max)) . ($n > $max ? "\n… and " . ($n - $max) . ' more' : ''); };
    $say = fn(array $x, string $one, string $many) => count($x) === 1 ? sprintf($one, $x[0]) : sprintf($many, count($x));

    foreach (['os_name' => 'Operating system', 'kernel' => $win ? 'Build' : 'Kernel', 'ips' => 'IP address', 'hostname' => 'Hostname', 'mem_mb' => 'Memory (MB)'] as $k => $lbl)
        if (($om[$k] ?? '') !== '' && ($nm[$k] ?? '') !== '' && $om[$k] !== $nm[$k] && !($k === 'mem_mb' && abs((int)$om[$k] - (int)$nm[$k]) < 256)) $ev[] = ['os', "$lbl: " . str_replace(',', ', ', $om[$k]) . ' → ' . str_replace(',', ', ', $nm[$k]), '', $k === 'ips'];
    if (($om['agent_version'] ?? '') !== '' && ($nm['agent_version'] ?? '') !== '' && $om['agent_version'] !== $nm['agent_version']) $ev[] = ['os', "Agent v{$om['agent_version']} → v{$nm['agent_version']}"];

    // Pakker. En tom liste betyr at agenten ikke fikk lest den, ikke at alt er fjernet.
    $pk = function (array $r): array { $o = []; foreach ($r['packages'] ?? [] as $p) $o[$p['name']][$p['version']] = 1; return array_map(function ($v) { $v = array_map('strval', array_keys($v)); sort($v); return implode(', ', $v); }, $o); };
    $a = $pk($old); $b = $pk($new);
    if ($a && $b) {
        $up = $add = $rem = [];
        foreach ($b as $n => $v) { if (!isset($a[$n])) $add[] = trim("$n $v"); elseif ($a[$n] !== $v) $up[] = "$n {$a[$n]} → $v"; }
        foreach (array_diff_key($a, $b) as $n => $v) $rem[] = trim("$n $v");
        $w = $win ? 'program' : 'package';
        if ($up)  $ev[] = ['pkg', $say($up, 'Updated %s', "%d {$w}s updated"), count($up) > 1 ? $list($up) : ''];
        if ($add) $ev[] = ['pkg', $say($add, 'Installed %s', "%d {$w}s installed"), count($add) > 1 ? $list($add) : ''];
        if ($rem) $ev[] = ['pkg', $say($rem, 'Removed %s', "%d {$w}s removed"), count($rem) > 1 ? $list($rem) : ''];
    }

    // Porter: dynamiske porter kommer og går hele tiden og tas ikke med
    $po = function (array $r): array { $o = []; foreach ($r['ports'] ?? [] as $p) { $n = (int)$p['port']; if (!$n || $n >= 49152 || ($p['proto'] === 'udp' && $n >= 32768)) continue; $o["$n/{$p['proto']}"][in_array($p['address'], ['127.0.0.1', '::1', '127.0.0.53', '127.0.0.54'], true) ? 'local' : 'net'] = $p['process'] ?: '?'; } return $o; };
    $a = $po($old); $b = $po($new);
    if (($old['ports'] ?? []) && ($new['ports'] ?? [])) {
        foreach ($b as $k => $x) {
            if (!isset($a[$k])) $ev[] = ['port', "Port $k opened by " . current($x) . (isset($x['net']) ? '' : ' (only on the machine itself)'), '', isset($x['net'])];
            elseif (isset($x['net']) && !isset($a[$k]['net'])) $ev[] = ['port', "Port $k can now be reached from the network ({$x['net']})", '', true];
            elseif (current($a[$k]) !== '?' && current($x) !== '?' && !array_intersect($a[$k], $x)) $ev[] = ['port', "Port $k changed from " . current($a[$k]) . ' to ' . current($x), '', true];
        }
        foreach (array_diff_key($a, $b) as $k => $x) $ev[] = ['port', "Port $k closed (" . current($x) . ')'];
    }

    // Brukere
    $us = fn(array $r) => array_column($r['users'] ?? [], null, 'name'); $a = $us($old); $b = $us($new);
    if ($a && $b) {
        foreach ($b as $n => $u) {
            if (!isset($a[$n])) $ev[] = ['user', "User $n added" . ($u['admin'] === '1' ? ' with administrator rights' : ''), '', true];
            else {
                if ($a[$n]['admin'] !== $u['admin']) $ev[] = ['user', "User $n " . ($u['admin'] === '1' ? 'got administrator rights' : 'no longer has administrator rights'), '', $u['admin'] === '1'];
                if ($a[$n]['enabled'] !== $u['enabled']) $ev[] = ['user', "User $n was " . ($u['enabled'] === '1' ? 'enabled' : 'disabled')];
            }
        }
        foreach (array_diff_key($a, $b) as $n => $_) $ev[] = ['user', "User $n removed", '', true];
    }

    // Containere: begge rapportene må være fra v16 (gamle rapporter har ikke seksjonen)
    if ((int)($om['agent_version'] ?? 0) >= 16 && (int)($nm['agent_version'] ?? 0) >= 16) {
        $ct = fn(array $r) => array_column($r['containers'] ?? [], null, 'name'); $a = $ct($old); $b = $ct($new);
        if (count($b) - count($a) > 10 || count($a) - count($b) > 10) $ev[] = ['ctr', count($a) . ' → ' . count($b) . ' containers', $list(array_merge(array_map(fn($n) => "+ $n", array_keys(array_diff_key($b, $a))), array_map(fn($n) => "- $n", array_keys(array_diff_key($a, $b)))))];
        else {
            foreach (array_diff_key($b, $a) as $n => $c) $ev[] = ['ctr', "Container $n created ({$c['image']})"];
            foreach (array_diff_key($a, $b) as $n => $c) $ev[] = ['ctr', "Container $n removed"];
        }
        foreach (array_intersect_key($b, $a) as $n => $c) {
            if ($c['image'] !== $a[$n]['image']) $ev[] = ['ctr', "Container $n: {$a[$n]['image']} → {$c['image']}"];
            elseif ($c['imgid'] !== $a[$n]['imgid']) $ev[] = ['ctr', "Container $n got a new version of {$c['image']}" . ($c['version'] !== '' ? " ({$c['version']})" : '')];
            if ($c['state'] !== $a[$n]['state'] && in_array('running', [$c['state'], $a[$n]['state']], true)) $ev[] = ['ctr', "Container $n " . ($c['state'] === 'running' ? 'started' : "stopped ({$c['state']}" . ((int)$c['exit'] ? ", exit code {$c['exit']}" : '') . ')'), '', $c['state'] !== 'running' && (int)$c['exit'] > 0];
        }
    }

    // Herding: bare når noe går fra godkjent til ikke godkjent, eller omvendt
    $ck = fn(array $r) => array_column($r['checks'] ?? [], null, 'id'); $a = $ck($old);
    foreach ($ck($new) as $k => $c) {
        $x = [$a[$k]['status'] ?? '', $c['status']]; $n = AGENT_CHECK_LABEL[$k] ?? $k;
        if ($x === ['pass', 'fail']) $ev[] = ['check', "$n is no longer OK" . ($c['detail'] !== '' ? ": {$c['detail']}" : ''), '', true];
        elseif ($x === ['fail', 'pass']) $ev[] = ['check', "$n is OK again"];
    }
    return $ev;
}

/** Endringer mellom to livstegn: omstart og tjenester/containere som feiler */
function chg_contact(?array $old, array $new): array {
    $ev = [];
    if (!$old) return $ev;
    if ($new['boot'] && $old['boot'] && abs($new['boot'] - $old['boot']) > 120) $ev[] = ['boot', 'Restarted ' . date('d.m H:i', $new['boot']), '', true];
    if (!isset($old['h'], $new['h'])) return $ev;
    foreach (array_diff($new['h']['failed'], $old['h']['failed']) as $s) $ev[] = ['svc', "Service $s failed", '', true];
    foreach (array_diff($old['h']['failed'], $new['h']['failed']) as $s) $ev[] = ['svc', "Service $s is no longer failed"];
    $c = fn($x) => array_column($x['h']['cbad'], 1, 0);
    foreach (array_diff_assoc($c($new), $c($old)) as $n => $why) $ev[] = ['ctr', "Container $n is $why", '', true];
    foreach (array_diff_key($c($old), $c($new)) as $n => $_) $ev[] = ['ctr', "Container $n is no longer {$c($old)[$n]}"];
    return $ev;
}
