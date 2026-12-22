<?php
// Link Portal – Fleet: alt utstyr fra alle plattformene i én liste (FortiGate med Starlink og FortiSwitch/FortiAP,
// UniFi-sites, Meraki-nettverk, Synology og Proxmox), og hva som er stjernemerket til forsiden.
//
// Leser bare bufferne som bakgrunnsjobbene skriver (fgt-cache, unifi/meraki-cache, snmp-hosts) – ingen SNMP
// eller API-kall fra nettforespørselen, så lista tåler hundrevis av sites og titalls brannmurer.
// Ingen hemmeligheter og ingen funndetaljer: bare antall åpne sikkerhetsfunn og verste alvorlighet.
declare(strict_types=1);
require_once __DIR__ . '/fortigate.php';
require_once __DIR__ . '/unifi.php';
require_once __DIR__ . '/meraki.php';
require_once __DIR__ . '/snmphost.php';

const PIN_RE = '/^(fgt|uf|mk|snmp):[A-Za-z0-9_.:\-]{1,200}$/';
const PIN_AUTO_MAX = 12;   // ved første oppstart: UniFi-sites og Meraki-nettverk (og FortiGate-er) stjernemerkes bare hvis de er så få

/** Stjernemerket til forsiden: [id => true]. Første gang (ingen lagret liste): alle brannmurer, NAS/Proxmox og små UniFi/Meraki-oppsett. */
function pins_all(): array {
    $p = setting('pins');
    if (is_array($p)) return array_fill_keys(array_values(array_filter($p, fn($x) => is_string($x) && preg_match(PIN_RE, $x))), true);
    return array_fill_keys(pins_default(), true);
}
function pins_default(): array {
    $out = array_map(fn($d) => 'fgt:' . $d['id'], fgt_devices());
    if (count($out) > PIN_AUTO_MAX) $out = [];
    foreach (snmph_hosts() as $h) $out[] = 'snmp:' . $h['id'];
    $sites = [];
    foreach (unifi_public() as $c) foreach ($c['sites'] as $s) $sites[] = 'uf:' . $c['id'] . ':' . $s['id'];
    foreach (meraki_public() as $a) foreach ($a['networks'] as $n) $sites[] = 'mk:' . $a['id'] . ':' . $n['id'];
    return count($sites) <= PIN_AUTO_MAX ? array_merge($out, $sites) : $out;
}
function pins_set(string $id, bool $on): array {
    if (!preg_match(PIN_RE, $id)) throw new InvalidArgumentException('Invalid id');
    $cur = pins_all();
    if ($on) $cur[$id] = true; else unset($cur[$id]);
    if (count($cur) > 500) throw new InvalidArgumentException('Too many items on the Overview');
    save_settings(['pins' => array_keys($cur)]);
    return $cur;
}
function pinned(string $id): bool { return isset(pins_all()[$id]); }

/** Siste FortiGate-status fra bufferen (skrevet av forsiden eller fgt-collect hvert minutt) – uten å spørre enheten */
function fgt_cached_view(array $d): array {
    return fgt_cache_view((string)$d['id']) + ['id' => $d['id'], 'name' => $d['name'], 'ok' => false, 'ts' => 0];
}

/** Antall åpne funn og verste alvorlighet per (kilde, ref) */
function fleet_sec_counts(): array {
    $out = [];
    if (!function_exists('sec_store')) return $out;
    try {
        foreach (sec_store() as $e) {
            if (($e['status'] ?? '') !== 'open') continue;
            $k = ($e['src'] ?? '') . '|' . ($e['ref'] ?? '');
            $o = $out[$k] ?? ['n' => 0, 'sev' => 'low'];
            $o['n']++;
            if (sev_rank((string)$e['severity']) > sev_rank($o['sev'])) $o['sev'] = (string)$e['severity'];
            $out[$k] = $o;
        }
    } catch (Throwable $e) { /* sikkerhetsdatabasen er ikke satt opp */ }
    return $out;
}

/** Alle rader til Fleet */
function fleet_rows(): array {
    $pins = pins_all(); $sec = fleet_sec_counts(); $now = time(); $rows = [];
    $secOf = function (string $src, string $ref) use ($sec) { return $sec["$src|$ref"] ?? null; };
    // FortiGate (med Starlink og FortiSwitch/FortiAP)
    foreach (fgt_devices() as $d) {
        $v = fgt_cached_view($d);
        $fab = fgt_fabric_summary(fgt_fabric($d['id']));
        $issues = [];
        if (!$v['ok']) $issues[] = ['Not answering SNMP', 'dn'];
        if ($v['ts'] && $v['ts'] < $now - 300) array_unshift($issues, ['Data is old – is linkportal-fgt.timer running?', 'wn']);
        if (!empty($v['vpn_down'])) $issues[] = [count($v['vpn_down']) . ' VPN down', 'wn'];
        foreach ($v['sla'] ?? [] as $q) if (!$q['up']) $issues[] = ["SD-WAN {$q['if']} down", 'wn'];
        if (($v['ha_mode'] ?? 1) > 1 && array_filter($v['ha'] ?? [], fn($m) => !$m['sync'])) $issues[] = ['HA not in sync', 'wn'];
        if ($fab && $fab['sw_up'] < $fab['sw']) $issues[] = [($fab['sw'] - $fab['sw_up']) . ' FortiSwitch offline', 'dn'];
        if ($fab && $fab['ap_up'] < $fab['ap']) $issues[] = [($fab['ap'] - $fab['ap_up']) . ' FortiAP offline', 'wn'];
        $sl = null;
        if (fgt_starlink($d)) {
            $s = $v['starlink'] ?? null;
            $sl = !$s ? ['level' => 'unknown', 'text' => 'Starlink'] : (!$s['ok'] ? ['level' => 'dn', 'text' => 'Starlink: no contact'] : ['level' => $s['outage'] ? 'dn' : ($s['cob'] ? 'wn' : 'ok'),
                   'text' => 'Starlink ' . ($s['outage'] ? 'outage' : ($s['cob'] ? 'obstructed' : 'online')) . ($s['lat'] !== null ? ' · ' . (int)round((float)$s['lat']) . ' ms' : '')]);
            if ($sl['level'] === 'dn') $issues[] = [$sl['text'], 'wn'];
        }
        $m = [];
        if ($v['ok']) {
            $m[] = ['CPU', $v['cpu'] . ' %']; $m[] = ['RAM', $v['mem'] . ' %'];
            if (!empty($v['vpn_total'])) $m[] = ['VPN', $v['vpn_up'] . '/' . $v['vpn_total']];
            if ($fab) { if ($fab['sw']) $m[] = ['Switch', $fab['sw_up'] . '/' . $fab['sw']]; if ($fab['ap']) $m[] = ['AP', $fab['ap_up'] . '/' . $fab['ap'] . ' · ' . $fab['clients'] . ' cl']; }
        }
        $rows[] = fleet_row('fgt:' . $d['id'], 'fortigate', $d['name'], trim(fgt_model_name((string)($v['serial'] ?? '')) . ' · ' . (string)($v['version'] ?? ''), ' ·'),
            (string)($d['site'] ?? ''), $d['host'], $issues, $m, (int)($v['ts'] ?? 0), ['t' => 'fgt', 'id' => $d['id']], $pins, $secOf('fortinet', $d['id']), $sl, !$v['ts'] ? 'unknown' : null);
    }
    // UniFi: én rad per site
    foreach (unifi_public() as $c) {
        foreach ($c['sites'] as $s) {
            $issues = [];
            if ($c['error'] !== '') $issues[] = ['Controller not answering', 'wn'];
            elseif ($c['stale']) $issues[] = ['Data is old', 'wn'];
            if ($s['down_n']) $issues[] = [$s['down_n'] . ' device' . ($s['down_n'] > 1 ? 's' : '') . ' offline', 'dn'];
            if ($s['updates']) $issues[] = [$s['updates'] . ' firmware update' . ($s['updates'] > 1 ? 's' : ''), 'info'];
            $m = [['Devices', $s['online'] . '/' . $s['devices']]];
            if ($s['clients'] !== null) $m[] = ['Clients', (string)$s['clients']];
            $rows[] = fleet_row('uf:' . $c['id'] . ':' . $s['id'], 'unifi', $s['name'], fleet_kinds($s['kinds']), $c['name'], '', $issues, $m, $c['fetched'],
                ['t' => 'uf', 'ctrl' => $c['id'], 'site' => $s['id'], 'name' => $s['name']], $pins, null, null, !$c['fetched'] ? 'unknown' : null);
        }
    }
    // Meraki: én rad per nettverk
    foreach (meraki_public() as $a) {
        foreach ($a['networks'] as $n) {
            $issues = [];
            if ($a['error'] !== '') $issues[] = ['Meraki API not answering', 'wn'];
            elseif ($a['stale']) $issues[] = ['Data is old', 'wn'];
            if ($n['down_n']) $issues[] = [$n['down_n'] . ' device' . ($n['down_n'] > 1 ? 's' : '') . ' offline', 'dn'];
            if ($n['alerting']) $issues[] = [$n['alerting'] . ' alerting', 'wn'];
            if ($n['updates']) $issues[] = [$n['updates'] . ' firmware mismatch', 'info'];
            $rows[] = fleet_row('mk:' . $a['id'] . ':' . $n['id'], 'meraki', $n['name'], fleet_kinds($n['kinds']), $a['name'], '', $issues, [['Devices', $n['online'] . '/' . $n['devices']]], $a['fetched'],
                ['t' => 'mk', 'acct' => $a['id'], 'net' => $n['id'], 'name' => $n['name']], $pins, null, null, !$a['fetched'] ? 'unknown' : null);
        }
    }
    // Synology og Proxmox
    foreach (snmph_hosts() as $h) {
        $v = snmph_view($h);
        $issues = array_map(fn($p) => [$p['t'], $p['l']], $v['problems']);
        if ($v['ts'] && $v['stale']) array_unshift($issues, ['Data is old – is linkportal-snmp.timer running?', 'wn']);
        $m = [];
        if ($v['ok']) {
            if ($v['cpu'] !== null) $m[] = ['CPU', $v['cpu'] . ' %'];
            if ($v['mem'] !== null) $m[] = ['RAM', $v['mem'] . ' %'];
            $tot = array_sum(array_column($v['vols'], 'size')); $used = array_sum(array_column($v['vols'], 'used'));
            if ($tot) $m[] = ['Storage', (int)round(100 * $used / $tot) . ' %'];
            if (isset($v['vm_n'])) $m[] = ['VMs', $v['vm_run'] . '/' . $v['vm_n']];
            if (($v['temp'] ?? null) !== null) $m[] = ['Temp', $v['temp'] . ' °C'];
        }
        $rows[] = fleet_row('snmp:' . $h['id'], $h['type'], $h['name'], trim(($v['model'] ?? '') . ' · ' . ($v['version'] ?? ''), ' ·'), (string)($h['site'] ?? ''), $h['host'],
            $issues, $m, $v['ts'], ['t' => 'snmp', 'id' => $h['id']], $pins, $secOf('snmp', $h['id']), null, !$v['ts'] ? 'unknown' : null);
    }
    return $rows;
}

function fleet_kinds(array $k): string {
    $names = ['gateway' => ['gateway', 'gateways'], 'switch' => ['switch', 'switches'], 'ap' => ['AP', 'APs'], 'other' => ['other', 'other']];
    $out = [];
    foreach ($names as $key => [$one, $many]) if (!empty($k[$key])) $out[] = $k[$key] . ' ' . ($k[$key] === 1 ? $one : $many);
    return implode(' · ', $out);
}
function fgt_model_name(string $serial): string {
    return preg_match('/^FG(\d+[A-Z]?)/', $serial, $m) ? 'FortiGate ' . $m[1] : '';
}

function fleet_row(string $pin, string $kind, string $name, string $sub, string $group, string $host, array $issues, array $metrics, int $ts, array $open, array $pins, ?array $sec, ?array $sl, ?string $force): array {
    $levels = array_column($issues, 1);
    $level = $force ?? (in_array('dn', $levels, true) ? 'dn' : (in_array('wn', $levels, true) ? 'wn' : 'ok'));
    return ['pin' => $pin, 'kind' => $kind, 'name' => $name, 'sub' => $sub, 'group' => $group, 'host' => $host, 'level' => $level,
            'issues' => array_map(fn($i) => ['t' => $i[0], 'l' => $i[1]], $issues), 'metrics' => array_map(fn($x) => ['l' => $x[0], 'v' => $x[1]], $metrics),
            'ts' => $ts, 'open' => $open, 'pinned' => isset($pins[$pin]), 'sec' => $sec, 'sl' => $sl];
}
