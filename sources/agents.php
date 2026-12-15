<?php
// Kilde: agenter på Linux og Windows (agent.php → agents.php)
declare(strict_types=1);
require_once __DIR__ . '/../agents.php';

sec_register_source([
    'id' => 'agent', 'label' => 'Agenter', 'icon' => 'shield',
    'enabled' => fn() => (bool)agents_conf()['agents'],
    // Synkes per agent rett etter hver rapport (agent_process); full synk når noe er endret
    'version' => function () {
        $v = 0;
        foreach (glob(data_file('agents') . '/*.sum.json') ?: [] as $f) $v = max($v, (int)filemtime($f));
        return $v + count(agents_conf()['agents']);
    },
    'status' => function () {
        $s = agents_summary();
        if (!$s) return [];
        return ['text' => ($s['total'] - $s['offline']) . ' av ' . $s['total'] . ' på nett' . ($s['security_updates'] ? ' · ' . $s['security_updates'] . ' sikkerhetsoppdatering' . ($s['security_updates'] === 1 ? '' : 'er') : ''),
                'level' => $s['offline'] ? 'wn' : 'ok', 'link' => 'security.php?t=agents'];
    },
    'collect' => function (?string $only) {
        $assets = []; $findings = []; $seen = [];
        foreach (agents_conf()['agents'] as $id => $a) {
            $id = (string)$id;
            if ($only !== null && $id !== $only) continue;
            $d = agent_data($id);
            if (!$d || empty($d['processed'])) continue;
            $m = $d['report']['meta'] ?? [];
            $seen[$id] = true;
            $online = agent_online($a);
            $assets[] = ['ref' => $id, 'agent_id' => $id, 'name' => agent_display($a),
                         'ips' => array_filter(explode(',', (string)($m['ips'] ?? ''))), 'macs' => array_filter(explode(',', (string)($m['macs'] ?? ''))),
                         'hostnames' => array_filter([$a['hostname'] ?? '', $m['fqdn'] ?? '']), 'os' => $m['os_name'] ?? '',
                         'data' => ['online' => $online, 'last_seen' => (int)($a['last_seen'] ?? 0), 'family' => $a['os_family'] ?? '', 'version' => $m['agent_version'] ?? '',
                                    'updates_security' => (int)($d['updates_security'] ?? 0), 'updates_total' => (int)($d['updates_total'] ?? 0),
                                    'reboot' => ($m['reboot_required'] ?? '0') === '1', 'eol' => $d['eol']['ts'] ?? null,
                                    'ports' => array_slice((array)($d['report']['ports'] ?? []), 0, 200), 'kernel' => $m['kernel'] ?? ''],
                         'seen' => (int)($a['last_seen'] ?? time())];
            foreach ((array)($d['findings'] ?? []) as $f) {
                $findings[] = ['key' => "$id:{$f['key']}", 'ref' => $id, 'title' => $f['title'], 'severity' => $f['severity'], 'cves' => $f['cves'],
                               'detail' => $f['detail'], 'fix' => $f['fix'], 'kind' => $f['kind'], 'where' => agent_display($a)];
            }
        }
        return ['ran' => time(), 'assets' => $assets, 'findings' => $findings, 'covers' => fn(string $ref) => isset($seen[$ref])];
    },
]);
