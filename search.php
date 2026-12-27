<?php
// Link Portal – innholdet i hurtigsøket (Ctrl+K). Henter bare fra buffere og filer, aldri fra utstyret.
// Uten admin: det samme som allerede vises på forsiden, i Fleet og i Monitor. Med admin: også maskiner med agent og nettstedene på dem.
require_once __DIR__ . '/agents.php';
require_once __DIR__ . '/sec_core.php';
require_once __DIR__ . '/fleet.php';
require_once __DIR__ . '/monitor.php';
require_once __DIR__ . '/agent_diag.php';

/** @return array{links:list<array>, fleet:list<array>, mon:list<array>, agents:list<array>, web:list<array>} */
function search_items(bool $admin): array {
    $safe = function (string $what, callable $fn): array {   // én kilde som feiler skal ikke ta ned hele søket
        try { return array_values($fn()); } catch (Throwable $e) { error_log("linkportal search ($what): " . $e->getMessage()); return []; }
    };
    $out = [
        'links' => $safe('links', fn() => array_map(fn($l) => ['id' => (string)($l['id'] ?? ''), 'title' => (string)($l['title'] ?? ''), 'url' => (string)($l['url'] ?? ''),
            'client' => (string)($l['client'] ?? ''), 'category' => (string)($l['category'] ?? '')], load_links())),
        'fleet' => $safe('fleet', fn() => array_map(fn($r) => array_intersect_key($r, array_flip(['pin', 'kind', 'name', 'sub', 'group', 'host', 'level', 'open'])), fleet_rows())),
        // Lenker, enheter og maskiner er allerede med over, så her bare egne sjekker og tjenester fra nettverksskannet
        'mon' => $safe('mon', fn() => array_map(fn($m) => ['id' => $m['id'], 'name' => $m['name'], 'target' => $m['target'], 'group' => $m['group'], 'st' => $m['st']],
            array_filter(mon_public(), fn($m) => in_array($m['src'], ['manual', 'scan'], true)))),
        'agents' => [], 'web' => [],
    ];
    if (!$admin) return $out;
    $out['agents'] = $safe('agents', fn() => array_map(function ($a) {
        $m = (array)($a['data']['meta'] ?? []); $c = agent_contact((string)$a['id']);
        return ['id' => (string)$a['id'], 'name' => agent_display($a), 'host' => (string)($a['hostname'] ?? ''), 'os' => (string)($m['os_name'] ?? '') ?: (($a['os_family'] ?? '') === 'windows' ? 'Windows' : 'Linux'),
                'ips' => implode(' ', array_filter(array_map(fn($x) => explode('/', trim($x))[0], explode(',', (string)($m['ips'] ?? ''))))) ?: (string)($a['ip'] ?? ''),
                'online' => (bool)$a['online'], 'test' => diag_why($a, $c) === '', 'act' => !empty($c['actions'])];
    }, agents_active()));
    if (is_file(data_file('web.db'))) $out['web'] = $safe('web', function () use ($out) {
        require_once __DIR__ . '/webtraffic.php';
        $names = array_column($out['agents'], 'name', 'id');
        return array_map(fn($s) => ['id' => $s['id'], 'name' => (string)$s['label'], 'names' => (string)$s['names'], 'agent' => $names[$s['agent']]],
            array_filter(wt_all('SELECT id, agent, label, names FROM site ORDER BY label'), fn($s) => isset($names[$s['agent']])));
    });
    return $out;
}
