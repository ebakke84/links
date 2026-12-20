<?php
// Kilde: Cisco Meraki (Dashboard API v1) – enheter, fastvareavvik og varsler
declare(strict_types=1);
require_once __DIR__ . '/../meraki.php';

sec_register_source([
    'id' => 'meraki', 'label' => 'Meraki', 'icon' => 'shield',
    'enabled' => fn() => (bool)meraki_accounts() && !empty(sec_settings()['feeds']['meraki']),
    'version' => fn() => (int)@filemtime(data_file(MERAKI_CACHE)) + count(meraki_accounts()),
    'status' => function () {
        $cache = meraki_cache(); $n = 0; $u = 0; $err = 0;
        foreach (meraki_accounts() as $id => $a) {
            foreach ((array)($cache[$id]['orgs'] ?? []) as $o) {
                foreach ((array)($o['networks'] ?? []) as $net) {
                    foreach ((array)$net['devices'] as $d) { $n++; if (!empty($d['upd']) || $d['state'] === 'alerting') $u++; }
                }
            }
            if (!empty($cache[$id]['error'])) $err++;
        }
        $cnt = count(meraki_accounts());
        return ['text' => "$cnt account" . ($cnt === 1 ? '' : 's') . " · $n devices · $u alerting / firmware mismatch" . ($err ? " · $err failing" : ''),
                'level' => $err ? 'wn' : 'ok', 'link' => 'admin.php?p=meraki'];
    },
    'collect' => function (?string $only) {
        $assets = []; $findings = []; $covered = [];
        $cache = meraki_cache();
        foreach (meraki_accounts() as $aid => $a) {
            $x = $cache[$aid] ?? [];
            if (empty($x['fetched'])) continue;
            foreach ((array)($x['orgs'] ?? []) as $o) foreach ((array)($o['networks'] ?? []) as $net) foreach ((array)$net['devices'] as $d) {
                if (empty($d['serial'])) continue;
                $ref = "$aid:{$d['serial']}";
                if ($only !== null && $ref !== $only) continue;
                $covered[$ref] = empty($x['error']);
                $name = $d['name'] !== '' ? $d['name'] : ($d['model'] . ' ' . $d['serial']);
                $where = $o['name'] . ' / ' . $net['name'];
                $assets[] = [
                    'ref' => $ref, 'name' => $name,
                    'ips' => $d['ip'] !== '' ? [$d['ip']] : [],
                    'macs' => $d['mac'] !== '' ? [$d['mac']] : [],
                    'os' => trim('Meraki ' . $d['model'] . ' ' . $d['fw']),
                    'data' => ['account' => $a['name'], 'org' => $o['name'], 'network' => $net['name'], 'model' => $d['model'], 'serial' => $d['serial'], 'firmware' => $d['fw'], 'state' => $d['state']],
                    'seen' => (int)$x['fetched'],
                    'ip_match' => false,
                ];
                if (!empty($d['upd'])) {
                    $findings[] = [
                        'key' => "$ref:fw", 'ref' => $ref, 'kind' => 'firmware', 'severity' => 'medium', 'cves' => [],
                        'title' => "Meraki firmware out of sync: $name" . ($d['model'] !== '' ? " ({$d['model']})" : ''),
                        'detail' => "Meraki Dashboard reports “{$d['fw']}” for serial {$d['serial']}. The device is not running the configured firmware version for network {$net['name']}.",
                        'fix' => 'Check Organization → Firmware upgrades in Meraki Dashboard and verify the device can reach Meraki cloud to complete its firmware upgrade.',
                        'where' => $where, 'refs' => ['https://dashboard.meraki.com'],
                    ];
                }
                if ($d['state'] === 'alerting') {
                    $failedUplinks = array_values(array_filter((array)($d['uplinks'] ?? []), fn($u) => ($u['status'] ?? '') === 'failed'));
                    $ulTxt = $failedUplinks ? ' Failed uplink(s): ' . implode(', ', array_map(fn($u) => $u['if'], $failedUplinks)) . '.' : '';
                    $findings[] = [
                        'key' => "$ref:alert", 'ref' => $ref, 'kind' => 'health', 'severity' => 'low', 'cves' => [],
                        'title' => "Meraki device alerting: $name" . ($d['model'] !== '' ? " ({$d['model']})" : ''),
                        'detail' => "Meraki Dashboard reports status “alerting” for {$name} ({$d['serial']}).$ulTxt",
                        'fix' => 'Open the device in Meraki Dashboard to review active alerts, uplink status, or connectivity issues.',
                        'where' => $where, 'refs' => ['https://dashboard.meraki.com'],
                    ];
                }
            }
        }
        return ['ran' => time(), 'assets' => $assets, 'findings' => $findings, 'covers' => fn(string $ref) => !empty($covered[$ref])];
    },
]);
