<?php
// Kilde: UniFi-kontrollere (Integration API) – enheter og tilgjengelige fastvareoppdateringer
declare(strict_types=1);
require_once __DIR__ . '/../unifi.php';

sec_register_source([
    'id' => 'unifi', 'label' => 'UniFi', 'icon' => 'shield',
    'enabled' => fn() => (bool)unifi_controllers() && !empty(sec_settings()['feeds']['unifi']),
    'version' => fn() => (int)@filemtime(data_file(UNIFI_CACHE)) + count(unifi_controllers()),
    'status' => function () {
        $cache = unifi_cache(); $n = 0; $u = 0; $err = 0;
        foreach (unifi_controllers() as $id => $c) {
            foreach ((array)($cache[$id]['sites'] ?? []) as $s) foreach ($s['devices'] as $d) { $n++; if ($d['upd']) $u++; }
            if (!empty($cache[$id]['error'])) $err++;
        }
        return ['text' => count(unifi_controllers()) . ' controller' . (count(unifi_controllers()) === 1 ? '' : 's') . " · $n devices · $u with firmware updates" . ($err ? " · $err failing" : ''),
                'level' => $err ? 'wn' : 'ok', 'link' => 'security.php?t=innst#unifi'];
    },
    'collect' => function (?string $only) {
        $assets = []; $findings = []; $covered = [];
        $cache = unifi_cache();
        foreach (unifi_controllers() as $cid => $c) {
            $x = $cache[$cid] ?? [];
            if (empty($x['fetched'])) continue;
            foreach ((array)$x['sites'] as $s) foreach ($s['devices'] as $d) {
                if ($d['id'] === '') continue;
                $ref = "$cid:{$d['id']}";
                if ($only !== null && $ref !== $only) continue;
                // Data fra en kontroller som svarte sist – feiler den nå, blir funnene stående (ikke «løst»)
                $covered[$ref] = empty($x['error']);
                $name = $d['name'] !== '' ? $d['name'] : ($d['model'] . ' ' . $d['mac']);
                $where = $c['name'] . ' / ' . $s['name'];
                $assets[] = ['ref' => $ref, 'name' => $name, 'ips' => $d['ip'] !== '' ? [$d['ip']] : [], 'macs' => $d['mac'] !== '' ? [$d['mac']] : [],
                             'os' => trim('UniFi ' . $d['model'] . ' ' . $d['fw']),
                             'data' => ['controller' => $c['name'], 'site' => $s['name'], 'model' => $d['model'], 'firmware' => $d['fw'], 'state' => $d['state']],
                             'seen' => (int)$x['fetched'],
                             // Samme private IP finnes ofte hos flere kunder – bare MAC kobler en UniFi-enhet til andre funn
                             'ip_match' => false];
                if ($d['upd']) {
                    $findings[] = ['key' => "$ref:fw", 'ref' => $ref, 'kind' => 'firmware', 'severity' => 'medium', 'cves' => [],
                                   'title' => "UniFi firmware update available: $name" . ($d['model'] !== '' ? " ({$d['model']})" : ''),
                                   'detail' => "Runs firmware {$d['fw']}. The controller reports a newer firmware for this device. UniFi firmware updates often include security fixes – see the release notes in UniFi Network.",
                                   'fix' => 'Update the firmware from UniFi Network (Devices → select the device → Update), or schedule automatic updates for the site.',
                                   'where' => $where, 'refs' => ['https://community.ui.com/releases']];
                }
            }
        }
        return ['ran' => time(), 'assets' => $assets, 'findings' => $findings, 'covers' => fn(string $ref) => !empty($covered[$ref])];
    },
]);
