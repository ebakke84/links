<?php
// Kilde: Synology NAS og Proxmox VE (SNMP + valgfritt Proxmox-API) – enheter, maskinvare-/lagringsfeil,
// ventende oppdateringer og livssyklus (Proxmox VE fra endoflife.date)
declare(strict_types=1);
require_once __DIR__ . '/../snmphost.php';
require_once __DIR__ . '/../eol.php';

sec_register_source([
    'id' => 'snmp', 'label' => 'Synology & Proxmox', 'icon' => 'shield',
    'enabled' => fn() => (bool)snmph_hosts() && (!empty(sec_settings()['feeds']['snmp']) || eol_enabled()),
    // Endres når en vert får ny versjon, nye problemer eller nye IP-er – ikke hvert minutt
    'version' => fn() => crc32(json_encode(array_map(function ($h) { $v = snmph_view($h); return [$h['host'], $v['version'] ?? '', $v['ok'], array_column($v['problems'], 't'), $v['serial'] ?? '']; }, array_values(snmph_hosts())))) + (int)@filemtime(data_file(EOL_FILE)) + (int)date('z'),
    'status' => function () {
        $n = 0; $bad = 0;
        foreach (snmph_hosts() as $h) { $v = snmph_view($h); $n++; if (!$v['ok'] || $v['stale']) $bad++; }
        return ['text' => "$n host" . ($n === 1 ? '' : 's') . ($bad ? " · $bad not answering" : ''), 'level' => $bad ? 'wn' : 'ok', 'link' => 'admin.php?p=snmp'];
    },
    'collect' => function (?string $only) {
        $assets = []; $findings = []; $covered = [];
        $feedOn = !empty(sec_settings()['feeds']['snmp']);
        foreach (snmph_hosts() as $id => $h) {
            if ($only !== null && $id !== $only) continue;
            $v = snmph_view($h);
            if (!$v['ts']) continue;
            $kind = SNMPH_TYPES[$h['type']];
            $ip = filter_var($h['host'], FILTER_VALIDATE_IP) ? $h['host'] : '';
            $assets[] = ['ref' => $id, 'name' => $h['name'], 'ips' => $ip !== '' ? [$ip] : [], 'macs' => [], 'hostnames' => $ip === '' ? [$h['host']] : [],
                         'os' => trim(($h['type'] === 'synology' ? 'Synology ' . ($v['version'] ?? 'DSM') : ($v['version'] ?? 'Proxmox VE'))),
                         'data' => array_filter(['type' => $kind, 'model' => $v['model'] ?? '', 'serial' => $v['serial'] ?? '', 'version' => $v['version'] ?? '', 'sysname' => $v['sysname']]),
                         'seen' => $v['ts'], 'ip_match' => false];
            // Funn bare fra ferske data; ellers står forrige vurdering
            if (!$v['ok'] || $v['stale']) continue;
            $covered[$id] = true;
            $where = $h['name'] . ($ip !== '' ? " ($ip)" : '');
            $add = function (string $k, string $sev, string $kindF, string $title, string $detail, string $fix, array $refs = []) use (&$findings, $id, $where) {
                $findings[] = ['key' => "$id:$k", 'ref' => $id, 'kind' => $kindF, 'severity' => $sev, 'cves' => [], 'title' => $title, 'detail' => $detail, 'fix' => $fix, 'where' => $where, 'refs' => $refs];
            };
            if ($feedOn && $h['type'] === 'synology') {
                if (!empty($v['upgrade'])) $add('dsm-upd', 'medium', 'firmware', "Synology DSM update available: {$h['name']}",
                    "DSM reports that a newer version than {$v['version']} is ready to install on {$h['name']}" . (!empty($v['model']) ? " ({$v['model']})" : '') . '. DSM updates often contain security fixes.',
                    'Install the update in DSM → Control Panel → Update & Restore, after checking the release notes.', ['https://www.synology.com/en-global/security/advisory']);
                foreach ($v['raids'] ?? [] as $r) if (in_array($r['st'], ['degraded', 'crashed'], true)) $add('raid:' . $r['name'], 'high', 'health', "Storage {$r['st']}: {$r['name']} on {$h['name']}",
                    "The Synology reports the storage pool/volume “{$r['name']}” as {$r['st']}. Data is at risk if another disk fails" . ($r['st'] === 'crashed' ? ', and the volume may already be read-only or lost.' : '.'),
                    'Open Storage Manager in DSM, replace the failed disk and let the pool repair. Check that backups are current.');
                foreach ($v['disks'] ?? [] as $d) if (!$d['ok'] && in_array($d['st'], ['system partition failed', 'crashed'], true)) $add('disk:' . $d['id'], 'high', 'health', "Disk {$d['st']}: {$d['id']} on {$h['name']}",
                    "{$d['id']} ({$d['model']}) is reported as {$d['st']}.", 'Replace the disk (Storage Manager → HDD/SSD) and repair the storage pool.');
                foreach ($v['problems'] as $p) if (preg_match('/^(System status: failed|Power supply failed|Fan failed)$/', $p['t'])) $add('hw:' . strtolower(strtok($p['t'], ' ')), 'medium', 'health', "{$p['t']}: {$h['name']}",
                    "The Synology reports “{$p['t']}”.", 'Check Info Center → General and the system log in DSM, and the hardware.');
            }
            if ($h['type'] === 'proxmox') {
                foreach ($v['nodes'] ?? [] as $n) {
                    if ($feedOn && $n['updates']) $add('apt:' . $n['name'], $n['updates'] >= 25 ? 'medium' : 'low', 'firmware', "{$n['updates']} package updates pending on Proxmox node {$n['name']}",
                        "The Proxmox API lists {$n['updates']} upgradable packages on {$n['name']} (from the last apt update). These usually include security fixes for Debian and Proxmox VE.",
                        'Upgrade the node (Updates → Upgrade in the web UI, or apt update && apt full-upgrade), migrating or shutting down VMs first if a reboot is needed.');
                    if ($feedOn) foreach ($n['zfs'] as $z) if ($z['health'] !== '' && $z['health'] !== 'ONLINE') $add('zfs:' . $n['name'] . ':' . $z['name'], 'high', 'health', "ZFS pool {$z['name']} is {$z['health']} on {$n['name']}",
                        "zpool {$z['name']} reports health {$z['health']}.", 'Run zpool status -v on the node, replace the failing disk and resilver. Check that backups are current.');
                }
                // Livssyklus for Proxmox VE (endoflife.date)
                $ver = preg_replace('/^Proxmox VE /', '', (string)($v['version'] ?? ''));
                if (eol_enabled() && preg_match('/^(\d+)\.(\d+)/', $ver, $mm)) {
                    $e = eol_lookup('proxmox-ve', $mm[1] . '.' . $mm[2]) ?? eol_lookup('proxmox-ve', $mm[1]);
                    if ($e && ($sv = eol_severity($e['ts']))) {
                        [$title, $detail, $fix] = eol_finding_text('Proxmox VE ' . $e['cycle'], $e, $sv[1]);
                        $findings[] = ['key' => "$id:eol", 'ref' => $id, 'kind' => 'eol', 'severity' => $sv[0], 'cves' => [], 'title' => $title, 'detail' => $detail . " {$h['name']} runs Proxmox VE $ver.",
                                       'fix' => $fix . ' See the Proxmox VE roadmap for the upgrade path.', 'where' => $where, 'refs' => ['https://endoflife.date/proxmox-ve', 'https://pve.proxmox.com/wiki/Roadmap']];
                    }
                }
            }
        }
        return ['ran' => time(), 'assets' => $assets, 'findings' => $findings, 'covers' => fn(string $ref) => !empty($covered[$ref])];
    },
]);
