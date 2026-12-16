<?php
// Kilde: kjente sårbarheter i FortiOS på FortiGates lagt inn under Admin → FortiGate (versjon fra SNMP, CVE-er fra NVD)
declare(strict_types=1);
require_once __DIR__ . '/../fgt_vulns.php';

sec_register_source([
    'id' => 'fortinet', 'label' => 'FortiOS (NVD)', 'icon' => 'shield',
    'enabled' => fn() => (bool)fgt_devices() && !empty(sec_settings()['feeds']['fortios']),
    'version' => fn() => (int)@filemtime(data_file(FGTV_FILE)) + array_sum(array_map(fn($d) => crc32($d['version']), fgtv_devices())),
    'status' => function () {
        $devs = fgtv_devices();
        $known = array_filter($devs, fn($d) => $d['version'] !== '');
        $err = [];
        foreach (array_unique(array_column($known, 'version')) as $v) if (!empty(fgtv_for($v)['error'])) $err[] = $v;
        $n = 0;
        foreach ($known as $d) $n += count((array)(fgtv_for($d['version'])['cves'] ?? []));
        return ['text' => count($known) . ' of ' . count($devs) . ' FortiGates with known version · ' . $n . ' CVEs' . ($err ? ' · lookup failed for ' . implode(', ', $err) : ''),
                'level' => $err ? 'wn' : 'ok', 'link' => 'admin.php?p=fgt'];
    },
    'collect' => function (?string $only) {
        $assets = []; $findings = []; $covered = [];
        foreach (fgtv_devices() as $id => $d) {
            if ($only !== null && $id !== $only) continue;
            $ip = filter_var($d['host'], FILTER_VALIDATE_IP) ? $d['host'] : '';
            $assets[] = ['ref' => $id, 'name' => $d['name'], 'ips' => $ip !== '' ? [$ip] : [], 'macs' => [],
                         'hostnames' => $ip === '' ? [$d['host']] : [], 'os' => $d['version'] !== '' ? 'FortiOS ' . $d['version'] : 'FortiOS',
                         'data' => ['version' => $d['version'], 'serial' => $d['serial'], 'sysname' => $d['sysname']], 'seen' => time()];
            $vd = $d['version'] !== '' ? fgtv_for($d['version']) : null;
            // Bare enheter der vi har et svar fra NVD «dekkes» – ellers ville funnene blitt løst når oppslaget feiler
            if (!$vd || empty($vd['fetched'])) continue;
            $covered[$id] = true;
            foreach ((array)$vd['cves'] as $c) {
                $findings[] = [
                    'key' => "$id:{$c['id']}", 'ref' => $id, 'kind' => 'firmware',
                    'title' => "FortiOS {$d['version']}: {$c['id']}" . ($c['desc'] !== '' ? ' – ' . str_cut(preg_replace('/^An? [a-z -]+? vulnerability \[CWE-\d+\] in /i', '', $c['desc']), 110) : ''),
                    'severity' => $c['sev'], 'cves' => [$c['id']],
                    'detail' => $c['desc'] . (!empty($c['kev']) ? "\n\nListed by CISA as actively exploited." : '') . ($c['score'] ? "\n\nCVSS {$c['score']}" : '') . ($c['adv'] !== '' ? " · Fortinet advisory {$c['adv']}" : ''),
                    'fix' => 'Upgrade FortiOS to a version that is not affected' . ($c['adv'] !== '' ? " – see Fortinet advisory {$c['adv']} for the fixed versions and workarounds." : ' – see the Fortinet PSIRT advisory.'),
                    'where' => $d['name'] . ' (FortiOS ' . $d['version'] . ')', 'refs' => $c['refs'],
                ];
            }
        }
        return ['ran' => time(), 'assets' => $assets, 'findings' => $findings, 'covers' => fn(string $ref) => isset($covered[$ref])];
    },
]);
