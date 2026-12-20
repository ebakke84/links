<?php
// Kilde: kjente sårbarheter i FortiOS på FortiGates lagt inn under Admin → FortiGate (versjon fra SNMP, CVE-er fra NVD)
// og livssyklus for FortiOS-grenen (endoflife.date, se eol.php)
declare(strict_types=1);
require_once __DIR__ . '/../fgt_vulns.php';
require_once __DIR__ . '/../eol.php';

sec_register_source([
    'id' => 'fortinet', 'label' => 'FortiOS', 'icon' => 'shield',
    'enabled' => fn() => (bool)fgt_devices() && (!empty(sec_settings()['feeds']['fortios']) || eol_enabled()),
    'version' => fn() => (int)@filemtime(data_file(FGTV_FILE)) + (int)@filemtime(data_file(EOL_FILE)) + (int)date('z') + array_sum(array_map(fn($d) => crc32($d['version']), fgtv_devices())) + array_sum(array_map(function ($d) { $f = fgt_fabric((string)$d['id']); return crc32(json_encode([array_column((array)($f['sw'] ?? []), 'ver', 'serial'), array_column((array)($f['ap'] ?? []), 'ver', 'serial'), array_column((array)($f['ap'] ?? []), 'ip', 'serial')])); }, fgt_devices())),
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
            $nvdOn = !empty(sec_settings()['feeds']['fortios']);
            $vd = $nvdOn && $d['version'] !== '' ? fgtv_for($d['version']) : null;
            // Livssyklus for grenen (f.eks. 7.2): utløpt = høy, innen 90 d = middels, innen 180 d = lav
            $eolOk = !eol_enabled() || !empty(eol_data()['fetched']);
            if ($d['version'] !== '' && eol_enabled() && preg_match('/^(\d+\.\d+)/', $d['version'], $br)
                && ($e = eol_lookup('fortios', $br[1])) && ($sv = eol_severity($e['ts']))) {
                [$title, $detail, $fix] = eol_finding_text("FortiOS {$br[1]}", $e, $sv[1]);
                $findings[] = ['key' => "$id:eol", 'ref' => $id, 'kind' => 'eol', 'severity' => $sv[0], 'cves' => [], 'title' => $title,
                               'detail' => $detail . " The firewall runs FortiOS {$d['version']}.", 'fix' => $fix . ' See Fortinet\'s product life cycle page.',
                               'where' => $d['name'] . ' (FortiOS ' . $d['version'] . ')', 'refs' => ['https://endoflife.date/fortios', 'https://support.fortinet.com/Information/ProductLifeCycle.aspx']];
            }
            // Bare enheter der vi har svar fra kildene som er på, «dekkes» – ellers ville funnene blitt løst når et oppslag feiler
            if (($nvdOn && (!$vd || empty($vd['fetched']))) || !$eolOk) continue;
            $covered[$id] = true;
            if (!$vd) continue;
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
        // FortiSwitch og FortiAP som FortiGate-ene styrer: registreres som enheter med modell og firmware
        foreach (fgt_devices() as $fd) {
            $f = fgt_fabric((string)$fd['id']);
            if (empty($f['ts'])) continue;
            $fresh = $f['ts'] > time() - 900 && ($f['err'] ?? '') === '';
            foreach (['sw' => 'FortiSwitch', 'ap' => 'FortiAP'] as $k => $kindName) {
                foreach ((array)($f[$k] ?? []) as $x) {
                    if ($k === 'sw' && (int)$x['auth'] !== 2) continue;
                    if ($k === 'ap' && empty($x['session'])) continue;
                    $ref = "{$fd['id']}:$k:{$x['serial']}";
                    if ($only !== null && $ref !== $only) continue;
                    $covered[$ref] = $fresh;
                    $model = $k === 'sw' ? fgt_fab_platform((string)$x['ver']) : (string)$x['model'];
                    $fw = fgt_fab_fw((string)$x['ver']);
                    $assets[] = ['ref' => $ref, 'name' => ($x['name'] ?? '') !== '' ? $x['name'] : $x['serial'], 'ips' => $x['ip'] !== '' ? [$x['ip']] : [], 'macs' => [],
                                 'os' => trim("$kindName $model $fw"),
                                 'data' => ['kind' => $kindName, 'model' => $model, 'serial' => $x['serial'], 'firmware' => $fw, 'fortigate' => $fd['name']], 'seen' => (int)$f['ts'], 'ip_match' => false];
                }
            }
        }
        return ['ran' => time(), 'assets' => $assets, 'findings' => $findings, 'covers' => fn(string $ref) => !empty($covered[$ref])];
    },
]);
