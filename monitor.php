<?php
// Link Portal – overvåking av tjenester (ping, TCP-port, HTTP/HTTPS) fra serveren.
//
// Sjekkene kjøres av bin/mon-check.php (systemd: linkportal-mon.timer, hvert minutt) – ikke av nettleseren,
// så de går også når ingen har siden åpen, og historikken lagres.
//
// Hva som overvåkes:
//   - alle lenker (automatisk – kan slås av per lenke eller samlet)
//   - tjenester valgt fra nettverksskannet (Admin → Overvåking → Fra nettverksskann)
//   - egne sjekker lagt til for hånd
// Feltet «via» er klart for collectorer senere (i dag alltid «portal»).
declare(strict_types=1);

const MON_TYPES     = ['ping' => 'Ping', 'tcp' => 'TCP port', 'http' => 'HTTP', 'https' => 'HTTPS'];   // 'unifi' lages automatisk fra Admin → UniFi
const MON_INTERVALS = [30 => '30 s', 60 => '1 min', 120 => '2 min', 300 => '5 min'];
const MON_HIST_DAYS = 14;
const MON_CERT_WARN = 14 * 86400;
const MON_STATE_NO  = ['up' => 'Oppe', 'down' => 'Nede', 'warn' => 'Advarsel', 'unknown' => 'Venter', 'off' => 'Av'];
const MON_STATE_EN  = ['up' => 'Up', 'down' => 'Down', 'warn' => 'Warning', 'unknown' => 'Pending', 'off' => 'Off', 'unreach' => 'Unreachable'];   // forsiden og hendelser
const MON_WEB_PORTS = [80 => 'http', 8080 => 'http', 8000 => 'http', 8008 => 'http', 443 => 'https', 8443 => 'https', 4443 => 'https', 9443 => 'https', 10443 => 'https'];

// ---------------------------------------------------------------------
//  Oppsett
// ---------------------------------------------------------------------
function mon_conf(): array {
    $c = (array)read_json('monitors.json', []);
    return ['monitors' => (array)($c['monitors'] ?? []), 'link_off' => (array)($c['link_off'] ?? []), 'unifi_off' => (array)($c['unifi_off'] ?? []),
            'meraki_off' => (array)($c['meraki_off'] ?? []), 'fab_off' => (array)($c['fab_off'] ?? []), 'snmp_off' => (array)($c['snmp_off'] ?? []), 'agent_off' => (array)($c['agent_off'] ?? []), 'ack' => (array)($c['ack'] ?? []), 'maint' => (array)($c['maint'] ?? []),
            'settings' => array_merge(['links' => true, 'fails' => 2, 'notify' => true, 'timeout' => 5, 'deps' => true], (array)($c['settings'] ?? []))];
}
function mon_update(callable $fn): void {
    update_json('monitors.json', fn($d) => $fn(['monitors' => (array)($d['monitors'] ?? []), 'link_off' => (array)($d['link_off'] ?? []), 'unifi_off' => (array)($d['unifi_off'] ?? []),
        'meraki_off' => (array)($d['meraki_off'] ?? []), 'fab_off' => (array)($d['fab_off'] ?? []), 'snmp_off' => (array)($d['snmp_off'] ?? []), 'agent_off' => (array)($d['agent_off'] ?? []), 'ack' => (array)($d['ack'] ?? []), 'maint' => (array)($d['maint'] ?? []), 'settings' => (array)($d['settings'] ?? [])]));
}

function mon_valid_host(string $h): bool {
    return filter_var($h, FILTER_VALIDATE_IP) !== false || (bool)preg_match('/^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/', $h);
}
/** Rens en sjekk fra skjema/skann */
function mon_clean(array $in): array {
    $type = isset(MON_TYPES[$in['type'] ?? '']) ? $in['type'] : 'tcp';
    $host = strtolower(trim((string)($in['host'] ?? '')));
    if (!mon_valid_host($host)) throw new RuntimeException('Invalid host or IP.');
    $port = (int)($in['port'] ?? 0);
    if ($type === 'ping') $port = 0;
    elseif ($port < 1 || $port > 65535) $port = $type === 'https' ? 443 : ($type === 'http' ? 80 : 0);
    if ($type !== 'ping' && $port < 1) throw new RuntimeException('Port missing.');
    $path = '/' . ltrim(trim((string)($in['path'] ?? '/')), '/');
    if (!preg_match('#^/[\x21-\x7e]{0,200}$#', $path)) $path = '/';
    $iv = (int)($in['interval'] ?? 60);
    return [
        'name' => str_cut(trim(preg_replace('/[\x00-\x1f]/', '', (string)($in['name'] ?? '')) ?? ''), 80),
        'host' => $host, 'type' => $type, 'port' => $port, 'path' => in_array($type, ['http', 'https'], true) ? $path : '/',
        'expect' => ($in['expect'] ?? 'any') === 'ok' ? 'ok' : 'any',
        'interval' => isset(MON_INTERVALS[$iv]) ? $iv : 60,
        'enabled' => !isset($in['enabled']) || (bool)$in['enabled'],
        'src' => in_array($in['src'] ?? '', ['manual', 'scan'], true) ? $in['src'] : 'manual',
        'via' => 'portal',
        'parent' => preg_match('/^(none|[a-z0-9]{1,40})$/', (string)($in['parent'] ?? '')) ? (string)$in['parent'] : '',
    ];
}
function mon_key(array $m): string { return $m['type'] . '|' . $m['host'] . '|' . (int)$m['port']; }

function mon_add(array $in): string {
    $m = mon_clean($in);
    $id = '';
    mon_update(function ($c) use ($m, &$id) {
        foreach ($c['monitors'] as $x) if (mon_key($x) === mon_key($m)) throw new RuntimeException('Already monitored: ' . mon_target($m) . '.');
        $id = bin2hex(random_bytes(4));
        $c['monitors'][$id] = $m + ['id' => $id, 'created' => time()];
        return $c;
    });
    return $id;
}
function mon_save(string $id, array $in): void {
    $m = mon_clean($in);
    mon_update(function ($c) use ($id, $m) {
        if (!isset($c['monitors'][$id])) throw new RuntimeException('Unknown check.');
        $c['monitors'][$id] = array_merge($c['monitors'][$id], $m, ['src' => $c['monitors'][$id]['src'] ?? 'manual']);
        return $c;
    });
}
function mon_delete(string $id): void {
    mon_update(function ($c) use ($id) { unset($c['monitors'][$id]); return $c; });
    require_once __DIR__ . '/store.php';
    mh_delete($id);
    update_json('mon-state.json', function ($s) use ($id) { unset($s[$id]); return $s; });
}
function mon_toggle(string $id): void {
    mon_update(function ($c) use ($id) {
        if (str_starts_with($id, 'l')) {
            $lid = substr($id, 1);
            if (isset($c['link_off'][$lid])) unset($c['link_off'][$lid]); else $c['link_off'][$lid] = true;
        } elseif (str_starts_with($id, 'u')) {
            if (isset($c['unifi_off'][$id])) unset($c['unifi_off'][$id]); else $c['unifi_off'][$id] = true;
        } elseif (str_starts_with($id, 'k')) {
            if (isset($c['meraki_off'][$id])) unset($c['meraki_off'][$id]); else $c['meraki_off'][$id] = true;
        } elseif (str_starts_with($id, 'g')) {   // FortiGate/FortiSwitch/FortiAP (ikke et heks-tegn, så ingen kollisjon med egne sjekker)
            if (isset($c['fab_off'][$id])) unset($c['fab_off'][$id]); else $c['fab_off'][$id] = true;
        } elseif (str_starts_with($id, 'h')) {   // Synology/Proxmox (ikke et heks-tegn)
            if (isset($c['snmp_off'][$id])) unset($c['snmp_off'][$id]); else $c['snmp_off'][$id] = true;
        } elseif (str_starts_with($id, 's')) {   // Servere med agent (ikke et heks-tegn)
            if (isset($c['agent_off'][$id])) unset($c['agent_off'][$id]); else $c['agent_off'][$id] = true;
        } elseif (isset($c['monitors'][$id])) {
            $c['monitors'][$id]['enabled'] = empty($c['monitors'][$id]['enabled']);
        }
        return $c;
    });
}

/** Sjekk for en lenke: tjeneste-URL (https://, ssh:// …) → porten, ren adresse → ping. Gjelder både IP og vertsnavn. */
function mon_from_link(array $l): ?array {
    $url = trim((string)($l['url'] ?? ''));
    if ($url === '') return null;
    $p = parse_url($url) ?: [];
    $host = trim((string)($p['host'] ?? ''), '[]');
    if ($host === '' && preg_match('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $url, $ip)) $host = $ip[0];
    if ($host === '' && preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/i', $url)) $host = $url;   // bare et navn, f.eks. www.vg.no → ping
    $host = strtolower($host);
    if ($host === '' || !mon_valid_host($host)) return null;
    $chk = strtolower((string)($l['check'] ?? ''));
    if ($chk === 'none') return null;
    $scheme = strtolower((string)($p['scheme'] ?? ''));
    $ports = ['http' => 80, 'https' => 443, 'ssh' => 22, 'sftp' => 22, 'rdp' => 3389, 'vnc' => 5900, 'telnet' => 23, 'ftp' => 21, 'smb' => 445, 'winbox' => 8291];
    $port = isset($p['port']) ? (int)$p['port'] : ($ports[$scheme] ?? 0);
    $type = $port ? (in_array($scheme, ['http', 'https'], true) ? $scheme : 'tcp') : 'ping';
    if ($chk === 'ping') {
        $type = 'ping'; $port = 0;
    } elseif (in_array($chk, ['tcp', 'http', 'https'], true)) {
        $cp = (int)($l['check_port'] ?? 0);
        $port = ($cp >= 1 && $cp <= 65535) ? $cp : ($chk === 'https' ? 443 : ($chk === 'http' ? 80 : $port));
        $type = ($chk === 'tcp' && $port <= 0) ? 'ping' : $chk;
    }
    return ['id' => 'l' . $l['id'], 'name' => (string)($l['title'] ?? $host), 'host' => $host, 'type' => $type, 'port' => $port,
            'path' => $type === 'ping' || $type === 'tcp' ? '/' : (($p['path'] ?? '') !== '' ? (string)$p['path'] : '/'),
            'expect' => 'any', 'interval' => 60, 'src' => 'link', 'via' => 'portal', 'client' => (string)($l['client'] ?? ''), 'link_url' => $url];
}

/** Alle sjekker: egne + lenker (lenker kan slås av hver for seg) */
function mon_all(bool $withOff = true): array {
    $c = mon_conf();
    $out = [];
    foreach ($c['monitors'] as $id => $m) {
        $m['id'] = (string)$id;
        if (!$withOff && empty($m['enabled'])) continue;
        $out[(string)$id] = $m;
    }
    if ($c['settings']['links']) {
        $seen = [];
        foreach (function_exists('load_links') ? load_links() : [] as $l) {
            $m = mon_from_link($l);
            if (!$m || isset($seen[mon_key($m)])) continue;
            $seen[mon_key($m)] = true;
            $m['enabled'] = !isset($c['link_off'][(string)$l['id']]);
            if (!$withOff && !$m['enabled']) continue;
            $out[$m['id']] = $m;
        }
    }
    foreach (mon_unifi_checks() as $id => $m) {
        $m['enabled'] = !isset($c['unifi_off'][$id]);
        if (!$withOff && !$m['enabled']) continue;
        $out[$id] = $m;
    }
    foreach (mon_meraki_checks() as $id => $m) {
        $m['enabled'] = !isset($c['meraki_off'][$id]);
        if (!$withOff && !$m['enabled']) continue;
        $out[$id] = $m;
    }
    foreach (mon_fortinet_checks() as $id => $m) {
        $m['enabled'] = !isset($c['fab_off'][$id]);
        if (!$withOff && !$m['enabled']) continue;
        $out[$id] = $m;
    }
    foreach (mon_snmp_checks() as $id => $m) {
        $m['enabled'] = !isset($c['snmp_off'][$id]);
        if (!$withOff && !$m['enabled']) continue;
        $out[$id] = $m;
    }
    foreach (mon_agent_checks() as $id => $m) {
        $m['enabled'] = !isset($c['agent_off'][$id]);
        if (!$withOff && !$m['enabled']) continue;
        $out[$id] = $m;
    }
    return $out;
}

/**
 * Sjekker for UniFi-enheter (Admin → UniFi → Monitoring). Status kommer fra kontrolleren via bufferen
 * fra linkportal-unifi.timer – portalen pinger ikke enhetene selv (de står ofte bak NAT hos kunden).
 */
function mon_unifi_checks(): array {
    if (!is_file(__DIR__ . '/unifi.php')) return [];
    require_once __DIR__ . '/unifi.php';
    $mode = unifi_settings()['monitor'];
    if ($mode === 'off' || !unifi_controllers()) return [];
    static $memo = null;
    if ($memo !== null) return $memo;
    $out = []; $cache = unifi_cache(); $gw = [];
    foreach (unifi_controllers() as $cid => $c) {
        foreach ((array)($cache[$cid]['sites'] ?? []) as $site) {
            foreach ((array)$site['devices'] as $d) {
                if ($d['id'] === '' || ($mode === 'infra' && !in_array($d['kind'] ?? 'other', ['gateway', 'switch'], true))) continue;
                $id = 'u' . substr(sha1("$cid:{$site['id']}:{$d['id']}"), 0, 12);
                $out[$id] = ['id' => $id, 'name' => $d['name'] !== '' ? $d['name'] : trim($d['model'] . ' ' . $d['mac']), 'host' => $d['ip'] !== '' ? $d['ip'] : $d['mac'],
                             'type' => 'unifi', 'port' => 0, 'path' => '/', 'expect' => 'any', 'interval' => 60, 'src' => 'unifi', 'via' => 'controller',
                             'client' => '', 'ctrl' => $cid, 'site' => (string)$site['name'], 'site_id' => (string)$site['id'], 'dev' => (string)$d['id'],
                             'model' => (string)$d['model'], 'kind' => (string)($d['kind'] ?? 'other'), 'mac' => (string)$d['mac'],
                             'group' => (count(unifi_controllers()) > 1 ? $c['name'] . ' / ' : '') . $site['name']];
                if (($d['kind'] ?? '') === 'gateway' && !isset($gw["$cid:{$site['id']}"])) $gw["$cid:{$site['id']}"] = $id;
            }
        }
    }
    // Avhengighet: alt på en site avhenger av gatewayen der (er den nede, er resten «unreachable»)
    foreach ($out as $id => &$m) if ($m['kind'] !== 'gateway' && isset($gw["{$m['ctrl']}:{$m['site_id']}"])) $m['auto_parent'] = $gw["{$m['ctrl']}:{$m['site_id']}"];
    unset($m);
    return $memo = $out;
}

/**
 * Sjekker for Cisco Meraki-enheter (Admin → Meraki → Monitoring). Status kommer fra Meraki Cloud
 * via bufferen fra linkportal-meraki.timer.
 */
function mon_meraki_checks(): array {
    if (!is_file(__DIR__ . '/meraki.php')) return [];
    require_once __DIR__ . '/meraki.php';
    $mode = meraki_settings()['monitor'];
    if ($mode === 'off' || !meraki_accounts()) return [];
    static $memo = null;
    if ($memo !== null) return $memo;
    $out = []; $cache = meraki_cache(); $gw = [];
    foreach (meraki_accounts() as $aid => $a) {
        $orgs = (array)($cache[$aid]['orgs'] ?? []);
        $multiOrg = count($orgs) > 1 || count(meraki_accounts()) > 1;
        foreach ($orgs as $org) {
            foreach ((array)($org['networks'] ?? []) as $net) {
                foreach ((array)$net['devices'] as $d) {
                    if (empty($d['serial']) || ($mode === 'infra' && !in_array($d['kind'] ?? 'other', ['gateway', 'switch'], true))) continue;
                    $id = 'k' . substr(sha1("$aid:{$org['id']}:{$net['id']}:{$d['serial']}"), 0, 12);
                    $netKey = "$aid:{$org['id']}:{$net['id']}";
                    $out[$id] = ['id' => $id, 'name' => $d['name'] !== '' ? $d['name'] : trim($d['model'] . ' ' . $d['serial']), 'host' => $d['ip'] !== '' ? $d['ip'] : $d['mac'],
                                 'type' => 'meraki', 'port' => 0, 'path' => '/', 'expect' => 'any', 'interval' => 60, 'src' => 'meraki', 'via' => 'meraki',
                                 'client' => '', 'acct' => $aid, 'org' => (string)$org['name'], 'org_id' => (string)$org['id'], 'site' => (string)$net['name'], 'site_id' => (string)$net['id'], 'dev' => (string)$d['serial'],
                                 'model' => (string)$d['model'], 'kind' => (string)($d['kind'] ?? 'other'), 'mac' => (string)$d['mac'],
                                 'group' => ($multiOrg ? $org['name'] . ' / ' : '') . $net['name']];
                    if (($d['kind'] ?? '') === 'gateway' && !isset($gw[$netKey])) $gw[$netKey] = $id;
                }
            }
        }
    }
    foreach ($out as $id => &$m) {
        $netKey = "{$m['acct']}:{$m['org_id']}:{$m['site_id']}";
        if ($m['kind'] !== 'gateway' && isset($gw[$netKey])) $m['auto_parent'] = $gw[$netKey];
    }
    unset($m);
    return $memo = $out;
}

/**
 * Sjekker for FortiGate med FortiSwitch og FortiAP (Admin → FortiGate → Monitoring). Status kommer fra
 * SNMP-målingen til linkportal-fgt.timer. FortiGate-en selv er forelder, så svitsjer og AP-er blir
 * «Unreachable» når den ikke svarer.
 */
const FGT_MON_MODES = ['all' => 'FortiGate, FortiSwitch and FortiAP', 'infra' => 'FortiGate and FortiSwitch only', 'off' => 'Nothing'];
function mon_fortinet_checks(): array {
    if (!is_file(__DIR__ . '/fortigate.php')) return [];
    $mode = (string)setting('fgt_mon', 'all');
    if ($mode === 'off') return [];
    require_once __DIR__ . '/fortigate.php';
    static $memo = null;
    if ($memo !== null) return $memo;
    $out = [];
    foreach (fgt_devices() as $d) {
        $f = fgt_fabric($d['id']);
        $v = fgt_cache_view((string)$d['id']);
        $vpns = (array)($v['vpn'] ?? []);
        $slas = (array)($v['sla'] ?? []);
        if (empty($f['seen']) && !$vpns && !$slas) continue;   // FortiGate uten svitsjer/AP-er/VPN/SD-WAN: ingen egne sjekker
        $grp = $d['name'];
        $gid = 'g' . substr(sha1($d['id'] . ':fgt'), 0, 12);
        $base = ['type' => 'fortinet', 'port' => 0, 'path' => '/', 'expect' => 'any', 'interval' => 60, 'src' => 'fortinet', 'via' => 'fortigate', 'client' => '', 'fgt' => $d['id'], 'site' => (string)($d['site'] ?? ''), 'group' => $grp];
        $out[$gid] = $base + ['id' => $gid, 'name' => $d['name'], 'host' => $d['host'], 'dev' => '', 'model' => 'FortiGate', 'kind' => 'gateway', 'mac' => ''];
        $seen = (array)($f['seen'] ?? []);
        foreach (['sw' => 'switch', 'ap' => 'ap'] as $k => $kind) {
            if ($k === 'ap' && $mode === 'infra') continue;
            foreach ((array)($f[$k] ?? []) as $x) {
                if (!isset($seen["$k:{$x['serial']}"])) continue;
                $id = 'g' . substr(sha1("{$d['id']}:$k:{$x['serial']}"), 0, 12);
                $model = $k === 'sw' ? (fgt_fab_platform((string)$x['ver']) ?: 'FortiSwitch') : ((string)$x['model'] ?: 'FortiAP');
                $out[$id] = $base + ['id' => $id, 'name' => ($x['name'] ?? '') !== '' ? $x['name'] : $x['serial'], 'host' => $x['ip'] !== '' ? $x['ip'] : $x['serial'],
                                     'dev' => "$k:{$x['serial']}", 'model' => $model, 'kind' => $kind, 'mac' => '', 'auto_parent' => $gid];
            }
        }
        foreach ($vpns as $vname => $_up) {
            $vname = (string)$vname;
            if ($vname === '') continue;
            $id = 'g' . substr(sha1("{$d['id']}:vpn:$vname"), 0, 12);
            $out[$id] = $base + ['id' => $id, 'name' => $vname, 'host' => $d['host'], 'dev' => 'vpn:' . $vname, 'model' => 'IPsec VPN', 'kind' => 'vpn', 'mac' => '', 'auto_parent' => $gid];
        }
        foreach ($slas as $x) {
            $chk = (string)($x['check'] ?? ''); $if = (string)($x['if'] ?? '');
            if ($chk === '' && $if === '') continue;
            $key = $if . '|' . $chk;
            $id = 'g' . substr(sha1("{$d['id']}:sla:$key"), 0, 12);
            $out[$id] = $base + ['id' => $id, 'name' => $chk !== '' && $if !== '' ? "$chk ($if)" : ($chk ?: $if), 'host' => $if !== '' ? $if : $d['host'],
                                 'dev' => 'sla:' . $key, 'model' => 'SD-WAN SLA', 'kind' => 'sla', 'mac' => '', 'auto_parent' => $gid];
        }
    }
    return $memo = $out;
}

/**
 * Sjekker for Synology og Proxmox (Admin → Synology & Proxmox → Monitoring). Status fra SNMP-målingen til
 * linkportal-snmp.timer. Proxmox-VM-er (med API-token og «alle») avhenger av verten.
 */
function mon_snmp_checks(): array {
    if (!is_file(__DIR__ . '/snmphost.php')) return [];
    require_once __DIR__ . '/snmphost.php';
    if (!snmph_hosts()) return [];
    $mode = snmph_settings()['monitor'];
    if ($mode === 'off') return [];
    static $memo = null;
    if ($memo !== null) return $memo;
    $out = [];
    foreach (snmph_hosts() as $h) {
        $grp = $h['name'];
        $hid = 'h' . substr(sha1($h['id'] . ':host'), 0, 12);
        $base = ['port' => 0, 'path' => '/', 'expect' => 'any', 'interval' => 60, 'type' => 'snmphost', 'src' => 'snmp', 'via' => 'snmp', 'client' => '', 'hid' => $h['id'], 'site' => (string)($h['site'] ?? ''), 'group' => $grp];
        $out[$hid] = $base + ['id' => $hid, 'name' => $h['name'], 'host' => $h['host'], 'dev' => '', 'model' => SNMPH_TYPES[$h['type']], 'kind' => 'gateway', 'mac' => ''];
        if ($mode !== 'all' || $h['type'] !== 'proxmox') continue;
        $st = snmph_state($h['id']);
        if (empty($st['pve'])) continue;
        $scope = snmph_scope($h, $st['pve']);   // i en klynge med flere verter her: bare VM-ene på denne noden
        foreach ($scope['vms'] as $vm) {
            if (!isset($st['vm_seen'][(string)$vm['id']])) continue;
            $id = 'h' . substr(sha1("{$scope['owner']}:vm:{$vm['id']}"), 0, 12);   // samme id når VM-en flyttes i klyngen
            if (isset($out[$id]) && (empty($st['ok']) || !empty(snmph_state($out[$id]['hid'])['ok']))) continue;
            $out[$id] = $base + ['id' => $id, 'name' => ($vm['name'] !== '' ? $vm['name'] : 'VM ' . $vm['id']), 'host' => $vm['node'] . '/' . $vm['id'], 'dev' => 'vm:' . $vm['id'],
                                 'model' => strtoupper($vm['type'] === 'lxc' ? 'LXC' : 'VM') . ' ' . $vm['id'], 'kind' => 'vm', 'mac' => '', 'auto_parent' => $hid];
        }
    }
    return $memo = $out;
}

/**
 * Sjekker for servere med agent (Linux og Windows Server – vanlige Windows-PC-er hoppes over siden de slås av).
 * Status kommer fra livstegn/agent_live og helsedata (disk, tjenester, containere, CPU/minne).
 */
function mon_agent_checks(): array {
    if (!is_file(__DIR__ . '/agents.php')) return [];
    require_once __DIR__ . '/agents.php';
    $ags = agents_conf()['agents'];
    if (!$ags) return [];
    static $memo = null;
    if ($memo !== null) return $memo;
    $out = [];
    foreach ($ags as $aid => $a) {
        $aid = (string)$aid; $a['id'] = $aid;
        if (!health_server($a)) continue;
        $c = agent_contact($aid);
        $ip = (string)($c['ip'] ?? $a['ip'] ?? $a['hostname'] ?? '');
        $os = trim((string)($a['os'] ?? ''));
        $model = $os !== '' ? str_cut($os, 28) : (($a['os_family'] ?? '') === 'windows' ? 'Windows Server' : 'Linux Server');
        $id = 's' . substr(sha1($aid), 0, 12);
        $out[$id] = ['id' => $id, 'name' => agent_display($a), 'host' => $ip !== '' ? $ip : $aid, 'type' => 'agent', 'port' => 0, 'path' => '/',
                     'expect' => 'any', 'interval' => 60, 'src' => 'agent', 'via' => 'agent', 'client' => '', 'agent_id' => $aid,
                     'model' => $model, 'kind' => 'server', 'mac' => '', 'group' => 'Servers'];
    }
    return $memo = $out;
}

function mon_target(array $m): string {
    return match ($m['type']) {
        'unifi' => 'UniFi ' . ($m['model'] !== '' ? $m['model'] . ' · ' : '') . $m['host'],
        'meraki' => 'Meraki ' . ($m['model'] !== '' ? $m['model'] . ' · ' : '') . $m['host'],
        'snmphost' => $m['kind'] === 'vm' ? 'Proxmox · ' . $m['host'] : 'SNMP · ' . $m['host'],
        'fortinet' => match ($m['kind']) {
            'gateway' => 'SNMP · ' . $m['host'],
            'ap'      => 'FortiAP · ' . $m['host'],
            'vpn'     => 'IPsec VPN · ' . $m['host'],
            'sla'     => 'SD-WAN · ' . $m['host'],
            default   => 'FortiSwitch · ' . $m['host'],
        },
        'agent' => 'Agent · ' . $m['host'],
        'ping' => $m['host'],
        'tcp' => $m['host'] . ':' . $m['port'],
        default => $m['type'] . '://' . (str_contains($m['host'], ':') ? "[{$m['host']}]" : $m['host']) . ((int)$m['port'] === ($m['type'] === 'https' ? 443 : 80) ? '' : ':' . $m['port']) . ($m['path'] !== '/' ? $m['path'] : ''),
    };
}
/** Navn på enheten en sjekk hører til (gruppering i Monitor) */
function mon_group(array $m): string {
    if (in_array($m['src'] ?? '', ['unifi', 'meraki', 'fortinet', 'snmp', 'agent'], true)) return (string)$m['group'];
    if (function_exists('device_name') && ($n = device_name($m['host'])) !== '') return $n;
    if (function_exists('sec_assets')) foreach (sec_assets() as $a) if (isset($a['ips'][$m['host']])) return sec_asset_label($a);
    return $m['src'] === 'link' ? ($m['client'] !== '' ? $m['client'] : $m['host']) : $m['host'];
}

/** Forslag til sjekker for en vert fra nettverksskannet */
function mon_suggest(string $ip, array $ports): array {
    $out = [['type' => 'ping', 'host' => $ip, 'port' => 0, 'label' => 'Ping']];
    foreach ($ports as $p) {
        if (($p['proto'] ?? 'tcp') !== 'tcp') continue;
        $port = (int)$p['port'];
        $svc = strtolower((string)($p['service'] ?? ''));
        $type = MON_WEB_PORTS[$port] ?? (str_contains($svc, 'https') || str_contains($svc, 'ssl/http') ? 'https' : (str_starts_with($svc, 'http') ? 'http' : 'tcp'));
        $out[] = ['type' => $type, 'host' => $ip, 'port' => $port, 'label' => strtoupper($type === 'tcp' ? (string)$port : $type) . ($type === 'tcp' ? '' : " $port"),
                  'svc' => trim(($p['service'] ?? '') . ' ' . ($p['version'] ?? ''))];
    }
    return $out;
}

// ---------------------------------------------------------------------
//  Status og historikk
// ---------------------------------------------------------------------
function mon_state(): array { static $c = null; return $c ??= (array)read_json('mon-state.json', []); }

/** Oppetid i % for de siste $days dagene ut fra døgntellerne i state */
function mon_uptime(array $st, int $days): ?float {
    $ok = 0; $tot = 0;
    for ($i = 0; $i < $days; $i++) { $d = $st['days'][date('Ymd', time() - $i * 86400)] ?? null; if ($d) { $ok += $d[0]; $tot += $d[1]; } }
    return $tot ? round(100 * $ok / $tot, 2) : null;
}

/** Historikk til grafen: ≤ 360 punkter med snitt-svartid og andel oppe */
function mon_history(string $id, string $range): array {
    $span = ['1h' => 3600, '6h' => 21600, '24h' => 86400, '7d' => 604800][$range] ?? 86400;
    $from = time() - $span;
    require_once __DIR__ . '/store.php';
    $rows = mh_range($id, $from);
    $b = max(60, (int)ceil($span / 360));
    $buckets = [];
    foreach ($rows as [$t, $ms]) {
        $k = intdiv((int)$t, $b) * $b;
        $buckets[$k] ??= [0, 0, 0.0, 0];
        $buckets[$k][1]++;
        if ($ms !== null) { $buckets[$k][0]++; $buckets[$k][2] += (float)$ms; $buckets[$k][3]++; }
    }
    ksort($buckets);
    $out = ['t' => [], 'ms' => [], 'ok' => []];
    foreach ($buckets as $k => [$ok, $tot, $sum, $n]) {
        $out['t'][] = $k; $out['ms'][] = $n ? round($sum / $n, 1) : null; $out['ok'][] = $tot ? round($ok / $tot, 3) : null;
    }
    return $out;
}
/** Oppetidsstolper: 24h = 48 × 30 min, 14d = 56 × 6 t. 14 d bufres i 5 min (leser mye). */
const MON_BAR_RANGES = ['24h' => [48, 1800], '14d' => [56, 21600]];
function mon_bars(string $range): array {
    [$n, $step] = MON_BAR_RANGES[$range] ?? MON_BAR_RANGES['24h'];
    require_once __DIR__ . '/store.php';
    if ($range !== '14d') return mh_bars($n, $step);
    $f = data_file('tmp/mon-bars-14d.json');
    $c = is_file($f) ? json_decode((string)file_get_contents($f), true) : null;
    if (is_array($c) && ($c['made'] ?? 0) > time() - 300) return $c;
    $c = mh_bars($n, $step) + ['made' => time()];
    if (!is_dir(dirname($f))) @mkdir(dirname($f), 0700, true);
    @file_put_contents($f, json_encode($c), LOCK_EX);
    return $c;
}

function mon_events(?string $id = null, int $max = 50): array {
    require_once __DIR__ . '/store.php';
    return ev_get('mon', 0, $max, null, $id);
}

/** Til Monitor-fanen (forsiden): status, svartid, oppetid og de siste målingene */
function mon_public(): array {
    $st = mon_state();
    $out = [];
    $conf = mon_conf();
    $mons = mon_all();
    $now = time();
    foreach ($mons as $id => $m) {
        $mw = mon_in_maint($m, $conf, $now);
        $pid = mon_parent($m, $mons);
        $s = $st[$id] ?? [];
        $state = empty($m['enabled']) ? 'off' : (string)($s['st'] ?? 'unknown');
        $out[] = ['id' => (string)$id, 'name' => $m['name'] !== '' ? $m['name'] : mon_target($m), 'type' => $m['type'], 'target' => mon_target($m),
                  'host' => $m['host'], 'group' => mon_group($m), 'src' => $m['src'], 'st' => $state, 'since' => (int)($s['since'] ?? 0),
                  'ms' => $s['ms'] ?? null, 'err' => (string)($s['err'] ?? ''), 'code' => (int)($s['code'] ?? 0), 'last' => (int)($s['last'] ?? 0),
                  'cert_end' => $s['cert_end'] ?? null, 'up24' => mon_uptime($s, 1), 'up7' => mon_uptime($s, 7),
                  'hist' => array_values((array)($s['hist'] ?? [])), 'interval' => (int)$m['interval'],
                  'maint' => $mw ? (string)$mw['name'] : '', 'maint_id' => $mw ? (string)($mw['id'] ?? '') : '',
                  'ack' => mon_ack_of((string)$id, $conf),
                  'parent_id' => $pid !== null ? (string)$pid : '', 'parent' => $pid !== null ? ($mons[$pid]['name'] !== '' ? $mons[$pid]['name'] : mon_target($mons[$pid])) : '',
                  'parent_st' => $pid !== null ? (empty($mons[$pid]['enabled']) ? 'off' : (string)($st[$pid]['st'] ?? 'unknown')) : '',
                  'kind' => (string)($m['kind'] ?? ''), 'model' => (string)($m['model'] ?? ''),
                  'url' => $m['src'] === 'link' ? $m['link_url'] : ($m['src'] === 'agent' ? 'security.php?t=agents&id=' . rawurlencode((string)($m['agent_id'] ?? '')) : (in_array($m['type'], ['http', 'https'], true) ? mon_target($m) : ''))];
    }
    // UniFi / Meraki / FortiGate / SNMP / Agent: per site/gruppe, gateway/server først, så svitsjer, AP-er, VPN/SLA/VM. Ellers per enhet med ping først.
    $key = fn($x) => in_array($x['src'], ['unifi', 'meraki', 'fortinet', 'snmp', 'agent'], true)
        ? [strtolower($x['group']), (string)(['gateway' => 0, 'server' => 0, 'switch' => 1, 'ap' => 2, 'vpn' => 3, 'sla' => 4, 'vm' => 3][$x['kind']] ?? 5), strtolower($x['name']), false, '']
        : [strtolower($x['group']), $x['host'], '', $x['type'] !== 'ping', $x['name']];
    usort($out, fn($a, $b) => $key($a) <=> $key($b));
    return $out;
}

// ---------------------------------------------------------------------
//  Kjøring av sjekker (fra bin/mon-check.php)
// ---------------------------------------------------------------------
/** Kjør sjekkene parallelt. @return array<id, array{ok:bool, ms:?float, err:string, code:int, cert_end:?int, warn?:string}> */
function mon_run(array $mons, int $timeout = 5): array {
    $res = [];
    // UniFi: status fra kontrolleren (bufferen). Er dataene gamle eller kontrolleren svarer ikke, hoppes sjekken over –
    // ellers ville alle enhetene sett nede ut bare fordi portalen ikke når kontrolleren.
    $uni = array_filter($mons, fn($m) => $m['type'] === 'unifi');
    if ($uni) {
        require_once __DIR__ . '/unifi.php';
        $cache = unifi_cache();
        foreach ($uni as $id => $m) {
            $x = $cache[$m['ctrl']] ?? [];
            if (!unifi_fresh($x)) continue;
            $st = null;
            foreach ((array)$x['sites'] as $site) if ($site['id'] === $m['site_id']) foreach ((array)$site['devices'] as $d) if ($d['id'] === $m['dev']) $st = (string)$d['state'];
            if ($st === null) continue;
            $up = unifi_up($st);
            if ($up === null) continue;
            $res[$id] = ['ok' => $up, 'ms' => $up ? 0.0 : null, 'err' => $up ? '' : 'UniFi: ' . (UNIFI_STATE_EN[$st] ?? strtolower($st)), 'code' => 0, 'cert_end' => null];
        }
        $mons = array_diff_key($mons, $uni);
    }
    // Meraki: status fra Meraki Cloud (bufferen). Hoppes over hvis bufferen er gammel eller API-et feiler.
    $mk = array_filter($mons, fn($m) => $m['type'] === 'meraki');
    if ($mk) {
        require_once __DIR__ . '/meraki.php';
        $cache = meraki_cache();
        foreach ($mk as $id => $m) {
            $x = $cache[$m['acct']] ?? [];
            if (!meraki_fresh($x)) continue;
            $st = null;
            foreach ((array)($x['orgs'] ?? []) as $org) {
                if ($org['id'] !== $m['org_id']) continue;
                foreach ((array)($org['networks'] ?? []) as $net) {
                    if ($net['id'] !== $m['site_id']) continue;
                    foreach ((array)$net['devices'] as $d) if ($d['serial'] === $m['dev']) $st = (string)$d['state'];
                }
            }
            if ($st === null) continue;
            $up = meraki_up($st);
            if ($up === null) continue;
            $warn = $up && strtolower($st) === 'alerting' ? 'Meraki: Alerting' : '';
            $res[$id] = ['ok' => $up, 'ms' => $up ? 0.0 : null, 'err' => $up ? '' : 'Meraki: ' . (MERAKI_STATE_EN[$st] ?? ucfirst($st)), 'code' => 0, 'cert_end' => null, 'warn' => $warn];
        }
        $mons = array_diff_key($mons, $mk);
    }
    // FortiGate / FortiSwitch / FortiAP / IPsec VPN / SD-WAN SLA: fra SNMP-målingen (fabric.json og FortiGate-cachen).
    $fn = array_filter($mons, fn($m) => $m['type'] === 'fortinet');
    if ($fn) {
        require_once __DIR__ . '/fortigate.php';
        $fabs = []; $views = []; $now = time(); $off = mon_conf()['fab_off'];
        foreach ($fn as $id => $m) {
            $fabs[$m['fgt']] ??= fgt_fabric($m['fgt']);
            $f = $fabs[$m['fgt']];
            $fresh = ($f['ts'] ?? 0) > $now - 300;
            // FortiGate svarer på SNMP? (cachen fra fgt-collect, høyst 5 min gammel)
            $v = $views[$m['fgt']] ??= fgt_cache_view((string)$m['fgt']);
            $vFresh = ($v['ts'] ?? 0) >= $now - 300;
            if ($m['kind'] !== 'gateway' && $vFresh && empty($v['ok'])) {
                // Svarer ikke FortiGate-en, vet vi ikke noe om svitsjer/AP-er/VPN/SLA: nede → «Unreachable» via avhengigheten.
                // Er FortiGate-sjekken slått av, finnes ingen forelder å skylde på – da beholdes forrige status.
                if (!isset($off[$m['auto_parent']])) $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'The FortiGate does not answer', 'code' => 0, 'cert_end' => null];
                continue;
            }
            if ($m['kind'] === 'gateway') {
                if (!$vFresh) continue;
                $ok = !empty($v['ok']);
                $res[$id] = ['ok' => $ok, 'ms' => $ok ? 0.0 : null, 'err' => $ok ? '' : 'FortiGate: ' . ($v['error'] ?? 'not answering SNMP'), 'code' => 0, 'cert_end' => null];
                continue;
            }
            if ($m['kind'] === 'vpn') {
                if (!$vFresh || empty($v['ok'])) continue;
                $vname = substr((string)$m['dev'], 4);
                if (!array_key_exists($vname, (array)($v['vpn'] ?? []))) continue;
                $up = !empty($v['vpn'][$vname]);
                $res[$id] = ['ok' => $up, 'ms' => $up ? 0.0 : null, 'err' => $up ? '' : 'IPsec VPN tunnel is down', 'code' => 0, 'cert_end' => null];
                continue;
            }
            if ($m['kind'] === 'sla') {
                if (!$vFresh || empty($v['ok'])) continue;
                $key = substr((string)$m['dev'], 4);
                $found = null;
                foreach ((array)($v['sla'] ?? []) as $x) if ((($x['if'] ?? '') . '|' . ($x['check'] ?? '')) === $key) { $found = $x; break; }
                if (!$found) continue;
                $up = !empty($found['up']);
                $loss = isset($found['loss']) ? (float)$found['loss'] : 0.0;
                $lat = isset($found['lat']) ? round((float)$found['lat'], 1) : 0.0;
                $warn = $up && $loss >= 5.0 ? 'SD-WAN packet loss ' . round($loss, 1) . '%' : '';
                $res[$id] = ['ok' => $up, 'ms' => $up ? $lat : null, 'err' => $up ? '' : 'SD-WAN health check failed', 'code' => 0, 'cert_end' => null, 'warn' => $warn];
                continue;
            }
            if (!$fresh || ($f['err'] ?? '') !== '') continue;
            [$k, $sn] = explode(':', $m['dev'], 2) + [1 => ''];
            $x = null;
            foreach ((array)($f[$k] ?? []) as $y) if ($y['serial'] === $sn) $x = $y;
            if (!$x) { $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'No longer managed by the FortiGate', 'code' => 0, 'cert_end' => null]; continue; }
            $up = fgt_fab_up($k, $x);
            if ($up === null) continue;
            $why = $k === 'sw' ? 'FortiLink: switch is down' : 'CAPWAP: ' . ($x['state'] ?? 'offline');
            $res[$id] = ['ok' => $up, 'ms' => $up ? 0.0 : null, 'err' => $up ? '' : $why, 'code' => 0, 'cert_end' => null];
        }
        $mons = array_diff_key($mons, $fn);
    }
    // Synology / Proxmox: fra state.json (linkportal-snmp.timer). Gamle data hoppes over.
    $sn = array_filter($mons, fn($m) => $m['type'] === 'snmphost');
    if ($sn) {
        require_once __DIR__ . '/snmphost.php';
        $sts = []; $now = time(); $off = mon_conf()['snmp_off'];
        foreach ($sn as $id => $m) {
            $sts[$m['hid']] ??= snmph_state($m['hid']);
            $st = $sts[$m['hid']];
            if (($st['ts'] ?? 0) < $now - 300) continue;
            if ($m['kind'] !== 'vm') {
                $ok = !empty($st['ok']);
                $warn = '';
                if ($ok) {
                    $probs = array_values(array_filter(snmph_problems($st), fn($p) => !str_contains((string)$p[0], 'update available') && !str_contains((string)$p[0], 'package updates on')));
                    if ($probs) $warn = $probs[0][0] . (count($probs) > 1 ? ' (+' . (count($probs) - 1) . ' more)' : '');
                }
                $res[$id] = ['ok' => $ok, 'ms' => $ok ? 0.0 : null, 'err' => $ok ? '' : 'SNMP: ' . ($st['error'] ?? 'no answer'), 'code' => 0, 'cert_end' => null, 'warn' => $warn];
                continue;
            }
            if (empty($st['ok'])) {   // verten er nede: VM-ene blir «Unreachable» via avhengigheten
                if (!isset($off[$m['auto_parent']])) $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'The host does not answer', 'code' => 0, 'cert_end' => null];
                continue;
            }
            if (empty($st['pve']) || ($st['pve_ts'] ?? 0) < $now - 900) continue;
            $vid = (int)substr($m['dev'], 3); $vm = null;
            foreach ($st['pve']['vms'] as $x) if ($x['id'] === $vid) $vm = $x;
            if (!$vm) { $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'VM no longer exists', 'code' => 0, 'cert_end' => null]; continue; }
            $ok = $vm['status'] === 'running';
            $res[$id] = ['ok' => $ok, 'ms' => $ok ? 0.0 : null, 'err' => $ok ? '' : 'Proxmox: ' . $vm['status'], 'code' => 0, 'cert_end' => null];
        }
        $mons = array_diff_key($mons, $sn);
    }
    // Servere med agent: på nett (agent_online) + helseproblemer (disk, tjenester, containere, CPU/minne).
    $ag = array_filter($mons, fn($m) => $m['type'] === 'agent');
    if ($ag) {
        require_once __DIR__ . '/agents.php';
        $ags = agents_conf()['agents'];
        foreach ($ag as $id => $m) {
            $aid = (string)($m['agent_id'] ?? '');
            if (!isset($ags[$aid])) continue;
            $a = $ags[$aid]; $a['id'] = $aid;
            $c = agent_contact($aid);
            $ok = agent_online($a);
            if (!$ok) {
                $last = agent_last_contact($a);
                $err = $last ? 'Agent offline (last seen ' . mon_fmt_dur(max(0, time() - $last)) . ' ago)' : 'Agent has never reported';
                $res[$id] = ['ok' => false, 'ms' => null, 'err' => $err, 'code' => 0, 'cert_end' => null];
                continue;
            }
            $probs = array_values(array_filter(health_problems($a, $c), fn($p) => empty($p['mute']) && ($p['k'] ?? '') !== 'offline'));
            $warn = $probs ? $probs[0]['t'] . (count($probs) > 1 ? ' (+' . (count($probs) - 1) . ' more)' : '') : '';
            $res[$id] = ['ok' => true, 'ms' => 0.0, 'err' => '', 'code' => 0, 'cert_end' => null, 'warn' => $warn];
        }
        $mons = array_diff_key($mons, $ag);
    }
    // HTTP/HTTPS: curl_multi
    $mh = curl_multi_init(); $handles = [];
    foreach ($mons as $id => $m) {
        if (!in_array($m['type'], ['http', 'https'], true)) continue;
        $host = str_contains($m['host'], ':') ? "[{$m['host']}]" : $m['host'];
        $ch = curl_init("{$m['type']}://$host:{$m['port']}{$m['path']}");
        $got = 0;
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => false, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => min(3, $timeout),
            CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_FOLLOWLOCATION => false, CURLOPT_NOPROXY => '*',
            CURLOPT_USERAGENT => 'LinkPortal-Monitor/1', CURLOPT_CERTINFO => $m['type'] === 'https', CURLOPT_HEADER => false,
            CURLOPT_WRITEFUNCTION => function ($c, $data) use (&$got) { $got += strlen($data); return $got > 65536 ? 0 : strlen($data); }]);
        curl_multi_add_handle($mh, $ch);
        $handles[$id] = $ch;
    }
    // TCP: asynkron tilkobling
    $socks = []; $t0 = [];
    foreach ($mons as $id => $m) {
        if ($m['type'] !== 'tcp') continue;
        $host = str_contains($m['host'], ':') ? "[{$m['host']}]" : $m['host'];
        $t0[$id] = microtime(true);
        $s = @stream_socket_client("tcp://$host:{$m['port']}", $en, $es, $timeout, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
        if ($s) { stream_set_blocking($s, false); $socks[$id] = $s; }
        else $res[$id] = ['ok' => false, 'ms' => null, 'err' => $es ?: 'could not connect', 'code' => 0, 'cert_end' => null];
    }
    // Ping: én prosess per vert, parallelt. I PHP-FPM er proc_open slått av (bare exec er tillatt) –
    // da pinges det etter hverandre med kort tidsavbrudd («Kjør alle nå» i admin).
    $procs = [];
    $canProc = function_exists('proc_open') && !in_array('proc_open', array_map('trim', explode(',', (string)ini_get('disable_functions'))), true);
    foreach ($mons as $id => $m) {
        if ($m['type'] !== 'ping') continue;
        if (!$canProc) {
            $t0p = microtime(true);
            $out = []; $rc = 1;
            @exec(escapeshellarg(mon_ping_bin()) . ' -n -c 1 -W 1 ' . escapeshellarg($m['host']) . ' 2>/dev/null', $out, $rc);
            $ms = preg_match('/time[=<]([\d.]+)\s*ms/', implode("\n", $out), $mm) ? (float)$mm[1] : round((microtime(true) - $t0p) * 1000, 1);
            $res[$id] = ['ok' => $rc === 0, 'ms' => $rc === 0 ? $ms : null, 'err' => $rc === 0 ? '' : 'no ping reply', 'code' => 0, 'cert_end' => null];
            continue;
        }
        $p = @proc_open([mon_ping_bin(), '-n', '-c', '1', '-W', (string)min(3, $timeout), $m['host']], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($p)) { $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'ping could not be started', 'code' => 0, 'cert_end' => null]; continue; }
        stream_set_blocking($pipes[1], false);
        $procs[$id] = [$p, $pipes, ''];
    }

    $deadline = microtime(true) + $timeout + 0.5;
    do {
        if ($handles) { curl_multi_exec($mh, $running); curl_multi_select($mh, 0.05); }
        if ($socks) {
            $w = $socks; $r = null; $e = null;
            if (@stream_select($r, $w, $e, 0, 50000)) foreach ($w as $s) {
                $id = array_search($s, $socks, true);
                $ok = stream_socket_get_name($s, true) !== false;
                $res[$id] = ['ok' => $ok, 'ms' => $ok ? round((microtime(true) - $t0[$id]) * 1000, 1) : null, 'err' => $ok ? '' : 'connection refused', 'code' => 0, 'cert_end' => null];
                fclose($s); unset($socks[$id]);
            }
        }
        foreach ($procs as $id => [$p, $pipes, $buf]) {
            $procs[$id][2] .= (string)stream_get_contents($pipes[1]);
            $stt = proc_get_status($p);
            if ($stt['running']) continue;
            $procs[$id][2] .= (string)stream_get_contents($pipes[1]);
            $ms = preg_match('/time[=<]([\d.]+)\s*ms/', $procs[$id][2], $mm) ? (float)$mm[1] : null;
            $ok = $stt['exitcode'] === 0;
            $res[$id] = ['ok' => $ok, 'ms' => $ok ? ($ms ?? 0.1) : null, 'err' => $ok ? '' : 'no ping reply', 'code' => 0, 'cert_end' => null];
            fclose($pipes[1]); fclose($pipes[2]); proc_close($p); unset($procs[$id]);
        }
        $busy = ($handles && ($running ?? 0) > 0) || $socks || $procs;
        if ($busy && !$handles) usleep(20000);
    } while ($busy && microtime(true) < $deadline);

    foreach ($socks as $id => $s) { fclose($s); $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'timeout', 'code' => 0, 'cert_end' => null]; }
    foreach ($procs as $id => [$p, $pipes]) { proc_terminate($p); fclose($pipes[1]); fclose($pipes[2]); proc_close($p); $res[$id] = ['ok' => false, 'ms' => null, 'err' => 'no ping reply', 'code' => 0, 'cert_end' => null]; }
    foreach ($handles as $id => $ch) {
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        $ms = round((float)curl_getinfo($ch, CURLINFO_STARTTRANSFER_TIME) * 1000, 1);
        $cert = null;
        $ci = $mons[$id]['type'] === 'https' ? curl_getinfo($ch, CURLINFO_CERTINFO) : [];
        if (!empty($ci[0]['Expire date'])) $cert = strtotime((string)$ci[0]['Expire date']) ?: null;
        $answered = $code > 0 && ($errno === 0 || $errno === CURLE_WRITE_ERROR);
        $ok = $answered && ($mons[$id]['expect'] === 'any' || $code < 400);
        $err = $ok ? '' : ($answered ? "HTTP $code" : (curl_error($ch) ?: 'not responding'));
        $res[$id] = ['ok' => $ok, 'ms' => $ok ? $ms : null, 'err' => str_cut($err, 160), 'code' => $code, 'cert_end' => $cert];
        curl_multi_remove_handle($mh, $ch);
    }
    curl_multi_close($mh);
    return $res;
}

/** Kjør sjekkene som er forfalt, lagre historikk og status, logg og varsle endringer. Returnerer antall kjørt. */
function mon_tick(bool $all = false): int {
    $conf = mon_conf();
    $mons = mon_all(false);
    $state = mon_state();
    $now = time();
    $due = array_filter($mons, fn($m) => $all || ($state[$m['id']]['last'] ?? 0) + (int)$m['interval'] - 5 <= $now);
    if (!$due) return 0;
    $res = mon_run($due, max(2, min(15, (int)$conf['settings']['timeout'])));
    $failsDown = max(1, min(5, (int)$conf['settings']['fails']));
    $deps = !empty($conf['settings']['deps']);
    $events = []; $points = []; $notify = [];
    update_json('mon-state.json', function ($all) use ($res, $due, $now, $failsDown, $deps, $conf, &$events, &$points, &$notify, $mons) {
        // 1. Rå status for sjekkene som ble kjørt nå
        $raw = [];
        foreach ($res as $id => $r) {
            $m = $due[$id];
            $s = $all[$id] ?? null;
            $isNew = $s === null;
            $s ??= ['st' => 'unknown', 'since' => $now, 'fails' => 0, 'hist' => [], 'days' => []];
            // Status fra før denne versjonen: regn det som allerede varslet, så oppgraderingen ikke sender varsler på nytt
            if (!$isNew && !isset($s['v'])) $s['ntf'] = in_array($s['st'], ['up', 'down', 'warn'], true) ? $s['st'] : null;
            $s['v'] = 2;
            $prev = $s['st'] === 'unreach' ? 'down' : $s['st'];
            $certWarn = $r['ok'] && $r['cert_end'] && $r['cert_end'] < $now + MON_CERT_WARN;
            $warnMsg = $r['ok'] ? trim((string)($r['warn'] ?? '')) : '';
            if ($r['ok']) { $s['fails'] = 0; $new = ($certWarn || $warnMsg !== '') ? 'warn' : 'up'; }
            else { $s['fails'] = (int)$s['fails'] + 1; $new = $s['fails'] >= $failsDown ? 'down' : ($prev === 'unknown' ? 'unknown' : $prev); }
            $raw[$id] = [$s, $new, $r];
        }
        // 2. Avhengigheter: nede fordi sjekken den avhenger av er nede → «unreachable» (ikke eget varsel)
        $eff = [];
        $resolve = function (string $id, int $depth = 0) use (&$resolve, &$eff, $raw, $all, $mons, $deps): string {
            if (isset($eff[$id])) return $eff[$id];
            $st = isset($raw[$id]) ? $raw[$id][1] : (string)($all[$id]['st'] ?? 'unknown');
            if ($deps && $depth < 6 && in_array($st, ['down', 'unreach'], true) && isset($mons[$id]) && ($pid = mon_parent($mons[$id], $mons)) !== null) {
                if (in_array($resolve($pid, $depth + 1), ['down', 'unreach'], true)) $st = 'unreach';
                elseif ($st === 'unreach') $st = 'down';
            }
            return $eff[$id] = $st;
        };
        // 3. Overganger, historikk og hendelser
        foreach ($raw as $id => [$s, $raw1, $r]) {
            $m = $due[$id];
            $new = $resolve((string)$id);
            $prev = $s['st'];
            $name = $m['name'] !== '' ? $m['name'] : mon_target($m);
            $warnMsg = $r['ok'] ? trim((string)($r['warn'] ?? '')) : '';
            if ($new !== $prev && !($prev === 'unknown' && $new === 'up')) {
                $pid = $new === 'unreach' ? mon_parent($m, $mons) : null;
                $msg = match ($new) {
                    'down'    => 'Down – ' . ($r['err'] ?: 'not responding'),
                    'unreach' => 'Unreachable – depends on “' . ($pid && isset($mons[$pid]) ? ($mons[$pid]['name'] !== '' ? $mons[$pid]['name'] : mon_target($mons[$pid])) : '?') . '”, which is down',
                    'up'      => 'Up again' . (in_array($prev, ['down', 'unreach'], true) && $s['since'] ? ' after ' . mon_fmt_dur($now - (int)$s['since']) : ''),
                    'warn'    => $warnMsg !== '' ? $warnMsg : ($r['cert_end'] && $r['cert_end'] < $now ? 'Certificate has expired' : ($r['cert_end'] ? 'Certificate expires ' . date('d.m.Y', (int)$r['cert_end']) : 'Warning')),
                    default   => MON_STATE_EN[$new] ?? $new,
                };
                $events[] = ['t' => $now, 'id' => $id, 'name' => $name, 'target' => mon_target($m), 'st' => $new, 'prev' => $prev, 'msg' => $msg,
                             'maint' => mon_in_maint($m, $conf, $now) !== null];
            }
            if ($new !== $prev) $s['since'] = $now;
            $s['st'] = $new;
            $s['last'] = $now; $s['ms'] = $r['ms']; $s['err'] = $r['err'] !== '' ? $r['err'] : $warnMsg; $s['code'] = $r['code'];
            if ($m['type'] === 'https') $s['cert_end'] = $r['cert_end'];
            $s['hist'] = array_slice(array_merge((array)$s['hist'], [$r['ok'] ? $r['ms'] : null]), -60);
            $day = date('Ymd', $now);
            $s['days'][$day] = [($s['days'][$day][0] ?? 0) + ($r['ok'] ? 1 : 0), ($s['days'][$day][1] ?? 0) + 1];
            $s['days'] = array_slice((array)$s['days'], -31, null, true);
            $all[$id] = $s;
            // Statuskode til oppetidsstolpene (se mh_bars): vedlikehold vinner over nede/unreachable
            $code = match ($new) { 'down' => 5, 'unreach' => 4, 'warn' => 2, 'up' => 1, default => $r['ok'] ? 1 : 2 };
            if ($code >= 4 && mon_in_maint($m, $conf, $now) !== null) $code = 3;
            $points[] = [$id, $now, $r['ok'] ? $r['ms'] : null, $code];
        }
        // 4. Varsling: når status avviker fra det som sist ble varslet – utenom vedlikehold og «unreachable».
        //    Slik kommer et varsel også når et vedlikeholdsvindu slutter og noe fortsatt er nede.
        foreach ($mons as $id => $m) {
            if (!isset($all[$id])) continue;
            $s = &$all[$id];
            $st = (string)$s['st'];
            if (in_array($st, ['unknown', 'unreach'], true) || mon_in_maint($m, $conf, $now) !== null) { unset($s); continue; }
            if ($st !== 'up' && mon_ack_of((string)$id, $conf) !== null) { unset($s); continue; }   // kjent feil: ikke varsle
            $ntf = $s['ntf'] ?? null;
            if ($ntf === null && $st === 'up') { $s['ntf'] = 'up'; unset($s); continue; }   // ny sjekk som er oppe: ikke noe å si
            if ($st !== $ntf && !($ntf === null && $st === 'up')) {
                $name = $m['name'] !== '' ? $m['name'] : mon_target($m);
                $ev = null;
                foreach ($events as $e) if ($e['id'] === $id) $ev = $e;
                $msg = $ev['msg'] ?? match ($st) { 'down' => 'Still down – ' . ($s['err'] ?: 'not responding'), 'up' => 'Up', 'warn' => $s['err'] ?: 'Warning', default => $st };
                if ($st === 'up' && $ntf === null) { $s['ntf'] = 'up'; unset($s); continue; }
                $notify[] = ['t' => $now, 'id' => $id, 'name' => $name, 'target' => mon_target($m), 'st' => $st, 'msg' => $msg];
                $s['ntf'] = $st;
            }
            unset($s);
        }
        // Sjekker som er fjernet eller slått av, glemmes i status
        foreach (array_keys($all) as $id) if (!isset($mons[$id])) unset($all[$id]);
        return $all;
    });
    require_once __DIR__ . '/store.php';
    mh_add($points);
    if ($events) {
        ev_add('mon', $events);
        foreach ($events as $e) lplog('monitor', ['down' => 'err', 'up' => 'ok', 'warn' => 'warn'][$e['st']] ?? 'info', "{$e['name']} ({$e['target']}): {$e['msg']}" . (!empty($e['maint']) ? ' (maintenance)' : ''));
    }
    if ($notify && $conf['settings']['notify']) mon_notify($notify);
    mon_ack_reconcile();
    return count($due);
}

// ---------------------------------------------------------------------
//  Kjent feil (acknowledge): en sjekk som er nede og som du vet om. Den teller ikke som pågående hendelse,
//  gir ikke banner/rød prikk og ingen nye varsler. Fjernes av seg selv når sjekken er oppe igjen eller når
//  tiden går ut (det som kommer først) – eller for hånd. Går tiden ut mens den er nede, varsles det på nytt.
// ---------------------------------------------------------------------
function mon_ack_of(string $id, ?array $conf = null): ?array {
    $a = ($conf ?? mon_conf())['ack'][$id] ?? null;
    if (!is_array($a)) return null;
    if (!empty($a['until']) && (int)$a['until'] < time()) return null;
    return ['note' => (string)($a['note'] ?? ''), 'until' => (int)($a['until'] ?? 0), 't' => (int)($a['t'] ?? 0)];
}
/** $until: 0 = til den er oppe igjen, ellers Unix-tid */
function mon_ack_set(array $ids, string $note, int $until): int {
    $mons = mon_all(true); $n = 0;
    mon_update(function ($c) use ($ids, $note, $until, $mons, &$n) {
        foreach ($ids as $id) {
            $id = (string)$id;
            if (!isset($mons[$id])) continue;
            $c['ack'][$id] = ['t' => time(), 'until' => $until, 'note' => str_cut(trim($note), 200)];
            $n++;
        }
        return $c;
    });
    mon_ack_bust();
    return $n;
}
function mon_ack_clear(array $ids): void {
    mon_update(function ($c) use ($ids) { foreach ($ids as $id) unset($c['ack'][(string)$id]); return $c; });
    mon_ack_bust();
}
function mon_ack_bust(): void { foreach (glob(data_file('tmp') . '/incidents-*.json') ?: [] as $f) @unlink($f); }
/** Etter hver kjøring: fjern kvitteringer som er utløpt, og for sjekker som er oppe igjen eller borte */
function mon_ack_reconcile(): void {
    $conf = mon_conf();
    if (!$conf['ack']) return;
    $st = (array)read_json('mon-state.json', []); $mons = mon_all(true); $now = time(); $drop = [];
    foreach ($conf['ack'] as $id => $a) {
        $cur = (string)($st[$id]['st'] ?? '');
        if (!isset($mons[$id])) $drop[$id] = 'the check no longer exists';
        elseif (!empty($a['until']) && (int)$a['until'] < $now) $drop[$id] = 'the time ran out';
        elseif (in_array($cur, ['up', 'warn'], true)) $drop[$id] = 'it is up again';
    }
    if (!$drop) return;
    // Tiden gikk ut mens sjekken fortsatt er nede: nullstill «varslet», så neste runde sier fra igjen
    $again = array_keys(array_filter($drop, fn($why) => $why === 'the time ran out'));
    if ($again) update_json('mon-state.json', function ($s) use ($again) {
        foreach ($again as $id) if (($s[$id]['st'] ?? '') === 'down') $s[$id]['ntf'] = null;
        return $s;
    });
    mon_ack_clear(array_keys($drop));
    foreach ($drop as $id => $why) {
        $m = $mons[$id] ?? null;
        lplog('monitor', 'info', 'Acknowledgement removed (' . $why . '): ' . ($m ? ($m['name'] !== '' ? $m['name'] : mon_target($m)) : $id));
    }
}

/** Sjekken $m avhenger av (id), eller null. Valgt for hånd, ellers ping-sjekken for samme vert. */
function mon_parent(array $m, array $mons): ?string {
    $p = (string)($m['parent'] ?? '');
    if ($p === 'none') return null;
    if ($p !== '' && $p !== $m['id'] && isset($mons[$p])) return $p;
    if (!empty($m['auto_parent'])) return isset($mons[$m['auto_parent']]) ? (string)$m['auto_parent'] : null;
    if (in_array($m['type'], ['ping', 'unifi', 'meraki', 'fortinet', 'snmphost', 'agent'], true)) return null;
    foreach ($mons as $id => $x) if ($x['type'] === 'ping' && $x['host'] === $m['host'] && (string)$id !== $m['id']) return (string)$id;
    return null;
}

// ---------------------------------------------------------------------
//  Vedlikeholdsvinduer: sjekkene kjører som vanlig, men det varsles ikke
// ---------------------------------------------------------------------
const MON_DAYS = [1 => 'Mon', 2 => 'Tue', 3 => 'Wed', 4 => 'Thu', 5 => 'Fri', 6 => 'Sat', 7 => 'Sun'];

/** Aktive vedlikeholdsvinduer akkurat nå (til statuslinjen i Monitor) */
function mon_active_maint(?array $conf = null, ?int $now = null): array {
    $conf ??= mon_conf(); $now ??= time(); $out = [];
    foreach ((array)($conf['maint'] ?? []) as $w) {
        if (!mon_maint_active($w, $now)) continue;
        $out[] = ['id' => (string)($w['id'] ?? ''), 'name' => (string)($w['name'] ?? 'Maintenance'), 'scope' => (string)($w['scope'] ?? '*'), 'when' => mon_maint_when($w)];
    }
    return $out;
}

/** Vinduet som gjelder for $m nå, eller null */
function mon_in_maint(array $m, array $conf, int $now): ?array {
    foreach ((array)($conf['maint'] ?? []) as $w) {
        if (!mon_maint_active($w, $now)) continue;
        if (mon_maint_covers($w, $m)) return $w;
    }
    return null;
}
function mon_maint_active(array $w, int $now): bool {
    if (($w['kind'] ?? '') === 'once') return $now >= (int)$w['from'] && $now < (int)$w['to'];
    if (($w['kind'] ?? '') !== 'weekly') return false;
    [$sh, $sm] = array_map('intval', explode(':', (string)$w['start']));
    [$eh, $em] = array_map('intval', explode(':', (string)$w['end']));
    $start = $sh * 60 + $sm; $end = $eh * 60 + $em;
    $min = (int)date('G', $now) * 60 + (int)date('i', $now);
    $dow = (int)date('N', $now);
    $days = array_map('intval', (array)$w['days']);
    if ($start <= $end) return in_array($dow, $days, true) && $min >= $start && $min < $end;
    // Over midnatt (f.eks. 23:00–02:00): enten etter start i dag, eller før slutt dagen etter en valgt dag
    $yesterday = $dow === 1 ? 7 : $dow - 1;
    return (in_array($dow, $days, true) && $min >= $start) || (in_array($yesterday, $days, true) && $min < $end);
}
function mon_maint_covers(array $w, array $m): bool {
    $scope = trim((string)($w['scope'] ?? ''));
    if ($scope === '' || $scope === '*') return true;
    $group = strtolower(mon_group($m));
    foreach (preg_split('/[\s,]+/', strtolower($scope)) ?: [] as $x) {
        if ($x === '') continue;
        if ($x === $m['host'] || $x === $group || (str_contains($x, '/') && mon_ip_in($m['host'], $x))) return true;
        if (($m['src'] ?? '') === 'unifi' && ($x === strtolower((string)$m['site']) || $x === strtolower((string)$m['name']) || $x === 'unifi')) return true;
        if (($m['src'] ?? '') === 'snmp' && ($x === strtolower((string)$m['group']) || $x === strtolower((string)$m['site']) || $x === strtolower((string)$m['name']) || in_array($x, ['synology', 'proxmox', 'snmp'], true))) return true;
        if (($m['src'] ?? '') === 'fortinet' && ($x === strtolower((string)$m['group']) || $x === strtolower((string)$m['site']) || $x === strtolower((string)$m['name']) || $x === 'fortinet')) return true;
        if (($m['src'] ?? '') === 'meraki' && ($x === strtolower((string)$m['site']) || $x === strtolower((string)($m['org'] ?? '')) || $x === strtolower((string)$m['name']) || $x === 'meraki')) return true;
        if (($m['src'] ?? '') === 'agent' && ($x === strtolower((string)$m['name']) || in_array($x, ['agent', 'agents', 'servers'], true))) return true;
    }
    return false;
}
function mon_ip_in(string $ip, string $cidr): bool {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) return false;
    [$net, $bits] = explode('/', $cidr) + [1 => '32'];
    if (filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || !ctype_digit($bits) || (int)$bits > 32) return false;
    $mask = (int)$bits === 0 ? 0 : (~0 << (32 - (int)$bits)) & 0xFFFFFFFF;
    return (ip2long($ip) & $mask) === (ip2long($net) & $mask);
}
/** Lagre et vindu fra skjema */
function mon_maint_save(array $in): void {
    $kind = ($in['kind'] ?? '') === 'weekly' ? 'weekly' : 'once';
    $w = ['id' => bin2hex(random_bytes(4)), 'name' => str_cut(trim(preg_replace('/[\x00-\x1f]/', '', (string)($in['name'] ?? '')) ?? ''), 80),
          'kind' => $kind, 'scope' => str_cut(trim(preg_replace('/[^A-Za-z0-9.:\/,* _-]/', '', (string)($in['scope'] ?? '')) ?? ''), 500)];
    if ($kind === 'once') {
        $from = strtotime((string)($in['from'] ?? '')); $to = strtotime((string)($in['to'] ?? ''));
        if (!$from || !$to || $to <= $from) throw new RuntimeException('Choose a start and an end after the start.');
        if ($to - $from > 31 * 86400) throw new RuntimeException('A one-off window can last at most 31 days.');
        $w += ['from' => $from, 'to' => $to];
    } else {
        $days = array_values(array_intersect(array_map('intval', (array)($in['days'] ?? [])), array_keys(MON_DAYS)));
        $start = (string)($in['start'] ?? ''); $end = (string)($in['end'] ?? '');
        if (!$days) throw new RuntimeException('Choose at least one weekday.');
        if (!preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $start) || !preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $end) || $start === $end) throw new RuntimeException('Choose a start and end time (HH:MM).');
        $w += ['days' => $days, 'start' => $start, 'end' => $end];
    }
    if ($w['name'] === '') $w['name'] = $kind === 'once' ? 'Maintenance ' . date('d.m H:i', (int)$w['from']) : 'Weekly maintenance';
    update_json('monitors.json', function ($d) use ($w) {
        $d['maint'] = array_values(array_filter((array)($d['maint'] ?? []), fn($x) => ($x['kind'] ?? '') !== 'once' || (int)$x['to'] > time() - 86400));
        $d['maint'][] = $w;
        return $d;
    });
}
function mon_maint_delete(string $id): void {
    update_json('monitors.json', function ($d) use ($id) {
        $d['maint'] = array_values(array_filter((array)($d['maint'] ?? []), fn($x) => ($x['id'] ?? '') !== $id));
        return $d;
    });
}
/** Lesbar beskrivelse av når et vindu gjelder */
function mon_maint_when(array $w): string {
    if (($w['kind'] ?? '') === 'once') return date('d.m.Y H:i', (int)$w['from']) . ' – ' . date((date('Ymd', (int)$w['from']) === date('Ymd', (int)$w['to']) ? 'H:i' : 'd.m.Y H:i'), (int)$w['to']);
    $d = array_map('intval', (array)$w['days']);
    $days = $d === [1, 2, 3, 4, 5, 6, 7] ? 'Every day' : ($d === [1, 2, 3, 4, 5] ? 'Weekdays' : implode(', ', array_map(fn($x) => MON_DAYS[$x], $d)));
    return "$days {$w['start']}–{$w['end']}";
}

function mon_fmt_dur(int $s): string {
    return $s < 90 ? "$s s" : ($s < 5400 ? round($s / 60) . ' min' : ($s < 172800 ? round($s / 3600, 1) . ' h' : round($s / 86400) . ' d'));
}

/** Varsle med samme webhook som Sikkerhet (Sikkerhet → Innstillinger → Varsling) – med en gang, ikke i timen-jobben */
function mon_notify(array $events): void {
    try {
        require_once __DIR__ . '/sec_core.php';
        if (!sec_notify_configured()) return;
        $lines = array_map(fn($e) => (['down' => '🔴', 'up' => '🟢', 'warn' => '🟡'][$e['st']] ?? '•') . " {$e['name']} ({$e['target']}): {$e['msg']}", $events);
        $down = count(array_filter($events, fn($e) => $e['st'] === 'down'));
        sec_notify_send($down ? "Link Portal: $down service" . ($down > 1 ? 's' : '') . ' down' : 'Link Portal: monitoring change', $lines, $events, null, $down ? 'high' : 'normal');
    } catch (Throwable $e) {
        lplog('monitor', 'warn', 'Notification could not be sent: ' . $e->getMessage());
    }
}

function mon_prune(): void {
    require_once __DIR__ . '/store.php';
    mh_prune(time() - MON_HIST_DAYS * 86400);
    ev_prune('mon', 5000);
}

function mon_ping_bin(): string {
    foreach (['/usr/bin/ping', '/bin/ping', '/usr/sbin/ping'] as $p) if (is_executable($p)) return $p;
    return 'ping';
}
