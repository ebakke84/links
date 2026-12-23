<?php
// Link Portal – UniFi-kontrollere: oversikt på forsiden, enheter i overvåkingen og fastvarefunn i Sikkerhet
//
// Oppsett i Admin → UniFi. bin/unifi-collect.php (linkportal-unifi.timer) leser kontrollerne hvert 2. minutt
// og legger resultatet i unifi-cache.json. Alt annet leser bare bufferen.
//
// Bruker enten:
//   1) Lokal UniFi Network Integration API (v1) med API-nøkkel (X-API-KEY):
//      UniFi OS-konsoller (UDM, UCG, Cloud Key Gen2+, UniFi OS Server):  https://konsoll/proxy/network/integration/v1/…
//      Frittstående Network Application (f.eks. HostiFi):                https://kontroller:8443/integration/v1/…
//   2) UniFi Site Manager Cloud API (v1) via https://api.ui.com/v1/… med API-nøkkel fra unifi.ui.com:
//      Leser alle konsoller, sites og enheter på UI-kontoen uten VPN eller portåpning.
// Vi leser bare: sites, enheter (navn, modell, MAC, IP, fastvare, om oppdatering finnes) og antall klienter.
// Nøklene ligger bare i unifi.json (0600) og sendes aldri til nettleseren.
declare(strict_types=1);
require_once __DIR__ . '/tlspin.php';

const UNIFI_CACHE = 'unifi-cache.json';
const UNIFI_CLOUD_URL = 'https://api.ui.com';

function unifi_conf(): array {
    $c = (array)read_json('unifi.json', []);
    return ['controllers' => array_values(array_filter((array)($c['controllers'] ?? []), 'is_array'))];
}
function unifi_controllers(): array { return array_column(unifi_conf()['controllers'], null, 'id'); }
function unifi_is_cloud(array $c): bool { return ($c['type'] ?? 'local') === 'cloud'; }

/** Lagre (ny eller endret) kontroller. Tom nøkkel ved endring = behold den gamle. */
function unifi_save(array $in): string {
    $type = ($in['type'] ?? 'local') === 'cloud' ? 'cloud' : 'local';
    $name = trim(str_cut((string)($in['name'] ?? ''), 60));
    $url = $type === 'cloud' ? UNIFI_CLOUD_URL : rtrim(trim((string)($in['url'] ?? '')), '/');
    $key = trim((string)($in['key'] ?? ''));
    $id = preg_replace('/[^a-z0-9]/', '', (string)($in['id'] ?? ''));
    if ($name === '') throw new InvalidArgumentException('Give the controller a name.');
    if ($type === 'local') {
        if (!preg_match('#^https?://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?$#', $url)) throw new InvalidArgumentException('The address must look like https://unifi.example.com or https://10.0.0.1 – no path.');
        $host = (string)parse_url($url, PHP_URL_HOST);
        if (str_starts_with($url, 'http://') && !in_array($host, ['127.0.0.1', 'localhost', '[::1]'], true))
            throw new InvalidArgumentException('Use https:// – the API key would otherwise be sent unencrypted.');
    }
    if ($key !== '' && !preg_match('/^[A-Za-z0-9_\-\.]{16,256}$/', $key)) throw new InvalidArgumentException('That does not look like a UniFi API key.');
    $verify = $type === 'cloud' ? true : !empty($in['verify']);
    $out = '';
    update_json('unifi.json', function ($d) use ($id, $type, $name, $url, $key, $verify, &$out) {
        $list = array_values(array_filter((array)($d['controllers'] ?? []), 'is_array'));
        $i = $id !== '' ? array_search($id, array_column($list, 'id'), true) : false;
        if ($i === false) {
            if ($key === '') throw new InvalidArgumentException('Paste the API key.');
            if (count($list) >= 50) throw new InvalidArgumentException('Too many controllers.');
            $list[] = ['id' => $out = bin2hex(random_bytes(5)), 'type' => $type, 'name' => $name, 'url' => $url, 'key' => $key, 'verify' => $verify, 'base' => ''];
        } else {
            $old = $list[$i];
            $sameTarget = (($old['type'] ?? 'local') === $type) && (($old['url'] ?? '') === $url);
            $list[$i] = ['id' => $out = $old['id'], 'type' => $type, 'name' => $name, 'url' => $url, 'key' => $key !== '' ? $key : (string)$old['key'], 'verify' => $verify,
                         'base' => $sameTarget ? (string)($old['base'] ?? '') : ''];
        }
        $d['controllers'] = $list;
        return $d;
    });
    @chmod(data_file('unifi.json'), 0600);
    return $out;
}

function unifi_delete(string $id): void {
    update_json('unifi.json', function ($d) use ($id) {
        $d['controllers'] = array_values(array_filter((array)($d['controllers'] ?? []), fn($c) => ($c['id'] ?? '') !== $id));
        return $d;
    });
    update_json(UNIFI_CACHE, function ($d) use ($id) { unset($d[$id]); return $d; });
    tls_pin_forget('uf:' . $id);
}

function unifi_cache(bool $reload = false): array {
    static $c = null;
    if ($reload) $c = null;
    return $c ??= (array)read_json(UNIFI_CACHE, []);
}

/** GET mot Integration API. $path er relativ til …/integration/v1 */
function unifi_get(array $c, string $path): array {
    if ($mock = getenv('LINKPORTAL_UNIFI_MOCK')) {   // til tester uten kontroller: en JSON-fil per sti
        $f = $mock . '/' . trim(preg_replace('/[^a-z0-9]+/i', '_', strtok($path, '?')), '_') . '.json';
        $j = is_file($f) ? json_decode((string)file_get_contents($f), true) : null;
        if (!is_array($j)) throw new RuntimeException("mock missing: $f");
        return $j;
    }
    $bases = $c['base'] ? [$c['base']] : ['/proxy/network/integration/v1', '/integration/v1'];
    $last = '';
    // Uten sertifikatkontroll låses forbindelsen til nøkkelen vi så første gang (tlspin.php)
    $pk = empty($c['verify']) && str_starts_with($c['url'], 'https://') ? 'uf:' . $c['id'] : '';
    $pin = $pk !== '' ? tls_pin_opts($pk, (string)parse_url($c['url'], PHP_URL_HOST), (int)(parse_url($c['url'], PHP_URL_PORT) ?: 443)) : [];
    foreach ($bases as $base) {
        $ch = curl_init($c['url'] . $base . $path);
        curl_setopt_array($ch, $pin + [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => !empty($c['verify']), CURLOPT_SSL_VERIFYHOST => !empty($c['verify']) ? 2 : 0, CURLOPT_USERAGENT => 'Link Portal',
            CURLOPT_HTTPHEADER => ['X-API-KEY: ' . $c['key'], 'Accept: application/json']]);
        $body = curl_exec($ch);
        if ($body === false && $pk !== '') tls_pin_failed($pk, curl_errno($ch), (string)$c['name']);
        if ($body !== false && $pk !== '') tls_pin_ok($pk);
        if ($body === false) throw new RuntimeException(curl_error($ch) . (empty($c['verify']) ? '' : ' (self-signed certificate? Untick “Verify certificate”)'));
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($code === 401 || $code === 403) throw new RuntimeException("The controller refused the API key (HTTP $code)");
        if ($code === 200) {
            $j = json_decode((string)$body, true);
            if (!is_array($j)) throw new RuntimeException('The controller did not answer with JSON – is this the right address?');
            if (!$c['base']) unifi_remember_base($c['id'], $base);
            return $j;
        }
        $last = "HTTP $code from $base";
    }
    throw new RuntimeException("No UniFi Network Integration API found ($last). Needs UniFi Network 9.0 or newer.");
}

function unifi_remember_base(string $id, string $base): void {
    update_json('unifi.json', function ($d) use ($id, $base) {
        foreach ($d['controllers'] as &$c) if (($c['id'] ?? '') === $id) $c['base'] = $base;
        return $d;
    });
    @chmod(data_file('unifi.json'), 0600);
}

/** Hent alle sider av en liste (offset/limit, maks 200 per side) */
function unifi_list(array $c, string $path): array {
    $out = []; $offset = 0;
    do {
        $j = unifi_get($c, $path . (str_contains($path, '?') ? '&' : '?') . "offset=$offset&limit=200");
        $data = (array)($j['data'] ?? []);
        $out = array_merge($out, $data);
        $offset += count($data);
        $total = (int)($j['totalCount'] ?? 0);
    } while ($data && $offset < $total && $offset < 20000);
    return $out;
}

/** GET mot UniFi Site Manager Cloud API (https://api.ui.com). $path starter med /v1/… */
function unifi_cloud_get(array $c, string $path): array {
    if ($mock = getenv('LINKPORTAL_UNIFI_MOCK')) {
        $f = $mock . '/' . trim(preg_replace('/[^a-z0-9]+/i', '_', $path), '_') . '.json';
        if (!is_file($f)) $f = $mock . '/' . trim(preg_replace('/[^a-z0-9]+/i', '_', strtok($path, '?')), '_') . '.json';
        $j = is_file($f) ? json_decode((string)file_get_contents($f), true) : null;
        if (!is_array($j)) throw new RuntimeException("mock missing: $f");
        return $j;
    }
    $base = rtrim((string)($c['url'] ?? UNIFI_CLOUD_URL), '/') ?: UNIFI_CLOUD_URL;
    $ch = curl_init($base . $path);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_USERAGENT => 'Link Portal',
        CURLOPT_HTTPHEADER => ['X-API-KEY: ' . $c['key'], 'Accept: application/json']]);
    $body = curl_exec($ch);
    if ($body === false) throw new RuntimeException('UniFi Site Manager unreachable: ' . curl_error($ch));
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $j = json_decode((string)$body, true);
    $apiMsg = is_array($j) && !empty($j['message']) ? ' – ' . str_cut((string)$j['message'], 120) : '';
    if ($code === 401 || $code === 403) throw new RuntimeException("UniFi Site Manager refused the API key (HTTP $code)$apiMsg");
    if ($code === 429) throw new RuntimeException('UniFi Site Manager rate limit exceeded (HTTP 429) – try a longer polling interval.');
    if ($code !== 200) throw new RuntimeException("UniFi Site Manager returned HTTP $code$apiMsg");
    if (!is_array($j)) throw new RuntimeException('UniFi Site Manager did not answer with JSON.');
    return $j;
}

/** Hent alle sider fra Site Manager Cloud API via nextToken-markør (maks 50 sider) */
function unifi_cloud_list(array $c, string $path): array {
    $out = []; $tok = ''; $seen = [];
    for ($page = 0; $page < 50; $page++) {
        $q = 'pageSize=200' . ($tok !== '' ? '&nextToken=' . rawurlencode($tok) : '');
        $j = unifi_cloud_get($c, $path . (str_contains($path, '?') ? '&' : '?') . $q);
        $data = array_values(array_filter((array)($j['data'] ?? []), 'is_array'));
        $out = array_merge($out, $data);
        $next = trim((string)($j['nextToken'] ?? ''));
        if ($next === '' || isset($seen[$next])) break;
        $seen[$next] = true;
        $tok = $next;
    }
    return $out;
}

/** Normaliser MAC-adresse (Site Manager gir ofte 12 heksadesimale tegn uten kolon) */
function unifi_norm_mac(string $mac): string {
    $m = trim($mac);
    if (preg_match('/^[0-9a-f]{12}$/i', $m)) return implode(':', str_split(strtolower($m), 2));
    return strtolower(str_cut($m, 17));
}

/** Hva slags enhet: gateway, switch, ap eller other (til sortering, ikoner og avhengigheter) */
function unifi_kind(string $model, array $features): string {
    if (in_array('gateway', $features, true) || preg_match('/^(UXG|UDM|UCG|USG|UDR|UDW|UX7?|EFG|UCK-?G2|UGW)/i', $model)) return preg_match('/^UCK/i', $model) ? 'other' : 'gateway';
    if (in_array('switching', $features, true) || preg_match('/^(USW|US-|USL|ECS|USF|USPM|USM)/i', $model)) return 'switch';
    if (in_array('accesspoint', $features, true) || preg_match('/^(U6|U7|UAP|UAL|UK-|U-LTE|UBB|E7|UWB|U5|NHD)/i', $model)) return 'ap';
    return 'other';
}

/** Klassifiser enhet fra Site Manager Cloud API (bruker productLine, shortname, model og isConsole) */
function unifi_cloud_kind(array $d): string {
    $line = strtolower(trim((string)($d['productLine'] ?? '')));
    if ($line !== '' && $line !== 'network') return 'other';
    $short = trim((string)($d['shortname'] ?? ''));
    $model = trim((string)($d['model'] ?? ''));
    $k = $short !== '' ? unifi_kind($short, []) : 'other';
    if ($k === 'other' && $model !== '') $k = unifi_kind($model, []);
    if ($k === 'other' && !empty($d['isConsole']) && !preg_match('/^(UCK|UNVR|UNAS)/i', $short !== '' ? $short : $model)) return 'gateway';
    return $k;
}

/** Er enheten oppe? null = verken eller (venter på adopsjon, oppdateres …) */
function unifi_up(string $state): ?bool {
    return match (strtoupper($state)) {
        'ONLINE', 'UPDATING', 'GETTING_READY', 'PROVISIONING' => true,
        'OFFLINE', 'CONNECTION_INTERRUPTED', 'ISOLATED', 'DISCONNECTED' => false,
        default => null,
    };
}
const UNIFI_STATE_EN = ['ONLINE' => 'Online', 'OFFLINE' => 'Offline', 'UPDATING' => 'Updating', 'GETTING_READY' => 'Getting ready', 'PROVISIONING' => 'Provisioning',
    'CONNECTION_INTERRUPTED' => 'Connection interrupted', 'ISOLATED' => 'Isolated', 'PENDING_ADOPTION' => 'Pending adoption', 'PENDING' => 'Pending', 'ADOPTING' => 'Adopting', 'DELETING' => 'Deleting'];

/** Innstillinger for visning og overvåking */
function unifi_settings(): array {
    $s = (array)setting('unifi', []);
    return ['front' => (bool)($s['front'] ?? true), 'interval' => in_array((int)($s['interval'] ?? 120), [60, 120, 300, 600], true) ? (int)($s['interval'] ?? 120) : 120,
            'monitor' => in_array($s['monitor'] ?? 'all', ['all', 'infra', 'off'], true) ? (string)($s['monitor'] ?? 'all') : 'all'];
}

/** Er dataene for kontrolleren ferske nok til å stole på (siste henting OK og ikke for gammel)? */
function unifi_fresh(array $x): bool {
    return !empty($x['fetched']) && empty($x['error']) && (int)$x['fetched'] > time() - max(900, 4 * unifi_settings()['interval']);
}

/** Oppsummering til forsiden: per kontroller og site */
function unifi_public(): array {
    $cache = unifi_cache(); $out = [];
    foreach (unifi_controllers() as $id => $c) {
        $x = $cache[$id] ?? [];
        $sites = [];
        foreach ((array)($x['sites'] ?? []) as $s) {
            $devs = (array)$s['devices'];
            $down = array_values(array_filter($devs, fn($d) => unifi_up($d['state']) === false));
            $cnt = ['gateway' => 0, 'switch' => 0, 'ap' => 0, 'other' => 0];
            foreach ($devs as $d) $cnt[$d['kind'] ?? 'other']++;
            $sites[] = ['id' => $s['id'], 'name' => $s['name'], 'devices' => count($devs), 'online' => count(array_filter($devs, fn($d) => unifi_up($d['state']) === true)),
                        'down' => array_map(fn($d) => ['name' => $d['name'] !== '' ? $d['name'] : $d['model'], 'model' => $d['model'], 'ip' => $d['ip'], 'state' => UNIFI_STATE_EN[$d['state']] ?? ucfirst(strtolower($d['state'])), 'kind' => $d['kind'] ?? 'other'], array_slice($down, 0, 20)),
                        'down_n' => count($down), 'clients' => $s['clients'] ?? null, 'updates' => count(array_filter($devs, fn($d) => !empty($d['upd']))), 'kinds' => $cnt];
        }
        usort($sites, fn($a, $b) => [$b['down_n'] > 0, strtolower($a['name'])] <=> [$a['down_n'] > 0, strtolower($b['name'])]);
        $out[] = ['id' => $id, 'type' => $c['type'] ?? 'local', 'name' => $c['name'], 'fetched' => (int)($x['fetched'] ?? 0), 'error' => (string)($x['error'] ?? ''), 'stale' => !unifi_fresh($x), 'sites' => $sites];
    }
    return $out;
}

/** Detaljer for én site til forsiden: enhetene og historikk for 24h / 7d / 30d */
const UNIFI_HIST_RANGES = ['24h' => [86400, 300], '7d' => [604800, 1800], '30d' => [2592000, 7200]];
function unifi_site_detail(string $ctrl, string $siteName, string $range): ?array {
    $c = unifi_controllers()[$ctrl] ?? null;
    if (!$c) return null;
    $x = unifi_cache()[$ctrl] ?? [];
    $site = null;
    foreach ((array)($x['sites'] ?? []) as $s) if ($s['name'] === $siteName || $s['id'] === $siteName) { $site = $s; break; }
    if (!$site) return null;
    [$span, $step] = UNIFI_HIST_RANGES[$range] ?? UNIFI_HIST_RANGES['24h'];
    require_once __DIR__ . '/store.php';
    $order = ['gateway' => 0, 'switch' => 1, 'ap' => 2, 'other' => 3];
    $devs = array_map(fn($d) => ['name' => $d['name'] !== '' ? $d['name'] : $d['model'], 'model' => $d['model'], 'ip' => $d['ip'], 'mac' => $d['mac'],
                                 'kind' => $d['kind'] ?? 'other', 'state' => UNIFI_STATE_EN[$d['state']] ?? ucfirst(strtolower($d['state'])),
                                 'up' => unifi_up($d['state']), 'fw' => $d['fw'], 'upd' => !empty($d['upd'])], (array)$site['devices']);
    usort($devs, fn($a, $b) => [$a['up'] !== false, $order[$a['kind']] ?? 3, strtolower($a['name'])] <=> [$b['up'] !== false, $order[$b['kind']] ?? 3, strtolower($b['name'])]);
    return ['ctrl' => $c['name'], 'site' => $site['name'], 'clients' => $site['clients'] ?? null, 'fetched' => (int)($x['fetched'] ?? 0),
            'error' => (string)($x['error'] ?? ''), 'devices' => $devs, 'range' => $range, 'hist' => uh_range($ctrl, (string)$site['id'], $span, $step)];
}

/** Les sites og enheter fra UniFi Site Manager Cloud API (/v1/sites + /v1/devices) */
function unifi_fetch_cloud(array $c): array {
    $rawSites = unifi_cloud_list($c, '/v1/sites');
    $rawDevs = unifi_cloud_list($c, '/v1/devices');
    $hostNames = [];
    foreach ($rawDevs as $grp) {
        $hid = (string)($grp['hostId'] ?? '');
        $hn = trim((string)($grp['hostName'] ?? ''));
        if ($hid !== '' && $hn !== '') $hostNames[$hid] = $hn;
    }
    $hostSiteCount = [];
    foreach ($rawSites as $s) {
        $hid = (string)($s['hostId'] ?? '');
        if ($hid !== '') $hostSiteCount[$hid] = ($hostSiteCount[$hid] ?? 0) + 1;
    }
    $sitesById = [];
    $hostPrimary = [];
    foreach ($rawSites as $s) {
        $sid = (string)($s['siteId'] ?? $s['id'] ?? '');
        if ($sid === '') continue;
        $hid = (string)($s['hostId'] ?? '');
        $meta = is_array($s['meta'] ?? null) ? $s['meta'] : [];
        $desc = trim((string)($meta['desc'] ?? ''));
        $sname = trim((string)($meta['name'] ?? ''));
        $label = $desc !== '' ? $desc : ($sname !== '' ? $sname : $sid);
        $hname = $hostNames[$hid] ?? '';
        // På UDM/UCG heter standard-siten ofte bare «Default» – bruk konsollnavnet så flere lokasjoner skilles tydelig
        if ($hname !== '' && strcasecmp($label, 'default') === 0) {
            $label = ($hostSiteCount[$hid] ?? 1) === 1 ? $hname : "$hname · $label";
        }
        $stats = is_array($s['statistics'] ?? null) ? $s['statistics'] : [];
        $counts = is_array($stats['counts'] ?? null) ? $stats['counts'] : [];
        $clients = (isset($counts['wifiClient']) || isset($counts['wiredClient']))
            ? ((int)($counts['wifiClient'] ?? 0) + (int)($counts['wiredClient'] ?? 0))
            : null;
        $sitesById[$sid] = ['id' => $sid, 'name' => str_cut($label, 80), 'devices' => [], 'clients' => $clients];
        if ($hid !== '' && !isset($hostPrimary[$hid])) $hostPrimary[$hid] = $sid;
    }
    foreach ($rawDevs as $grp) {
        $hid = (string)($grp['hostId'] ?? '');
        $hname = trim((string)($grp['hostName'] ?? ''));
        $dlist = is_array($grp['devices'] ?? null) ? $grp['devices'] : [];
        foreach ($dlist as $d) {
            if (!is_array($d)) continue;
            $devSite = (string)($d['siteId'] ?? '');
            $target = ($devSite !== '' && isset($sitesById[$devSite])) ? $devSite : ($hostPrimary[$hid] ?? '');
            if ($target === '') {
                $target = $hid !== '' ? $hid : 'default';
                if (!isset($sitesById[$target])) {
                    $sitesById[$target] = ['id' => $target, 'name' => str_cut($hname !== '' ? $hname : $target, 80), 'devices' => [], 'clients' => null];
                }
            }
            $fwSt = (string)($d['firmwareStatus'] ?? '');
            $updAvail = $d['updateAvailable'] ?? null;
            $upd = strcasecmp($fwSt, 'updateAvailable') === 0
                || (is_string($updAvail) && trim($updAvail) !== '')
                || $updAvail === true;
            $model = trim((string)($d['model'] ?? ''));
            $short = trim((string)($d['shortname'] ?? ''));
            $sitesById[$target]['devices'][] = [
                'id' => str_cut((string)($d['id'] ?? $d['mac'] ?? ''), 64),
                'name' => str_cut((string)($d['name'] ?? ''), 80),
                'model' => str_cut($model !== '' ? $model : $short, 40),
                'mac' => unifi_norm_mac((string)($d['mac'] ?? '')),
                'ip' => filter_var($d['ip'] ?? '', FILTER_VALIDATE_IP) ?: '',
                'state' => strtoupper(str_cut((string)($d['status'] ?? ''), 30)),
                'fw' => str_cut((string)($d['version'] ?? ''), 40),
                'upd' => $upd,
                'kind' => unifi_cloud_kind($d),
            ];
        }
    }
    return array_values($sitesById);
}

/** Les sites og enheter fra én kontroller (lokal Integration API eller Site Manager Cloud API) */
function unifi_fetch(array $c): array {
    if (unifi_is_cloud($c)) return unifi_fetch_cloud($c);
    $sites = [];
    foreach (unifi_list($c, '/sites') as $s) {
        $sid = (string)($s['id'] ?? '');
        if ($sid === '') continue;
        $devs = [];
        foreach (unifi_list($c, '/sites/' . rawurlencode($sid) . '/devices') as $d) {
            // features er en liste («switching», «accessPoint» …) eller et objekt med de samme nøklene
            $f = (array)($d['features'] ?? []);
            $feat = array_map(fn($x) => strtolower((string)$x), array_is_list($f) ? array_filter($f, 'is_string') : array_keys($f));
            $devs[] = ['id' => str_cut((string)($d['id'] ?? ''), 64), 'name' => str_cut((string)($d['name'] ?? ''), 80), 'model' => str_cut((string)($d['model'] ?? ''), 40),
                       'mac' => strtolower(str_cut((string)($d['macAddress'] ?? ''), 17)), 'ip' => filter_var($d['ipAddress'] ?? '', FILTER_VALIDATE_IP) ?: '',
                       'state' => strtoupper(str_cut((string)($d['state'] ?? ''), 30)), 'fw' => str_cut((string)($d['firmwareVersion'] ?? ''), 40),
                       'upd' => !empty($d['firmwareUpdatable']), 'kind' => unifi_kind((string)($d['model'] ?? ''), $feat)];
        }
        // Antall klienter: én liten forespørsel (limit=1) – totalCount er det vi trenger
        $clients = null;
        try { $cj = unifi_get($c, '/sites/' . rawurlencode($sid) . '/clients?offset=0&limit=1'); $clients = isset($cj['totalCount']) ? (int)$cj['totalCount'] : null; }
        catch (Throwable) {}
        $sites[] = ['id' => $sid, 'name' => str_cut((string)($s['name'] ?? $s['internalReference'] ?? $sid), 80), 'devices' => $devs, 'clients' => $clients];
    }
    return $sites;
}

/** Oppdater bufferen for alle (eller én) kontroller. Feiler én, beholdes forrige data for den. */
function unifi_refresh(bool $force = false, ?string $only = null): string {
    $ctrls = unifi_controllers();
    if (!$ctrls) return 'no controllers';
    $ok = []; $err = [];
    foreach ($ctrls as $id => $c) {
        if ($only !== null && $id !== $only) continue;
        try {
            $sites = unifi_fetch($c);
            $hadErr = !empty(unifi_cache()[$id]['error']);
            update_json(UNIFI_CACHE, function ($d) use ($id, $sites) { $d[$id] = ['fetched' => time(), 'sites' => $sites]; return $d; });
            try {   // historikk per site (høyst hvert 5. minutt) – feil her skal ikke stoppe innsamlingen
                require_once __DIR__ . '/store.php';
                uh_add($id, array_map(fn($s) => [$s['id'], $s['clients'] ?? null, count(array_filter($s['devices'], fn($d) => unifi_up($d['state']) === true)), count($s['devices'])], $sites));
            } catch (Throwable $e) { lplog('unifi', 'warn', 'Could not save history: ' . $e->getMessage()); }
            if ($hadErr) lplog('unifi', 'ok', "{$c['name']}: answering again");
            $n = array_sum(array_map(fn($s) => count($s['devices']), $sites));
            $u = array_sum(array_map(fn($s) => count(array_filter($s['devices'], fn($x) => $x['upd'])), $sites));
            $ok[] = "{$c['name']}: $n devices, $u with updates";
        } catch (Throwable $e) {
            $msg = str_cut($e->getMessage(), 300);
            $prevErr = (string)(unifi_cache()[$id]['error'] ?? '');
            update_json(UNIFI_CACHE, function ($d) use ($id, $msg) { $d[$id] = ($d[$id] ?? ['fetched' => 0, 'sites' => []]); $d[$id]['error'] = $msg; $d[$id]['error_at'] = time(); return $d; });
            $err[] = "{$c['name']}: $msg";
            // Logg bare når feilen oppstår eller endrer seg – ikke hvert annet minutt
            if ($prevErr !== $msg) lplog('unifi', 'err', "{$c['name']}: $msg");
        }
    }
    unifi_cache(true);
    if ($err && !$ok) throw new RuntimeException(implode(' · ', $err));
    return implode(' · ', array_merge($ok, $err ? ['failed – ' . implode(' · ', $err)] : []));
}

/** Kort status per kontroller (HTML-escapet) til Sikkerhet → Innstillinger */
function unifi_vendor_status(): string {
    $ctrls = unifi_controllers();
    if (!$ctrls) return 'no controllers added yet (Admin → UniFi)';
    $cache = unifi_cache();
    $out = [];
    foreach ($ctrls as $id => $c) {
        $x = $cache[$id] ?? [];
        $devs = array_merge(...array_map(fn($s) => $s['devices'], (array)($x['sites'] ?? [])) ?: [[]]);
        $line = h($c['name']) . ': ' . (!empty($x['fetched'])
            ? count((array)$x['sites']) . ' sites · ' . count($devs) . ' devices · ' . count(array_filter($devs, fn($d) => !empty($d['upd']))) . ' with firmware updates'
            : 'not read yet');
        if (!empty($x['error'])) $line .= ' · <span class="txt-err">' . h(str_cut((string)$x['error'], 140)) . '</span>';
        $out[] = $line;
    }
    return '<br>' . implode('<br>', $out);
}
