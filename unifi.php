<?php
// Link Portal – UniFi-kontrollere: oversikt på forsiden, enheter i overvåkingen og fastvarefunn i Sikkerhet
//
// Oppsett i Admin → UniFi. bin/unifi-collect.php (linkportal-unifi.timer) leser kontrollerne hvert 2. minutt
// og legger resultatet i unifi-cache.json. Alt annet leser bare bufferen.
//
// Bruker den offisielle UniFi Network Integration API (v1) med en API-nøkkel (X-API-KEY):
//   UniFi OS-konsoller (UDM, UCG, Cloud Key Gen2+, UniFi OS Server):  https://konsoll/proxy/network/integration/v1/…
//   Frittstående Network Application (f.eks. HostiFi):                https://kontroller:8443/integration/v1/…
// Begge prøves; den som svarer huskes. Vi leser bare: sites og enheter (navn, modell, MAC, IP, fastvare,
// om oppdatering finnes). Nøklene ligger bare i unifi.json (0600) og sendes aldri til nettleseren.
declare(strict_types=1);

const UNIFI_CACHE = 'unifi-cache.json';

function unifi_conf(): array {
    $c = (array)read_json('unifi.json', []);
    return ['controllers' => array_values(array_filter((array)($c['controllers'] ?? []), 'is_array'))];
}
function unifi_controllers(): array { return array_column(unifi_conf()['controllers'], null, 'id'); }

/** Lagre (ny eller endret) kontroller. Tom nøkkel ved endring = behold den gamle. */
function unifi_save(array $in): string {
    $name = trim(str_cut((string)($in['name'] ?? ''), 60));
    $url = rtrim(trim((string)($in['url'] ?? '')), '/');
    $key = trim((string)($in['key'] ?? ''));
    $id = preg_replace('/[^a-z0-9]/', '', (string)($in['id'] ?? ''));
    if ($name === '') throw new InvalidArgumentException('Give the controller a name.');
    if (!preg_match('#^https?://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?$#', $url)) throw new InvalidArgumentException('The address must look like https://unifi.example.com or https://10.0.0.1 – no path.');
    $host = (string)parse_url($url, PHP_URL_HOST);
    if (str_starts_with($url, 'http://') && !in_array($host, ['127.0.0.1', 'localhost', '[::1]'], true))
        throw new InvalidArgumentException('Use https:// – the API key would otherwise be sent unencrypted.');
    if ($key !== '' && !preg_match('/^[A-Za-z0-9_\-]{16,128}$/', $key)) throw new InvalidArgumentException('That does not look like a UniFi API key.');
    $verify = !empty($in['verify']);
    $out = '';
    update_json('unifi.json', function ($d) use ($id, $name, $url, $key, $verify, &$out) {
        $list = array_values(array_filter((array)($d['controllers'] ?? []), 'is_array'));
        $i = $id !== '' ? array_search($id, array_column($list, 'id'), true) : false;
        if ($i === false) {
            if ($key === '') throw new InvalidArgumentException('Paste the API key.');
            if (count($list) >= 50) throw new InvalidArgumentException('Too many controllers.');
            $list[] = ['id' => $out = bin2hex(random_bytes(5)), 'name' => $name, 'url' => $url, 'key' => $key, 'verify' => $verify, 'base' => ''];
        } else {
            $old = $list[$i];
            $list[$i] = ['id' => $out = $old['id'], 'name' => $name, 'url' => $url, 'key' => $key !== '' ? $key : (string)$old['key'], 'verify' => $verify,
                         'base' => $old['url'] === $url ? (string)($old['base'] ?? '') : ''];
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
    foreach ($bases as $base) {
        $ch = curl_init($c['url'] . $base . $path);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => !empty($c['verify']), CURLOPT_SSL_VERIFYHOST => !empty($c['verify']) ? 2 : 0, CURLOPT_USERAGENT => 'Link Portal',
            CURLOPT_HTTPHEADER => ['X-API-KEY: ' . $c['key'], 'Accept: application/json']]);
        $body = curl_exec($ch);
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

/** Hva slags enhet: gateway, switch, ap eller other (til sortering, ikoner og avhengigheter) */
function unifi_kind(string $model, array $features): string {
    if (in_array('gateway', $features, true) || preg_match('/^(UXG|UDM|UCG|USG|UDR|UDW|UX7?|EFG|UCK-?G2|UGW)/i', $model)) return preg_match('/^UCK/i', $model) ? 'other' : 'gateway';
    if (in_array('switching', $features, true) || preg_match('/^(USW|US-|USL|ECS|USF|USPM|USM)/i', $model)) return 'switch';
    if (in_array('accesspoint', $features, true) || preg_match('/^(U6|U7|UAP|UAL|UK-|U-LTE|UBB|E7|UWB|U5|NHD)/i', $model)) return 'ap';
    return 'other';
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
    'CONNECTION_INTERRUPTED' => 'Connection interrupted', 'ISOLATED' => 'Isolated', 'PENDING_ADOPTION' => 'Pending adoption', 'ADOPTING' => 'Adopting', 'DELETING' => 'Deleting'];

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
        $out[] = ['id' => $id, 'name' => $c['name'], 'fetched' => (int)($x['fetched'] ?? 0), 'error' => (string)($x['error'] ?? ''), 'stale' => !unifi_fresh($x), 'sites' => $sites];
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

/** Les sites og enheter fra én kontroller */
function unifi_fetch(array $c): array {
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
