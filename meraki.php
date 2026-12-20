<?php
// Link Portal – Cisco Meraki Dashboard API (v1): oversikt på forsiden, enheter i overvåkingen og funn i Sikkerhet
//
// Oppsett i Admin → Meraki. bin/meraki-collect.php (linkportal-meraki.timer) leser Meraki-kontoene med jevne
// mellomrom (standard 5 min) og legger resultatet i meraki-cache.json. Alt annet leser bare bufferen.
//
// Bruker den offisielle Cisco Meraki Dashboard API v1 (https://api.meraki.com/api/v1) med én API-nøkkel
// (Authorization: Bearer …). Én nøkkel kan lese alle Meraki-organisasjoner brukeren har tilgang til
// (eller et valgfritt utvalg org-ID-er). Håndterer Merakis regionale 302/308-omdirigeringer (n*.meraki.com),
// Link-header-paginering og 429 Retry-After automatisk.
// Nøklene ligger bare i meraki.json (0600) og sendes aldri til nettleseren.
declare(strict_types=1);

const MERAKI_CACHE = 'meraki-cache.json';
const MERAKI_DEFAULT_URL = 'https://api.meraki.com/api/v1';

function meraki_conf(): array {
    $c = (array)read_json('meraki.json', []);
    return ['accounts' => array_values(array_filter((array)($c['accounts'] ?? []), 'is_array'))];
}
function meraki_accounts(): array { return array_column(meraki_conf()['accounts'], null, 'id'); }

/** Parse valgfri kommaseparert liste med org-ID-er (tom = alle organisasjoner) */
function meraki_parse_orgs(string $raw): array {
    $out = [];
    foreach (preg_split('/[\s,;]+/', trim($raw)) ?: [] as $x) {
        $x = trim($x);
        if ($x !== '' && preg_match('/^[A-Za-z0-9_\-]{1,40}$/', $x)) $out[$x] = true;
    }
    return array_keys($out);
}

/** Lagre (ny eller endret) Meraki-konto. Tom nøkkel ved endring = behold den gamle. */
function meraki_save(array $in): string {
    $name = trim(str_cut((string)($in['name'] ?? ''), 60));
    $url = rtrim(trim((string)($in['url'] ?? '')), '/');
    if ($url === '') $url = MERAKI_DEFAULT_URL;
    $key = trim((string)($in['key'] ?? ''));
    $id = preg_replace('/[^a-z0-9]/', '', (string)($in['id'] ?? ''));
    $orgs = meraki_parse_orgs((string)($in['orgs'] ?? ''));
    if ($name === '') throw new InvalidArgumentException('Give the Meraki account a name.');
    if (!preg_match('#^https://[A-Za-z0-9.\-]+(:\d{1,5})?(/api/v1)?$#', $url)) {
        throw new InvalidArgumentException('The API URL must be https://api.meraki.com/api/v1 (or a regional Meraki API endpoint).');
    }
    if (!str_ends_with($url, '/api/v1')) $url .= '/api/v1';
    if ($key !== '' && !preg_match('/^[A-Za-z0-9_\-\.]{16,256}$/', $key)) {
        throw new InvalidArgumentException('That does not look like a Meraki Dashboard API key.');
    }
    $out = '';
    update_json('meraki.json', function ($d) use ($id, $name, $url, $key, $orgs, &$out) {
        $list = array_values(array_filter((array)($d['accounts'] ?? []), 'is_array'));
        $i = $id !== '' ? array_search($id, array_column($list, 'id'), true) : false;
        if ($i === false) {
            if ($key === '') throw new InvalidArgumentException('Paste the Meraki API key.');
            if (count($list) >= 20) throw new InvalidArgumentException('Too many Meraki accounts.');
            $list[] = ['id' => $out = bin2hex(random_bytes(5)), 'name' => $name, 'url' => $url, 'key' => $key, 'orgs' => $orgs];
        } else {
            $old = $list[$i];
            $list[$i] = ['id' => $out = $old['id'], 'name' => $name, 'url' => $url, 'key' => $key !== '' ? $key : (string)$old['key'], 'orgs' => $orgs];
        }
        $d['accounts'] = $list;
        return $d;
    });
    @chmod(data_file('meraki.json'), 0600);
    return $out;
}

function meraki_delete(string $id): void {
    update_json('meraki.json', function ($d) use ($id) {
        $d['accounts'] = array_values(array_filter((array)($d['accounts'] ?? []), fn($a) => ($a['id'] ?? '') !== $id));
        return $d;
    });
    update_json(MERAKI_CACHE, function ($d) use ($id) { unset($d[$id]); return $d; });
}

function meraki_cache(bool $reload = false): array {
    static $c = null;
    if ($reload) $c = null;
    return $c ??= (array)read_json(MERAKI_CACHE, []);
}

/** Sjekk om omdirigeringsmål er en klarert Meraki-vert (så API-nøkkelen aldri lekker til andre domener) */
function meraki_trusted_host(string $targetUrl, string $baseUrl): bool {
    $th = strtolower((string)parse_url($targetUrl, PHP_URL_HOST));
    $bh = strtolower((string)parse_url($baseUrl, PHP_URL_HOST));
    $sch = strtolower((string)parse_url($targetUrl, PHP_URL_SCHEME));
    if ($sch !== 'https' || $th === '') return false;
    if ($th === $bh) return true;
    return (bool)preg_match('/(^|\.)meraki\.(com|ca|cn|in|gov\.com)$/', $th);
}

/** Trekk ut rel=next-lenke fra RFC 5988 Link-header */
function meraki_next_link(string $linkHeader): string {
    if ($linkHeader === '') return '';
    foreach (explode(',', $linkHeader) as $part) {
        if (preg_match('/<([^>]+)>\s*;\s*rel=["\']?next["\']?/i', $part, $m)) return trim($m[1]);
    }
    return '';
}

/**
 * GET mot Meraki Dashboard API v1.
 * Håndterer 302/308 shard-redirect (n*.meraki.com) og 429 Retry-After.
 * Returnerer ['data' => array, 'next' => string].
 */
function meraki_req(array $a, string $urlOrPath): array {
    $base = rtrim((string)($a['url'] ?? MERAKI_DEFAULT_URL), '/') ?: MERAKI_DEFAULT_URL;
    $fullUrl = str_starts_with($urlOrPath, 'https://') ? $urlOrPath : $base . $urlOrPath;
    if ($mock = getenv('LINKPORTAL_MERAKI_MOCK')) {
        $rel = str_starts_with($urlOrPath, 'https://') ? (string)parse_url($urlOrPath, PHP_URL_PATH) . (($q = parse_url($urlOrPath, PHP_URL_QUERY)) ? '?' . $q : '') : $urlOrPath;
        $rel = preg_replace('#^/api/v1#', '', $rel);
        $f = $mock . '/' . trim(preg_replace('/[^a-z0-9]+/i', '_', $rel), '_') . '.json';
        if (!is_file($f)) $f = $mock . '/' . trim(preg_replace('/[^a-z0-9]+/i', '_', strtok($rel, '?')), '_') . '.json';
        $j = is_file($f) ? json_decode((string)file_get_contents($f), true) : null;
        if (!is_array($j)) throw new RuntimeException("mock missing: $f");
        if (isset($j['_next']) && isset($j['_data']) && is_array($j['_data'])) return ['data' => $j['_data'], 'next' => (string)$j['_next']];
        return ['data' => $j, 'next' => ''];
    }

    $cur = $fullUrl;
    $redirects = 0;
    for ($attempt = 0; $attempt < 3; $attempt++) {
        $hdrs = [];
        $ch = curl_init($cur);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'Link Portal',
            CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $a['key'], 'Accept: application/json'],
            CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$hdrs): int {
                $len = strlen($line);
                if (str_contains($line, ':')) {
                    [$k, $v] = explode(':', $line, 2);
                    $lk = strtolower(trim($k));
                    $hdrs[$lk] = isset($hdrs[$lk]) ? $hdrs[$lk] . ', ' . trim($v) : trim($v);
                }
                return $len;
            },
        ]);
        $body = curl_exec($ch);
        if ($body === false) throw new RuntimeException('Meraki API unreachable: ' . curl_error($ch));
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);

        // Meraki 301/302/307/308 til regional shard (f.eks. n123.meraki.com)
        if (in_array($code, [301, 302, 307, 308], true) && !empty($hdrs['location']) && $redirects < 3) {
            $loc = trim($hdrs['location']);
            if (!meraki_trusted_host($loc, $base)) throw new RuntimeException('Meraki API redirected to an untrusted host.');
            $cur = $loc;
            $redirects++;
            $attempt--;
            continue;
        }
        // Rate limit: vent kort på Retry-After og prøv igjen
        if ($code === 429 && $attempt < 2) {
            $wait = max(1, min(5, (int)($hdrs['retry-after'] ?? 1)));
            sleep($wait);
            continue;
        }
        $j = json_decode((string)$body, true);
        $errTxt = '';
        if (is_array($j) && !empty($j['errors'])) {
            $errTxt = ' – ' . str_cut(implode('; ', array_map('strval', (array)$j['errors'])), 140);
        } elseif (is_array($j) && !empty($j['message'])) {
            $errTxt = ' – ' . str_cut((string)$j['message'], 140);
        }
        if ($code === 401 || $code === 403) throw new RuntimeException("Meraki refused the API key (HTTP $code)$errTxt");
        if ($code === 404) throw new RuntimeException("Meraki endpoint or organization not found (HTTP 404)$errTxt");
        if ($code === 429) throw new RuntimeException('Meraki rate limit exceeded (HTTP 429) – try a longer polling interval.');
        if ($code !== 200) throw new RuntimeException("Meraki API returned HTTP $code$errTxt");
        if (!is_array($j)) throw new RuntimeException('Meraki API did not answer with JSON.');
        $next = meraki_next_link($hdrs['link'] ?? '');
        if ($next !== '' && !meraki_trusted_host($next, $base)) $next = '';
        return ['data' => $j, 'next' => $next];
    }
    throw new RuntimeException('Meraki API request failed after retries.');
}

/** Hent alle sider via Meraki Link-header (maks 50 sider) */
function meraki_list(array $a, string $path): array {
    $out = [];
    $cur = $path;
    $seen = [];
    for ($page = 0; $page < 50; $page++) {
        $r = meraki_req($a, $cur);
        $rows = array_values(array_filter($r['data'], 'is_array'));
        $out = array_merge($out, $rows);
        $next = $r['next'];
        if ($next === '' || isset($seen[$next])) break;
        $seen[$next] = true;
        $cur = $next;
    }
    return $out;
}

/** Hva slags Meraki-enhet: gateway, switch, ap eller other */
function meraki_kind(string $productType, string $model): string {
    $pt = strtolower(trim($productType));
    if (in_array($pt, ['appliance', 'cellulargateway', 'campusgateway', 'secureconnect'], true)) return 'gateway';
    if ($pt === 'switch') return 'switch';
    if ($pt === 'wireless') return 'ap';
    if (preg_match('/^(MX|Z\d|MG|vMX)/i', $model)) return 'gateway';
    if (preg_match('/^(MS|C9\d)/i', $model)) return 'switch';
    if (preg_match('/^(MR|CW)/i', $model)) return 'ap';
    return 'other';
}

/** Er enheten oppe? online/alerting = true, offline/dormant = false */
function meraki_up(string $state): ?bool {
    return match (strtolower($state)) {
        'online', 'alerting' => true,
        'offline', 'dormant' => false,
        default => null,
    };
}
const MERAKI_STATE_EN = ['online' => 'Online', 'alerting' => 'Alerting', 'offline' => 'Offline', 'dormant' => 'Dormant'];

/** Innstillinger for visning og overvåking */
function meraki_settings(): array {
    $s = (array)setting('meraki', []);
    return [
        'front' => (bool)($s['front'] ?? true),
        'interval' => in_array((int)($s['interval'] ?? 300), [120, 300, 600], true) ? (int)($s['interval'] ?? 300) : 300,
        'monitor' => in_array($s['monitor'] ?? 'all', ['all', 'infra', 'off'], true) ? (string)($s['monitor'] ?? 'all') : 'all',
    ];
}

/** Er dataene for kontoen ferske nok til å stole på? */
function meraki_fresh(array $x): bool {
    return !empty($x['fetched']) && empty($x['error']) && (int)$x['fetched'] > time() - max(900, 4 * meraki_settings()['interval']);
}

/** Les alle (eller valgte) organisasjoner, nettverk, enheter og WAN-uplinks for én Meraki-konto */
function meraki_fetch(array $a): array {
    $rawOrgs = meraki_list($a, '/organizations');
    $filter = array_flip((array)($a['orgs'] ?? []));
    $orgs = [];
    foreach ($rawOrgs as $o) {
        $oid = (string)($o['id'] ?? '');
        if ($oid === '') continue;
        if ($filter && !isset($filter[$oid])) continue;
        // Hopp over orgs der Dashboard API ikke er aktivert
        if (isset($o['api']['enabled']) && $o['api']['enabled'] === false) continue;
        $oname = str_cut(trim((string)($o['name'] ?? $oid)), 80);

        // Nettverk
        $netNames = [];
        try {
            foreach (meraki_list($a, '/organizations/' . rawurlencode($oid) . '/networks?perPage=1000') as $n) {
                $nid = (string)($n['id'] ?? '');
                if ($nid !== '') $netNames[$nid] = str_cut(trim((string)($n['name'] ?? $nid)), 80);
            }
        } catch (Throwable) {}

        // Enhetsstatuser (online / alerting / offline / dormant)
        $statuses = meraki_list($a, '/organizations/' . rawurlencode($oid) . '/devices/statuses?perPage=1000');

        // Fastvare fra /devices (valgfri berikelse – feil her stopper ikke innsamlingen)
        $fwBySerial = [];
        try {
            foreach (meraki_list($a, '/organizations/' . rawurlencode($oid) . '/devices?perPage=1000') as $dev) {
                $ser = (string)($dev['serial'] ?? '');
                if ($ser !== '') $fwBySerial[$ser] = str_cut(trim((string)($dev['firmware'] ?? '')), 60);
            }
        } catch (Throwable) {}

        // WAN-uplink-statuser (MX / Z / MG) – feil her stopper ikke innsamlingen
        $uplinksBySerial = [];
        try {
            foreach (meraki_list($a, '/organizations/' . rawurlencode($oid) . '/uplinks/statuses?perPage=1000') as $u) {
                $ser = (string)($u['serial'] ?? '');
                if ($ser === '' || !is_array($u['uplinks'] ?? null)) continue;
                $list = [];
                foreach ($u['uplinks'] as $ul) {
                    if (!is_array($ul)) continue;
                    $st = strtolower(trim((string)($ul['status'] ?? '')));
                    if ($st === 'not connected' || $st === '') continue;
                    $list[] = [
                        'if' => str_cut(trim((string)($ul['interface'] ?? '')), 20),
                        'status' => str_cut($st, 20),
                        'ip' => filter_var($ul['publicIp'] ?? $ul['ip'] ?? '', FILTER_VALIDATE_IP) ?: '',
                    ];
                }
                if ($list) $uplinksBySerial[$ser] = $list;
            }
        } catch (Throwable) {}

        $nets = [];
        foreach ($netNames as $nid => $nname) {
            $nets[$nid] = ['id' => $nid, 'name' => $nname, 'devices' => []];
        }
        foreach ($statuses as $d) {
            $ser = str_cut(trim((string)($d['serial'] ?? '')), 40);
            if ($ser === '') continue;
            $nid = (string)($d['networkId'] ?? '');
            if ($nid === '') $nid = 'unassigned';
            if (!isset($nets[$nid])) {
                $nets[$nid] = ['id' => $nid, 'name' => $nid === 'unassigned' ? 'Unassigned' : ($netNames[$nid] ?? $nid), 'devices' => []];
            }
            $state = strtolower(str_cut(trim((string)($d['status'] ?? 'dormant')), 20));
            $model = str_cut(trim((string)($d['model'] ?? '')), 40);
            $pt = str_cut(trim((string)($d['productType'] ?? '')), 30);
            $fw = $fwBySerial[$ser] ?? '';
            $fwOutdated = stripos($fw, 'not running configured') !== false;
            $ip = filter_var($d['lanIp'] ?? '', FILTER_VALIDATE_IP) ?: (filter_var($d['publicIp'] ?? '', FILTER_VALIDATE_IP) ?: '');
            $pubIp = filter_var($d['publicIp'] ?? '', FILTER_VALIDATE_IP) ?: '';
            $nets[$nid]['devices'][] = [
                'serial' => $ser,
                'name' => str_cut(trim((string)($d['name'] ?? '')), 80),
                'model' => $model,
                'mac' => strtolower(str_cut(trim((string)($d['mac'] ?? '')), 17)),
                'ip' => $ip,
                'pub_ip' => $pubIp,
                'state' => $state,
                'fw' => $fw,
                'upd' => $fwOutdated,
                'kind' => meraki_kind($pt, $model),
                'ptype' => $pt,
                'uplinks' => $uplinksBySerial[$ser] ?? [],
            ];
        }
        // Fjern tomme nettverk (uten enheter) så oversikten forblir ryddig
        $nets = array_values(array_filter($nets, fn($n) => !empty($n['devices'])));
        usort($nets, fn($x, $y) => strtolower($x['name']) <=> strtolower($y['name']));
        $orgs[] = ['id' => $oid, 'name' => $oname, 'networks' => $nets];
    }
    usort($orgs, fn($x, $y) => strtolower($x['name']) <=> strtolower($y['name']));
    return $orgs;
}

/** Oppdater bufferen for alle (eller én) Meraki-konto. Feiler én, beholdes forrige data for den. */
function meraki_refresh(bool $force = false, ?string $only = null): string {
    $accts = meraki_accounts();
    if (!$accts) return 'no Meraki accounts';
    $ok = []; $err = [];
    foreach ($accts as $id => $a) {
        if ($only !== null && $id !== $only) continue;
        try {
            $orgs = meraki_fetch($a);
            $hadErr = !empty(meraki_cache()[$id]['error']);
            update_json(MERAKI_CACHE, function ($d) use ($id, $orgs) { $d[$id] = ['fetched' => time(), 'orgs' => $orgs]; return $d; });
            if ($hadErr) lplog('meraki', 'ok', "{$a['name']}: answering again");
            $netN = 0; $devN = 0; $downN = 0;
            foreach ($orgs as $o) {
                $netN += count($o['networks']);
                foreach ($o['networks'] as $n) {
                    $devN += count($n['devices']);
                    foreach ($n['devices'] as $dev) if (meraki_up($dev['state']) === false) $downN++;
                }
            }
            $ok[] = "{$a['name']}: " . count($orgs) . " org" . (count($orgs) === 1 ? '' : 's') . ", $netN networks, $devN devices" . ($downN ? " ($downN offline)" : '');
        } catch (Throwable $e) {
            $msg = str_cut($e->getMessage(), 300);
            $prevErr = (string)(meraki_cache()[$id]['error'] ?? '');
            update_json(MERAKI_CACHE, function ($d) use ($id, $msg) { $d[$id] = ($d[$id] ?? ['fetched' => 0, 'orgs' => []]); $d[$id]['error'] = $msg; $d[$id]['error_at'] = time(); return $d; });
            $err[] = "{$a['name']}: $msg";
            if ($prevErr !== $msg) lplog('meraki', 'err', "{$a['name']}: $msg");
        }
    }
    meraki_cache(true);
    if ($err && !$ok) throw new RuntimeException(implode(' · ', $err));
    return implode(' · ', array_merge($ok, $err ? ['failed – ' . implode(' · ', $err)] : []));
}

/** Oppsummering til forsiden: per konto og nettverk (gruppert med org-navn når kontoen har flere orgs) */
function meraki_public(): array {
    $cache = meraki_cache(); $out = [];
    foreach (meraki_accounts() as $id => $a) {
        $x = $cache[$id] ?? [];
        $orgs = (array)($x['orgs'] ?? []);
        $multiOrg = count($orgs) > 1;
        $nets = [];
        foreach ($orgs as $o) {
            foreach ((array)($o['networks'] ?? []) as $n) {
                $devs = (array)$n['devices'];
                $down = array_values(array_filter($devs, fn($d) => meraki_up($d['state']) === false));
                $alert = array_values(array_filter($devs, fn($d) => $d['state'] === 'alerting'));
                $cnt = ['gateway' => 0, 'switch' => 0, 'ap' => 0, 'other' => 0];
                $uplinks = [];
                foreach ($devs as $d) {
                    $cnt[$d['kind'] ?? 'other']++;
                    foreach ((array)($d['uplinks'] ?? []) as $ul) $uplinks[] = $ul;
                }
                $label = ($multiOrg ? $o['name'] . ' / ' : '') . $n['name'];
                $nets[] = [
                    'id' => $o['id'] . ':' . $n['id'],
                    'org' => $o['name'],
                    'name' => $label,
                    'devices' => count($devs),
                    'online' => count(array_filter($devs, fn($d) => meraki_up($d['state']) === true)),
                    'alerting' => count($alert),
                    'down_n' => count($down),
                    'down' => array_map(fn($d) => [
                        'name' => $d['name'] !== '' ? $d['name'] : $d['model'],
                        'model' => $d['model'],
                        'ip' => $d['ip'],
                        'state' => MERAKI_STATE_EN[$d['state']] ?? ucfirst($d['state']),
                        'kind' => $d['kind'] ?? 'other',
                    ], array_slice(array_merge($down, $alert), 0, 20)),
                    'updates' => count(array_filter($devs, fn($d) => !empty($d['upd']))),
                    'kinds' => $cnt,
                    'uplinks' => array_slice($uplinks, 0, 4),
                ];
            }
        }
        usort($nets, fn($p, $q) => [$q['down_n'] > 0, $q['alerting'] > 0, strtolower($p['name'])] <=> [$p['down_n'] > 0, $p['alerting'] > 0, strtolower($q['name'])]);
        $out[] = [
            'id' => $id,
            'name' => $a['name'],
            'orgs' => count($orgs),
            'fetched' => (int)($x['fetched'] ?? 0),
            'error' => (string)($x['error'] ?? ''),
            'stale' => !meraki_fresh($x),
            'networks' => $nets,
        ];
    }
    return $out;
}

/** Detaljer for ett Meraki-nettverk til forsiden */
function meraki_net_detail(string $acctId, string $netKey): ?array {
    $a = meraki_accounts()[$acctId] ?? null;
    if (!$a) return null;
    $x = meraki_cache()[$acctId] ?? [];
    $found = null; $orgName = '';
    foreach ((array)($x['orgs'] ?? []) as $o) {
        foreach ((array)($o['networks'] ?? []) as $n) {
            if (($o['id'] . ':' . $n['id']) === $netKey || $n['id'] === $netKey) {
                $found = $n; $orgName = (string)$o['name']; break 2;
            }
        }
    }
    if (!$found) return null;
    $order = ['gateway' => 0, 'switch' => 1, 'ap' => 2, 'other' => 3];
    $devs = array_map(fn($d) => [
        'name' => $d['name'] !== '' ? $d['name'] : $d['model'],
        'model' => $d['model'],
        'serial' => $d['serial'],
        'ip' => $d['ip'],
        'pub_ip' => $d['pub_ip'] ?? '',
        'mac' => $d['mac'],
        'kind' => $d['kind'] ?? 'other',
        'state' => MERAKI_STATE_EN[$d['state']] ?? ucfirst($d['state']),
        'raw_state' => $d['state'],
        'up' => meraki_up($d['state']),
        'fw' => $d['fw'],
        'upd' => !empty($d['upd']),
        'uplinks' => (array)($d['uplinks'] ?? []),
    ], (array)$found['devices']);
    usort($devs, fn($p, $q) => [$p['up'] !== false, $p['raw_state'] !== 'alerting', $order[$p['kind']] ?? 3, strtolower($p['name'])] <=> [$q['up'] !== false, $q['raw_state'] !== 'alerting', $order[$q['kind']] ?? 3, strtolower($q['name'])]);
    return [
        'acct' => $a['name'],
        'org' => $orgName,
        'network' => $found['name'],
        'fetched' => (int)($x['fetched'] ?? 0),
        'error' => (string)($x['error'] ?? ''),
        'devices' => $devs,
    ];
}

/** Kort status per Meraki-konto (HTML-escapet) til Sikkerhet → Innstillinger */
function meraki_vendor_status(): string {
    $accts = meraki_accounts();
    if (!$accts) return 'no Meraki accounts added yet (Admin → Meraki)';
    $cache = meraki_cache();
    $out = [];
    foreach ($accts as $id => $a) {
        $x = $cache[$id] ?? [];
        $devs = 0; $orgs = count((array)($x['orgs'] ?? [])); $issues = 0;
        foreach ((array)($x['orgs'] ?? []) as $o) foreach ((array)($o['networks'] ?? []) as $n) foreach ((array)$n['devices'] as $d) {
            $devs++;
            if (!empty($d['upd']) || $d['state'] === 'alerting') $issues++;
        }
        $line = h($a['name']) . ': ' . (!empty($x['fetched'])
            ? "$orgs org" . ($orgs === 1 ? '' : 's') . " · $devs devices · $issues alerting / firmware mismatch"
            : 'not read yet');
        if (!empty($x['error'])) $line .= ' · <span class="txt-err">' . h(str_cut((string)$x['error'], 140)) . '</span>';
        $out[] = $line;
    }
    return '<br>' . implode('<br>', $out);
}
