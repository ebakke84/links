<?php
// Link Portal – kjente sårbarheter i FortiOS-versjonen på hver FortiGate
//
// Versjonen leses fra SNMP (fgt-collect lagrer den i fgt-hist/<id>/state.json). Én gang i døgnet henter vi
// ALLE FortiOS-CVE-er fra NVD med versjonsintervallene (configurations → cpeMatch). Hvilke CVE-er som gjelder
// en bestemt versjon, avgjør vi selv: versjonen må ligge innenfor et intervall (eller være nevnt eksplisitt)
// i et cpeMatch som er merket sårbart. NVDs egne søk med versjon matcher for bredt (alle «fortios:*»-oppføringer).
// Selve funnene lages av sources/fortinet.php, så de får KEV/EPSS, frister, godkjenning og varsler som alt annet.
declare(strict_types=1);
require_once __DIR__ . '/fortigate.php';

const FGTV_FILE   = 'fgt-vulns.json';
const FGTV_TTLS   = [6, 12, 24, 48];   // valg i Security → Settings (timer), standard 24
const FGTV_API    = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const FGTV_PAUSE  = 6;              // sekunder mellom kall uten API-nøkkel (NVD: 5 kall per 30 s)

/** Normalisert FortiOS-versjon («v7.4.3,build2573,240201 (GA.F)» → «7.4.3»), eller '' */
/** Versjonsnummer med 1–4 ledd fra NVD («7.0», «6.4.12», «7.2.4-b1234» → «7.2.4»), eller '' */
function fgtv_num(string $raw): string {
    return preg_match('/^v?(\d+(?:\.\d+){0,3})/', trim($raw), $m) ? $m[1] : '';
}

function fgtv_version(string $raw): string {
    return preg_match('/(\d+)\.(\d+)\.(\d+)/', $raw, $m) ? "$m[1].$m[2].$m[3]" : '';
}

/** [enhet-id => ['name', 'host', 'version', 'raw', 'serial', 'sysname']] for alle FortiGates med kjent versjon */
function fgtv_devices(): array {
    $out = [];
    foreach (fgt_devices() as $d) {
        $id = (string)$d['id'];
        $sf = data_file('fgt-hist/' . preg_replace('/[^a-z0-9]/', '', $id) . '/state.json');
        $st = is_file($sf) ? (json_decode((string)file_get_contents($sf), true) ?: []) : [];
        $raw = (string)($st['version'] ?? '');
        $out[$id] = ['name' => (string)$d['name'], 'host' => (string)$d['host'], 'raw' => $raw, 'version' => fgtv_version($raw),
                     'serial' => (string)($st['serial'] ?? ''), 'sysname' => (string)($st['sysname'] ?? '')];
    }
    return $out;
}

/** NVD API-nøkkel (valgfri, gir 50 kall per 30 s i stedet for 5). Ligger bare i nvd.json (0600), sendes aldri til nettleseren. */
function nvd_key(): string { return (string)(read_json('nvd.json', [])['key'] ?? ''); }
function nvd_key_save(?string $key): void {
    if ($key !== null && $key !== '' && !preg_match('/^[A-Za-z0-9-]{20,64}$/', $key)) throw new InvalidArgumentException('That does not look like an NVD API key.');
    write_json('nvd.json', ['key' => (string)$key]);
    @chmod(data_file('nvd.json'), 0600);
}

const FGTV_FMT = 2;   // 1 = gammelt format med svar per versjon (matchet for bredt)

/** Hvor ofte CVE-listen hentes fra NVD (sekunder) */
function fgtv_ttl(): int {
    $h = function_exists('sec_settings') ? (int)(sec_settings()['feeds']['nvd_hours'] ?? 24) : 24;
    return (in_array($h, FGTV_TTLS, true) ? $h : 24) * 3600;
}

function fgtv_data(bool $reload = false): array {
    static $c = null;
    if ($reload) $c = null;
    if ($c === null) {
        $c = (array)read_json(FGTV_FILE, []);
        if ((int)($c['fmt'] ?? 1) !== FGTV_FMT) $c = [];
    }
    return $c;
}

/** CVE-er som gjelder akkurat denne FortiOS-versjonen: ['fetched', 'error', 'cves' => [...]] eller null før første henting */
function fgtv_for(string $version): ?array {
    $d = fgtv_data();
    if (empty($d['fetched']) && empty($d['error'])) return null;
    static $memo = [];
    $key = $version . '@' . (int)($d['fetched'] ?? 0);
    if (!isset($memo[$key])) {
        $memo[$key] = array_values(array_filter((array)($d['cves'] ?? []), fn($c) => fgtv_affects((array)$c['m'], $version)));
    }
    return ['fetched' => (int)($d['fetched'] ?? 0), 'error' => (string)($d['error'] ?? ''), 'cves' => $memo[$key]];
}

/**
 * Gjelder ett av intervallene versjonen? Hvert intervall: [eksakt|null, startInkl, startEkskl, sluttInkl, sluttEkskl].
 * Et «fortios:*» uten noen grenser regnes ikke – det sier ingenting om hvilke versjoner som er berørt.
 */
function fgtv_affects(array $ranges, string $v): bool {
    if ($v === '') return false;
    foreach ($ranges as $r) {
        [$exact, $si, $se, $ei, $ee] = array_pad((array)$r, 5, null);
        if ($exact !== null) { if (version_compare($v, (string)$exact, '==')) return true; continue; }
        if ($si === null && $se === null && $ei === null && $ee === null) continue;
        if ($si !== null && version_compare($v, $si, '<')) continue;
        if ($se !== null && version_compare($v, $se, '<=')) continue;
        if ($ei !== null && version_compare($v, $ei, '>')) continue;
        if ($ee !== null && version_compare($v, $ee, '>=')) continue;
        return true;
    }
    return false;
}

/** Hent alle FortiOS-CVE-er fra NVD (maks én gang i døgnet). Returnerer en kort status for loggen. */
function fgtv_refresh(bool $force = false): string {
    $devs = fgtv_devices();
    if (!array_filter(array_column($devs, 'version'))) return 'no FortiGates with a known version';
    $d = fgtv_data();
    // Etter en feil: prøv igjen etter en time, ikke vent et helt intervall
    if (!$force && empty($d['error']) && ($d['fetched'] ?? 0) > time() - fgtv_ttl() + 300) return 'fresh';
    if (!$force && !empty($d['error']) && ($d['error_at'] ?? 0) > time() - 3600) return 'waiting after error';
    $raw = (array)read_json(FGTV_FILE, []);
    $oldFmt = $raw && (int)($raw['fmt'] ?? 1) !== FGTV_FMT;
    try {
        $cves = fgtv_fetch(nvd_key());
        write_json(FGTV_FILE, ['fmt' => FGTV_FMT, 'fetched' => time(), 'cves' => $cves]);
        if ($oldFmt) fgtv_purge_old();
    } catch (Throwable $e) {
        // Behold forrige svar – funnene skal ikke forsvinne fordi NVD ikke svarte
        update_json(FGTV_FILE, function ($old) use ($e) {
            if ((int)($old['fmt'] ?? 1) !== FGTV_FMT) $old = ['fmt' => FGTV_FMT, 'fetched' => 0, 'cves' => []];
            $old['error'] = str_cut($e->getMessage(), 300);
            $old['error_at'] = time();
            return $old;
        });
        fgtv_data(true);
        throw $e;
    }
    fgtv_data(true);
    $per = [];
    foreach (array_unique(array_filter(array_column($devs, 'version'))) as $v) $per[] = "$v: " . count(fgtv_for($v)['cves']);
    return count($cves) . ' FortiOS CVEs in NVD · affecting ' . implode(', ', $per);
}

/**
 * Engangsopprydding etter 1.17.0-feilen: den første versjonen tok med CVE-er som ikke gjaldt versjonen.
 * De funnene var aldri ekte, så de slettes helt i stedet for å bli «løst» (ingen falske hendelser eller varsler).
 */
function fgtv_purge_old(): void {
    if (!function_exists('kv_update')) require_once __DIR__ . '/store.php';
    $gone = [];
    kv_update('findings', function ($st) use (&$gone) {
        foreach ($st as $id => $f) if (($f['src'] ?? '') === 'fortinet') { $gone[] = (string)$id; unset($st[$id]); }
        return $st;
    });
    $ev = $gone ? ev_delete_refs('sec', $gone) : 0;
    if ($gone) lplog('sikkerhet', 'info', 'FortiOS: removed ' . count($gone) . " findings and $ev events from the first version of the check (CVEs that did not apply to the running version)");
    $st = read_json('sec-state.json', []);
    unset($st['versions']['fortinet']);
    write_json('sec-state.json', $st);
}

/** Alle CVE-er der FortiOS står som sårbar produkt (virtualMatchString uten versjon), side for side */
function fgtv_fetch(string $apiKey = ''): array {
    if ($mock = getenv('LINKPORTAL_NVD_MOCK')) {   // til tester uten nett
        $j = json_decode((string)@file_get_contents($mock), true);
        if (!is_array($j)) throw new RuntimeException('mock missing');
        return fgtv_parse($j);
    }
    $all = []; $start = 0; $per = 500;
    do {
        if ($start > 0) sleep($apiKey !== '' ? 1 : FGTV_PAUSE);
        [$code, $body] = fgtv_http(FGTV_API . '?virtualMatchString=' . rawurlencode('cpe:2.3:o:fortinet:fortios') . "&resultsPerPage=$per&startIndex=$start", $apiKey);
        if ($code !== 200) throw new RuntimeException("NVD answered HTTP $code" . ($code === 403 ? ' (rate limit – add an NVD API key in Security → Settings)' : ''));
        $j = json_decode($body, true);
        unset($body);
        if (!is_array($j) || !isset($j['vulnerabilities'])) throw new RuntimeException('Invalid response from NVD');
        $all = array_merge($all, fgtv_parse($j));
        $got = count((array)$j['vulnerabilities']);
        $total = (int)($j['totalResults'] ?? 0);
        unset($j);
        $start += $got;
    } while ($got > 0 && $start < $total && $start < 20000);
    if ($total > 0 && count($all) < $total / 2) throw new RuntimeException("NVD returned only part of the list ($start of $total)");
    $u = [];
    foreach ($all as $c) $u[$c['id']] = $c;
    return array_values($u);
}

function fgtv_http(string $url, string $apiKey): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60, CURLOPT_CONNECTTIMEOUT => 15, CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_USERAGENT => 'Link Portal', CURLOPT_HTTPHEADER => $apiKey !== '' ? ['apiKey: ' . $apiKey] : []]);
    $body = curl_exec($ch);
    if ($body === false) throw new RuntimeException('NVD: ' . curl_error($ch));
    return [(int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE), (string)$body];
}

/** Gjør NVD-svaret om til små poster: id, alvorlighet, poeng, tittel, rådgivning og lenker */
function fgtv_parse(array $j): array {
    $out = [];
    foreach ((array)($j['vulnerabilities'] ?? []) as $v) {
        $c = $v['cve'] ?? [];
        $id = (string)($c['id'] ?? '');
        if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $id) || ($c['vulnStatus'] ?? '') === 'Rejected') continue;
        $desc = '';
        foreach ((array)($c['descriptions'] ?? []) as $d) if (($d['lang'] ?? '') === 'en') { $desc = (string)$d['value']; break; }
        [$sev, $score] = fgtv_severity((array)($c['metrics'] ?? []));
        $advisory = ''; $refs = [];
        foreach ((array)($c['references'] ?? []) as $r) {
            $u = (string)($r['url'] ?? '');
            if (preg_match('#fortiguard\.(com|fortinet\.com)/psirt/(FG-IR-[0-9-]+)#i', $u, $m)) { $advisory = strtoupper($m[2]); $refs[] = $u; }
        }
        $refs[] = "https://nvd.nist.gov/vuln/detail/$id";
        $m = fgtv_ranges((array)($c['configurations'] ?? []));
        if (!$m) continue;   // FortiOS bare nevnt som plattform (ikke sårbar selv), eller uten versjonsinformasjon
        $out[] = ['id' => $id, 'm' => $m, 'sev' => $sev, 'score' => $score, 'desc' => str_cut($desc, 1500), 'adv' => $advisory,
                  'refs' => array_values(array_unique(array_slice($refs, 0, 4))), 'kev' => isset($c['cisaExploitAdd']),
                  'published' => (string)substr((string)($c['published'] ?? ''), 0, 10)];
    }
    return $out;
}

/** Versjonsintervaller for FortiOS fra NVDs configurations, bare cpeMatch merket som sårbar */
function fgtv_ranges(array $configs): array {
    $out = [];
    foreach ($configs as $cfg) foreach ((array)($cfg['nodes'] ?? []) as $node) foreach ((array)($node['cpeMatch'] ?? []) as $cm) {
        if (empty($cm['vulnerable'])) continue;
        $p = explode(':', (string)($cm['criteria'] ?? ''));
        if (($p[3] ?? '') !== 'fortinet' || ($p[4] ?? '') !== 'fortios') continue;
        $ver = (string)($p[5] ?? '*');
        if ($ver === '-' || $ver === '') continue;
        if ($ver !== '*') {
            if (($e = fgtv_num($ver)) === '') continue;
            $out[] = [$e, null, null, null, null];
            continue;
        }
        $r = [null];
        foreach (['versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding'] as $k) {
            if (!isset($cm[$k])) { $r[] = null; continue; }
            if (($n = fgtv_num((string)$cm[$k])) === '') continue 2;   // grense vi ikke forstår → hopp over heller enn å matche for bredt
            $r[] = $n;
        }
        if ($r[0] === null && $r[1] === null && $r[2] === null && $r[3] === null && $r[4] === null) continue;
        $out[] = $r;
    }
    return array_values(array_unique($out, SORT_REGULAR));
}

/** Alvorlighet: Fortinet (CNA) sin CVSS-vurdering foretrekkes, ellers NVD sin, nyeste CVSS-versjon først */
function fgtv_severity(array $metrics): array {
    foreach (['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30'] as $k) {
        $list = (array)($metrics[$k] ?? []);
        if (!$list) continue;
        usort($list, fn($a, $b) => [str_contains((string)($b['source'] ?? ''), 'fortinet'), ($b['type'] ?? '') === 'Primary']
                                   <=> [str_contains((string)($a['source'] ?? ''), 'fortinet'), ($a['type'] ?? '') === 'Primary']);
        $d = $list[0]['cvssData'] ?? [];
        $s = strtolower((string)($d['baseSeverity'] ?? ''));
        return [in_array($s, ['critical', 'high', 'medium', 'low'], true) ? $s : 'low', (float)($d['baseScore'] ?? 0)];
    }
    $v2 = $metrics['cvssMetricV2'][0] ?? null;
    if ($v2) { $s = strtolower((string)($v2['baseSeverity'] ?? 'medium')); return [in_array($s, ['high', 'medium', 'low'], true) ? $s : 'medium', (float)($v2['cvssData']['baseScore'] ?? 0)]; }
    return ['medium', 0.0];   // ikke vurdert ennå – regnes som middels til NVD har gitt poeng
}
