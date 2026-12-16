<?php
// Link Portal – kjente sårbarheter i FortiOS-versjonen på hver FortiGate
//
// Versjonen leses fra SNMP (fgt-collect lagrer den i fgt-hist/<id>/state.json). For hver unike versjon
// spør vi NVD hvilke CVE-er som gjelder akkurat den versjonen (cpeName + isVulnerable – tar hensyn til
// versjonsintervaller i Fortinets/NVDs data). Svaret lagres i fgt-vulns.json og hentes på nytt én gang i døgnet.
// Selve funnene lages av sources/fortinet.php, så de får KEV/EPSS, frister, godkjenning og varsler som alt annet.
declare(strict_types=1);
require_once __DIR__ . '/fortigate.php';

const FGTV_FILE   = 'fgt-vulns.json';
const FGTV_TTL    = 86400;          // hent hver versjon på nytt etter et døgn
const FGTV_API    = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const FGTV_PAUSE  = 6;              // sekunder mellom kall uten API-nøkkel (NVD: 5 kall per 30 s)

/** Normalisert FortiOS-versjon («v7.4.3,build2573,240201 (GA.F)» → «7.4.3»), eller '' */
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

function fgtv_data(bool $reload = false): array {
    static $c = null;
    if ($reload) $c = null;
    return $c ??= (array)read_json(FGTV_FILE, []);
}
function fgtv_for(string $version): ?array { return fgtv_data()['versions'][$version] ?? null; }

/** Hent CVE-er for versjoner som mangler eller er eldre enn et døgn. Returnerer en kort status for loggen. */
function fgtv_refresh(bool $force = false): string {
    $want = array_unique(array_filter(array_column(fgtv_devices(), 'version')));
    if (!$want) return 'no FortiGates with a known version';
    $key = nvd_key();
    $have = fgtv_data()['versions'] ?? [];
    $done = []; $err = [];
    foreach ($want as $v) {
        if (!$force && isset($have[$v]) && ($have[$v]['fetched'] ?? 0) > time() - FGTV_TTL && empty($have[$v]['error'])) continue;
        if ($done || $err) sleep($key !== '' ? 1 : FGTV_PAUSE);
        try {
            $cves = fgtv_fetch($v, $key);
            update_json(FGTV_FILE, function ($d) use ($v, $cves) {
                $d['versions'][$v] = ['fetched' => time(), 'cves' => $cves];
                return $d;
            });
            $done[] = "$v: " . count($cves);
        } catch (Throwable $e) {
            // Behold forrige svar – funnene skal ikke forsvinne fordi NVD ikke svarte
            update_json(FGTV_FILE, function ($d) use ($v, $e) {
                $d['versions'][$v] = ($d['versions'][$v] ?? ['fetched' => 0, 'cves' => []]) + [];
                $d['versions'][$v]['error'] = str_cut($e->getMessage(), 300);
                $d['versions'][$v]['error_at'] = time();
                return $d;
            });
            $err[] = "$v: " . $e->getMessage();
        }
    }
    fgtv_data(true);
    if ($err) throw new RuntimeException(implode(' · ', $err));
    return $done ? 'FortiOS ' . implode(', ', $done) . ' CVEs' : 'fresh';
}

/** Spør NVD om CVE-er der FortiOS $version er sårbar */
function fgtv_fetch(string $version, string $apiKey = ''): array {
    if ($mock = getenv('LINKPORTAL_NVD_MOCK')) {   // til tester uten nett
        $j = json_decode((string)@file_get_contents($mock), true);
        if (!is_array($j)) throw new RuntimeException('mock missing');
        return fgtv_parse($j);
    }
    $cpe = "cpe:2.3:o:fortinet:fortios:$version:*:*:*:*:*:*:*";
    $all = [];
    foreach ([['cpeName' => $cpe, 'isVulnerable' => null], ['virtualMatchString' => "cpe:2.3:o:fortinet:fortios:$version"]] as $i => $q) {
        $start = 0;
        do {
            $qs = [];
            foreach ($q + ['resultsPerPage' => 2000, 'startIndex' => $start] as $k => $val) $qs[] = $val === null ? $k : $k . '=' . rawurlencode((string)$val);
            [$code, $body] = fgtv_http(FGTV_API . '?' . implode('&', $qs), $apiKey);
            // 404 = versjonen finnes ikke i CPE-ordboka ennå → prøv bredere søk (virtualMatchString)
            if ($code === 404 && $i === 0) { sleep($apiKey !== '' ? 1 : FGTV_PAUSE); continue 2; }
            if ($code !== 200) throw new RuntimeException("NVD answered HTTP $code" . ($code === 403 ? ' (rate limit – add an NVD API key in Security → Settings)' : ''));
            $j = json_decode($body, true);
            if (!is_array($j) || !isset($j['vulnerabilities'])) throw new RuntimeException('Invalid response from NVD');
            $all = array_merge($all, fgtv_parse($j));
            $start += (int)($j['resultsPerPage'] ?? 2000);
            $more = $start < (int)($j['totalResults'] ?? 0);
            if ($more) sleep($apiKey !== '' ? 1 : FGTV_PAUSE);
        } while ($more && $start < 10000);
        if ($all || $i > 0) break;   // ingen treff på cpeName (f.eks. helt ny versjon) → prøv bredere søk
        sleep($apiKey !== '' ? 1 : FGTV_PAUSE);
    }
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
        $out[] = ['id' => $id, 'sev' => $sev, 'score' => $score, 'desc' => str_cut($desc, 1500), 'adv' => $advisory,
                  'refs' => array_values(array_unique(array_slice($refs, 0, 4))), 'kev' => isset($c['cisaExploitAdd']),
                  'published' => (string)substr((string)($c['published'] ?? ''), 0, 10)];
    }
    return $out;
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
