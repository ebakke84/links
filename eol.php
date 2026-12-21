<?php
// Link Portal – livssyklus (End of Life) fra endoflife.date
//
// Henter støttedatoer én gang i uka for operativsystemene agentene rapporterer og FortiOS på brannmurene.
// Brukes av agent_eol() (agents.php) og FortiOS-kilden (sources/fortinet.php). Uten data (første uke, ingen
// nettilgang, endoflife.date nede) brukes den innebygde tabellen AGENT_EOL i agents.php som før.
// Bare produktnavnet sendes (f.eks. «ubuntu») – ingenting om maskinene.
declare(strict_types=1);

const EOL_API      = 'https://endoflife.date/api/v1/products/';
const EOL_FILE     = 'eol.json';
const EOL_TTL      = 7 * 86400;
const EOL_PRODUCTS = ['ubuntu', 'debian', 'rhel', 'rocky-linux', 'almalinux', 'windows', 'windows-server', 'fortios', 'proxmox-ve'];
// Funn: utløpt = høy, innen 90 dager = middels, innen 180 dager = lav
const EOL_WARN = [[0, 'high'], [90, 'medium'], [180, 'low']];

function eol_data(bool $reload = false): array {
    static $c = null;
    if ($reload) $c = null;
    return $c ??= (array)read_json(EOL_FILE, []);
}
function eol_enabled(): bool {
    return !function_exists('sec_settings') || !empty(sec_settings()['feeds']['eol'] ?? true);
}

/** Hent alle produktene (høyst én gang i uka). Feiler ett produkt, beholdes forrige data for det. */
function eol_refresh(bool $force = false): string {
    $d = eol_data();
    if (!$force && ($d['fetched'] ?? 0) > time() - EOL_TTL) return 'fresh';
    $ok = []; $err = [];
    $prod = (array)($d['products'] ?? []);
    foreach (EOL_PRODUCTS as $p) {
        try { $prod[$p] = eol_fetch($p); $ok[] = $p; }
        catch (Throwable $e) { $err[] = "$p: " . $e->getMessage(); }
    }
    write_json(EOL_FILE, ['fetched' => $ok ? time() : (int)($d['fetched'] ?? 0), 'products' => $prod, 'error' => $err ? str_cut(implode(' · ', $err), 300) : '',
                          'error_at' => $err ? time() : 0]);
    eol_data(true);
    if ($err && !$ok) throw new RuntimeException(implode(' · ', $err));
    return count($ok) . ' products' . ($err ? ' · failed: ' . implode(', ', array_map(fn($x) => strtok($x, ':'), $err)) : '');
}

/** Én produkt: [syklus => ['eol' => dato|null, 'is_eol' => bool, 'eoes' => dato|null, 'latest' => versjon]] */
function eol_fetch(string $product): array {
    if ($mock = getenv('LINKPORTAL_EOL_MOCK')) {
        $j = json_decode((string)@file_get_contents("$mock/$product.json"), true);
        if (!is_array($j)) throw new RuntimeException('mock missing');
    } else {
        $ch = curl_init(EOL_API . rawurlencode($product));
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_USERAGENT => 'Link Portal', CURLOPT_HTTPHEADER => ['Accept: application/json']]);
        $body = curl_exec($ch);
        if ($body === false) throw new RuntimeException(curl_error($ch));
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($code !== 200) throw new RuntimeException("HTTP $code");
        $j = json_decode((string)$body, true);
        if (!is_array($j)) throw new RuntimeException('invalid JSON');
    }
    // v1: {result: {releases: [...]}} – tåler også v0 (liste med cycle/eol)
    $rel = $j['result']['releases'] ?? (array_is_list($j) ? $j : []);
    $date = fn($v) => is_string($v) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $v) ? $v : null;
    $out = [];
    foreach ($rel as $r) {
        if (!is_array($r)) continue;
        $name = strtolower((string)($r['name'] ?? $r['cycle'] ?? ''));
        if ($name === '') continue;
        $eol = $date($r['eolFrom'] ?? $r['eol'] ?? null);
        $isEol = isset($r['isEol']) ? (bool)$r['isEol'] : (($r['eol'] ?? null) === true || ($eol !== null && $eol < date('Y-m-d')));
        $out[$name] = ['eol' => $eol, 'is_eol' => $isEol,
                       'eoes' => $date($r['eoesFrom'] ?? $r['extendedSupport'] ?? null), 'latest' => (string)($r['latest']['name'] ?? $r['latest'] ?? '')];
    }
    if (!$out) throw new RuntimeException('no releases in the answer');
    return $out;
}

/**
 * Finn produkt og syklus for et operativsystem ut fra agentens metadata.
 * Returnerer [produkt, syklus] eller null.
 */
function eol_os_cycle(array $m): ?array {
    $fam = $m['os_family'] ?? ''; $id = strtolower((string)($m['os_id'] ?? '')); $ver = (string)($m['os_version'] ?? ''); $name = (string)($m['os_name'] ?? '');
    if ($fam === 'windows') {
        $build = (int)($m['os_build'] ?? 0);
        if (stripos($name, 'server') !== false) {
            $srv = [9200 => '2012', 9600 => '2012-r2', 14393 => '2016', 17763 => '2019', 20348 => '2022', 26100 => '2025'][$build] ?? null;
            return $srv ? ['windows-server', $srv] : null;
        }
        $rel = [19044 => '10-21h2', 19045 => '10-22h2', 22000 => '11-21h2', 22621 => '11-22h2', 22631 => '11-23h2', 26100 => '11-24h2', 26200 => '11-25h2'][$build] ?? null;
        if (!$rel) return null;
        return ['windows', $rel . (preg_match('/enterprise|education|iot/i', $name) ? '-e' : '-w')];
    }
    $major = preg_match('/^(\d+)/', $ver, $mm) ? $mm[1] : '';
    return match ($id) {
        'ubuntu'    => preg_match('/^\d+\.\d+/', $ver, $u) ? ['ubuntu', $u[0]] : null,
        'debian'    => $major !== '' ? ['debian', $major] : null,
        'rhel'      => $major !== '' ? ['rhel', $major] : null,
        'rocky'     => $major !== '' ? ['rocky-linux', $major] : null,
        'almalinux' => $major !== '' ? ['almalinux', $major] : null,
        default     => null,
    };
}

/** Oppslag: ['date' => Y-m-d, 'ts', 'eoes' => Y-m-d|null, 'src' => 'endoflife.date', 'product', 'cycle'] eller null */
function eol_lookup(string $product, string $cycle): ?array {
    if (!eol_enabled()) return null;
    $r = eol_data()['products'][$product][strtolower($cycle)] ?? null;
    if (!$r) return null;
    $date = $r['eol'];
    if ($date === null && !$r['is_eol']) return null;           // ingen dato og ikke utløpt: ukjent slutt
    $date ??= date('Y-m-d', time() - 86400);
    return ['date' => $date, 'ts' => strtotime($date . ' 23:59:59'), 'eoes' => $r['eoes'], 'src' => 'endoflife.date', 'product' => $product, 'cycle' => $cycle];
}

/** Alvorlighet og antall dager igjen, eller null når det er mer enn 180 dager igjen */
function eol_severity(int $ts): ?array {
    $left = (int)floor(($ts - time()) / 86400);
    foreach (EOL_WARN as [$days, $sev]) if ($left < $days) return [$sev, $left];
    return null;
}

/** Ferdig tekst til funn: tittel, detalj og løsning */
function eol_finding_text(string $what, array $e, int $left): array {
    $when = date('d.m.Y', $e['ts']);
    $title = $left < 0 ? "$what no longer gets security updates" : "Support for $what ends in $left day" . ($left === 1 ? '' : 's');
    $detail = $left < 0 ? "Support ended $when." : "Support ends $when.";
    if (!empty($e['eoes']) && ($e['product'] ?? '') === 'ubuntu') $detail .= ' Ubuntu Pro (ESM) extends security updates until ' . date('d.m.Y', strtotime($e['eoes'])) . '.';
    elseif (!empty($e['eoes'])) $detail .= ' Extended support until ' . date('d.m.Y', strtotime($e['eoes'])) . '.';
    $detail .= ' Source: ' . ($e['src'] ?? 'built-in table') . '.';
    $fix = $left < 0 ? 'Upgrade to a supported version' . (($e['product'] ?? '') === 'ubuntu' ? ', or enable Ubuntu Pro (ESM).' : ' (or buy extended support where it exists).') : 'Plan an upgrade before support ends.';
    return [$title, $detail, $fix];
}
