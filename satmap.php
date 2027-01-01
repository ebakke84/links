<?php
declare(strict_types=1);
// Link Portal – Starlink-kartet (Monitor → Starlink map).
// Serveren henter banedata fra CelesTrak i bakgrunnen (bin/satmap-fetch.php, linkportal-satmap.timer). Nettleseren får dem fra api.php?a=satmap
// og regner ut posisjonene selv (satmap.js). CelesTrak tillater én henting per oppdatering og sperrer adresser som henter for ofte:
// https://celestrak.org/usage-policy.php – derfor hentes det aldri fra nettleseren eller når noen åpner siden.

const SAT_URL       = 'https://celestrak.org/NORAD/elements/gp.php?GROUP=starlink&FORMAT=csv';
const SAT_FRESH     = 3 * 3600;    // tid mellom hentingene
const SAT_ERR_WAIT  = 6 * 3600;    // etter en feil
const SAT_MIN_WAIT  = 2 * 3600;    // korteste tid mellom to hentinger, også for «Fetch now»
const SAT_MAX_BYTES = 20 << 20;
const SAT_FILE      = 'satmap.csv.gz';   // bare kolonnene kartet trenger
const SAT_COLS      = ['OBJECT_NAME', 'OBJECT_ID', 'EPOCH', 'MEAN_MOTION', 'ECCENTRICITY', 'INCLINATION', 'RA_OF_ASC_NODE', 'ARG_OF_PERICENTER', 'MEAN_ANOMALY', 'NORAD_CAT_ID', 'BSTAR', 'MEAN_MOTION_DOT', 'MEAN_MOTION_DDOT'];
const SAT_PLACES    = 8;

/** @return array{on:bool, min:int, places:list<array{name:string,lat:float,lon:float}>} */
function sat_settings(): array {
    $s = (array)setting('satmap', []);
    return ['on' => (bool)($s['on'] ?? true), 'min' => max(5, min(60, (int)($s['min'] ?? 25))), 'places' => sat_places_clean($s['places'] ?? [])];
}
/** Steder med to desimaler (rundt 1 km). Forsiden har ingen innlogging, og kartet trenger ikke mer. */
function sat_places_clean($in): array {
    $out = [];
    foreach ((array)$in as $p) {
        if (!is_array($p)) continue;
        $la = str_replace(',', '.', trim((string)($p['lat'] ?? ''))); $lo = str_replace(',', '.', trim((string)($p['lon'] ?? '')));
        if (!is_numeric($la) || !is_numeric($lo) || abs((float)$la) > 90 || abs((float)$lo) > 180) continue;
        $out[] = ['name' => str_cut(trim((string)($p['name'] ?? '')), 40) ?: 'Place ' . (count($out) + 1), 'lat' => round((float)$la, 2), 'lon' => round((float)$lo, 2)];
        if (count($out) >= SAT_PLACES) break;
    }
    return $out;
}
/** Leser stedene slik de skrives i Admin: én per linje, «navn, bredde, lengde». Kaster feil med linjen som er gal. */
function sat_places_parse(string $txt): array {
    $rows = [];
    foreach (preg_split('/\R/', $txt) as $l) {
        if (trim($l) === '') continue;
        if (!preg_match('/^(.*?)[,;]\s*(-?\d{1,2}(?:\.\d+)?)\s*[,;]\s*(-?\d{1,3}(?:\.\d+)?)\s*$/u', $l, $m) || abs((float)$m[2]) > 90 || abs((float)$m[3]) > 180)
            throw new RuntimeException('Write each place as: name, latitude, longitude. Not understood: ' . str_cut(trim($l), 60));
        $rows[] = ['name' => $m[1], 'lat' => $m[2], 'lon' => $m[3]];
    }
    if (count($rows) > SAT_PLACES) throw new RuntimeException('At most ' . SAT_PLACES . ' places.');
    return sat_places_clean($rows);
}
function sat_state(): array { return read_json('satmap.json', []) + ['t' => 0, 'tried' => 0, 'n' => 0, 'error' => '']; }

/** Fra CelesTraks CSV til bare kolonnene kartet trenger. Kaster feil når innholdet ikke er banedata. @return array{0:string,1:int} */
function sat_convert(string $csv): array {
    $f = fopen('php://temp', 'r+'); fwrite($f, preg_replace('/^\xEF\xBB\xBF/', '', $csv)); rewind($f);
    $head = fgetcsv($f, null, ',', '"', '');
    $ix = []; foreach (SAT_COLS as $c) { $i = array_search($c, (array)$head, true); if ($i === false) throw new RuntimeException('Unexpected answer from CelesTrak'); $ix[] = $i; }
    $out = implode(',', SAT_COLS) . "\n"; $n = 0;
    while (($r = fgetcsv($f, null, ',', '"', '')) !== false) {
        $v = array_map(fn($i) => (string)($r[$i] ?? ''), $ix);
        // Navn og id vises i nettleseren, resten er tall: slipp bare gjennom det som ser riktig ut
        if (!preg_match('/^[\w \-\[\]().]{1,40}$/', $v[0]) || !preg_match('/^[\w\-]{0,15}$/', $v[1]) || !preg_match('/^\d{4}-\d\d-\d\dT[\d:.]+$/', $v[2])) continue;
        foreach (array_slice($v, 3) as $x) if (!is_numeric($x)) continue 2;
        $out .= implode(',', $v) . "\n"; $n++;
    }
    fclose($f);
    if ($n < 100) throw new RuntimeException("Too few satellites in the answer from CelesTrak ($n)");
    return [$out, $n];
}
function sat_download(): string {
    if (getenv('LINKPORTAL_FGT_MOCK') === '1') return sat_mock();
    if (!function_exists('curl_init')) throw new RuntimeException('The PHP extension curl is missing.');
    $ch = curl_init(SAT_URL);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => 60,
        CURLOPT_ENCODING => '', CURLOPT_USERAGENT => 'LinkPortal', CURLOPT_NOPROGRESS => false, CURLOPT_PROGRESSFUNCTION => fn($c, $t, $n) => $n > SAT_MAX_BYTES ? 1 : 0]);
    $b = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE); $e = curl_error($ch); curl_close($ch);
    if ($b === false) throw new RuntimeException('No contact with CelesTrak: ' . $e);
    if ($code !== 200) throw new RuntimeException("CelesTrak answered HTTP $code" . ($code === 403 ? ' (the address may be blocked for fetching too often)' : ''));
    return (string)$b;
}
/** Henter når det er tid for det. $force hopper over ventetiden, men aldri under SAT_MIN_WAIT etter en vellykket henting. */
function sat_run(bool $force = false, ?callable $get = null, ?int $now = null): string {
    $now ??= time();
    if (!sat_settings()['on']) return 'off';
    $lock = fopen(data_file('satmap.lock'), 'c');
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) return 'busy';
    $s = sat_state(); $have = is_file(data_file(SAT_FILE));
    if ($have && $now - $s['t'] < ($force ? SAT_MIN_WAIT : SAT_FRESH - 600)) return 'fresh';
    if ($force && $now - $s['tried'] < 600 && $s['error'] !== '') return 'waiting';
    if (!$force && $s['error'] !== '' && $now - $s['tried'] < SAT_ERR_WAIT) return 'waiting';
    $was = $s['error'];
    // Skrives før hentingen: stoppes jobben midt i, prøves det ikke igjen med en gang
    write_json('satmap.json', ['tried' => $now, 'error' => 'The fetch was interrupted'] + $s);
    try {
        [$csv, $n] = sat_convert($get ? $get() : sat_download());
        $f = data_file(SAT_FILE); $z = gzencode($csv, 6);
        if (file_put_contents("$f.new", $z) !== strlen($z) || !rename("$f.new", $f)) throw new RuntimeException('The data could not be saved');
        write_json('satmap.json', ['t' => $now, 'tried' => $now, 'n' => $n, 'error' => '']);
        if ($was !== '') lplog('starlink', 'ok', "Starlink map: orbital data are updated again ($n satellites)");
        return "$n satellites";
    } catch (Throwable $e) {
        write_json('satmap.json', ['tried' => $now, 'error' => str_cut($e->getMessage(), 200)] + $s);
        if ($was === '') lplog('starlink', 'warn', 'Starlink map: ' . $e->getMessage() . '. Trying again in 6 hours');
        throw $e;
    }
}

/** Simulert konstellasjon for utvikling og tester: fem baneskall med samme nummerserier som de ekte */
function sat_mock(int $n = 9000): string {
    $out = implode(',', SAT_COLS) . "\n"; $ep = gmdate('Y-m-d\TH:i:s', time() - 7200) . '.000000';
    foreach ([[1000, 53.05, 15.06, .05], [3000, 53.2, 15.09, .28], [30000, 43.0, 15.2, .45], [36000, 97.6, 15.1, .1], [11000, 53.1, 15.6, .11], [40000, 30.5, 15.3, .01]] as [$from, $inc, $mm, $part]) {
        $k = (int)($n * $part); $planes = max(1, (int)round(sqrt($k * 2)));
        for ($i = 0; $i < $k; $i++) {
            $p = $i % $planes;
            $out .= sprintf("STARLINK-%d%s,2025-%03dA,%s,%.6f,.0001,%.2f,%.3f,90,%.3f,%d,.0001,.00001,0\n", $from + $i, $from === 11000 ? ' [DTC]' : '', 1 + $p % 300, $ep, $mm, $inc,
                fmod($p * 360 / $planes, 360), fmod(intdiv($i, $planes) * 360 / max(1, $k / $planes) + $p * 13.7, 360), 50000 + $from + $i);
        }
    }
    return $out;
}
