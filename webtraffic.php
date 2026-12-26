<?php
// Link Portal – webtrafikk fra tilgangsloggene til nginx, Apache og IIS på maskinene med agent (v17+).
//
// Agenten leser nye logglinjer hvert minutt og sender et sammendrag (format under). Her legges det i en egen database (web.db),
// adressene får land og nettverk (geoip.php), og hver nettside får en status. Problemer går inn i health_problems(), så varsling,
// «Needs a look» og Ignore virker som for resten av helsen.
//
//   @web ID
//   S  nr tjener fil navn,navn                       loggene agenten leser
//   M  nr vert minutt treff adresser 4xx 404 5xx byte ms-sum ms-antall angrep roboter
//   K  nr vert time kode treff          A  nr vert time angrepstype treff
//   I  nr vert time adresse treff 4xx 5xx byte angrep mest-per-minutt
//   P  nr vert time side treff 4xx 5xx byte ms-sum ms-antall
//   D  nr vert 10-min adresse kode metode side angrepstype treff byte
//   E  nr missing|format|cut|slow       B  nr uleste-linjer linjer
//   @end
// Adresser og sider slettes etter WT_DAYS_DEFAULT dager (kan endres), summene uten adresser etter 90.
declare(strict_types=1);
require_once __DIR__ . '/geoip.php';

const WT_DB           = 'web.db';
const WT_VERSION      = 1;
const WT_AGENT        = 17;
const WT_DAYS         = [3, 7, 14, 30];
const WT_DAYS_DEFAULT = 14;
const WT_SUM_DAYS     = 90;
const WT_MIN_KEEP     = 50 * 3600;                  // ett tall per minutt så lenge
const WT_MAX_LINES    = 80000;
const WT_MAX_BYTES    = 1 << 30;                    // blir databasen større, slettes de eldste adressene først
const WT_FLOOD        = 600;                        // forespørsler i minuttet fra én adresse
const WT_KINDS = [
    'leak'  => ['Sensitive file answered', 'dn', 'The web server answered 200 on a file that should never be public, such as .env, .git or a database copy. Open the address yourself and check what it shows.'],
    'rce'   => ['Command injection', 'wn', 'Attempts to make the server run commands (Log4Shell, PHP and shell injection).'],
    'sqli'  => ['SQL injection', 'wn', 'Attempts to reach the database through the address.'],
    'trav'  => ['File access', 'wn', 'Attempts to read files outside the website, such as /etc/passwd.'],
    'xss'   => ['Script injection', 'wn', 'Attempts to add scripts to a page through the address.'],
    'login' => ['Login attempts', 'wn', 'Posts to login pages and wrong passwords. A few are normal users; many from one address is guessing.'],
    'probe' => ['Searching for weak spots', '', 'Requests for pages that scanners look for, such as wp-login, phpMyAdmin and .env. Every public server gets these all day.'],
    'scan'  => ['Known scanning tools', '', 'Programs that identify themselves as a scanner, such as Nikto, Nuclei or sqlmap.'],
];
const WT_STATUS = ['attack' => ['Possible attack', 'gone'], 'fail' => ['Failing', 'gone'], 'stopped' => ['Stopped', 'gone'], 'high' => ['Unusual traffic', 'warn'], 'ok' => ['In use', 'ok-t'], 'quiet' => ['Quiet', ''], 'off' => ['Not read', '']];

function wt_db(): PDO {
    static $db = null;
    if ($db) return $db;
    $f = data_file(WT_DB); $new = !is_file($f);
    $db = new PDO('sqlite:' . $f, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    if ($new) @chmod($f, 0600);
    foreach (['busy_timeout = 15000', 'journal_mode = WAL', 'synchronous = NORMAL'] as $p) $db->exec("PRAGMA $p");
    if ((int)$db->query('PRAGMA user_version')->fetchColumn() < 1) {
        $db->exec('BEGIN IMMEDIATE');
        foreach ([
            'site (id TEXT PRIMARY KEY, agent TEXT NOT NULL, srv TEXT, file TEXT, host TEXT, label TEXT, names TEXT, first INTEGER, last INTEGER DEFAULT 0, seen INTEGER, err TEXT DEFAULT \'\', bad INTEGER DEFAULT 0, lines INTEGER DEFAULT 0)',
            'mi (site TEXT, t INTEGER, h INTEGER, u INTEGER, e4 INTEGER, nf INTEGER, e5 INTEGER, b INTEGER, ms REAL, mn INTEGER, a INTEGER, r INTEGER, PRIMARY KEY (site, t)) WITHOUT ROWID',
            'hr (site TEXT, t INTEGER, h INTEGER, u INTEGER, e4 INTEGER, nf INTEGER, e5 INTEGER, b INTEGER, ms REAL, mn INTEGER, a INTEGER, r INTEGER, PRIMARY KEY (site, t)) WITHOUT ROWID',
            'code (site TEXT, t INTEGER, k INTEGER, h INTEGER, PRIMARY KEY (site, t, k)) WITHOUT ROWID',
            'kind (site TEXT, t INTEGER, k TEXT, h INTEGER, PRIMARY KEY (site, t, k)) WITHOUT ROWID',
            'geo (site TEXT, t INTEGER, k TEXT, h INTEGER, a INTEGER, PRIMARY KEY (site, t, k)) WITHOUT ROWID',
            'ip (site TEXT, t INTEGER, ip TEXT, cc TEXT, asn INTEGER, h INTEGER, e4 INTEGER, e5 INTEGER, b INTEGER, a INTEGER, pk INTEGER, PRIMARY KEY (site, t, ip)) WITHOUT ROWID',
            'page (site TEXT, t INTEGER, p TEXT, h INTEGER, e4 INTEGER, e5 INTEGER, b INTEGER, ms REAL, mn INTEGER, PRIMARY KEY (site, t, p)) WITHOUT ROWID',
            'det (site TEXT, t INTEGER, ip TEXT, c INTEGER, m TEXT, p TEXT, k TEXT, h INTEGER, b INTEGER, PRIMARY KEY (site, t, ip, c, m, p, k)) WITHOUT ROWID',
            'org (asn INTEGER PRIMARY KEY, n TEXT)',
            'batch (agent TEXT, id TEXT, t INTEGER, PRIMARY KEY (agent, id)) WITHOUT ROWID',
        ] as $t) $db->exec("CREATE TABLE IF NOT EXISTS $t");
        $db->exec('CREATE INDEX IF NOT EXISTS ip_ip ON ip (ip)'); $db->exec('CREATE INDEX IF NOT EXISTS det_ip ON det (ip)');
        $db->exec('PRAGMA user_version = ' . WT_VERSION); $db->exec('COMMIT');
    }
    return $db;
}
function wt_all(string $sql, array $p = []): array { $s = wt_db()->prepare($sql); $s->execute($p); return $s->fetchAll(); }
function wt_one(string $sql, array $p = []): array { return wt_all($sql, $p)[0] ?? []; }
function wt_days(): int { $d = (int)setting('web_days', WT_DAYS_DEFAULT); return in_array($d, WT_DAYS, true) ? $d : WT_DAYS_DEFAULT; }

// ---------- På og av ----------
function wt_want(array $a): bool { return !empty($a['web']); }
function wt_set(string $id, bool $on): void {
    agents_update(function ($d) use ($id, $on) { if (isset($d['agents'][$id])) { if ($on) $d['agents'][$id]['web'] = time(); else unset($d['agents'][$id]['web']); } return $d; });
    if (!$on) @unlink(data_file(wt_state_file($id)));
}
/** Slett alt om én maskin (når agenten slettes, eller fra siden) */
function wt_forget(string $id): void {
    @unlink(data_file(wt_state_file($id)));
    if (!is_file(data_file(WT_DB))) return;
    $db = wt_db(); $db->exec('BEGIN IMMEDIATE');
    foreach (['mi', 'hr', 'code', 'kind', 'geo', 'ip', 'page', 'det'] as $t) $db->prepare("DELETE FROM $t WHERE site IN (SELECT id FROM site WHERE agent = ?)")->execute([$id]);
    foreach (['site', 'batch'] as $t) $db->prepare("DELETE FROM $t WHERE agent = ?")->execute([$id]);
    $db->exec('COMMIT');
}
/** Beskjeden til en agent portalen kobler til, når den ikke gjør det portalen vil: «LPC1 id web on|off utløper mac» */
function wt_pull_body(array $a, ?array $c): string {
    $st = (string)($c['web'] ?? '');
    if ((int)($c['version'] ?? 0) < WT_AGENT || !in_array($st, ['on', 'off'], true) || ($st === 'on') === wt_want($a)) return '';
    $l = 'LPC1 ' . bin2hex(random_bytes(8)) . ' web ' . (wt_want($a) ? 'on' : 'off') . ' ' . (time() + 900);
    return "$l " . hash_hmac('sha256', $l, pull_key($a['pull']['secret'], 'act')) . "\n";
}

// ---------- Mottak ----------
/** Skill livstegnet fra sammendragene: [livstegn, [[id, linjer], …]] */
function wt_split(string $raw): array {
    $p = strpos("\n$raw", "\n@web "); if ($p === false) return [$raw, []];
    $out = [];
    foreach (explode("\n@web ", "\n" . substr($raw, $p)) as $i => $x) {
        // Uten regulære uttrykk over hele teksten: den kan være på flere MB
        $nl = strpos($x, "\n"); $end = strpos($x, "\n@end");
        if ($i === 0 || !$nl || $end === false || $end < $nl || !preg_match('/^\d{1,12}-\d{1,6}$/', $bid = rtrim(substr($x, 0, $nl)))) continue;
        $out[] = [$bid, substr($x, $nl + 1, max(0, $end - $nl - 1))];
    }
    return [substr($raw, 0, $p), $out];
}
/** Lagre ett sammendrag. false når det alt er lagret. */
function wt_store(array $a, string $bid, string $txt, ?int $now = null): bool {
    $now ??= time(); $aid = (string)$a['id']; $db = wt_db();
    $log = $sites = $geo = []; $flood = [];
    $num = fn($v) => max(0, min(PHP_INT_MAX >> 12, (int)(float)$v));
    $db->exec('BEGIN IMMEDIATE');
    try {
        $q = $db->prepare('INSERT OR IGNORE INTO batch (agent, id, t) VALUES (?, ?, ?)'); $q->execute([$aid, $bid, $now]);
        if (!$q->rowCount()) { $db->exec('COMMIT'); return false; }
        $up = function (string $t, array $key, array $sum) use ($db) {
            $c = array_merge($key, $sum);
            return $db->prepare("INSERT INTO $t (" . implode(',', $c) . ') VALUES (' . implode(',', array_fill(0, count($c), '?')) . ') ON CONFLICT (' . implode(',', array_diff($key, ['cc', 'asn'])) . ') DO UPDATE SET ' . implode(',', array_map(fn($x) => $x === 'pk' ? 'pk = max(pk, excluded.pk)' : "$x = $x + excluded.$x", $sum)));
        };
        $cols = ['h', 'u', 'e4', 'nf', 'e5', 'b', 'ms', 'mn', 'a', 'r'];
        $sM = $up('mi', ['site', 't'], $cols); $sH = $up('hr', ['site', 't'], $cols); $sK = $up('code', ['site', 't', 'k'], ['h']); $sA = $up('kind', ['site', 't', 'k'], ['h']); $sG = $up('geo', ['site', 't', 'k'], ['h', 'a']);
        $sI = $up('ip', ['site', 't', 'ip', 'cc', 'asn'], ['h', 'e4', 'e5', 'b', 'a', 'pk']); $sP = $up('page', ['site', 't', 'p'], ['h', 'e4', 'e5', 'b', 'ms', 'mn']); $sD = $up('det', ['site', 't', 'ip', 'c', 'm', 'p', 'k'], ['h', 'b']);
        $sO = $db->prepare('INSERT INTO org (asn, n) VALUES (?, ?) ON CONFLICT (asn) DO UPDATE SET n = excluded.n');
        $sS = $db->prepare('INSERT INTO site (id, agent, srv, file, host, label, names, first, seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET srv = excluded.srv, label = excluded.label, names = excluded.names, seen = excluded.seen, err = \'\', bad = 0, lines = 0');
        $site = function (string $n, string $host) use (&$sites, &$log, $aid, $sS, $now): ?string {
            if (!isset($log[$n]) || count($sites) >= 500) return null;
            if (isset($sites["$n|$host"])) return $sites["$n|$host"];
            [$srv, $file, $names] = $log[$n]; $nl = array_values(array_filter(explode(',', $names)));
            $base = basename(str_replace('\\', '/', $file));
            $label = $host === '*' ? "Other names ($base)" : ($host !== '' ? $host : ($nl ? $nl[0] . (count($nl) > 1 && !wt_same($nl) ? ' +' . (count($nl) - 1) : '') : $base));
            // Samme nettside i flere logger (for eksempel en egen for /api): vis hvilken
            if (count(array_filter($log, fn($x) => explode(',', $x[2])[0] === ($nl[0] ?? null))) > 1) $label .= " ($base)";
            $id = substr(sha1("$aid|$file|$host"), 0, 12); $sS->execute([$id, $aid, $srv, $file, $host, $label, $names, $now, $now]);
            return $sites["$n|$host"] = $id;
        };
        $i = 0; $orgs = []; $note = []; $lastHit = []; $uh = [];
        for ($l = strtok($txt, "\n"); $l !== false && $i++ < WT_MAX_LINES; $l = strtok("\n")) {
            $f = explode("\t", (string)preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', $l)); $ty = $f[0];
            if ($ty === 'S' && count($f) >= 5) { if (count($log) < 200) $log[$f[1]] = [str_cut($f[2], 20), str_cut($f[3], 250), str_cut($f[4], 1500)]; continue; }
            if ($ty === 'E' && count($f) === 3) { $note[$f[1]] = $f[2]; continue; }
            if ($ty === 'B' && count($f) === 4) { $note["b{$f[1]}"] = [$num($f[2]), $num($f[3])]; continue; }
            if (count($f) < 6 && !($ty === 'K' || $ty === 'A') || !isset($f[4])) continue;
            $t = (int)$f[3]; if ($t < $now - 3 * 86400 || $t > $now + 7200) continue;
            $h = $t - $t % 3600; $host = preg_match('/^[a-z0-9._*-]{0,200}$/', $f[2]) ? $f[2] : '*';
            if (!($s = $site($f[1], $host))) continue;
            switch ($ty) {
                case 'M':
                    if (count($f) !== 14) break;
                    $v = array_map($num, array_slice($f, 4)); $t -= $t % 60;
                    $sM->execute([$s, $t, ...$v]); $v[1] = 0; $sH->execute([$s, $h, ...$v]); $lastHit[$s] = max($lastHit[$s] ?? 0, $t); break;
                case 'K': if (preg_match('/^[1-5]\d\d$/', $f[4])) $sK->execute([$s, $h, (int)$f[4], $num($f[5] ?? 0)]); break;
                case 'A': if (isset(WT_KINDS[$f[4]])) $sA->execute([$s, $h, $f[4], $num($f[5] ?? 0)]); break;
                case 'I':
                    if (count($f) !== 11) break;
                    $ip = $f[4]; if ($ip !== '*' && !filter_var($ip, FILTER_VALIDATE_IP)) break;
                    $g = $geo[$ip] ??= $ip === '*' ? ['cc' => '', 'asn' => 0, 'org' => ''] : geo_ip($ip); $v = array_map($num, array_slice($f, 5));
                    $sI->execute([$s, $h, $ip, $g['cc'], $g['asn'], ...$v]); $sG->execute([$s, $h, $g['cc'], $v[0], $v[4]]); $uh["$s|$h"] = [$s, $h];
                    if ($g['asn'] && !isset($orgs[$g['asn']])) { $orgs[$g['asn']] = 1; $sO->execute([$g['asn'], $g['org']]); }
                    if ($v[5] >= WT_FLOOD && $g['cc'] !== 'LAN' && $h >= $now - 7200) $flood[$s][$ip] = $v[5]; break;
                case 'P': if (count($f) === 11) $sP->execute([$s, $h, str_cut($f[4], 160), ...array_map($num, array_slice($f, 5))]); break;
                case 'D':
                    if (count($f) !== 11 || !filter_var($f[4], FILTER_VALIDATE_IP) || !preg_match('/^[1-5]\d\d$/', $f[5]) || !preg_match('/^[A-Z-]{1,20}$/', $f[6]) || ($f[8] !== '' && !isset(WT_KINDS[$f[8]]))) break;
                    $sD->execute([$s, $t - $t % 600, $f[4], (int)$f[5], $f[6], str_cut($f[7], 160), $f[8], $num($f[9]), $num($f[10])]); break;
            }
        }
        // Logger uten trafikk ennå vises også, når vi vet hva de gjelder
        $byLog = []; foreach ($sites as $k => $id) $byLog[strtok($k, '|')][] = $id;
        foreach ($log as $n => [, $file, $names]) {
            if (!isset($byLog[$n])) {
                $old = array_column(wt_all('SELECT id FROM site WHERE agent = ? AND file = ?', [$aid, $file]), 'id');
                if ($old) { foreach ($old as $id) $db->prepare('UPDATE site SET seen = ?, err = \'\', bad = 0, lines = 0 WHERE id = ?')->execute([$now, $id]); $byLog[$n] = $old; }
                elseif (isset($note[$n]) || isset($note["b$n"]) || wt_same(array_filter(explode(',', $names)))) $byLog[$n] = array_filter([$site((string)$n, '')]);
            }
            foreach ($byLog[$n] ?? [] as $id) $db->prepare('UPDATE site SET err = ?, bad = ?, lines = ? WHERE id = ?')->execute([in_array($note[$n] ?? '', ['missing', 'format'], true) ? $note[$n] : '', $note["b$n"][0] ?? 0, $note["b$n"][1] ?? 0, $id]);
        }
        foreach ($lastHit as $s => $t) $db->prepare('UPDATE site SET last = max(last, ?) WHERE id = ?')->execute([$t, $s]);
        foreach ($uh as [$s, $h]) $db->prepare('UPDATE hr SET u = (SELECT count(*) FROM ip WHERE site = ? AND t = ? AND ip <> \'*\') WHERE site = ? AND t = ?')->execute([$s, $h, $s, $h]);
        $db->exec('COMMIT');
    } catch (Throwable $e) { if ($db->inTransaction()) $db->exec('ROLLBACK'); else { try { $db->exec('ROLLBACK'); } catch (Throwable) { } } throw $e; }
    wt_state_update($a, $flood, $now);
    return true;
}
/** Er alle navnene i praksis samme nettside (med og uten www)? */
function wt_same(array $names): bool { return count(array_unique(array_map(fn($n) => (string)preg_replace('/^www\./', '', strtolower($n)), $names))) <= 1; }

// ---------- Status og problemer ----------
function wt_state_file(string $id): string { return health_file($id, 'web'); }
function wt_state(string $id): array { return (array)read_json(wt_state_file($id), []) + ['t' => 0, 'sites' => [], 'flood' => []]; }
function wt_state_update(array $a, array $flood, int $now): void {
    $id = (string)$a['id']; $old = wt_state($id); $st = ['t' => $now, 'sites' => [], 'flood' => []];
    foreach ([$old['flood'], array_map(fn($x) => array_map(fn($pk) => [$now, $pk], $x), $flood)] as $src) foreach ($src as $s => $x) foreach ($x as $ip => $v) if ($v[0] > $now - 900) $st['flood'][$s][$ip] = $v;
    foreach (wt_all('SELECT * FROM site WHERE agent = ? AND seen > ?', [$id, $now - 7 * 86400]) as $s) {
        $p = wt_check($s, $st['flood'][$s['id']] ?? [], $now); $was = array_column($old['sites'][$s['id']]['p'] ?? [], 's', 'k');
        foreach ($p as &$x) $x['s'] = $was[$x['k']] ?? ($x['s'] ?? $now); unset($x);
        $has = fn(array $ks) => (bool)array_filter($p, fn($x) => in_array(explode(':', $x['k'])[0], $ks, true));
        $st['sites'][$s['id']] = ['n' => $s['label'], 'p' => $p, 'st' => $has(['leak', 'login', 'inj', 'flood']) ? 'attack' : ($has(['err']) ? 'fail' : ($has(['stop']) ? 'stopped' : ($has(['spike', 'geo']) ? 'high' : ($s['last'] > $now - 3600 ? 'ok' : 'quiet'))))];
    }
    write_json(wt_state_file($id), $st);
}
/** Hva er galt med én nettside akkurat nå: [['k' => nøkkel, 'l' => dn|wn, 't' => tekst], …]. Tekstene går i varsler, så de har aldri besøkendes adresser. */
function wt_check(array $s, array $flood, int $now): array {
    $id = $s['id']; $out = []; $nf = fn($n) => number_format((float)$n, 0, '', ' ');
    $w = wt_one('SELECT total(h) h, total(e5) e5, min(CASE WHEN e5 > 0 THEN t END) f FROM mi WHERE site = ? AND t > ?', [$id, $now - 900]);
    $h = (int)$w['h']; $e5 = (int)$w['e5'];
    if ($e5 >= 10 && $e5 >= $h * .05) $out[] = ['k' => 'err', 'l' => $e5 >= $h * .25 ? 'dn' : 'wn', 't' => round($e5 * 100 / $h) . "% of the requests fail on the server (5xx), $e5 in the last 15 minutes", 's' => (int)$w['f']];

    // Angrep de siste 20 minuttene. Leting etter svake punkter skjer hele døgnet på alt som er åpent mot internett, og varsles ikke.
    $k = []; foreach (wt_all('SELECT k, ip, total(h) h FROM det WHERE site = ? AND t >= ? AND k <> \'\' GROUP BY k, ip', [$id, $now - 1200 - $now % 600]) as $r) $k[$r['k']][$r['ip']] = (int)$r['h'];
    $from = function (array $x): string { arsort($x); $cc = geo_ip((string)array_key_first($x))['cc']; return 'from ' . count($x) . ' address' . (count($x) > 1 ? 'es' : '') . ($cc !== '' ? ' (' . (count($x) > 1 ? 'mostly ' : '') . geo_name($cc) . ')' : ''); };
    $l = $k['login'] ?? []; if ($l && (max($l) >= 30 || array_sum($l) >= 100)) $out[] = ['k' => 'login', 'l' => 'wn', 't' => 'Possible password guessing: ' . $nf(array_sum($l)) . ' login attempts in 20 minutes ' . $from($l)];
    $in = []; $lb = []; foreach (['rce', 'sqli', 'trav', 'xss'] as $x) foreach ($k[$x] ?? [] as $ip => $n) { $in[$ip] = ($in[$ip] ?? 0) + $n; $lb[$x] = strtolower(WT_KINDS[$x][0]); }
    if (array_sum($in) >= 20) $out[] = ['k' => 'inj', 'l' => 'wn', 't' => 'Attack attempts (' . str_replace('sql', 'SQL', implode(', ', $lb)) . '): ' . $nf(array_sum($in)) . ' in 20 minutes ' . $from($in)];
    if ($flood) $out[] = ['k' => 'flood', 'l' => 'wn', 't' => 'Very many requests ' . $from(array_map(fn($v) => $v[1], $flood)) . ', up to ' . $nf(max(array_map(fn($v) => $v[1], $flood))) . ' a minute'];

    // Fil som aldri skal ut. Et nettsted som svarer 200 på alt, gir samme størrelse på alle slike sider og på forsiden.
    $lk = wt_all('SELECT p, sum(b) / sum(h) z, max(t) t FROM det WHERE site = ? AND t > ? AND k = \'leak\' AND c IN (200, 206) GROUP BY p', [$id, $now - 86400]);
    if ($lk) {
        $sz = array_map(fn($r) => (int)$r['z'], $lk); $home = (int)(wt_one('SELECT sum(b) / sum(h) z FROM det WHERE site = ? AND t > ? AND p = \'/\' AND c = 200', [$id, $now - 86400])['z'] ?? 0);
        $real = array_values(array_filter($lk, fn($r) => $r['z'] < 1 || (count(array_filter($sz, fn($z) => abs($z - $r['z']) < 3)) < 2 && abs($home - $r['z']) >= 3)));
        foreach (array_slice($real, 0, 3) as $r) $out[] = ['k' => 'leak:' . substr(sha1($r['p']), 0, 8), 'l' => 'dn', 't' => 'Answers 200 on ' . str_cut($r['p'], 80) . ' – check that it is not public', 's' => (int)$r['t']];
    }

    // Sammenlignet med det vanlige for nettsiden (krever noen dager med tall)
    $past = array_column(wt_all('SELECT t, h FROM hr WHERE site = ? AND t >= ? AND t < ?', [$id, $now - 14 * 86400, $now - $now % 3600 - 3600]), 'h', 't');
    if ($past && min(array_keys($past)) < $now - 3 * 86400) {
        $r10 = (int)wt_one('SELECT total(h) h FROM mi WHERE site = ? AND t > ? AND t <= ?', [$id, $now - 720, $now - 120])['h'] / 10; $top = max($past) / 60;
        if ($r10 >= 120 && $r10 >= 3 * $top) $out[] = ['k' => 'spike', 'l' => 'wn', 't' => 'Unusually much traffic: ' . $nf($r10) . ' requests a minute, ' . round($r10 / max(.1, $top)) . ' times the busiest hour the last two weeks'];
        // Helt stille, selv om det alltid pleier å være trafikk på denne tiden
        $same = []; for ($d = 1; $d <= 7; $d++) { $t0 = $now - $now % 3600 - $d * 86400; if ($t0 >= $s['first'] || isset($past[$t0])) $same[] = min((int)($past[$t0] ?? 0), (int)($past[$t0 - 3600] ?? 0)); }
        if (count($same) >= 3 && min($same) >= 60 && $s['last'] < $now - 1800 && $s['err'] === '') $out[] = ['k' => 'stop', 'l' => 'dn', 't' => 'No visits since ' . date($s['last'] > $now - 72000 ? 'H:i' : 'd.m H:i', (int)$s['last']) . ', and there is always traffic at this time', 's' => (int)$s['last']];
        // Et land som ellers ikke er innom, står plutselig for det meste
        $c = array_column(wt_all('SELECT k, total(h) h FROM geo WHERE site = ? AND t >= ? GROUP BY k', [$id, $now - $now % 3600 - 3600]), 'h', 'k'); $sum = array_sum($c); arsort($c); $cc = (string)array_key_first($c);
        if ($sum >= 200 && $c[$cc] >= .6 * $sum && !in_array($cc, ['', 'LAN'], true)) {
            $p = wt_one('SELECT total(h) h, total(CASE WHEN k = ? THEN h END) c FROM geo WHERE site = ? AND t < ? AND t > ? AND k <> \'\'', [$cc, $id, $now - $now % 3600 - 3600, $now - 14 * 86400]);
            if ($p['h'] >= 500 && $p['c'] < .05 * $p['h']) $out[] = ['k' => 'geo', 'l' => 'wn', 't' => round($c[$cc] * 100 / $sum) . '% of the traffic suddenly comes from ' . geo_name($cc) . ', normally ' . (round($p['c'] * 100 / $p['h']) ?: 'under 1') . '%'];
        }
    }
    return $out;
}
/** Problemene på alle nettsidene til én maskin, i formen health_problems() bruker */
function wt_problems(string $id): array {
    $st = wt_state($id); $out = [];
    if ($st['t'] < time() - 1800) return [];
    foreach ($st['sites'] as $sid => $s) foreach ($s['p'] as $p) $out[] = ["web:$sid:{$p['k']}", $p['l'], "{$s['n']}: {$p['t']}"];
    return array_slice($out, 0, 40);
}

/** Kort tekst til forsiden, som kan ses uten innlogging: nettsiden og hva slags problem, ikke detaljene */
function wt_public(string $key, string $txt): ?string {
    if (!preg_match('/^web:([a-f0-9]{12}):([a-z]+)/', $key, $m)) return null;
    return strstr($txt . ': ', ': ', true) . ' – ' . (['err' => 'server errors', 'stop' => 'no visits', 'spike' => 'unusual traffic', 'geo' => 'unusual traffic'][$m[2]] ?? 'possible attack or exposure');
}

// ---------- Opprydding ----------
function wt_prune(?int $now = null): void {
    if (!is_file(data_file(WT_DB))) return;
    $now ??= time(); $db = wt_db(); $days = wt_days();
    foreach (['mi' => WT_MIN_KEEP, 'batch' => 3 * 86400, 'hr' => WT_SUM_DAYS * 86400, 'code' => WT_SUM_DAYS * 86400, 'kind' => WT_SUM_DAYS * 86400, 'geo' => WT_SUM_DAYS * 86400] as $t => $k) $db->prepare("DELETE FROM $t WHERE t < ?")->execute([$now - $k]);
    $size = fn() => ((int)$db->query('PRAGMA page_count')->fetchColumn() - (int)$db->query('PRAGMA freelist_count')->fetchColumn()) * (int)$db->query('PRAGMA page_size')->fetchColumn();
    for ($d = $days; ; $d--) {
        foreach (['ip', 'page', 'det'] as $t) $db->prepare("DELETE FROM $t WHERE t < ?")->execute([$now - $d * 86400]);
        if ($d <= 1 || $size() < WT_MAX_BYTES) break;
    }
    if ($d < $days) lplog('agent', 'warn', "The web traffic database is over 1 GB, so addresses and pages are kept for $d days instead of $days");
    $db->prepare('DELETE FROM site WHERE seen < ?')->execute([$now - WT_SUM_DAYS * 86400]);
    $db->exec('PRAGMA optimize');
}
/** Gi land og nettverk til adresser som kom før databasen var lastet ned */
function wt_geo_fill(): int {
    if (!is_file(data_file(WT_DB)) || !geo_ready()) return 0;
    $db = wt_db(); $l = array_column(wt_all('SELECT DISTINCT ip FROM ip WHERE cc = \'\' AND ip <> \'*\' LIMIT 100000'), 'ip'); $n = 0;
    if (!$l) return 0;
    $db->exec('BEGIN IMMEDIATE'); $u = $db->prepare('UPDATE ip SET cc = ?, asn = ? WHERE ip = ?'); $o = $db->prepare('INSERT OR REPLACE INTO org (asn, n) VALUES (?, ?)');
    foreach ($l as $ip) { $g = geo_ip($ip); if ($g['cc'] === '' && !$g['asn']) continue; $u->execute([$g['cc'], $g['asn'], $ip]); if ($g['asn']) $o->execute([$g['asn'], $g['org']]); $n++; }
    if ($n && ($t = (int)(wt_one('SELECT min(t) t FROM ip')['t'] ?? 0))) {
        $db->exec("DELETE FROM geo WHERE t >= $t"); $db->exec('INSERT INTO geo (site, t, k, h, a) SELECT site, t, cc, sum(h), sum(a) FROM ip GROUP BY site, t, cc');
    }
    $db->exec('COMMIT');
    return $n;
}
/** Steget i bin/sec-maint.php */
function wt_geo_run(): string {
    if (!array_filter(agents_conf()['agents'], 'wt_want')) return 'ok';
    $r = geo_refresh(); wt_geo_fill();
    return $r;
}
