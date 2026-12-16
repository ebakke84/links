<?php
// Link Portal – SQLite-lager (linkportal.db i datamappa)
//
// Brukes for det som vokser: funn og enheter i Security, hendelser (Security og overvåking)
// og overvåkingshistorikken. Små innstillingsfiler er fortsatt JSON.
//
//   kv        samling → nøkkel → JSON (funn, enheter). kv_update() skriver bare rader som er endret,
//             i én transaksjon, så samtidige skrivere (timer, agentrapport, admin) ikke overskriver hverandre.
//   events    hendelsesstrømmer (sec, mon) med tid og valgfri referanse
//   mon_hist  én rad per måling: sjekk, tid, svartid (NULL = feilet)
//
// Første gang databasen åpnes, leses de gamle JSON-filene inn. Filene blir liggende urørt,
// så en eldre versjon av portalen kan fortsatt starte (med data fra før migreringen).
declare(strict_types=1);

const STORE_FILE    = 'linkportal.db';
const STORE_VERSION = 4;

function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    if (!extension_loaded('pdo_sqlite')) throw new RuntimeException('The PHP extension pdo_sqlite is missing (php-sqlite3) – run sudo ./install.sh.');
    $path = data_file(STORE_FILE);
    $new = !is_file($path);
    $pdo = new PDO('sqlite:' . $path, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    if ($new) @chmod($path, 0640);
    $pdo->exec('PRAGMA busy_timeout = 15000');
    $pdo->exec('PRAGMA journal_mode = WAL');
    $pdo->exec('PRAGMA synchronous = NORMAL');
    $ver = (int)$pdo->query('PRAGMA user_version')->fetchColumn();
    if ($ver < STORE_VERSION) store_migrate($pdo, $ver);
    return $pdo;
}

/** Lag tabellene og les inn gamle JSON-filer (én gang) */
function store_migrate(PDO $db, int $from): void {
    $db->exec('BEGIN IMMEDIATE');
    try {
        // En annen prosess kan ha migrert mens vi ventet på låsen
        if ((int)$db->query('PRAGMA user_version')->fetchColumn() >= STORE_VERSION) { $db->exec('COMMIT'); return; }
        if ($from < 1) {
            $db->exec('CREATE TABLE IF NOT EXISTS kv (coll TEXT NOT NULL, k TEXT NOT NULL, v TEXT NOT NULL, PRIMARY KEY (coll, k)) WITHOUT ROWID');
            $db->exec('CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, stream TEXT NOT NULL, t INTEGER NOT NULL, ref TEXT, v TEXT NOT NULL)');
            $db->exec('CREATE INDEX IF NOT EXISTS events_st ON events (stream, t)');
            $db->exec('CREATE INDEX IF NOT EXISTS events_ref ON events (stream, ref, t)');
            $db->exec('CREATE TABLE IF NOT EXISTS mon_hist (id TEXT NOT NULL, t INTEGER NOT NULL, ms REAL)');
            $db->exec('CREATE INDEX IF NOT EXISTS mon_hist_it ON mon_hist (id, t)');
            $n = store_import_json($db);
        }
        if ($from < 2) {
            // Til opprydding (DELETE … WHERE t < ?) – med bare (id, t) måtte hele tabellen leses
            $db->exec('CREATE INDEX IF NOT EXISTS mon_hist_t ON mon_hist (t)');
        }
        if ($from < 3) {
            // Statuskode per måling (til oppetidsstolpene): 1 oppe, 2 advarsel/feilet, 3 vedlikehold, 4 unreachable, 5 nede.
            // Rekkefølgen er alvorlighet, så MAX() i en tidsbøtte gir det verste som skjedde. Gamle rader: NULL.
            $cols = array_column($db->query('PRAGMA table_info(mon_hist)')->fetchAll(), 'name');
            if (!in_array('s', $cols, true)) $db->exec('ALTER TABLE mon_hist ADD COLUMN s INTEGER');
        }
        if ($from < 4) {
            // UniFi: ett punkt per site hvert 5. minutt – klienter, enheter oppe og totalt
            $db->exec('CREATE TABLE IF NOT EXISTS unifi_hist (ctrl TEXT NOT NULL, site TEXT NOT NULL, t INTEGER NOT NULL, cl INTEGER, up INTEGER NOT NULL, tot INTEGER NOT NULL)');
            $db->exec('CREATE INDEX IF NOT EXISTS unifi_hist_cst ON unifi_hist (ctrl, site, t)');
            $db->exec('CREATE INDEX IF NOT EXISTS unifi_hist_t ON unifi_hist (t)');
        }
        $db->exec('PRAGMA user_version = ' . STORE_VERSION);
        $db->exec('COMMIT');
    } catch (Throwable $e) {
        $db->exec('ROLLBACK');
        throw $e;
    }
    if (!empty($n) && function_exists('lplog')) lplog('system', 'ok', 'Data moved to SQLite (' . STORE_FILE . ')', $n);
}

/** Les inn sec-findings.json, sec-assets.json, sec-events.jsonl, mon-events.jsonl og mon-hist/ */
function store_import_json(PDO $db): array {
    $n = ['findings' => 0, 'assets' => 0, 'sec_events' => 0, 'mon_events' => 0, 'mon_points' => 0];
    $ins = $db->prepare('INSERT OR REPLACE INTO kv (coll, k, v) VALUES (?, ?, ?)');
    foreach ((array)read_json('sec-findings.json', []) as $k => $v) { $ins->execute(['findings', (string)$k, store_enc($v)]); $n['findings']++; }
    foreach ((array)(read_json('sec-assets.json', [])['assets'] ?? []) as $k => $v) { $ins->execute(['assets', (string)$k, store_enc($v)]); $n['assets']++; }
    $ev = $db->prepare('INSERT INTO events (stream, t, ref, v) VALUES (?, ?, ?, ?)');
    foreach (['sec' => 'sec-events.jsonl', 'mon' => 'mon-events.jsonl'] as $stream => $file) {
        $f = data_file($file);
        if (!is_readable($f)) continue;
        foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) {
            $e = json_decode($l, true);
            if (!is_array($e) || !isset($e['t'])) continue;
            $ev->execute([$stream, (int)$e['t'], store_ref($stream, $e), store_enc($e)]);
            $n[$stream . '_events']++;
        }
    }
    $mh = $db->prepare('INSERT INTO mon_hist (id, t, ms) VALUES (?, ?, ?)');
    foreach (glob(data_file('mon-hist') . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
        $id = basename($dir);
        foreach (glob("$dir/*.jsonl") ?: [] as $f) {
            foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $l) {
                $r = json_decode($l, true);
                if (!is_array($r) || !isset($r[0])) continue;
                $mh->execute([$id, (int)$r[0], isset($r[1]) ? (float)$r[1] : null]);
                $n['mon_points']++;
            }
        }
    }
    return $n;
}

function store_enc($v): string { return json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_INVALID_UTF8_SUBSTITUTE); }
/** Referansen hendelsen gjelder (for raske oppslag per funn/sjekk) */
function store_ref(string $stream, array $e): ?string { return isset($e[$stream === 'mon' ? 'id' : 'fid']) ? (string)$e[$stream === 'mon' ? 'id' : 'fid'] : null; }

// ---------------------------------------------------------------------
//  Samlinger (nøkkel → verdi)
// ---------------------------------------------------------------------
function kv_all(string $coll): array {
    $st = db()->prepare('SELECT k, v FROM kv WHERE coll = ?');
    $st->execute([$coll]);
    $out = [];
    foreach ($st as $r) $out[$r['k']] = json_decode($r['v'], true);
    return $out;
}

/**
 * Oppdater en samling atomisk: $fn får hele samlingen og returnerer den nye. Bare endrede rader skrives.
 * Kan nøstes (en ytre transaksjon gjenbrukes).
 */
function kv_update(string $coll, callable $fn): array {
    $db = db();
    $outer = !$db->inTransaction();
    if ($outer) $db->exec('BEGIN IMMEDIATE');
    try {
        $st = $db->prepare('SELECT k, v FROM kv WHERE coll = ?');
        $st->execute([$coll]);
        $raw = [];
        foreach ($st as $r) $raw[$r['k']] = $r['v'];
        $old = array_map(fn($v) => json_decode($v, true), $raw);
        $new = $fn($old);
        if (!is_array($new)) throw new RuntimeException("kv_update($coll): the callback must return an array");
        $up = $db->prepare('INSERT INTO kv (coll, k, v) VALUES (?, ?, ?) ON CONFLICT (coll, k) DO UPDATE SET v = excluded.v');
        foreach ($new as $k => $v) {
            $enc = store_enc($v);
            if (($raw[(string)$k] ?? null) !== $enc) $up->execute([$coll, (string)$k, $enc]);
        }
        $del = $db->prepare('DELETE FROM kv WHERE coll = ? AND k = ?');
        foreach (array_diff_key($raw, $new) as $k => $_) $del->execute([$coll, (string)$k]);
        if ($outer) $db->exec('COMMIT');
        return $new;
    } catch (Throwable $e) {
        if ($outer && $db->inTransaction()) $db->exec('ROLLBACK');
        throw $e;
    }
}

// ---------------------------------------------------------------------
//  Hendelser
// ---------------------------------------------------------------------
/** Slett hendelser for bestemte referanser (f.eks. funn som aldri var ekte) */
function ev_delete_refs(string $stream, array $refs): int {
    $n = 0;
    $st = db()->prepare('DELETE FROM events WHERE stream = ? AND ref = ?');
    foreach (array_unique(array_map('strval', $refs)) as $r) { $st->execute([$stream, $r]); $n += $st->rowCount(); }
    return $n;
}

function ev_add(string $stream, array $events): void {
    if (!$events) return;
    $db = db();
    $outer = !$db->inTransaction();
    if ($outer) $db->exec('BEGIN IMMEDIATE');
    try {
        $st = $db->prepare('INSERT INTO events (stream, t, ref, v) VALUES (?, ?, ?, ?)');
        foreach ($events as $e) $st->execute([$stream, (int)($e['t'] ?? time()), store_ref($stream, $e), store_enc($e)]);
        if ($outer) $db->exec('COMMIT');
    } catch (Throwable $e) {
        if ($outer && $db->inTransaction()) $db->exec('ROLLBACK');
        throw $e;
    }
}

/** Nyeste først. $filter kjøres i PHP; $ref begrenser til én referanse (funn/sjekk) */
function ev_get(string $stream, int $since = 0, int $max = 200, ?callable $filter = null, ?string $ref = null): array {
    $sql = 'SELECT v FROM events WHERE stream = ? AND t >= ?' . ($ref !== null ? ' AND ref = ?' : '') . ' ORDER BY t DESC, id DESC';
    if (!$filter) $sql .= ' LIMIT ' . max(1, $max);
    $st = db()->prepare($sql);
    $st->execute($ref !== null ? [$stream, $since, $ref] : [$stream, $since]);
    $out = [];
    foreach ($st as $r) {
        $e = json_decode($r['v'], true);
        if (!is_array($e) || ($filter && !$filter($e))) continue;
        $out[] = $e;
        if (count($out) >= $max) break;
    }
    return $out;
}

/** Behold de $keep nyeste hendelsene i en strøm */
function ev_prune(string $stream, int $keep): void {
    db()->prepare('DELETE FROM events WHERE stream = ? AND id NOT IN (SELECT id FROM events WHERE stream = ? ORDER BY t DESC, id DESC LIMIT ?)')
        ->execute([$stream, $stream, $keep]);
}

// ---------------------------------------------------------------------
//  Overvåkingshistorikk
// ---------------------------------------------------------------------
function mh_add(array $rows): void {   // [[id, t, ms|null, statuskode|null], …]
    if (!$rows) return;
    $db = db();
    $outer = !$db->inTransaction();
    if ($outer) $db->exec('BEGIN IMMEDIATE');
    try {
        $st = $db->prepare('INSERT INTO mon_hist (id, t, ms, s) VALUES (?, ?, ?, ?)');
        foreach ($rows as $r) $st->execute([(string)$r[0], (int)$r[1], $r[2] === null ? null : (float)$r[2], isset($r[3]) ? (int)$r[3] : null]);
        if ($outer) $db->exec('COMMIT');
    } catch (Throwable $e) {
        if ($outer && $db->inTransaction()) $db->exec('ROLLBACK');
        throw $e;
    }
}
/** [[t, ms|null], …] for én sjekk fra $from, eldst først */
function mh_range(string $id, int $from): array {
    $st = db()->prepare('SELECT t, ms FROM mon_hist WHERE id = ? AND t >= ? ORDER BY t');
    $st->execute([$id, $from]);
    return array_map(fn($r) => [(int)$r['t'], $r['ms'] === null ? null : (float)$r['ms']], $st->fetchAll());
}
/**
 * Oppetidsstolper for alle sjekker: $n bøtter à $step sekunder som slutter nå.
 * [id => [[kode, ok, totalt, feil i vedlikehold], …]] – kode er det verste i bøtta (0 = ingen data).
 * Feil i vedlikehold regnes ikke med i oppetiden (som på en statusside).
 * Gamle målinger uten statuskode regnes som oppe/nede ut fra om det kom svar.
 */
function mh_bars(int $n, int $step): array {
    $end = intdiv(time(), $step) * $step + $step;
    $from = $end - $n * $step;
    $st = db()->prepare('SELECT id, (t - ?) / ? AS b, MAX(COALESCE(s, CASE WHEN ms IS NULL THEN 5 ELSE 1 END)) AS c,
                                SUM(CASE WHEN ms IS NOT NULL THEN 1 ELSE 0 END) AS ok, COUNT(*) AS n,
                                SUM(CASE WHEN s = 3 AND ms IS NULL THEN 1 ELSE 0 END) AS m
                         FROM mon_hist WHERE t >= ? GROUP BY id, b');
    $st->execute([$from, $step, $from]);
    $out = [];
    foreach ($st->fetchAll() as $r) {
        $b = (int)$r['b'];
        if ($b < 0 || $b >= $n) continue;
        $out[$r['id']] ??= array_fill(0, $n, [0, 0, 0, 0]);
        $out[$r['id']][$b] = [(int)$r['c'], (int)$r['ok'], (int)$r['n'], (int)$r['m']];
    }
    return ['from' => $from, 'step' => $step, 'n' => $n, 'bars' => $out];
}
// ---------------------------------------------------------------------
//  UniFi-historikk per site
// ---------------------------------------------------------------------
const UH_EVERY = 300;      // ett punkt per 5 min
const UH_KEEP  = 30 * 86400;

/** Lagre et punkt per site for en kontroller, høyst hvert 5. minutt. $rows: [[site_id, klienter|null, oppe, totalt], …] */
function uh_add(string $ctrl, array $rows, ?int $t = null): bool {
    $t ??= time();
    $db = db();
    $last = $db->prepare('SELECT MAX(t) FROM unifi_hist WHERE ctrl = ?');
    $last->execute([$ctrl]);
    if ((int)$last->fetchColumn() > $t - UH_EVERY + 20) return false;
    $db->exec('BEGIN IMMEDIATE');
    try {
        $st = $db->prepare('INSERT INTO unifi_hist (ctrl, site, t, cl, up, tot) VALUES (?, ?, ?, ?, ?, ?)');
        foreach ($rows as [$site, $cl, $up, $tot]) $st->execute([$ctrl, (string)$site, $t, $cl === null ? null : (int)$cl, (int)$up, (int)$tot]);
        $db->exec('COMMIT');
    } catch (Throwable $e) { if ($db->inTransaction()) $db->exec('ROLLBACK'); throw $e; }
    if (random_int(1, 100) === 1) $db->prepare('DELETE FROM unifi_hist WHERE t < ?')->execute([time() - UH_KEEP]);
    return true;
}

/** Historikk for én site i bøtter: ['t' => [], 'cl' => [], 'up' => [], 'tot' => [], 'down' => []] */
function uh_range(string $ctrl, string $site, int $span, int $step): array {
    $from = intdiv(time() - $span, $step) * $step;
    $st = db()->prepare('SELECT (t / ?) * ? AS b, AVG(cl) AS cl, MAX(cl) AS clmax, MIN(up) AS up, MAX(tot) AS tot FROM unifi_hist
                         WHERE ctrl = ? AND site = ? AND t >= ? GROUP BY b ORDER BY b');
    $st->execute([$step, $step, $ctrl, $site, $from]);
    $rows = array_column($st->fetchAll(), null, 'b');
    $out = ['t' => [], 'cl' => [], 'clmax' => [], 'up' => [], 'tot' => [], 'down' => []];
    for ($b = $from; $b <= time(); $b += $step) {       // tomme bøtter blir null, så grafen får brudd
        $r = $rows[$b] ?? null;
        $out['t'][] = $b;
        $out['cl'][] = $r && $r['cl'] !== null ? round((float)$r['cl'], 1) : null;
        $out['clmax'][] = $r && $r['clmax'] !== null ? (int)$r['clmax'] : null;
        $out['up'][] = $r ? (int)$r['up'] : null;
        $out['tot'][] = $r ? (int)$r['tot'] : null;
        $out['down'][] = $r ? max(0, (int)$r['tot'] - (int)$r['up']) : null;
    }
    return $out;
}

function mh_delete(string $id): void { db()->prepare('DELETE FROM mon_hist WHERE id = ?')->execute([$id]); }
function mh_prune(int $before): void { db()->prepare('DELETE FROM mon_hist WHERE t < ?')->execute([$before]); }

/** Størrelse og antall rader – til Admin → Data */
function store_stats(): array {
    $db = db();
    $c = fn(string $sql) => (int)$db->query($sql)->fetchColumn();
    return ['bytes' => (int)@filesize(data_file(STORE_FILE)) + (int)@filesize(data_file(STORE_FILE) . '-wal'),
            'findings' => $c("SELECT COUNT(*) FROM kv WHERE coll = 'findings'"), 'assets' => $c("SELECT COUNT(*) FROM kv WHERE coll = 'assets'"),
            'events' => $c('SELECT COUNT(*) FROM events'), 'mon_points' => $c('SELECT COUNT(*) FROM mon_hist')];
}
