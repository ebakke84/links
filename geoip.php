<?php
// Link Portal – land og nettverk for en IP-adresse, fra databasene DB-IP Lite (CC BY 4.0, https://db-ip.com).
// Databasene ligger i datamappa (geo/) og hentes på nytt hver måned. Alle oppslag skjer lokalt, så ingen adresser sendes ut.
// Filene er i formatet MaxMind DB; leseren her trenger ingen PHP-utvidelse og leser bare de bytene den må.
declare(strict_types=1);

const GEO_URL   = 'https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz';
const GEO_KINDS = ['country', 'asn'];
const GEO_MAX   = 200 * 1024 * 1024;

final class Mmdb {
    private $f; private int $nodes; private int $rec; private int $base; private int $v4; private array $n = [];
    public array $meta;
    function __construct(string $path) {
        $this->f = @fopen($path, 'rb'); if (!$this->f) throw new RuntimeException('The geo database cannot be opened.');
        $size = (int)fstat($this->f)['size']; $len = min($size, 131072);
        fseek($this->f, $size - $len); $end = (string)stream_get_contents($this->f, $len);
        $p = strrpos($end, "\xAB\xCD\xEFMaxMind.com"); if ($p === false) throw new RuntimeException('The file is not a geo database.');
        $this->base = $size - $len + $p + 14; [$m] = $this->read($this->base);
        if (!is_array($m) || !in_array($m['record_size'] ?? 0, [24, 28, 32], true) || ($m['node_count'] ?? 0) < 1) throw new RuntimeException('The geo database is damaged.');
        $this->meta = $m; $this->nodes = (int)$m['node_count']; $this->rec = (int)$m['record_size'];
        $this->base = intdiv($this->nodes * $this->rec, 4) + 16;   // her begynner dataene
        if ($this->base >= $size) throw new RuntimeException('The geo database is damaged.');
        // IPv4 ligger under ::/96 i databaser for begge
        $this->v4 = 0; if (($m['ip_version'] ?? 4) === 6) for ($i = 0; $i < 96 && $this->v4 < $this->nodes; $i++) $this->v4 = $this->node($this->v4, 0);
    }
    function __destruct() { if (is_resource($this->f)) fclose($this->f); }
    function get(string $ip): ?array {
        $b = @inet_pton($ip); if ($b === false) return null;
        $at = strlen($b) === 4 ? $this->v4 : 0;
        if (strlen($b) === 16 && ($this->meta['ip_version'] ?? 4) !== 6) return null;
        for ($i = 0, $n = strlen($b) * 8; $i < $n && $at < $this->nodes; $i++) $at = $this->node($at, (ord($b[$i >> 3]) >> (7 - ($i & 7))) & 1);
        if ($at <= $this->nodes) return null;
        [$v] = $this->read($this->base + $at - $this->nodes - 16);
        return is_array($v) ? $v : null;
    }
    private function bytes(int $at, int $n): string {
        if ($n === 0) return '';
        fseek($this->f, $at); $s = (string)fread($this->f, $n);
        if (strlen($s) !== $n) throw new RuntimeException('The geo database is damaged.');
        return $s;
    }
    private function node(int $n, int $bit): int {
        $w = $this->rec >> 2; $b = $this->n[$n] ?? null;
        if ($b === null) { $b = $this->bytes($n * $w, $w); if (count($this->n) < 20000) $this->n[$n] = $b; }
        if ($this->rec === 24) return (int)unpack('N', "\0" . substr($b, $bit * 3, 3))[1];
        if ($this->rec === 32) return (int)unpack('N', substr($b, $bit * 4, 4))[1];
        $mid = ord($b[3]);
        return (($bit ? $mid & 15 : $mid >> 4) << 24) | (int)unpack('N', "\0" . substr($b, $bit * 4, 3))[1];
    }
    /** @return array{0:mixed,1:int} verdien og hvor den neste begynner */
    private function read(int $at, int $deep = 0): array {
        if ($deep > 12) throw new RuntimeException('The geo database is damaged.');
        $c = ord($this->bytes($at++, 1)); $t = $c >> 5;
        if ($t === 1) {   // peker
            $s = ($c >> 3) & 3; $x = $this->bytes($at, $s + 1); $at += $s + 1; $v = $c & 7;
            $p = match ($s) { 0 => ($v << 8) + ord($x), 1 => ($v << 16) + (int)unpack('n', $x)[1] + 2048, 2 => ($v << 24) + (int)unpack('N', "\0$x")[1] + 526336, 3 => (int)unpack('N', $x)[1] };
            return [$this->read($this->base + $p, $deep + 1)[0], $at];
        }
        if ($t === 0) $t = ord($this->bytes($at++, 1)) + 7;
        $n = $c & 31;
        if ($n >= 29) { $k = $n - 28; $x = str_pad($this->bytes($at, $k), 4, "\0", STR_PAD_LEFT); $at += $k; $n = (int)unpack('N', $x)[1] + [1 => 29, 2 => 285, 3 => 65821][$k]; }
        if ($t === 14) return [$n !== 0, $at];
        if ($t === 7 || $t === 11) {
            if ($n > 10000) throw new RuntimeException('The geo database is damaged.');
            $o = [];
            for ($i = 0; $i < $n; $i++) {
                if ($t === 7) { [$k, $at] = $this->read($at, $deep + 1); [$o[(string)$k], $at] = $this->read($at, $deep + 1); }
                else [$o[], $at] = $this->read($at, $deep + 1);
            }
            return [$o, $at];
        }
        if ($n > 65536) throw new RuntimeException('The geo database is damaged.');
        $x = $this->bytes($at, $n); $at += $n;
        return [match ($t) {
            3 => $n === 8 ? unpack('E', $x)[1] : 0.0,
            15 => $n === 4 ? unpack('G', $x)[1] : 0.0,
            5, 6, 9 => $n > 7 ? 0 : (int)hexdec(bin2hex($x) ?: '0'),
            8 => ($v = (int)hexdec(bin2hex($x) ?: '0')) >= 2 ** 31 && $n === 4 ? $v - 2 ** 32 : $v,
            default => $x,
        }, $at];
    }
}

function geo_file(string $kind): string { return data_file("geo/$kind.mmdb"); }
/** Åpne databasene, eller null for dem som ikke er lastet ned */
function geo_open(bool $again = false): array {
    static $db = null;
    if ($db === null || $again) { $db = []; foreach (GEO_KINDS as $k) { try { $db[$k] = is_file(geo_file($k)) ? new Mmdb(geo_file($k)) : null; } catch (Throwable) { $db[$k] = null; } } }
    return $db;
}
function geo_ready(): bool { return geo_open()['country'] !== null; }
/** Privat eller lokal adresse (også CGNAT, som brukes av Tailscale) */
function geo_local(string $ip): bool {
    return !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) || ip_in_cidr($ip, '100.64.0.0/10');
}
/** ['cc' => 'NO' | 'LAN' | '' (ukjent), 'asn' => tall, 'org' => navn] */
function geo_ip(string $ip): array {
    $o = ['cc' => '', 'asn' => 0, 'org' => ''];
    if (!filter_var($ip, FILTER_VALIDATE_IP)) return $o;
    if (geo_local($ip)) return ['cc' => 'LAN'] + $o;
    $db = geo_open();
    try {
        $c = $db['country']?->get($ip); $cc = strtoupper((string)($c['country']['iso_code'] ?? $c['country_code'] ?? $c['registered_country']['iso_code'] ?? ''));
        if (preg_match('/^[A-Z]{2}$/', $cc) && $cc !== 'ZZ') $o['cc'] = $cc;
        $a = $db['asn']?->get($ip); $o['asn'] = (int)($a['autonomous_system_number'] ?? 0); $o['org'] = str_cut(trim((string)($a['autonomous_system_organization'] ?? '')), 80);
    } catch (Throwable) { }
    return $o;
}
function geo_world(): array {
    static $w = null;
    return $w ??= (array)json_decode((string)@file_get_contents(__DIR__ . '/vendor/world.json'), true) + ['names' => [], 'map' => []];
}
function geo_name(string $cc): string { return $cc === 'LAN' ? 'Local network' : ($cc === '' ? 'Unknown' : (geo_world()['names'][$cc] ?? $cc)); }
function geo_flag(string $cc): string { return preg_match('/^[A-Z]{2}$/', $cc) ? mb_chr(0x1F1E6 + ord($cc[0]) - 65) . mb_chr(0x1F1E6 + ord($cc[1]) - 65) : ($cc === 'LAN' ? '🏠' : '🏳️'); }

function geo_status(): array { return (array)read_json('geo.json', []) + ['month' => '', 't' => 0, 'tried' => 0, 'error' => '']; }
/** Hent månedens databaser når de mangler eller er gamle. $get brukes i testene: fn(url, fil) */
function geo_refresh(bool $force = false, ?callable $get = null): string {
    $st = geo_status(); $now = time(); $month = gmdate('Y-m', $now); $have = !array_filter(GEO_KINDS, fn($k) => !is_file(geo_file($k)));
    if (!$force && $have && $st['month'] === $month) return 'fresh';
    if (!$force && $st['tried'] > $now - ($have ? 86400 : 3500)) return 'fresh';
    if (!is_dir(data_file('geo'))) @mkdir(data_file('geo'), 0750);
    $st['tried'] = $now; $err = '';
    foreach (array_unique([$month, gmdate('Y-m', (int)strtotime($month . '-01 00:00 UTC') - 86400)]) as $m) {   // først i måneden er forrige den nyeste
        if ($have && $st['month'] === $m && !$force) { $err = ''; break; }   // den nye er ikke ute ennå
        try {
            foreach (GEO_KINDS as $k) geo_fetch($k, sprintf(GEO_URL, $k, $m), $get);
            foreach (GEO_KINDS as $k) if (!rename(geo_file($k) . '.new', geo_file($k))) throw new RuntimeException('The database could not be saved.');
            geo_open(true); write_json('geo.json', ['month' => $m, 't' => $now, 'error' => ''] + $st);
            return "updated to $m";
        } catch (Throwable $e) { $err = $e->getMessage(); foreach (GEO_KINDS as $k) @unlink(geo_file($k) . '.new'); }
    }
    write_json('geo.json', ['error' => $err] + $st);
    if ($err !== '' && ($force || !$have)) throw new RuntimeException($err);
    return 'fresh';
}
function geo_fetch(string $kind, string $url, ?callable $get): void {
    $gz = geo_file($kind) . '.gz.tmp'; $new = geo_file($kind) . '.new';
    try {
        if ($get) $get($url, $gz);
        else {
            $f = fopen($gz, 'wb'); if (!$f) throw new RuntimeException('Cannot write to the data folder.');
            $ch = curl_init($url);
            curl_setopt_array($ch, [CURLOPT_FILE => $f, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 3, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_TIMEOUT => 100, CURLOPT_USERAGENT => 'LinkPortal',
                CURLOPT_NOPROGRESS => false, CURLOPT_PROGRESSFUNCTION => fn($c, $t, $n) => $n > GEO_MAX ? 1 : 0]);
            $ok = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE); $e = curl_error($ch); curl_close($ch); fclose($f);
            if (!$ok || $code !== 200) throw new RuntimeException('Could not download from db-ip.com: ' . ($e !== '' ? $e : "HTTP $code"));
        }
        $in = gzopen($gz, 'rb'); $out = fopen($new, 'wb'); $n = 0;
        if (!$in || !$out) throw new RuntimeException('The database could not be unpacked.');
        while (!gzeof($in)) { $b = gzread($in, 1 << 20); if ($b === false || $b === '') break; $n += strlen($b); if ($n > GEO_MAX) throw new RuntimeException('The database is too large.'); fwrite($out, $b); }
        gzclose($in); fclose($out);
        // Prøves før den tas i bruk
        $db = new Mmdb($new); $r = $db->get('8.8.8.8');
        if (!$r || ($kind === 'asn' ? empty($r['autonomous_system_number']) : empty($r['country']['iso_code'] ?? $r['country_code'] ?? ''))) throw new RuntimeException('The downloaded database does not contain what it should.');
    } finally { @unlink($gz); }
}
