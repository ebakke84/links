<?php
// =====================================================================
//  MSP Management Portal — intern lenkeside + nettverksverktøy
// =====================================================================

$dataFile    = __DIR__ . '/links.json';
$snippetFile = __DIR__ . '/snippets.json';
$backupDir   = __DIR__ . '/backups';      // opprettes automatisk hvis mappen er skrivbar

const BACKUP_KEEP           = 10;         // antall backups per fil
const MAX_PORTS_PER_REQUEST = 50;         // 50 × 0.5 s = maks ~25 s per kall
const MAX_BODY_BYTES        = 2000000;    // 2 MB

// --- Hjelpefunksjoner -------------------------------------------------

function fail(int $code, string $msg): void {
    http_response_code($code);
    echo json_encode(['error' => $msg]);
    exit;
}

// Gyldig IP eller hostnavn. Avviser ledende '-' (argument-injeksjon) og
// prefiks som udp:// eller unix://. Tillater '_' (f.eks. _dmarc.domene.no).
function validHost(string $h): bool {
    if ($h === '' || strlen($h) > 253) return false;
    if (filter_var($h, FILTER_VALIDATE_IP) !== false) return true;
    return (bool)preg_match('/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.?$/i', $h);
}

// IPv6 må ha klammer i socket-/URL-sammenheng
function sockHost(string $h): string {
    return strpos($h, ':') !== false ? "[$h]" : $h;
}

function isList(array $a): bool {
    return $a === [] || array_keys($a) === range(0, count($a) - 1);
}

function readJson(string $file) {
    if (!is_file($file)) return null;
    $c = trim((string)@file_get_contents($file));
    if ($c === '') return null;
    $d = json_decode($c, true);
    return is_array($d) ? $d : null;
}

function defaultLinks(): array {
    return ['title' => 'MSP Management Portal', 'theme' => 'dark', 'links' => []];
}

// TXT-records som strenger (delstrenger slått sammen)
function txtRecords(string $name): array {
    $recs = @dns_get_record($name, DNS_TXT);
    if (!$recs) return [];
    return array_map(fn($r) => isset($r['entries']) ? implode('', $r['entries']) : ($r['txt'] ?? ''), $recs);
}

// Teller DNS-oppslag i SPF rekursivt (include, redirect, a, mx, ptr, exists) — grense er 10
function spfLookups(string $record, int $depth, array &$seen): int {
    $count = 0;
    foreach (preg_split('/\s+/', trim($record)) as $term) {
        $t = strtolower(ltrim($term, '+-~?'));
        if (preg_match('/^(include:|redirect=)(.+)$/', $t, $m)) {
            $count++;
            $target = $m[2];
            if ($depth < 10 && !isset($seen[$target])) {
                $seen[$target] = true;
                foreach (txtRecords($target) as $txt) {
                    if (stripos($txt, 'v=spf1') === 0) { $count += spfLookups($txt, $depth + 1, $seen); break; }
                }
            }
        } elseif (preg_match('/^(a|mx|ptr|exists)(?:[:\/]|$)/', $t)) {
            $count++;
        }
    }
    return $count;
}

// Sjekker om hostnavnet matcher SAN/CN (inkl. wildcard *.domene.no)
function certNameMatch(string $host, array $names): bool {
    $h = strtolower($host);
    foreach ($names as $n) {
        $n = strtolower($n);
        if ($n === $h) return true;
        if (strpos($n, '*.') === 0) {
            $suffix = substr($n, 1);
            if (strlen($h) > strlen($suffix) && substr($h, -strlen($suffix)) === $suffix
                && strpos(substr($h, 0, -strlen($suffix)), '.') === false) return true;
        }
    }
    return false;
}

// Validerer, tar backup og skriver atomisk (tmp + rename).
// Faller tilbake til direkte skriving hvis mappen ikke er skrivbar for www-data.
function safeWrite(string $file, string $raw, callable $validate, string $backupDir): void {
    if (strlen($raw) > MAX_BODY_BYTES) fail(413, 'Payload too large');
    $data = json_decode($raw, true);
    if (!is_array($data) || !$validate($data)) fail(400, 'Invalid data format — nothing was saved');

    // Backup av forrige versjon + rotasjon
    if (is_file($file) && filesize($file) > 0 && (is_dir($backupDir) || @mkdir($backupDir, 0750))) {
        $base = basename($file, '.json');
        @copy($file, sprintf('%s/%s-%s.json', $backupDir, $base, date('Ymd-His')));
        $old = glob("$backupDir/$base-*.json") ?: [];
        sort($old);
        foreach (array_slice($old, 0, max(0, count($old) - BACKUP_KEEP)) as $f) @unlink($f);
    }

    $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $tmp  = $file . '.tmp.' . getmypid();
    $ok   = false;
    if (@file_put_contents($tmp, $json, LOCK_EX) !== false) {
        $ok = @rename($tmp, $file);
        if (!$ok) @unlink($tmp);
    }
    if (!$ok) $ok = @file_put_contents($file, $json, LOCK_EX) !== false;
    if (!$ok) fail(500, 'Failed to write ' . basename($file));

    echo json_encode(['status' => 'success', 'records' => $data]);
    exit;
}

// --- Background API ---------------------------------------------------
if (isset($_GET['api'])) {
    header('Content-Type: application/json');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

    // CSRF-sperre: en fremmed nettside kan ikke sende egendefinerte headere
    // på tvers av domener uten preflight, så kall uten denne avvises.
    if (($_SERVER['HTTP_X_PORTAL'] ?? '') !== '1') fail(403, 'Missing X-Portal header');

    $api    = $_GET['api'];
    $method = $_SERVER['REQUEST_METHOD'];

    // 1. Links
    if ($api === 'data') {
        if ($method === 'GET') {
            $d = readJson($dataFile);
            if (is_array($d) && isList($d) && $d !== []) $d = array_merge(defaultLinks(), ['links' => $d]); // gammelt format
            if (!is_array($d) || !isset($d['links']) || !is_array($d['links'])) $d = defaultLinks();
            echo json_encode($d);
            exit;
        }
        if ($method === 'POST') {
            safeWrite($dataFile, file_get_contents('php://input'),
                fn($d) => !isList($d) && isset($d['links']) && is_array($d['links']), $backupDir);
        }
    }

    // 2. Snippets
    if ($api === 'snippets') {
        if ($method === 'GET') {
            $d = readJson($snippetFile);
            echo json_encode(is_array($d) && isList($d) ? $d : []);
            exit;
        }
        if ($method === 'POST') {
            safeWrite($snippetFile, file_get_contents('php://input'), fn($d) => isList($d), $backupDir);
        }
    }

    // 3. Network Tools
    if ($api === 'net_tools') {
        $action = $_GET['action'] ?? '';

        // Port Scanner
        if ($action === 'port_scan') {
            $target = trim($_GET['target'] ?? '');
            if (!validHost($target)) fail(400, 'Invalid target');

            $ports = array_map('intval', explode(',', $_GET['ports'] ?? ''));
            $ports = array_values(array_unique(array_filter($ports, fn($p) => $p > 0 && $p <= 65535)));
            if (!$ports) fail(400, 'Missing ports');
            if (count($ports) > MAX_PORTS_PER_REQUEST) fail(400, 'Max ' . MAX_PORTS_PER_REQUEST . ' ports per request');

            set_time_limit(60);
            $host = sockHost($target);
            $results = [];
            foreach ($ports as $port) {
                $start = microtime(true);
                $fp = @fsockopen("tcp://$host", $port, $errno, $errstr, 0.5);
                $ms = round((microtime(true) - $start) * 1000);
                if ($fp) { $results[$port] = ['status' => 'open', 'ms' => $ms]; fclose($fp); }
                else       $results[$port] = ['status' => 'closed'];
            }
            echo json_encode($results);
            exit;
        }

        // DNS Lookup
        if ($action === 'dns') {
            $domain = trim($_GET['domain'] ?? '');
            $type   = strtoupper(trim($_GET['type'] ?? 'A'));
            $server = trim($_GET['server'] ?? '');
            $types  = ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA', 'PTR', 'SRV', 'CAA', 'ANY'];

            if (!validHost($domain))                    fail(400, 'Invalid domain');
            if (!in_array($type, $types, true))         fail(400, 'Invalid record type');
            if ($server !== '' && !validHost($server))  fail(400, 'Invalid DNS server');

            $cmd = 'nslookup -type=' . $type . ' ' . escapeshellarg($domain)
                 . ($server !== '' ? ' ' . escapeshellarg($server) : '') . ' 2>&1';
            exec($cmd, $out);
            echo json_encode(['output' => implode("\n", $out)]);
            exit;
        }

        // SSL Certificate Checker (host eller host:port)
        if ($action === 'ssl') {
            $target = trim($_GET['target'] ?? '');
            $port   = 443;
            if (preg_match('/^(.+):(\d{1,5})$/', $target, $m) && strpos($m[1], ':') === false) {
                $target = $m[1];
                $port   = (int)$m[2];
            }
            if (!validHost($target) || $port < 1 || $port > 65535) fail(400, 'Invalid target');

            $context = stream_context_create(['ssl' => [
                'capture_peer_cert' => true,
                'verify_peer'       => false,
                'verify_peer_name'  => false,
                'peer_name'         => $target,   // SNI
            ]]);
            $client = @stream_socket_client('ssl://' . sockHost($target) . ":$port", $errno, $errstr, 3, STREAM_CLIENT_CONNECT, $context);
            if (!$client) fail(502, "Connection failed or no SSL cert found on port $port");

            $params   = stream_context_get_params($client);
            $certinfo = @openssl_x509_parse($params['options']['ssl']['peer_certificate'] ?? '');
            fclose($client);
            if (!$certinfo) fail(502, 'Could not parse certificate');

            $cn = $certinfo['subject']['CN'] ?? '';
            if (is_array($cn)) $cn = implode(', ', $cn);
            $san = [];
            foreach (explode(',', $certinfo['extensions']['subjectAltName'] ?? '') as $e) {
                $e = trim($e);
                if (stripos($e, 'DNS:') === 0)            $san[] = strtolower(substr($e, 4));
                elseif (stripos($e, 'IP Address:') === 0) $san[] = strtolower(trim(substr($e, 11)));
            }
            $issuer = $certinfo['issuer']['O'] ?? $certinfo['issuer']['CN'] ?? 'Unknown Issuer';
            if (is_array($issuer)) $issuer = implode(', ', $issuer);

            $validTo = $certinfo['validTo_time_t'];
            echo json_encode([
                'status'      => 'success',
                'subject'     => $cn,
                'issuer'      => $issuer,
                'san'         => $san,
                'name_match'  => certNameMatch($target, $san ?: ($cn !== '' ? [$cn] : [])),
                'self_signed' => ($certinfo['issuer'] ?? null) == ($certinfo['subject'] ?? null),
                'valid_from'  => date('Y-m-d', $certinfo['validFrom_time_t']),
                'valid_to'    => date('Y-m-d', $validTo),
                'days_left'   => (int)floor(($validTo - time()) / 86400),
            ]);
            exit;
        }

        // Ping med tap, min/avg/max og jitter
        if ($action === 'ping') {
            $target = trim($_GET['target'] ?? '');
            $count  = max(1, min(50, (int)($_GET['count'] ?? 10)));
            if (!validHost($target)) fail(400, 'Invalid target');
            if (!function_exists('exec')) fail(500, 'exec() is disabled on this server');

            $deadline = (int)ceil($count * 0.2) + 2;
            set_time_limit($deadline + 15);
            exec(sprintf('ping -n -c %d -i 0.2 -W 1 -w %d %s 2>&1', $count, $deadline, escapeshellarg($target)), $out);
            $raw = implode("\n", $out);

            $replies = [];
            foreach ($out as $line) {
                if (preg_match('/icmp_seq=(\d+).*time=([\d.]+)\s*ms/', $line, $m)) $replies[(int)$m[1]] = (float)$m[2];
            }
            if (!preg_match('/(\d+) packets transmitted, (\d+) (?:packets )?received/', $raw, $m)) {
                fail(502, trim($raw) ?: 'Ping failed');
            }
            $sent = (int)$m[1];
            $recv = (int)$m[2];

            $seq = [];
            for ($i = 1; $i <= $sent; $i++) $seq[] = $replies[$i] ?? null;
            $times = array_values($replies);
            $jitter = 0;
            if (count($times) > 1) {
                $diffs = [];
                for ($i = 1; $i < count($times); $i++) $diffs[] = abs($times[$i] - $times[$i - 1]);
                $jitter = array_sum($diffs) / count($diffs);
            }
            echo json_encode([
                'sent'     => $sent,
                'received' => $recv,
                'loss'     => $sent ? round(100 * ($sent - $recv) / $sent, 1) : 100,
                'min'      => $times ? min($times) : null,
                'avg'      => $times ? round(array_sum($times) / count($times), 2) : null,
                'max'      => $times ? max($times) : null,
                'jitter'   => round($jitter, 2),
                'seq'      => $seq,
                'raw'      => $raw,
            ]);
            exit;
        }

        // E-postsjekk: MX, SPF, DMARC, DKIM
        if ($action === 'mail') {
            $domain = strtolower(rtrim(trim($_GET['domain'] ?? ''), '.'));
            if (!validHost($domain) || filter_var($domain, FILTER_VALIDATE_IP) !== false) fail(400, 'Invalid domain');
            set_time_limit(60);

            $checks = [];
            $add = function (string $level, string $area, string $text) use (&$checks) {
                $checks[] = ['level' => $level, 'area' => $area, 'text' => $text];
            };

            // MX
            $mx = @dns_get_record($domain, DNS_MX) ?: [];
            usort($mx, fn($a, $b) => $a['pri'] <=> $b['pri']);
            $mx = array_map(fn($r) => ['pri' => $r['pri'], 'target' => $r['target']], $mx);
            if (!$mx) $add('warn', 'MX', 'No MX records — mail falls back to the A record, or the domain does not receive mail');
            elseif (count($mx) === 1 && in_array($mx[0]['target'], ['', '.'], true)) $add('info', 'MX', 'Null MX (RFC 7505) — domain explicitly does not accept mail');
            else $add('ok', 'MX', count($mx) . ' MX record(s) found');

            // SPF
            $spfRecords = array_values(array_filter(txtRecords($domain), fn($t) => stripos($t, 'v=spf1') === 0));
            $spf = ['records' => $spfRecords, 'lookups' => null, 'includes' => [], 'all' => null];
            if (!$spfRecords) {
                $add('error', 'SPF', 'No SPF record');
            } elseif (count($spfRecords) > 1) {
                $add('error', 'SPF', 'Multiple SPF records — receivers treat this as permerror');
            } else {
                $seen = [];
                $n = spfLookups($spfRecords[0], 0, $seen);
                $spf['lookups']  = $n;
                $spf['includes'] = array_keys($seen);
                if (preg_match('/(?:^|\s)([+\-~?]?)all\b/i', $spfRecords[0], $m)) $spf['all'] = ($m[1] ?: '+') . 'all';

                if ($n > 10)     $add('error', 'SPF', "$n DNS lookups — exceeds the limit of 10 (permerror)");
                elseif ($n >= 8) $add('warn', 'SPF', "$n DNS lookups — close to the limit of 10");
                else             $add('ok', 'SPF', "$n DNS lookup(s) of max 10");

                switch ($spf['all']) {
                    case '-all': $add('ok', 'SPF', 'Ends with -all (hard fail)'); break;
                    case '~all': $add('ok', 'SPF', 'Ends with ~all (soft fail)'); break;
                    case '?all': $add('warn', 'SPF', 'Ends with ?all (neutral) — gives no protection'); break;
                    case '+all': $add('error', 'SPF', 'Ends with +all — anyone may send as this domain'); break;
                    default:
                        if (stripos($spfRecords[0], 'redirect=') === false) $add('warn', 'SPF', 'No "all" mechanism and no redirect');
                }
            }

            // DMARC
            $dmRecords = array_values(array_filter(txtRecords("_dmarc.$domain"), fn($t) => stripos($t, 'v=DMARC1') === 0));
            $dmarc = ['records' => $dmRecords, 'tags' => []];
            if (!$dmRecords) {
                $add('error', 'DMARC', "No DMARC record at _dmarc.$domain");
            } elseif (count($dmRecords) > 1) {
                $add('error', 'DMARC', 'Multiple DMARC records — DMARC is ignored');
            } else {
                foreach (explode(';', $dmRecords[0]) as $part) {
                    $kv = array_map('trim', explode('=', $part, 2));
                    if (count($kv) === 2 && $kv[0] !== '') $dmarc['tags'][strtolower($kv[0])] = $kv[1];
                }
                $p = strtolower($dmarc['tags']['p'] ?? '');
                if ($p === 'reject')         $add('ok', 'DMARC', 'Policy p=reject');
                elseif ($p === 'quarantine') $add('ok', 'DMARC', 'Policy p=quarantine');
                elseif ($p === 'none')       $add('warn', 'DMARC', 'Policy p=none — monitoring only, no enforcement');
                else                         $add('error', 'DMARC', 'Missing or invalid p= tag');
                if (isset($dmarc['tags']['pct']) && (int)$dmarc['tags']['pct'] < 100) $add('info', 'DMARC', 'pct=' . (int)$dmarc['tags']['pct'] . ' — policy applies to only part of the mail');
                if (empty($dmarc['tags']['rua'])) $add('warn', 'DMARC', 'No rua= — you receive no aggregate reports');
                if (isset($dmarc['tags']['sp'])) $add('info', 'DMARC', 'Subdomain policy sp=' . $dmarc['tags']['sp']);
            }

            // DKIM — vanlige selectorer + egne
            $extra = array_filter(array_map('trim', explode(',', $_GET['selectors'] ?? '')),
                fn($s) => (bool)preg_match('/^[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*$/i', $s));
            $common = ['selector1', 'selector2', 'google', 'default', 'k1', 'k2', 'k3', 's1', 's2', 'dkim', 'mail',
                       'smtp', 'mandrill', 'mxvault', 'zoho', 'protonmail', 'protonmail2', 'fm1', 'fm2', 'everlytickey1', 'key1', 'sig1'];
            $dkim = [];
            foreach (array_unique(array_merge(array_values($extra), $common)) as $sel) {
                $txt = implode('', txtRecords("$sel._domainkey.$domain"));
                if ($txt === '' || (stripos($txt, 'p=') === false && stripos($txt, 'v=DKIM1') === false)) continue;
                $info = ['selector' => $sel, 'record' => $txt, 'key' => null];
                if (preg_match('/(?:^|;)\s*k\s*=\s*ed25519/i', $txt)) {
                    $info['key'] = 'ed25519';
                } elseif (preg_match('/(?:^|;)\s*p\s*=\s*([A-Za-z0-9+\/=\s]*)/', $txt, $m)) {
                    $b = strlen(base64_decode(preg_replace('/\s+/', '', $m[1])) ?: '');
                    $info['key'] = $b === 0 ? 'revoked' : ($b <= 170 ? 'RSA ~1024' : ($b <= 310 ? 'RSA ~2048' : 'RSA ~4096'));
                }
                $dkim[] = $info;
            }
            if (!$dkim) $add('warn', 'DKIM', 'No DKIM key found on common selectors — enter your selector to check it');
            foreach ($dkim as $d) {
                if ($d['key'] === 'revoked')       $add('info', 'DKIM', "Selector {$d['selector']}: empty p= (key revoked)");
                elseif ($d['key'] === 'RSA ~1024') $add('warn', 'DKIM', "Selector {$d['selector']}: 1024-bit key — 2048 recommended");
                else                               $add('ok', 'DKIM', "Selector {$d['selector']}: " . ($d['key'] ?? 'key found'));
            }

            echo json_encode(compact('domain', 'mx', 'spf', 'dmarc', 'dkim', 'checks'));
            exit;
        }

        // MAC-produsent fra lokal IEEE oui.csv (valgfri fil ved siden av index.php)
        if ($action === 'oui') {
            $file = __DIR__ . '/oui.csv';
            $want = [];
            foreach (array_slice(explode(',', $_GET['macs'] ?? ''), 0, 500) as $mac) {
                $hex = strtoupper(preg_replace('/[^0-9a-f]/i', '', $mac));
                if (strlen($hex) >= 6) $want[substr($hex, 0, 6)] = true;
            }
            if (!is_file($file)) { echo json_encode(['available' => false, 'vendors' => (object)[]]); exit; }

            $found = [];
            if ($want && ($fh = @fopen($file, 'r'))) {
                while (($row = fgetcsv($fh, 0, ',', '"', '\\')) !== false) {
                    $oui = strtoupper($row[1] ?? '');
                    if (isset($want[$oui])) {
                        $found[$oui] = trim($row[2] ?? '');
                        if (count($found) === count($want)) break;
                    }
                }
                fclose($fh);
            }
            echo json_encode(['available' => true, 'vendors' => (object)$found]);
            exit;
        }
    }

    // 4. Server Status Check (Monitor)
    if ($api === 'status') {
        error_reporting(0);
        $url    = $_GET['target'] ?? '';
        $parsed = parse_url($url) ?: [];
        $host   = $parsed['host'] ?? '';
        if (!$host && preg_match('/(?:https?|ssh|rdp):\/\/(?:[^@\/]+@)?([^\/:]+)/i', $url, $mm)) $host = $mm[1];
        elseif (!$host && preg_match('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', $url, $mm))           $host = $mm[0];
        $host = trim($host, '[]');

        if (!validHost($host)) { echo json_encode(['up' => false, 'latency' => 0]); exit; }

        $port = 80; $isWeb = false;
        if (isset($parsed['port'])) $port = (int)$parsed['port'];
        if (isset($parsed['scheme'])) {
            $scheme = strtolower($parsed['scheme']);
            if ($scheme === 'https') { $isWeb = true; if (!isset($parsed['port'])) $port = 443; }
            if ($scheme === 'http')  { $isWeb = true; }
            if ($scheme === 'ssh'  && !isset($parsed['port'])) $port = 22;
            if ($scheme === 'rdp'  && !isset($parsed['port'])) $port = 3389;
        }

        $isUp = false; $latency = null; $timeout = 1;

        if (function_exists('exec')) {
            exec('ping -c 1 -W 1 ' . escapeshellarg($host) . ' 2>/dev/null', $out, $result);
            if ($result === 0) {
                $isUp = true;
                foreach ($out as $line) {
                    if (preg_match('/time=([\d\.]+)\s*ms/', $line, $m)) { $latency = floatval($m[1]); break; }
                }
            }
        }
        if (!$isUp && $isWeb && function_exists('curl_init')) {
            $start = microtime(true);
            $ch = curl_init();
            $scheme = ($port == 443 || ($parsed['scheme'] ?? '') === 'https') ? 'https' : 'http';
            curl_setopt($ch, CURLOPT_URL, "$scheme://" . sockHost($host) . ":$port/");
            curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
            curl_setopt($ch, CURLOPT_TIMEOUT, $timeout);
            curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
            curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
            curl_setopt($ch, CURLOPT_NOBODY, true);
            curl_exec($ch);
            if (!curl_errno($ch)) { $isUp = true; $latency = round((microtime(true) - $start) * 1000, 1); }
            curl_close($ch);
        }
        if (!$isUp) {
            $start = microtime(true);
            $fp = @fsockopen('tcp://' . sockHost($host), $port, $errno, $errstr, $timeout);
            if ($fp) { $isUp = true; $latency = round((microtime(true) - $start) * 1000, 1); fclose($fp); }
        }
        echo json_encode(['up' => $isUp, 'latency' => $latency ?? 0]);
        exit;
    }

    fail(404, 'Unknown API endpoint');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Management Portal</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jsdiff/5.1.0/diff.min.js"></script>
    <style>
        :root {
            --bg-color: #0f172a; --glass-bg: rgba(30, 41, 59, 0.6); --glass-border: rgba(255, 255, 255, 0.08);
            --text-main: #f8fafc; --text-muted: #94a3b8; --primary: #3b82f6; --primary-glow: rgba(59, 130, 246, 0.4);
            --danger: #ef4444; --success: #10b981; --input-bg: rgba(0,0,0,0.2); --gradient-1: #1e293b; --gradient-2: #0f172a;
        }
        body.light-theme {
            --bg-color: #f1f5f9; --glass-bg: rgba(255, 255, 255, 0.85); --glass-border: rgba(0, 0, 0, 0.1);
            --text-main: #0f172a; --text-muted: #475569; --input-bg: #ffffff; --gradient-1: #e2e8f0; --gradient-2: #f8fafc;
        }
        body { font-family: 'Inter', sans-serif; background: radial-gradient(circle at top left, var(--gradient-1), var(--gradient-2)); background-attachment: fixed; color: var(--text-main); margin: 0; padding: 1.5rem 2rem; min-height: 100vh; transition: background 0.3s ease, color 0.3s ease; }
        .container { max-width: 1300px; margin: auto; }

        .top-bar { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--glass-border); padding-bottom: 1.5rem; margin-bottom: 2rem; flex-wrap: wrap; gap: 1rem; }
        .header-title { display: flex; align-items: center; gap: 0.8rem; }
        .header-title h2 { margin: 0; font-weight: 700; font-size: 1.8rem; letter-spacing: -0.5px; }
        .edit-title-btn { background: none; border: none; color: var(--text-muted); cursor: pointer; transition: 0.2s; }
        .edit-title-btn:hover { color: var(--primary); transform: scale(1.1); }

        .search-box { position: relative; flex-grow: 1; max-width: 350px; }
        .search-box input { width: 100%; padding: 0.6rem 1rem 0.6rem 2.5rem; border-radius: 20px; background: var(--input-bg); border: 1px solid var(--glass-border); color: var(--text-main); outline: none; box-sizing: border-box; }
        .search-box i { position: absolute; left: 1rem; top: 50%; transform: translateY(-50%); color: var(--text-muted); }

        .controls { display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap; }
        .nav-btn { background: var(--glass-bg); border: 1px solid var(--glass-border); color: var(--text-muted); cursor: pointer; padding: 0.5rem 0.8rem; border-radius: 8px; font-weight: 500; transition: 0.2s; }
        .nav-btn.active { background: var(--primary); color: white; border-color: var(--primary); box-shadow: 0 0 12px var(--primary-glow); }
        .nav-btn:hover:not(.active) { color: var(--text-main); background: rgba(100,100,100,0.1); }

        .btn { background: var(--primary); color: white; border: none; padding: 0.6rem 1.2rem; border-radius: 8px; cursor: pointer; font-weight: 600; display: inline-flex; align-items: center; gap: 0.5rem; transition: 0.2s;}
        .btn:hover { filter: brightness(1.1); }
        .btn:disabled { opacity: 0.5; cursor: wait; }
        .btn-danger { background: var(--danger); }
        .btn-secondary { background: rgba(255,255,255,0.1); border: 1px solid var(--glass-border); }

        .client-section { margin-bottom: 2.5rem; }
        .client-title { font-size: 1.2rem; color: var(--text-muted); border-bottom: 1px solid var(--glass-border); padding-bottom: 0.5rem; margin-bottom: 1.5rem; font-weight: 600; display: flex; align-items: center; gap: 0.5rem; }
        .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 1.2rem; }
        .card { background: var(--glass-bg); padding: 1.25rem; border-radius: 10px; border: 1px solid var(--glass-border); display: flex; flex-direction: column; justify-content: space-between; }
        .card a { color: var(--text-main); text-decoration: none; font-size: 1.1rem; font-weight: 600; word-break: break-all; }
        .category { display: inline-block; background: var(--input-bg); color: var(--text-muted); font-size: 0.75rem; padding: 0.2rem 0.6rem; border-radius: 12px; margin: 0.6rem 0 1rem 0; border: 1px solid var(--glass-border); }
        .actions { display: flex; justify-content: space-between; border-top: 1px solid var(--glass-border); padding-top: 0.8rem; }
        .actions button { background: transparent; border: 1px solid var(--glass-border); color: var(--text-muted); padding: 0.3rem 0.6rem; border-radius: 6px; cursor: pointer; font-size: 0.85rem; }

        .snippet-code { background: #000; color: #a3e635; padding: 1rem; border-radius: 8px; font-family: monospace; font-size: 0.85rem; overflow-x: auto; white-space: pre-wrap; margin: 10px 0; border: 1px solid var(--glass-border); }

        .table-container { display: none; background: var(--glass-bg); border-radius: 12px; border: 1px solid var(--glass-border); overflow-x: auto; }
        .data-table { width: 100%; border-collapse: collapse; text-align: left; }
        .data-table th, .data-table td { padding: 1rem; border-bottom: 1px solid var(--glass-border); vertical-align: middle; }
        .data-table th { background: rgba(0,0,0,0.1); color: var(--text-muted); font-weight: 600; font-size: 0.85rem; }
        .data-table a { color: var(--text-main); }

        .status-badge { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.75rem; font-weight: 600; padding: 0.3rem 0.6rem; border-radius: 20px; }
        .status-pending { background: var(--input-bg); color: var(--text-muted); }
        .status-up { background: rgba(16, 185, 129, 0.15); color: var(--success); border: 1px solid rgba(16, 185, 129, 0.3); }
        .status-down { background: rgba(239, 68, 68, 0.15); color: var(--danger); border: 1px solid rgba(239, 68, 68, 0.3); }
        .latency-chart { width: 100px; height: 30px; display: inline-block; vertical-align: middle; margin-left: 10px; }

        .tool-container { display: none; background: var(--glass-bg); padding: 1.5rem; border-radius: 12px; border: 1px solid var(--glass-border); margin-bottom: 1.5rem;}
        .tool-header { font-size: 1.2rem; font-weight: 600; margin-bottom: 1rem; color: var(--primary); display: flex; align-items: center; gap: 0.5rem; }
        .tool-form { display: flex; gap: 0.8rem; margin-bottom: 1rem; flex-wrap: wrap; }
        .tool-form input, .tool-form select { padding: 0.7rem; background: var(--input-bg); border: 1px solid var(--glass-border); border-radius: 6px; color: var(--text-main); font-size: 0.95rem; }
        .tool-form input { flex: 1; min-width: 200px; }
        .tool-output { background: #000; color: #d4d4d4; padding: 1rem; border-radius: 8px; font-family: monospace; font-size: 0.9rem; overflow-x: auto; white-space: pre-wrap; min-height: 60px; border: 1px solid var(--glass-border); }

        .target-group { margin-top: 1rem; padding-top: 1rem; border-top: 1px solid var(--glass-border); }
        .target-group h4 { margin: 0 0 10px 0; font-size: 1rem; color: var(--primary); display: flex; align-items: center; gap: 8px;}
        .target-group h4 span { font-size: 0.8rem; color: var(--text-muted); font-weight: normal; }

        .port-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(120px, 1fr)); gap: 10px; }
        .port-card { background: var(--input-bg); border: 1px solid var(--glass-border); padding: 10px; border-radius: 6px; text-align: center; }
        .port-card.open { border-color: var(--success); color: var(--success); background: rgba(16, 185, 129, 0.1); }
        .port-card.closed { border-color: var(--danger); color: var(--danger); opacity: 0.5; }
        .scan-note { font-size: 0.8rem; color: var(--text-muted); opacity: 0.7; grid-column: 1 / -1; }
        .scan-error { font-size: 0.85rem; color: var(--danger); grid-column: 1 / -1; }

        .subnet-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; margin-top:1rem;}
        .subnet-card { background: var(--input-bg); padding: 1rem; border-radius: 8px; border: 1px solid var(--glass-border); }
        .subnet-card label { display: block; font-size: 0.75rem; color: var(--text-muted); margin-bottom: 0.3rem; text-transform: uppercase; }
        .subnet-card val { display: block; font-size: 1.1rem; font-weight: 600; word-break: break-all; }

        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.6); backdrop-filter: blur(4px); align-items: center; justify-content: center; z-index: 50; }
        .modal-content { background: var(--glass-bg); padding: 2rem; border-radius: 12px; width: 100%; max-width: 500px; border: 1px solid var(--glass-border); }
        .modal label { display: block; margin-bottom: 0.4rem; font-size: 0.85rem; color: var(--text-muted); font-weight: 600; }
        .modal input, .modal textarea { width: 100%; padding: 0.7rem; margin-bottom: 1.2rem; background: var(--input-bg); color: var(--text-main); border: 1px solid var(--glass-border); border-radius: 6px; box-sizing: border-box; font-family: inherit; }
        .modal textarea { height: 150px; resize: vertical; font-family: monospace; }
        ::-webkit-calendar-picker-indicator { filter: invert(0.5); cursor: pointer; }

        /* Status-prikker på dashboard */
        .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; background: var(--text-muted); opacity: 0.35; margin-right: 7px; vertical-align: middle; transition: background 0.3s; }
        .dot.up { background: var(--success); opacity: 1; box-shadow: 0 0 6px rgba(16, 185, 129, 0.6); }
        .dot.down { background: var(--danger); opacity: 1; }

        /* Felles for nye verktøy */
        .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }
        @media (max-width: 800px) { .two-col { grid-template-columns: 1fr; } }
        .tool-label { display: block; font-size: 0.8rem; color: var(--text-muted); margin-bottom: 0.4rem; font-weight: 600; }
        .tool-textarea, .tool-input { width: 100%; box-sizing: border-box; padding: 0.7rem; background: var(--input-bg); border: 1px solid var(--glass-border); border-radius: 6px; color: var(--text-main); font-family: monospace; font-size: 0.85rem; }
        .tool-textarea { min-height: 140px; resize: vertical; }
        .tool-form input[type=checkbox], .tool-form input[type=range] { flex: none; min-width: 0; padding: 0; }
        .tool-form input[type=range] { width: 140px; }
        .chk { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.9rem; color: var(--text-muted); cursor: pointer; }
        .result-table { width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.9rem; }
        .result-table th, .result-table td { padding: 0.5rem 0.7rem; border-bottom: 1px solid var(--glass-border); text-align: left; vertical-align: top; }
        .result-table th { color: var(--text-muted); font-weight: 600; font-size: 0.8rem; }
        .mono { font-family: monospace; }
        .muted { color: var(--text-muted); }
        .pill { display: inline-block; padding: 0.15rem 0.55rem; border-radius: 10px; font-size: 0.75rem; font-weight: 600; background: var(--input-bg); border: 1px solid var(--glass-border); white-space: nowrap; }
        .pill.ok { color: var(--success); border-color: rgba(16, 185, 129, 0.4); }
        .pill.warn { color: #f59e0b; border-color: rgba(245, 158, 11, 0.4); }
        .pill.error { color: var(--danger); border-color: rgba(239, 68, 68, 0.4); }
        .check-list { margin: 1rem 0; }
        .check-item { display: flex; gap: 0.7rem; align-items: baseline; padding: 0.45rem 0; border-bottom: 1px solid var(--glass-border); }
        .check-item .area { min-width: 55px; font-weight: 600; font-size: 0.8rem; color: var(--text-muted); }
        .ck-ok { color: var(--success); } .ck-warn { color: #f59e0b; } .ck-error { color: var(--danger); } .ck-info { color: var(--text-muted); }
        .section-title { font-weight: 600; margin: 1.3rem 0 0.5rem; color: var(--primary); font-size: 0.95rem; }
        .mini-btn { background: transparent; border: 1px solid var(--glass-border); color: var(--text-muted); padding: 0.3rem 0.6rem; border-radius: 6px; cursor: pointer; font-size: 0.85rem; }
        details summary { cursor: pointer; color: var(--text-muted); font-size: 0.85rem; margin-top: 0.8rem; }

        /* Config-diff */
        .diff-table { width: 100%; border-collapse: collapse; font-family: monospace; font-size: 0.8rem; table-layout: fixed; }
        .diff-table td { padding: 1px 6px; white-space: pre-wrap; word-break: break-all; vertical-align: top; }
        .diff-table td.ln { width: 3.5em; text-align: right; color: var(--text-muted); opacity: 0.6; user-select: none; }
        .d-del { background: rgba(239, 68, 68, 0.14); } .d-add { background: rgba(16, 185, 129, 0.14); } .d-empty { background: rgba(127, 127, 127, 0.06); }
        .hl-del { background: rgba(239, 68, 68, 0.45); border-radius: 2px; } .hl-add { background: rgba(16, 185, 129, 0.45); border-radius: 2px; }
        .d-fold td { text-align: center; color: var(--text-muted); background: var(--input-bg); padding: 3px; font-style: italic; }

        /* Passord */
        .pw-row { display: flex; gap: 0.6rem; align-items: center; padding: 0.45rem 0; border-bottom: 1px solid var(--glass-border); }
        .pw-row code { flex: 1; font-size: 1rem; word-break: break-all; }
    </style>
</head>
<body>

<div class="container">
    <div class="top-bar">
        <div class="header-title">
            <i class="fas fa-network-wired" style="font-size: 1.5rem; color: var(--primary);"></i>
            <h2 id="page-title">Management Portal</h2>
            <button class="edit-title-btn" onclick="editTitle()"><i class="fas fa-pencil-alt"></i></button>
        </div>

        <div class="search-box">
            <i class="fas fa-search"></i>
            <input type="text" id="search-input" placeholder="Search..." oninput="render()">
        </div>

        <div class="controls">
            <button class="nav-btn" onclick="toggleTheme()" id="theme-btn" title="Toggle Theme"><i class="fas fa-moon"></i></button>
            <button class="nav-btn" onclick="toggleLiveStatus()" id="status-btn" title="Live status on dashboard cards"><i class="fas fa-heart-pulse"></i></button>
            <button class="nav-btn active" id="btn-grid" onclick="setView('grid')"><i class="fas fa-th-large"></i> Dashboard</button>
            <button class="nav-btn" id="btn-ipam" onclick="setView('ipam')"><i class="fas fa-chart-line"></i> Monitor</button>
            <button class="nav-btn" id="btn-snippets" onclick="setView('snippets')"><i class="fas fa-code"></i> Snippets</button>
            <button class="nav-btn" id="btn-subnet" onclick="setView('subnet')"><i class="fas fa-calculator"></i> Calculators</button>
            <button class="nav-btn" id="btn-tools" onclick="setView('tools')"><i class="fas fa-wrench"></i> Net Tools</button>
            <button class="nav-btn" id="btn-diff" onclick="setView('diff')"><i class="fas fa-code-compare"></i> Diff</button>

            <button class="btn" id="main-add-btn" onclick="openModal()"><i class="fas fa-plus"></i> Add Link</button>
        </div>
    </div>

    <!-- Dashboard -->
    <div id="grid-view"></div>

    <!-- Snippets -->
    <div id="snippets-view" style="display:none;"></div>

    <!-- Monitor / IPAM -->
    <div class="table-container" id="ipam-view">
        <table class="data-table">
            <thead>
                <tr>
                    <th>Status</th>
                    <th>Latency History</th>
                    <th>Client</th>
                    <th>IP Address</th>
                    <th>Target Name</th>
                    <th>Full Link</th>
                </tr>
            </thead>
            <tbody id="ipam-body"></tbody>
        </table>
    </div>

    <!-- Calculators -->
    <div id="subnet-view" style="display:none;">

        <!-- VLSM -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-network-wired"></i> VLSM Subnet Calculator</div>
            <div class="tool-form">
                <input type="text" id="subnet-input" placeholder="Block e.g., 172.31.30.0/24" value="192.168.1.0/24" oninput="calculateSubnet()">
                <input type="number" id="subnet-divide" placeholder="Divide into / (e.g. 27)" min="1" max="32" oninput="calculateSubnet()" style="max-width: 180px;">
                <button class="btn" onclick="calculateSubnet()"><i class="fas fa-calculator"></i> Calculate</button>
            </div>
            <div class="subnet-grid" id="subnet-output"></div>
        </div>

        <!-- IP lookup & summarization -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-layer-group"></i> IP Lookup &amp; Summarization</div>
            <div class="two-col">
                <div>
                    <label class="tool-label">Subnets — one per line (10.0.0.0/24, 10.0.0.0 255.255.255.0, or plain IPs). Extra text is ignored.</label>
                    <textarea id="agg-input" class="tool-textarea" placeholder="10.0.0.0/24&#10;10.0.1.0/24&#10;10.0.2.0 255.255.254.0&#10;192.168.10.5" oninput="calcAggregate()"></textarea>
                </div>
                <div>
                    <label class="tool-label">IP to look up (optional) — which subnets contain it?</label>
                    <input type="text" id="agg-ip" class="tool-input" placeholder="10.0.1.37" oninput="calcAggregate()">
                    <div id="agg-lookup" style="margin-top: 0.8rem;"></div>
                </div>
            </div>
            <div id="agg-output"></div>
        </div>

        <!-- Mask / wildcard / ACL -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-right-left"></i> Mask / Wildcard / ACL Converter</div>
            <label class="tool-label">One per line: 10.1.2.0/24 · 10.1.2.0 255.255.255.0 · 10.1.2.0 0.0.0.255 · 255.255.240.0 · 0.0.15.255 · /22</label>
            <textarea id="mask-input" class="tool-textarea" style="min-height: 90px;" oninput="calcMasks()">10.1.2.0/24
172.16.0.0 0.0.15.255
255.255.252.0</textarea>
            <div id="mask-output" style="overflow-x:auto;"></div>
        </div>

        <!-- MAC -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-ethernet"></i> MAC Vendor &amp; Formatter</div>
            <div class="tool-form" style="align-items:center;">
                <select id="mac-format" onchange="calcMacs()" style="max-width: 260px;">
                    <option value="colon">aa:bb:cc:dd:ee:ff</option>
                    <option value="colon-up">AA:BB:CC:DD:EE:FF</option>
                    <option value="hyphen">AA-BB-CC-DD-EE-FF (Windows)</option>
                    <option value="cisco">aabb.ccdd.eeff (Cisco)</option>
                    <option value="bare">aabbccddeeff</option>
                </select>
                <button class="btn btn-secondary" data-action="copy-macs"><i class="fas fa-copy"></i> Copy all</button>
            </div>
            <textarea id="mac-input" class="tool-textarea" style="min-height: 90px;" placeholder="Paste MACs in any format — or a whole 'show mac address-table' / ARP output" oninput="calcMacs()"></textarea>
            <div id="mac-output" style="overflow-x:auto;"></div>
        </div>

        <!-- Password / PSK -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-key"></i> Password / PSK Generator</div>
            <div class="tool-form" style="align-items:center;">
                <label class="chk"><input type="range" id="pw-len" min="8" max="64" value="24" oninput="pwHex=false; genPasswords()"> Length <strong id="pw-len-val">24</strong></label>
                <label class="chk"><input type="checkbox" id="pw-lower" checked onchange="pwHex=false; genPasswords()"> a-z</label>
                <label class="chk"><input type="checkbox" id="pw-upper" checked onchange="pwHex=false; genPasswords()"> A-Z</label>
                <label class="chk"><input type="checkbox" id="pw-digits" checked onchange="pwHex=false; genPasswords()"> 0-9</label>
                <label class="chk"><input type="checkbox" id="pw-symbols" onchange="pwHex=false; genPasswords()"> Symbols</label>
                <label class="chk"><input type="checkbox" id="pw-noamb" checked onchange="pwHex=false; genPasswords()"> No look-alikes (0 O 1 l I)</label>
                <button class="btn" onclick="genPasswords()"><i class="fas fa-rotate"></i> Generate</button>
            </div>
            <div class="tool-form">
                <button class="btn btn-secondary" onclick="pwPreset('psk')">WPA2/3 PSK (24)</button>
                <button class="btn btn-secondary" onclick="pwPreset('admin')">Admin (32 + symbols)</button>
                <button class="btn btn-secondary" onclick="pwPreset('hex')">Hex 64 (raw PSK)</button>
                <button class="btn btn-secondary" onclick="pwPreset('pin')">PIN (8 digits)</button>
            </div>
            <div id="pw-info" class="muted" style="font-size:0.85rem;"></div>
            <div id="pw-output"></div>
        </div>
    </div>

    <!-- Config Diff -->
    <div id="diff-view" style="display:none;">
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-code-compare"></i> Config Diff</div>
            <div class="tool-form" style="align-items:center;">
                <label class="chk"><input type="checkbox" id="diff-ws" onchange="runDiff(true)"> Ignore whitespace</label>
                <label class="chk"><input type="checkbox" id="diff-forti" checked onchange="runDiff(true)"> Ignore FortiOS noise (header, uuid, ENC secrets)</label>
                <label class="chk"><input type="checkbox" id="diff-fold" checked onchange="runDiff(true)"> Hide unchanged lines</label>
            </div>
            <div class="tool-form">
                <button class="btn" onclick="runDiff()"><i class="fas fa-code-compare"></i> Compare</button>
                <button class="btn btn-secondary" onclick="swapDiff()"><i class="fas fa-right-left"></i> Swap</button>
                <button class="btn btn-secondary" onclick="copyUnifiedDiff(this)"><i class="fas fa-copy"></i> Copy unified diff</button>
                <button class="btn btn-secondary" onclick="clearDiff()"><i class="fas fa-eraser"></i> Clear</button>
            </div>
            <div class="two-col">
                <div><label class="tool-label">Original (before)</label><textarea id="diff-a" class="tool-textarea" style="min-height: 220px;" placeholder="Paste the old config here"></textarea></div>
                <div><label class="tool-label">Changed (after)</label><textarea id="diff-b" class="tool-textarea" style="min-height: 220px;" placeholder="Paste the new config here"></textarea></div>
            </div>
            <div id="diff-summary" style="margin-top: 1rem; font-size: 0.9rem;"></div>
            <div id="diff-output" style="overflow-x: auto; margin-top: 0.6rem;"></div>
        </div>
    </div>

    <!-- Network Tools -->
    <div id="tools-view" style="display:none;">

        <!-- Port Scanner -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-search"></i> Mass TCP Scanner</div>
            <div class="tool-form">
                <input type="text" id="scan-target" placeholder="Target (192.168.1.0/24, 10.0.0.1-50, or Domain)">
                <input type="text" id="scan-ports" placeholder="Ports (e.g., 80, 443, 1-1024)" style="max-width:250px;">
                <button class="btn" onclick="runPortScan('custom')" id="btn-scan-main">Scan Targets</button>
                <button class="btn btn-secondary" onclick="runPortScan('web')">Web</button>
                <button class="btn btn-secondary" onclick="runPortScan('ad')">AD</button>
            </div>
            <div id="scan-output"></div>
        </div>

        <!-- Ping -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-satellite-dish"></i> Ping — loss &amp; jitter</div>
            <div class="tool-form">
                <input type="text" id="ping-target" placeholder="IP or hostname">
                <select id="ping-count" style="max-width:140px;">
                    <option value="5">5 packets</option>
                    <option value="10" selected>10 packets</option>
                    <option value="20">20 packets</option>
                    <option value="50">50 packets</option>
                </select>
                <button class="btn" onclick="runPing()" id="btn-ping"><i class="fas fa-play"></i> Ping</button>
            </div>
            <div id="ping-output"></div>
        </div>

        <!-- DNS Lookup -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-globe"></i> Targeted DNS Lookup</div>
            <div class="tool-form">
                <input type="text" id="dns-domain" placeholder="Domain (e.g., advania.no)">
                <select id="dns-type" style="max-width:120px;">
                    <option value="A">A</option><option value="AAAA">AAAA</option>
                    <option value="MX">MX</option><option value="TXT">TXT</option>
                    <option value="CNAME">CNAME</option><option value="NS">NS</option>
                    <option value="SOA">SOA</option><option value="PTR">PTR</option>
                    <option value="SRV">SRV</option><option value="CAA">CAA</option>
                    <option value="ANY">ANY</option>
                </select>
                <input type="text" id="dns-server" placeholder="Target Server (Optional, e.g., 8.8.8.8)">
                <button class="btn" onclick="runDnsLookup()"><i class="fas fa-search"></i> Query</button>
            </div>
            <div id="dns-output" class="tool-output">Ready for query.</div>
        </div>

        <!-- Mail check -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-envelope-circle-check"></i> Mail Security Check — MX · SPF · DMARC · DKIM</div>
            <div class="tool-form">
                <input type="text" id="mail-domain" placeholder="Domain (e.g., advania.no)">
                <input type="text" id="mail-selectors" placeholder="Extra DKIM selector(s), comma separated (optional)" style="max-width: 340px;">
                <button class="btn" onclick="runMailCheck()" id="btn-mail"><i class="fas fa-search"></i> Check</button>
            </div>
            <div id="mail-output"></div>
        </div>

        <!-- SSL Certificate Inspector -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-lock"></i> SSL Certificate Inspector</div>
            <div class="tool-form">
                <input type="text" id="ssl-target" placeholder="Domain, IP or host:port (e.g., google.com, 10.0.0.1:8443)">
                <button class="btn" onclick="runSslCheck()"><i class="fas fa-shield-alt"></i> Check Certificate</button>
            </div>
            <div id="ssl-output" class="subnet-grid" style="margin-top:0;"></div>
        </div>

        <!-- SSL overview -->
        <div class="tool-container" style="display:block;">
            <div class="tool-header"><i class="fas fa-certificate"></i> SSL Overview — all HTTPS links</div>
            <div class="tool-form" style="align-items:center;">
                <button class="btn" onclick="runSslOverview()" id="btn-ssl-all"><i class="fas fa-list-check"></i> Check all HTTPS links</button>
                <span id="ssl-all-summary" class="muted" style="font-size:0.9rem;"></span>
            </div>
            <div id="ssl-all-output" style="overflow-x:auto;"></div>
        </div>

    </div>
</div>

<!-- Modals -->
<div class="modal" id="modal">
    <div class="modal-content">
        <h3 id="modal-title" style="margin-top:0;">Add Link</h3>
        <input type="hidden" id="link-id">
        <label>Client / Site Name</label><input type="text" id="link-client" list="site-options">
        <datalist id="site-options"></datalist>
        <label>Target Title</label><input type="text" id="link-title" required>
        <label>URL / Target</label><input type="text" id="link-url" required placeholder="e.g. https://10.0.0.1 or ssh://root@10.0.0.1">
        <label>Category</label><input type="text" id="link-category" list="category-options">
        <datalist id="category-options"></datalist>
        <div style="display: flex; gap: 1rem; justify-content: flex-end; margin-top: 1rem;">
            <button class="btn btn-danger" onclick="closeModal()">Cancel</button>
            <button class="btn" onclick="saveLink()">Save</button>
        </div>
    </div>
</div>

<div class="modal" id="snippet-modal">
    <div class="modal-content">
        <h3 id="snip-modal-title" style="margin-top:0;">Add Snippet</h3>
        <input type="hidden" id="snip-id">
        <label>Title</label><input type="text" id="snip-title" required placeholder="e.g. IPsec Debug">
        <label>Category</label><input type="text" id="snip-category" list="snip-cat-options" placeholder="e.g. FortiGate, Cisco, Linux">
        <datalist id="snip-cat-options"></datalist>
        <label>CLI Code / Script</label>
        <textarea id="snip-code" required placeholder="diagnose vpn ike log-filter clear..."></textarea>
        <div style="display: flex; gap: 1rem; justify-content: flex-end; margin-top: 1rem;">
            <button class="btn btn-danger" onclick="closeModal()">Cancel</button>
            <button class="btn" onclick="saveSnippet()">Save Snippet</button>
        </div>
    </div>
</div>

<script>
    let appData = { title: "MSP Management Portal", theme: "dark", links: [] };
    let snippetsData = [];
    let currentView = 'grid';
    let checkQueue = [];
    let pingHistory = {};
    let monitorActive = false;
    let monitorGen = 0;
    let statusCache = {};        // id -> { up, latency, err, ts }
    let gridQueue = [];
    let liveStatus = true;
    try { liveStatus = localStorage.getItem('portal-live-status') !== '0'; } catch {}

    // ---------------------------------------------------------------
    //  Hjelpefunksjoner
    // ---------------------------------------------------------------

    // Escape all tekst som settes inn i HTML
    const esc = s => String(s ?? '').replace(/[&<>"']/g, c =>
        ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

    // Tillat kjente URL-skjema; blokker javascript:, data: o.l. (også med skjulte tegn)
    const SAFE_SCHEMES = /^(https?|ssh|rdp|vnc|smb|telnet|ftp|sftp|winbox|mailto):/i;
    function safeHref(u) {
        u = String(u ?? '').trim();
        const probe = u.replace(/[\s\u0000-\u001f]/g, '');
        if (/^[a-z][a-z0-9+.\-]*:/i.test(probe) && !SAFE_SCHEMES.test(probe)) return '#';
        return u;
    }
    const isHttp = u => /^https?:/i.test(String(u ?? '').trim());

    // Alle API-kall går via denne (sender X-Portal-headeren)
    async function api(params, opts = {}) {
        const headers = { 'X-Portal': '1' };
        if (opts.body) headers['Content-Type'] = 'application/json';
        const res = await fetch('?' + new URLSearchParams(params), { ...opts, headers, cache: 'no-store' });
        let data;
        try { data = await res.json(); } catch { throw new Error(`HTTP ${res.status}: invalid response`); }
        if (!res.ok && data && !data.error) data.error = `HTTP ${res.status}`;
        return data;
    }

    // Clipboard API krever HTTPS/localhost — fallback for vanlig http
    async function copyText(text) {
        try {
            if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; }
        } catch {}
        const ta = document.createElement('textarea');
        ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select();
        let ok = false; try { ok = document.execCommand('copy'); } catch {}
        ta.remove();
        return ok;
    }
    function flashCopied(btn, ok, label) {
        const orig = btn.innerHTML;
        btn.innerHTML = ok ? `<i class="fas fa-check"></i>${label ? ' Copied' : ''}` : `<i class="fas fa-times"></i>${label ? ' Failed' : ''}`;
        btn.style.color = ok ? 'var(--success)' : 'var(--danger)';
        setTimeout(() => { btn.innerHTML = orig; btn.style.color = ''; }, 1500);
    }

    function parseIp(ip) {
        const p = String(ip ?? '').trim().split('.');
        if (p.length !== 4 || !p.every(o => /^\d{1,3}$/.test(o) && +o <= 255)) return null;
        return p.reduce((a, o) => a * 256 + +o, 0);
    }
    function intToIp(int) { return [(int >>> 24) & 255, (int >>> 16) & 255, (int >>> 8) & 255, int & 255].join('.'); }

    const sleep = ms => new Promise(r => setTimeout(r, ms));

    // ---------------------------------------------------------------
    //  Data
    // ---------------------------------------------------------------

    function normalizeData(d) {
        if (!d || typeof d !== 'object' || Array.isArray(d)) d = {};
        return {
            title: d.title || 'MSP Management Portal',
            theme: d.theme || 'dark',
            links: Array.isArray(d.links) ? d.links.filter(l => l && typeof l === 'object') : []
        };
    }
    function normalizeSnippets(s) {
        return Array.isArray(s) ? s.filter(x => x && typeof x === 'object') : [];
    }

    async function fetchAll() {
        try {
            const [l, s] = await Promise.all([api({ api: 'data' }), api({ api: 'snippets' })]);
            if (l.error) throw new Error(l.error);
            appData = normalizeData(l);
            snippetsData = normalizeSnippets(s);
            document.getElementById('page-title').innerText = appData.title;
            applyTheme(loadTheme());
            render();
        } catch (e) {
            console.error('Error loading data', e);
            alert('Kunne ikke laste data: ' + e.message);
        }
    }

    async function syncLinks() {
        try {
            const data = await api({ api: 'data' }, { method: 'POST', body: JSON.stringify(appData) });
            if (data.status === 'success') { appData = normalizeData(data.records); render(); }
            else alert('Error:\n' + data.error);
        } catch (e) { alert('Network error: ' + e.message); }
    }

    async function syncSnippets() {
        try {
            const data = await api({ api: 'snippets' }, { method: 'POST', body: JSON.stringify(snippetsData) });
            if (data.status === 'success') { snippetsData = normalizeSnippets(data.records); render(); }
            else alert('Error:\n' + data.error);
        } catch (e) { alert('Network error: ' + e.message); }
    }

    // ---------------------------------------------------------------
    //  Tema (lagres lokalt i nettleseren, ikke i links.json)
    // ---------------------------------------------------------------

    function loadTheme() {
        let t = null;
        try { t = localStorage.getItem('portal-theme'); } catch {}
        return t || appData.theme || 'dark';
    }
    function applyTheme(t) {
        const light = t === 'light';
        document.body.classList.toggle('light-theme', light);
        document.getElementById('theme-btn').innerHTML = light ? '<i class="fas fa-sun"></i>' : '<i class="fas fa-moon"></i>';
    }
    function toggleTheme() {
        const next = document.body.classList.contains('light-theme') ? 'dark' : 'light';
        applyTheme(next);
        try { localStorage.setItem('portal-theme', next); } catch {}
    }

    function editTitle() {
        const newTitle = prompt('Enter new portal name:', appData.title);
        if (newTitle && newTitle.trim()) {
            appData.title = newTitle.trim();
            document.getElementById('page-title').innerText = appData.title;
            syncLinks();
        }
    }

    // ---------------------------------------------------------------
    //  Visning
    // ---------------------------------------------------------------

    function setView(view) {
        currentView = view;
        ['grid', 'ipam', 'snippets', 'subnet', 'tools', 'diff'].forEach(v => {
            const btn = document.getElementById(`btn-${v}`);
            if (btn) btn.classList.toggle('active', view === v);
        });

        const addBtn = document.getElementById('main-add-btn');
        if (view === 'subnet' || view === 'tools' || view === 'diff') { addBtn.style.display = 'none'; }
        else if (view === 'snippets') {
            addBtn.innerHTML = '<i class="fas fa-plus"></i> Add Snippet';
            addBtn.onclick = () => openSnippetModal();
            addBtn.style.display = 'inline-flex';
        } else {
            addBtn.innerHTML = '<i class="fas fa-plus"></i> Add Link';
            addBtn.onclick = () => openModal();
            addBtn.style.display = 'inline-flex';
        }

        stopMonitor();   // render() starter den igjen ved behov
        render();
    }

    function toggleLiveStatus() {
        liveStatus = !liveStatus;
        try { localStorage.setItem('portal-live-status', liveStatus ? '1' : '0'); } catch {}
        document.getElementById('status-btn').classList.toggle('active', liveStatus);
        stopMonitor();
        render();
    }

    function render() {
        const links = appData.links;
        const sites    = [...new Set(links.map(l => l.client).filter(Boolean))].sort();
        const cats     = [...new Set(links.map(l => l.category).filter(Boolean))].sort();
        const snipCats = [...new Set(snippetsData.map(s => s.category).filter(Boolean))].sort();
        document.getElementById('site-options').innerHTML      = sites.map(s => `<option value="${esc(s)}">`).join('');
        document.getElementById('category-options').innerHTML  = cats.map(c => `<option value="${esc(c)}">`).join('');
        document.getElementById('snip-cat-options').innerHTML  = snipCats.map(c => `<option value="${esc(c)}">`).join('');

        const q = document.getElementById('search-input').value.toLowerCase();
        const has = v => typeof v === 'string' && v.toLowerCase().includes(q);
        ['grid-view', 'ipam-view', 'snippets-view', 'subnet-view', 'tools-view', 'diff-view'].forEach(id => document.getElementById(id).style.display = 'none');

        if (currentView === 'subnet') {
            document.getElementById('subnet-view').style.display = 'block';
            calculateSubnet(); calcAggregate(); calcMasks(); calcMacs();
            if (!pwList.length) genPasswords();
            return;
        }
        if (currentView === 'tools') { document.getElementById('tools-view').style.display = 'block'; return; }
        if (currentView === 'diff')  { document.getElementById('diff-view').style.display = 'block'; return; }

        // --- Snippets ---
        if (currentView === 'snippets') {
            const sv = document.getElementById('snippets-view'); sv.style.display = 'block';
            const filtered = snippetsData.filter(s => has(s.title) || has(s.code) || has(s.category));
            const groups = {};
            filtered.forEach(s => { const c = (s.category || '').trim() || 'General'; (groups[c] ||= []).push(s); });

            let html = '';
            Object.keys(groups).sort().forEach(c => {
                html += `<div class="client-section"><div class="client-title"><i class="fas fa-folder"></i> ${esc(c)}</div><div class="grid">`;
                groups[c].forEach(s => {
                    html += `<div class="card">
                        <div>
                            <strong>${esc(s.title)}</strong>
                            <div class="snippet-code">${esc(s.code)}</div>
                        </div>
                        <div class="actions">
                            <button data-action="copy-snippet" data-id="${esc(s.id)}" title="Copy CLI"><i class="fas fa-copy"></i> Copy code</button>
                            <div><button data-action="edit-snippet" data-id="${esc(s.id)}"><i class="fas fa-edit"></i></button><button data-action="delete-snippet" data-id="${esc(s.id)}" style="color:var(--danger);"><i class="fas fa-trash"></i></button></div>
                        </div>
                    </div>`;
                });
                html += `</div></div>`;
            });
            sv.innerHTML = html;
            return;
        }

        const filteredLinks = links.filter(l => has(l.title) || has(l.url) || has(l.category) || has(l.client));

        // --- Dashboard ---
        if (currentView === 'grid') {
            const gv = document.getElementById('grid-view'); gv.style.display = 'block';
            const groups = {};
            filteredLinks.forEach(l => { const c = (l.client || '').trim() || 'Internal'; (groups[c] ||= []).push(l); });

            let html = '';
            Object.keys(groups).sort().forEach(c => {
                html += `<div class="client-section"><div class="client-title"><i class="fas fa-building"></i> ${esc(c)} <span style="font-size:0.8rem; opacity:0.6;">(${groups[c].length})</span></div><div class="grid">`;
                groups[c].forEach(l => {
                    const url  = String(l.url ?? '');
                    const icon = url.includes('ssh://') ? 'fa-terminal' : url.includes('rdp://') ? 'fa-desktop' : 'fa-link';
                    const tgt  = isHttp(url) ? 'target="_blank" rel="noopener noreferrer"' : '';
                    const dot  = liveStatus && hasCheckableHost(url) ? `<span class="dot" id="dot-${esc(l.id)}"></span>` : '';
                    html += `<div class="card">
                        <div><a href="${esc(safeHref(url))}" ${tgt}>${dot}<i class="fas ${icon}" style="color:var(--primary);"></i> ${esc(l.title)}</a><div class="category">${esc(l.category || 'General')}</div></div>
                        <div class="actions">
                            <button data-action="copy-link" data-id="${esc(l.id)}" title="Copy URL"><i class="fas fa-copy"></i></button>
                            <div><button data-action="edit-link" data-id="${esc(l.id)}"><i class="fas fa-edit"></i></button><button data-action="delete-link" data-id="${esc(l.id)}" style="color:var(--danger);"><i class="fas fa-trash"></i></button></div>
                        </div>
                    </div>`;
                });
                html += `</div></div>`;
            });
            gv.innerHTML = html;

            gridQueue = liveStatus
                ? filteredLinks.filter(l => hasCheckableHost(l.url)).map(l => ({ id: String(l.id), url: l.url }))
                : [];
            gridQueue.forEach(t => paintDot(t.id));
            if (gridQueue.length) startMonitor();
            return;
        }

        // --- Monitor ---
        if (currentView === 'ipam') {
            document.getElementById('ipam-view').style.display = 'block';
            const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
            const ipamData = filteredLinks
                .map(l => ({ ...l, ip: (String(l.url ?? '').match(ipRegex) || [])[0] }))
                .filter(l => l.ip && parseIp(l.ip) !== null)
                .sort((a, b) => parseIp(a.ip) - parseIp(b.ip));

            checkQueue = [];
            let html = '';
            ipamData.forEach(l => {
                const key = String(l.id);
                if (!pingHistory[key]) pingHistory[key] = [];
                const tgt = isHttp(l.url) ? 'target="_blank" rel="noopener noreferrer"' : '';
                html += `<tr>
                    <td><span id="st-${esc(key)}" class="status-badge status-pending"><i class="fas fa-spinner fa-spin"></i> Wait</span></td>
                    <td>
                        <canvas id="chart-${esc(key)}" class="latency-chart"></canvas>
                        <span id="lat-${esc(key)}" style="font-size:0.75rem; color:var(--text-muted); margin-left:5px;">- ms</span>
                    </td>
                    <td>${esc(l.client || '-')}</td><td><strong>${esc(l.ip)}</strong></td><td>${esc(l.title)}</td>
                    <td><a href="${esc(safeHref(l.url))}" ${tgt}>${esc(l.url)}</a></td>
                </tr>`;
                checkQueue.push({ id: key, url: l.url });
            });
            document.getElementById('ipam-body').innerHTML = html;

            // Vis siste kjente status og historikk med en gang (f.eks. etter søk)
            checkQueue.forEach(t => { paintMonitorRow(t.id); drawSparkline(`chart-${t.id}`, pingHistory[t.id], statusCache[t.id]?.up ?? true); });
            if (checkQueue.length) startMonitor();
        }
    }

    // Klikk på knapper i kortene (event delegation i stedet for inline onclick)
    document.addEventListener('click', async e => {
        const btn = e.target.closest('[data-action]');
        if (!btn) return;
        const id = btn.dataset.id;
        switch (btn.dataset.action) {
            case 'copy-link': {
                const l = appData.links.find(x => String(x.id) === id);
                if (l) flashCopied(btn, await copyText(l.url || ''), false);
                break;
            }
            case 'edit-link':   editLink(id); break;
            case 'delete-link': deleteLink(id); break;
            case 'copy-snippet': {
                const s = snippetsData.find(x => String(x.id) === id);
                if (s) flashCopied(btn, await copyText(s.code || ''), true);
                break;
            }
            case 'edit-snippet':   editSnippet(id); break;
            case 'delete-snippet': deleteSnippet(id); break;
            case 'copy-pw':  flashCopied(btn, await copyText(pwList[+btn.dataset.idx] || ''), false); break;
            case 'copy-agg': flashCopied(btn, await copyText(aggResult.join('\n')), true); break;
            case 'copy-macs': {
                const text = macRows.map(r => r.formatted).join('\n');
                if (text) flashCopied(btn, await copyText(text), true);
                break;
            }
        }
    });

    // ---------------------------------------------------------------
    //  Monitor — ny runde starter først når forrige er ferdig
    // ---------------------------------------------------------------

    // Lenker vi kan sjekke: scheme://host... eller noe med en IPv4-adresse
    function hasCheckableHost(url) {
        const u = String(url ?? '').trim();
        if (/^(mailto|file|javascript|data):/i.test(u)) return false;
        return /^[a-z][a-z0-9+.\-]*:\/\/[^\/\s]+/i.test(u) || /\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(u);
    }

    // Monitor-visningen sjekker hvert 5. sekund, dashboardet hvert 30. sekund.
    // Ny runde starter først når forrige er ferdig.
    function currentStatusQueue() {
        if (currentView === 'ipam') return checkQueue;
        if (currentView === 'grid' && liveStatus) return gridQueue;
        return [];
    }

    function startMonitor() {
        if (monitorActive) return;
        monitorActive = true;
        const gen = ++monitorGen;
        (async () => {
            while (monitorActive && gen === monitorGen) {
                const queue = currentStatusQueue();
                if (!queue.length) break;
                await runMonitorSweep(queue, gen);
                const wait = currentView === 'ipam' ? 5000 : 30000;
                for (let t = 0; t < wait && monitorActive && gen === monitorGen; t += 500) await sleep(500);
            }
            if (gen === monitorGen) monitorActive = false;
        })();
    }
    function stopMonitor() { monitorActive = false; monitorGen++; }

    async function runMonitorSweep(tasks, gen) {
        const queue = [...tasks];
        const worker = async () => {
            while (queue.length && gen === monitorGen) await checkOne(queue.shift());
        };
        await Promise.all(Array.from({ length: Math.min(6, queue.length) }, worker));
    }

    async function checkOne(task) {
        const hist = pingHistory[task.id] ||= [];
        let up = false, latency = 0, err = false;
        try {
            const data = await api({ api: 'status', target: task.url });
            up = !!data.up;
            latency = data.latency || 0;
        } catch { err = true; }

        statusCache[task.id] = { up, latency, err, ts: Date.now() };
        hist.push(up ? (latency || 0.1) : 0);
        if (hist.length > 20) hist.shift();

        paintDot(task.id);
        paintMonitorRow(task.id);
        drawSparkline(`chart-${task.id}`, hist, up);
    }

    function paintDot(id) {
        const el = document.getElementById(`dot-${id}`);
        if (!el) return;
        const s = statusCache[id];
        el.className = 'dot' + (s ? (s.up ? ' up' : ' down') : '');
        el.title = s
            ? `${s.err ? 'ERROR' : (s.up ? 'UP' : 'DOWN')}${s.up ? ' · ' + s.latency + ' ms' : ''} · checked ${new Date(s.ts).toLocaleTimeString()}`
            : 'Checking…';
    }

    function paintMonitorRow(id) {
        const s = statusCache[id];
        const el = document.getElementById(`st-${id}`);
        const latEl = document.getElementById(`lat-${id}`);
        if (!s) return;
        if (el) {
            el.innerHTML = s.err ? 'ERR' : (s.up ? 'UP' : 'DOWN');
            el.className = 'status-badge ' + (s.up ? 'status-up' : 'status-down');
        }
        if (latEl) latEl.innerText = s.up ? s.latency + ' ms' : 'Timeout';
    }

    function drawSparkline(canvasId, dataPoints, isUp) {
        const canvas = document.getElementById(canvasId);
        if (!canvas || !dataPoints) return;
        canvas.width = canvas.offsetWidth;
        canvas.height = canvas.offsetHeight;
        const ctx = canvas.getContext('2d');
        ctx.clearRect(0, 0, canvas.width, canvas.height);

        if (dataPoints.length < 2) return;
        const maxVal = Math.max(...dataPoints, 100);
        const stepX = canvas.width / (dataPoints.length - 1);

        ctx.beginPath();
        ctx.strokeStyle = isUp ? '#3b82f6' : '#ef4444';
        ctx.lineWidth = 2;
        ctx.lineJoin = 'round';
        dataPoints.forEach((val, i) => {
            const x = i * stepX;
            const y = val === 0 ? canvas.height : canvas.height - ((val / maxVal) * (canvas.height - 5));
            if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.stroke();
        ctx.lineTo(canvas.width, canvas.height);
        ctx.lineTo(0, canvas.height);
        ctx.fillStyle = isUp ? 'rgba(59, 130, 246, 0.1)' : 'rgba(239, 68, 68, 0.1)';
        ctx.fill();
    }

    // ---------------------------------------------------------------
    //  Nettverksverktøy
    // ---------------------------------------------------------------

    // CIDR, range (10.0.0.1-50 / 10.0.0.1-10.0.0.50) eller enkel IP/domene
    function parseTargets(str) {
        str = str.trim();
        if (str.includes('/')) {
            const [ipStr, cidrStr] = str.split('/');
            const cidr = parseInt(cidrStr, 10);
            const ipNum = parseIp(ipStr);
            if (ipNum === null || isNaN(cidr) || cidr < 0 || cidr > 32) { alert('Invalid CIDR'); return []; }
            const mask  = cidr === 0 ? 0 : (~0 << (32 - cidr)) >>> 0;
            const net   = (ipNum & mask) >>> 0;
            const bcast = (net | (~mask >>> 0)) >>> 0;
            const first = cidr >= 31 ? net : net + 1;
            const last  = cidr >= 31 ? bcast : bcast - 1;
            if (last - first > 2048) { alert('CIDR too large. Max 2048 hosts allowed.'); return []; }
            const ips = [];
            for (let i = first; i <= last; i++) ips.push(intToIp(i));
            return ips;
        }
        if (str.includes('-')) {
            const [a, b] = str.split('-').map(s => s.trim());
            const startNum = parseIp(a);
            if (startNum !== null) {
                const endNum = b.includes('.') ? parseIp(b) : parseIp(a.split('.').slice(0, 3).join('.') + '.' + b);
                if (endNum === null || endNum < startNum) { alert('Invalid range'); return []; }
                if (endNum - startNum > 2048) { alert('Range too large. Max 2048 hosts allowed.'); return []; }
                const ips = [];
                for (let i = startNum; i <= endNum; i++) ips.push(intToIp(i));
                return ips;
            }
            // Ikke en IP — antagelig et hostnavn med bindestrek
        }
        return [str];
    }

    // Porter: komma og ranges (80, 443, 1-1024)
    function parsePorts(str) {
        const pSet = new Set();
        str.split(',').forEach(part => {
            part = part.trim();
            if (part.includes('-')) {
                const [s, e] = part.split('-').map(x => parseInt(x, 10));
                if (!isNaN(s) && !isNaN(e) && s <= e) for (let i = Math.max(1, s); i <= Math.min(65535, e); i++) pSet.add(i);
            } else {
                const p = parseInt(part, 10);
                if (!isNaN(p)) pSet.add(p);
            }
        });
        return Array.from(pSet).filter(p => p > 0 && p <= 65535).sort((a, b) => a - b);
    }

    async function runPortScan(type) {
        const targetInput = document.getElementById('scan-target').value.trim();
        const customPorts = document.getElementById('scan-ports').value.trim();
        const out = document.getElementById('scan-output');
        const btn = document.getElementById('btn-scan-main');

        if (!targetInput) return alert('Enter a target IP, CIDR, Range, or Domain');

        let portStr = '';
        if (type === 'web')     portStr = '80,443,8443,8080';
        else if (type === 'ad') portStr = '53,88,135,389,445,636,3268';
        else                    portStr = customPorts;
        if (!portStr) return alert('Enter custom ports (e.g. 22, 80, 1-1024)');

        const targets = parseTargets(targetInput);
        const ports = parsePorts(portStr);
        if (!targets.length || !ports.length) return;

        const totalChecks = targets.length * ports.length;
        if (totalChecks > 5000 && !confirm(`Warning: You are about to initiate ${totalChecks.toLocaleString()} socket connections. This may take several minutes. Continue?`)) return;

        const autoHideClosed = ports.length > 30;
        out.innerHTML = '';
        btn.disabled = true;

        const chunkSize = 20;   // server tillater maks 50
        const tasks = [];
        targets.forEach((target, ti) => {
            const id = `res-${ti}`;
            tasks.push({ type: 'header', target, id });
            for (let i = 0; i < ports.length; i += chunkSize) tasks.push({ type: 'scan', target, ports: ports.slice(i, i + chunkSize), id });
        });

        let active = 0, index = 0;
        const maxConcurrent = 6;

        function nextTask() {
            if (index >= tasks.length) { if (active === 0) btn.disabled = false; return; }
            const task = tasks[index++];

            if (task.type === 'header') {
                out.insertAdjacentHTML('beforeend', `<div class="target-group">
                    <h4>${esc(task.target)} <span>(${ports.length} ports)</span></h4>
                    <div class="port-grid" id="${task.id}"></div>
                </div>`);
                nextTask();
                return;
            }

            active++;
            api({ api: 'net_tools', action: 'port_scan', target: task.target, ports: task.ports.join(',') })
                .then(data => {
                    const container = document.getElementById(task.id);
                    if (!container) return;
                    if (data.error) {
                        if (!container.dataset.errored) {
                            container.dataset.errored = '1';
                            container.insertAdjacentHTML('beforeend', `<span class="scan-error">${esc(data.error)}</span>`);
                        }
                        return;
                    }
                    let html = '';
                    for (const port in data) {
                        const isOpen = data[port].status === 'open';
                        if (isOpen || !autoHideClosed) {
                            html += `<div class="port-card ${isOpen ? 'open' : 'closed'}">
                                <strong>Port ${esc(port)}</strong><br>
                                ${isOpen ? `<i class="fas fa-check-circle"></i> Open (${esc(data[port].ms)}ms)` : '<i class="fas fa-times-circle"></i> Closed'}
                            </div>`;
                        }
                    }
                    if (html) {
                        container.querySelector('.scan-note')?.remove();
                        container.insertAdjacentHTML('beforeend', html);
                    } else if (autoHideClosed && !container.children.length) {
                        container.insertAdjacentHTML('beforeend', `<span class="scan-note">Closed ports auto-hidden for UI performance.</span>`);
                    }
                })
                .catch(e => console.error(e))
                .finally(() => { active--; nextTask(); });
        }

        for (let i = 0; i < maxConcurrent; i++) nextTask();
    }

    async function runDnsLookup() {
        const domain = document.getElementById('dns-domain').value.trim();
        const type   = document.getElementById('dns-type').value;
        const server = document.getElementById('dns-server').value.trim();
        const out    = document.getElementById('dns-output');

        if (!domain) return alert('Enter a domain to query');
        out.textContent = 'Querying...';
        try {
            const data = await api({ api: 'net_tools', action: 'dns', domain, type, server });
            // textContent: DNS-svar (f.eks. TXT) styres av andre og skal aldri tolkes som HTML
            out.textContent = data.error ? 'Error: ' + data.error : (data.output || 'No records returned or command failed.');
        } catch (e) { out.textContent = 'Error: ' + e.message; }
    }

    async function runSslCheck() {
        const target = document.getElementById('ssl-target').value.trim();
        const out = document.getElementById('ssl-output');

        if (!target) return alert('Enter a target IP or domain');
        out.innerHTML = '<div class="subnet-card"><val>Fetching Certificate...</val></div>';
        try {
            const data = await api({ api: 'net_tools', action: 'ssl', target });
            if (data.error) {
                out.innerHTML = `<div class="subnet-card" style="border-color:var(--danger)"><val style="color:var(--danger)">${esc(data.error)}</val></div>`;
                return;
            }
            const days = Number(data.days_left);
            const color = days > 30 ? 'var(--success)' : (days > 0 ? 'orange' : 'var(--danger)');
            const host = target.replace(/:\d+$/, '');
            const sanList = (data.san || []);
            out.innerHTML = `
                ${data.subject ? `<div class="subnet-card"><label>Subject (CN)</label><val>${esc(data.subject)}</val></div>` : ''}
                <div class="subnet-card" style="border-color:${data.name_match ? 'var(--success)' : 'var(--danger)'}"><label>Name match (${esc(host)})</label><val style="color:${data.name_match ? 'var(--success)' : 'var(--danger)'}">${data.name_match ? 'Yes' : 'No'}</val></div>
                <div class="subnet-card"><label>Issuer</label><val>${esc(data.issuer)}${data.self_signed ? ' <span class="pill warn">self-signed</span>' : ''}</val></div>
                ${sanList.length ? `<div class="subnet-card" style="grid-column:1/-1"><label>Subject Alt Names (${sanList.length})</label><val class="mono" style="font-size:0.9rem; font-weight:400;">${esc(sanList.slice(0, 30).join(', '))}${sanList.length > 30 ? ' …' : ''}</val></div>` : ''}
                <div class="subnet-card"><label>Valid From</label><val>${esc(data.valid_from)}</val></div>
                <div class="subnet-card"><label>Valid To</label><val>${esc(data.valid_to)}</val></div>
                <div class="subnet-card" style="border-color:${color}"><label>Status</label><val style="color:${color}">${days} Days Remaining</val></div>
            `;
        } catch (e) {
            out.innerHTML = `<div class="subnet-card" style="border-color:var(--danger)"><val style="color:var(--danger)">${esc(e.message)}</val></div>`;
        }
    }

    // ---------------------------------------------------------------
    //  Subnet-kalkulator
    // ---------------------------------------------------------------

    function calculateSubnet() {
        const input = document.getElementById('subnet-input').value.trim();
        const divideInput = document.getElementById('subnet-divide').value.trim();
        const output = document.getElementById('subnet-output');
        const parts = input.split('/');
        const ipNum = parts.length === 2 ? parseIp(parts[0]) : null;
        const cidr = parts.length === 2 && /^\d{1,2}$/.test(parts[1]) ? parseInt(parts[1], 10) : NaN;

        if (ipNum === null || isNaN(cidr) || cidr < 0 || cidr > 32) {
            output.innerHTML = '<div style="color:var(--danger); grid-column:1/-1;">Invalid base CIDR notation. (e.g., 172.31.30.0/24)</div>';
            return;
        }

        const maskNum      = cidr === 0 ? 0 : (~0 << (32 - cidr)) >>> 0;
        const wildcardNum  = (~maskNum) >>> 0;
        const netNum       = (ipNum & maskNum) >>> 0;
        const broadcastNum = (netNum | wildcardNum) >>> 0;
        const totalHosts   = Math.pow(2, 32 - cidr);
        const usableHosts  = cidr >= 31 ? (cidr === 31 ? 2 : 1) : totalHosts - 2;
        const first        = cidr >= 31 ? netNum : netNum + 1;
        const last         = cidr >= 31 ? broadcastNum : broadcastNum - 1;

        let html = `
            <div class="subnet-card"><label>Network Address</label><val>${intToIp(netNum)}</val></div>
            <div class="subnet-card"><label>Broadcast Address</label><val>${intToIp(broadcastNum)}</val></div>
            <div class="subnet-card"><label>Subnet Mask</label><val>${intToIp(maskNum)}</val></div>
            <div class="subnet-card"><label>Wildcard Mask</label><val>${intToIp(wildcardNum)}</val></div>
            <div class="subnet-card"><label>Usable Host Range</label><val>${intToIp(first)} - ${intToIp(last)}</val></div>
            <div class="subnet-card"><label>Usable Hosts</label><val>${usableHosts.toLocaleString()}</val></div>
            <div class="subnet-card"><label>Total Addresses</label><val>${totalHosts.toLocaleString()}</val></div>
            <div class="subnet-card"><label>Base CIDR</label><val>/${cidr}</val></div>
        `;

        if (divideInput && !isNaN(divideInput)) {
            const targetCidr = parseInt(divideInput, 10);
            if (targetCidr <= cidr || targetCidr > 32) {
                html += `<div style="color:var(--danger); grid-column:1/-1; margin-top: 1rem;">Target split CIDR (/${targetCidr}) must be greater than base CIDR (/${cidr}) and maximum 32.</div>`;
            } else {
                const numSubnets = Math.pow(2, targetCidr - cidr);
                if (numSubnets > 4096) {
                    html += `<div style="color:var(--danger); grid-column:1/-1; margin-top: 1rem;"><i class="fas fa-exclamation-triangle"></i> Limit Reached: Refusing to render ${numSubnets.toLocaleString()} subnets to prevent browser crash.</div>`;
                } else {
                    const step = Math.pow(2, 32 - targetCidr);
                    const targetWildcard = (~((~0 << (32 - targetCidr)) >>> 0)) >>> 0;
                    html += `<div style="grid-column:1/-1; margin-top: 1.5rem; border-top: 1px solid var(--glass-border); padding-top: 1.5rem;">
                        <h3 style="margin-top: 0; margin-bottom: 1rem; color: var(--primary);">Divided into /${targetCidr} Subnets (${numSubnets} blocks)</h3>
                        <div style="overflow-x:auto;">
                        <table class="data-table">
                            <thead><tr><th>Network Address</th><th>Usable IP Range</th><th>Broadcast Address</th></tr></thead>
                            <tbody>`;
                    for (let i = 0; i < numSubnets; i++) {
                        const subNetNum = netNum + (i * step);
                        const subBroadcastNum = (subNetNum | targetWildcard) >>> 0;
                        html += `<tr>
                            <td><strong>${intToIp(subNetNum)}/${targetCidr}</strong></td>
                            <td>${intToIp(targetCidr >= 31 ? subNetNum : subNetNum + 1)} - ${intToIp(targetCidr >= 31 ? subBroadcastNum : subBroadcastNum - 1)}</td>
                            <td>${intToIp(subBroadcastNum)}</td>
                        </tr>`;
                    }
                    html += `</tbody></table></div></div>`;
                }
            }
        }
        output.innerHTML = html;
    }

    // ---------------------------------------------------------------
    //  Ping med tap og jitter
    // ---------------------------------------------------------------

    async function runPing() {
        const target = document.getElementById('ping-target').value.trim();
        const count = +document.getElementById('ping-count').value;
        const out = document.getElementById('ping-output');
        const btn = document.getElementById('btn-ping');
        if (!target) return alert('Enter an IP or hostname');

        btn.disabled = true;
        out.innerHTML = `<div class="muted"><i class="fas fa-spinner fa-spin"></i> Pinging ${esc(target)} (${count} packets, ~${Math.ceil(count * 0.2) + 1}s)…</div>`;
        try {
            const d = await api({ api: 'net_tools', action: 'ping', target, count });
            if (d.error) {
                out.innerHTML = `<div class="subnet-card" style="border-color:var(--danger)"><val style="color:var(--danger)">${esc(d.error)}</val></div>`;
                return;
            }
            const lossColor = d.loss === 0 ? 'var(--success)' : (d.loss < 100 ? '#f59e0b' : 'var(--danger)');
            const fmt = v => v === null || v === undefined ? '-' : `${v} ms`;
            out.innerHTML = `
                <div class="subnet-grid" style="margin-top:0;">
                    <div class="subnet-card" style="border-color:${lossColor}"><label>Packet loss</label><val style="color:${lossColor}">${d.loss}% <span class="muted" style="font-size:0.85rem; font-weight:400;">(${d.received}/${d.sent})</span></val></div>
                    <div class="subnet-card"><label>Min / Avg / Max</label><val>${d.min ?? '-'} / ${d.avg ?? '-'} / ${d.max ?? '-'} ms</val></div>
                    <div class="subnet-card"><label>Jitter (mean Δ)</label><val>${fmt(d.jitter)}</val></div>
                </div>
                <canvas id="ping-chart" style="width:100%; height:70px; margin-top:1rem; display:block;"></canvas>
                <details><summary>Raw output</summary><div class="tool-output" style="margin-top:0.5rem;"></div></details>`;
            out.querySelector('details .tool-output').textContent = d.raw || '';
            drawPingBars(document.getElementById('ping-chart'), d.seq || []);
        } catch (e) {
            out.innerHTML = `<div class="subnet-card" style="border-color:var(--danger)"><val style="color:var(--danger)">${esc(e.message)}</val></div>`;
        } finally { btn.disabled = false; }
    }

    function drawPingBars(canvas, seq) {
        if (!canvas || !seq.length) return;
        canvas.width = canvas.offsetWidth; canvas.height = canvas.offsetHeight;
        const ctx = canvas.getContext('2d');
        const css = getComputedStyle(document.body);
        const max = Math.max(...seq.filter(v => v !== null), 1);
        const w = canvas.width / seq.length;
        seq.forEach((v, i) => {
            const x = i * w + 1, bw = Math.max(1, w - 2);
            if (v === null) {
                ctx.fillStyle = 'rgba(239, 68, 68, 0.55)';
                ctx.fillRect(x, 0, bw, canvas.height);
            } else {
                const h = Math.max(2, (v / max) * (canvas.height - 4));
                ctx.fillStyle = css.getPropertyValue('--primary').trim() || '#3b82f6';
                ctx.fillRect(x, canvas.height - h, bw, h);
            }
        });
    }

    // ---------------------------------------------------------------
    //  E-postsjekk
    // ---------------------------------------------------------------

    const CHECK_ICON = { ok: 'fa-circle-check', warn: 'fa-triangle-exclamation', error: 'fa-circle-xmark', info: 'fa-circle-info' };

    async function runMailCheck() {
        const domain = document.getElementById('mail-domain').value.trim();
        const selectors = document.getElementById('mail-selectors').value.trim();
        const out = document.getElementById('mail-output');
        const btn = document.getElementById('btn-mail');
        if (!domain) return alert('Enter a domain');

        btn.disabled = true;
        out.innerHTML = `<div class="muted"><i class="fas fa-spinner fa-spin"></i> Checking ${esc(domain)}…</div>`;
        try {
            const d = await api({ api: 'net_tools', action: 'mail', domain, selectors });
            if (d.error) { out.innerHTML = `<div class="ck-error">${esc(d.error)}</div>`; return; }

            const counts = { ok: 0, warn: 0, error: 0, info: 0 };
            d.checks.forEach(c => counts[c.level]++);
            let html = `<div style="display:flex; gap:0.5rem; flex-wrap:wrap; margin-top:0.5rem;">
                <span class="pill ok">${counts.ok} OK</span>
                <span class="pill warn">${counts.warn} warning${counts.warn === 1 ? '' : 's'}</span>
                <span class="pill error">${counts.error} error${counts.error === 1 ? '' : 's'}</span>
            </div><div class="check-list">`;
            d.checks.forEach(c => {
                html += `<div class="check-item"><i class="fas ${CHECK_ICON[c.level]} ck-${c.level}"></i><span class="area">${esc(c.area)}</span><span>${esc(c.text)}</span></div>`;
            });
            html += `</div>`;

            // MX
            html += `<div class="section-title">MX</div>`;
            html += d.mx.length
                ? `<table class="result-table" style="margin-top:0;"><tr><th style="width:80px;">Priority</th><th>Host</th></tr>${d.mx.map(m => `<tr><td>${esc(m.pri)}</td><td class="mono">${esc(m.target || '.')}</td></tr>`).join('')}</table>`
                : `<div class="muted">None</div>`;

            // SPF
            html += `<div class="section-title">SPF${d.spf.lookups !== null ? ` <span class="muted" style="font-weight:400; font-size:0.85rem;">— ${d.spf.lookups} lookup(s)</span>` : ''}</div>`;
            html += d.spf.records.length ? d.spf.records.map(r => `<div class="tool-output" style="min-height:0; margin-bottom:0.4rem;">${esc(r)}</div>`).join('') : `<div class="muted">None</div>`;
            if (d.spf.includes.length) html += `<div class="muted" style="font-size:0.85rem;">Includes / redirects followed: <span class="mono">${esc(d.spf.includes.join(', '))}</span></div>`;

            // DMARC
            html += `<div class="section-title">DMARC</div>`;
            html += d.dmarc.records.length ? d.dmarc.records.map(r => `<div class="tool-output" style="min-height:0; margin-bottom:0.4rem;">${esc(r)}</div>`).join('') : `<div class="muted">None</div>`;
            const tags = Object.entries(d.dmarc.tags || {});
            if (tags.length) html += `<table class="result-table" style="margin-top:0.4rem;"><tr><th style="width:80px;">Tag</th><th>Value</th></tr>${tags.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join('')}</table>`;

            // DKIM
            html += `<div class="section-title">DKIM</div>`;
            html += d.dkim.length
                ? `<table class="result-table" style="margin-top:0;"><tr><th style="width:140px;">Selector</th><th style="width:110px;">Key</th><th>Record</th></tr>${d.dkim.map(k => `<tr><td class="mono">${esc(k.selector)}</td><td>${esc(k.key || '?')}</td><td class="mono" style="word-break:break-all; font-size:0.8rem;">${esc(k.record)}</td></tr>`).join('')}</table>`
                : `<div class="muted">No keys found on the common selectors. Find the selector in a mail header (<span class="mono">DKIM-Signature: … s=<b>selector</b></span>) and enter it above.</div>`;

            out.innerHTML = html;
        } catch (e) {
            out.innerHTML = `<div class="ck-error">${esc(e.message)}</div>`;
        } finally { btn.disabled = false; }
    }

    // ---------------------------------------------------------------
    //  SSL-oversikt for alle https-lenker
    // ---------------------------------------------------------------

    let sslResults = [];

    async function runSslOverview() {
        const btn = document.getElementById('btn-ssl-all');
        const map = new Map();
        appData.links.forEach(l => {
            const u = String(l.url || '').trim();
            if (!/^https:\/\//i.test(u)) return;
            let url; try { url = new URL(u); } catch { return; }
            const host = url.hostname.replace(/^\[|\]$/g, '');
            const port = url.port || '443';
            const key = `${host}:${port}`;
            if (!map.has(key)) map.set(key, { host, port, key, links: [], result: null });
            map.get(key).links.push(l);
        });
        sslResults = [...map.values()];
        if (!sslResults.length) {
            document.getElementById('ssl-all-output').innerHTML = '<div class="muted">No https:// links found.</div>';
            return;
        }

        btn.disabled = true;
        renderSslTable();
        const queue = [...sslResults];
        const worker = async () => {
            while (queue.length) {
                const item = queue.shift();
                const target = item.port === '443' || item.host.includes(':') ? item.host : `${item.host}:${item.port}`;
                try { item.result = await api({ api: 'net_tools', action: 'ssl', target }); }
                catch (e) { item.result = { error: e.message }; }
                renderSslTable();
            }
        };
        await Promise.all(Array.from({ length: Math.min(4, queue.length) }, worker));
        btn.disabled = false;
    }

    function renderSslTable() {
        const rank = r => !r.result ? 1e9 : (r.result.error ? 1e8 : r.result.days_left);
        const rows = [...sslResults].sort((a, b) => rank(a) - rank(b));
        const done = sslResults.filter(r => r.result);
        const ok = done.filter(r => !r.result.error);
        const expired = ok.filter(r => r.result.days_left <= 0).length;
        const soon = ok.filter(r => r.result.days_left > 0 && r.result.days_left <= 30).length;
        const failed = done.length - ok.length;

        document.getElementById('ssl-all-summary').innerHTML =
            `${done.length}/${sslResults.length} checked · ` +
            `<span class="ck-error">${expired} expired</span> · <span class="ck-warn">${soon} ≤ 30 days</span> · ` +
            `<span class="ck-ok">${ok.length - expired - soon} OK</span>${failed ? ` · <span class="muted">${failed} failed</span>` : ''}`;

        let html = `<table class="result-table"><tr><th style="width:90px;">Days left</th><th>Host</th><th>Used by</th><th>Name</th><th>Issuer</th><th>Expires</th></tr>`;
        rows.forEach(r => {
            const used = r.links.slice(0, 2).map(l => `${esc(l.client || 'Internal')} — ${esc(l.title)}`).join('<br>') + (r.links.length > 2 ? `<br><span class="muted">+${r.links.length - 2} more</span>` : '');
            let days, name = '', issuer = '', expires = '';
            if (!r.result) {
                days = '<span class="pill"><i class="fas fa-spinner fa-spin"></i></span>';
            } else if (r.result.error) {
                days = '<span class="pill">ERR</span>';
                issuer = `<span class="muted">${esc(r.result.error)}</span>`;
            } else {
                const d = r.result.days_left;
                days = `<span class="pill ${d <= 0 ? 'error' : (d <= 30 ? 'warn' : 'ok')}">${d}</span>`;
                name = r.result.name_match ? '<i class="fas fa-check ck-ok" title="Hostname matches certificate"></i>' : '<i class="fas fa-xmark ck-error" title="Hostname does not match certificate"></i>';
                issuer = esc(r.result.issuer) + (r.result.self_signed ? ' <span class="pill warn">self-signed</span>' : '');
                expires = esc(r.result.valid_to);
            }
            html += `<tr><td>${days}</td><td class="mono">${esc(r.key)}</td><td style="font-size:0.85rem;">${used}</td><td>${name}</td><td style="font-size:0.85rem;">${issuer}</td><td class="mono">${expires}</td></tr>`;
        });
        document.getElementById('ssl-all-output').innerHTML = html + '</table>';
    }

    // ---------------------------------------------------------------
    //  IP i subnett / summering
    // ---------------------------------------------------------------

    let aggResult = [];

    function maskToPrefix(num) {
        const inv = (~num) >>> 0;
        if ((inv & (inv + 1)) !== 0) return null;   // ikke sammenhengende
        return 32 - Math.round(Math.log2(inv + 1));
    }
    const prefixSize = p => 2 ** (32 - p);
    const netOf = (ip, p) => Math.floor(ip / prefixSize(p)) * prefixSize(p);

    // Leser én linje: ip/nn, ip maske eller ren ip (/32)
    function parseNetLine(line) {
        let m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\s*\/\s*(\d{1,2})\b/);
        if (m) {
            const ip = parseIp(m[1]), p = +m[2];
            if (ip !== null && p <= 32) return { ip, prefix: p };
        }
        m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})/);
        if (m) {
            const ip = parseIp(m[1]), mask = parseIp(m[2]);
            const p = mask !== null ? maskToPrefix(mask) : null;
            if (ip !== null && p !== null && (mask >>> 24) >= 128) return { ip, prefix: p };
        }
        m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
        if (m) {
            const ip = parseIp(m[1]);
            if (ip !== null) return { ip, prefix: 32 };
        }
        return null;
    }

    function rangeToCidrs(start, end) {
        const out = [];
        while (start <= end) {
            let p = 32;
            while (p > 0) {
                const blk = prefixSize(p - 1);
                if (start % blk !== 0 || start + blk - 1 > end) break;
                p--;
            }
            out.push(`${intToIp(start)}/${p}`);
            start += prefixSize(p);
        }
        return out;
    }

    function calcAggregate() {
        const lines = document.getElementById('agg-input').value.split('\n');
        const out = document.getElementById('agg-output');
        const lookupEl = document.getElementById('agg-lookup');
        const nets = [];
        const notes = [];
        lines.forEach(line => {
            if (!line.trim()) return;
            const n = parseNetLine(line);
            if (!n) { notes.push(`Skipped: ${line.trim()}`); return; }
            const net = netOf(n.ip, n.prefix);
            if (net !== n.ip) notes.push(`${intToIp(n.ip)}/${n.prefix} has host bits set → ${intToIp(net)}/${n.prefix}`);
            nets.push({ start: net, end: net + prefixSize(n.prefix) - 1, prefix: n.prefix, label: `${intToIp(net)}/${n.prefix}` });
        });

        // Oppslag
        const ipStr = document.getElementById('agg-ip').value.trim();
        if (!ipStr) lookupEl.innerHTML = '';
        else {
            const ip = parseIp(ipStr);
            if (ip === null) lookupEl.innerHTML = '<span class="ck-error">Invalid IP</span>';
            else {
                const hits = nets.filter(n => ip >= n.start && ip <= n.end).sort((a, b) => b.prefix - a.prefix);
                const uniq = [...new Map(hits.map(h => [h.label, h])).values()];
                lookupEl.innerHTML = uniq.length
                    ? `<div class="ck-ok" style="margin-bottom:0.4rem;"><i class="fas fa-circle-check"></i> ${esc(ipStr)} is in ${uniq.length} subnet${uniq.length > 1 ? 's' : ''} (most specific first):</div>` +
                      uniq.map((h, i) => `<div class="mono" style="padding:2px 0;">${i === 0 ? '<strong>' : ''}${esc(h.label)}${i === 0 ? '</strong>' : ''}</div>`).join('')
                    : `<div class="ck-error"><i class="fas fa-circle-xmark"></i> ${esc(ipStr)} is not in any of the subnets</div>`;
            }
        }

        if (!nets.length) { out.innerHTML = notes.length ? `<div class="muted" style="margin-top:1rem;">${notes.map(esc).join('<br>')}</div>` : ''; aggResult = []; return; }

        // Slå sammen overlappende/tilstøtende ranges, og lag minst mulig CIDR-liste
        const sorted = [...nets].sort((a, b) => a.start - b.start || b.end - a.end);
        const merged = [];
        sorted.forEach(n => {
            const last = merged[merged.length - 1];
            if (last && n.start <= last.end + 1) last.end = Math.max(last.end, n.end);
            else merged.push({ start: n.start, end: n.end });
        });
        aggResult = merged.flatMap(r => rangeToCidrs(r.start, r.end));

        // Minste supernett som dekker alt
        const min = sorted[0].start, max = Math.max(...sorted.map(n => n.end));
        let sp = 32;
        while (sp > 0 && netOf(min, sp) !== netOf(max, sp)) sp--;
        const superNet = `${intToIp(netOf(min, sp))}/${sp}`;
        const covered = merged.reduce((s, r) => s + (r.end - r.start + 1), 0);
        const superSize = prefixSize(sp);

        out.innerHTML = `
            <div class="two-col" style="margin-top:1rem;">
                <div>
                    <div class="section-title" style="margin-top:0;">Summarized (exact) — ${nets.length} → ${aggResult.length} <button class="mini-btn" data-action="copy-agg" style="margin-left:0.5rem;"><i class="fas fa-copy"></i> Copy</button></div>
                    <div class="tool-output" style="min-height:0;">${esc(aggResult.join('\n'))}</div>
                </div>
                <div>
                    <div class="section-title" style="margin-top:0;">Smallest single supernet</div>
                    <div class="tool-output" style="min-height:0;">${esc(superNet)}</div>
                    <div class="muted" style="font-size:0.85rem; margin-top:0.4rem;">Covers ${superSize.toLocaleString()} addresses, of which ${covered.toLocaleString()} are in your list${superSize > covered ? ` — <span class="ck-warn">${(superSize - covered).toLocaleString()} extra</span>` : ' — exact fit'}.</div>
                </div>
            </div>
            ${notes.length ? `<div class="muted" style="margin-top:0.8rem; font-size:0.85rem;">${notes.map(esc).join('<br>')}</div>` : ''}`;
    }

    // ---------------------------------------------------------------
    //  Maske / wildcard / ACL
    // ---------------------------------------------------------------

    function classifyMask(num, pairContext) {
        if (num === 0) return pairContext ? { kind: 'wildcard', prefix: 32 } : { kind: 'mask', prefix: 0 };
        const asMask = maskToPrefix(num);
        if (asMask !== null) return { kind: 'mask', prefix: asMask };
        const asWild = maskToPrefix((~num) >>> 0);
        if (asWild !== null) return { kind: 'wildcard', prefix: asWild };
        return { kind: 'noncontig' };
    }

    function parseMaskLine(line) {
        let m, ip = null, prefix = null, wildcard = null;
        if ((m = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s*\/\s*(\d{1,2})$/))) {
            ip = parseIp(m[1]); prefix = +m[2];
            if (ip === null || prefix > 32) return { error: 'Invalid' };
        } else if ((m = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})$/))) {
            ip = parseIp(m[1]); const second = parseIp(m[2]);
            if (ip === null || second === null) return { error: 'Invalid' };
            const c = classifyMask(second, true);
            if (c.kind === 'noncontig') wildcard = second; else prefix = c.prefix;
        } else if ((m = line.match(/^\/?(\d{1,2})$/))) {
            prefix = +m[1];
            if (prefix > 32) return { error: 'Invalid prefix' };
        } else if ((m = line.match(/^(\d{1,3}(?:\.\d{1,3}){3})$/))) {
            const v = parseIp(m[1]);
            if (v === null) return { error: 'Invalid' };
            const c = classifyMask(v, false);
            if (c.kind === 'noncontig') return { error: 'Not a valid mask or wildcard' };
            prefix = c.prefix;
        } else {
            return { error: 'Unrecognized format' };
        }
        return { ip, prefix, wildcard };
    }

    function calcMasks() {
        const lines = document.getElementById('mask-input').value.split('\n').map(l => l.trim()).filter(Boolean);
        const out = document.getElementById('mask-output');
        if (!lines.length) { out.innerHTML = ''; return; }
        let html = `<table class="result-table"><tr><th>Input</th><th>CIDR</th><th>Netmask</th><th>Wildcard</th><th>Cisco ACL</th><th>FortiGate</th><th>Addresses</th></tr>`;
        lines.forEach(line => {
            const r = parseMaskLine(line);
            if (r.error) { html += `<tr><td class="mono">${esc(line)}</td><td colspan="6" class="ck-error">${esc(r.error)}</td></tr>`; return; }

            if (r.wildcard !== null) {   // ikke-sammenhengende wildcard — kun gyldig i ACL
                const bits = r.wildcard.toString(2).split('').filter(b => b === '1').length;
                html += `<tr><td class="mono">${esc(line)}</td><td class="muted">—</td><td class="muted">—</td><td class="mono">${intToIp(r.wildcard)}</td>
                    <td class="mono">${intToIp(r.ip)} ${intToIp(r.wildcard)}</td><td class="muted">—</td>
                    <td>${(2 ** bits).toLocaleString()} <span class="pill warn">non-contiguous</span></td></tr>`;
                return;
            }

            const p = r.prefix;
            const maskNum = p === 0 ? 0 : (~0 << (32 - p)) >>> 0;
            const wild = (~maskNum) >>> 0;
            const mask = intToIp(maskNum), wc = intToIp(wild), size = prefixSize(p);
            if (r.ip === null) {
                html += `<tr><td class="mono">${esc(line)}</td><td class="mono">/${p}</td><td class="mono">${mask}</td><td class="mono">${wc}</td><td class="muted">—</td><td class="muted">—</td><td>${size.toLocaleString()}</td></tr>`;
                return;
            }
            const net = intToIp(netOf(r.ip, p));
            const acl = p === 32 ? `host ${net}` : (p === 0 ? 'any' : `${net} ${wc}`);
            const hostBits = netOf(r.ip, p) !== r.ip ? ` <span class="pill warn" title="Input had host bits set">normalized</span>` : '';
            html += `<tr><td class="mono">${esc(line)}</td><td class="mono">${net}/${p}${hostBits}</td><td class="mono">${mask}</td><td class="mono">${wc}</td>
                <td class="mono">${acl}</td><td class="mono">set subnet ${net} ${mask}</td><td>${size.toLocaleString()}</td></tr>`;
        });
        out.innerHTML = html + '</table>';
    }

    // ---------------------------------------------------------------
    //  MAC-formatering og produsent
    // ---------------------------------------------------------------

    let macRows = [];
    let ouiCache = {};          // 'AABBCC' -> vendor ('' = ukjent)
    let ouiAvailable = null;
    let macLookupTimer = null;

    function formatMac(hex, fmt) {
        const pairs = hex.toLowerCase().match(/../g);
        switch (fmt) {
            case 'colon-up': return pairs.join(':').toUpperCase();
            case 'hyphen':   return pairs.join('-').toUpperCase();
            case 'cisco':    return hex.toLowerCase().match(/..../g).join('.');
            case 'bare':     return hex.toLowerCase();
            default:         return pairs.join(':');
        }
    }

    function calcMacs() {
        const text = document.getElementById('mac-input').value;
        const fmt = document.getElementById('mac-format').value;
        const out = document.getElementById('mac-output');
        const re = /\b(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|[0-9a-f]{12})\b/gi;
        const seen = new Set();
        macRows = [];
        for (const m of text.matchAll(re)) {
            const hex = m[0].replace(/[^0-9a-f]/gi, '').toUpperCase();
            if (seen.has(hex)) continue;
            seen.add(hex);
            const first = parseInt(hex.slice(0, 2), 16);
            macRows.push({ input: m[0], hex, oui: hex.slice(0, 6), formatted: formatMac(hex, fmt), local: !!(first & 2), multicast: !!(first & 1) });
        }
        if (!macRows.length) { out.innerHTML = text.trim() ? '<div class="muted" style="margin-top:0.8rem;">No MAC addresses found.</div>' : ''; return; }

        let html = `<table class="result-table"><tr><th>Input</th><th>Formatted</th><th>Vendor</th><th>Flags</th></tr>`;
        macRows.forEach(r => {
            let vendor;
            if (r.local) vendor = '<span class="muted">Locally administered (random/virtual)</span>';
            else if (r.oui in ouiCache) vendor = ouiCache[r.oui] ? esc(ouiCache[r.oui]) : '<span class="muted">Unknown</span>';
            else vendor = ouiAvailable === false ? '<span class="muted">—</span>' : '<i class="fas fa-spinner fa-spin muted"></i>';
            const flags = [r.local ? '<span class="pill warn">local</span>' : '', r.multicast ? '<span class="pill">multicast</span>' : ''].join(' ');
            html += `<tr><td class="mono">${esc(r.input)}</td><td class="mono">${esc(r.formatted)}</td><td>${vendor}</td><td>${flags}</td></tr>`;
        });
        html += '</table>';
        if (ouiAvailable === false) {
            html += `<div class="muted" style="font-size:0.85rem; margin-top:0.6rem;">Vendor lookup needs the IEEE list next to index.php. Run once in the portal folder:<br>
                <span class="mono">curl -o oui.csv https://standards-oui.ieee.org/oui/oui.csv</span></div>`;
        }
        out.innerHTML = html;

        // Slå opp ukjente OUI-er (debounced)
        const missing = [...new Set(macRows.filter(r => !r.local && !(r.oui in ouiCache)).map(r => r.oui))];
        if (missing.length && ouiAvailable !== false) {
            clearTimeout(macLookupTimer);
            macLookupTimer = setTimeout(async () => {
                try {
                    const d = await api({ api: 'net_tools', action: 'oui', macs: missing.join(',') });
                    ouiAvailable = !!d.available;
                    if (d.available) missing.forEach(o => { ouiCache[o] = (d.vendors || {})[o] || ''; });
                } catch { ouiAvailable = false; }
                calcMacs();
            }, 400);
        }
    }

    // ---------------------------------------------------------------
    //  Passord / PSK
    // ---------------------------------------------------------------

    let pwList = [];
    let pwHex = false;
    const PW_SETS = {
        lower: 'abcdefghijklmnopqrstuvwxyz',
        upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
        digits: '0123456789',
        symbols: '!@#$%^&*()-_=+[]{};:,.?/'      // CLI-vennlige: ingen anførselstegn, backslash eller mellomrom
    };
    const AMBIGUOUS = /[0O1lI]/g;

    function randInt(n) {
        const limit = Math.floor(0x100000000 / n) * n;
        const buf = new Uint32Array(1);
        do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
        return buf[0] % n;
    }

    function pwPreset(name) {
        const set = (len, lower, upper, digits, symbols) => {
            document.getElementById('pw-len').value = len;
            document.getElementById('pw-lower').checked = lower;
            document.getElementById('pw-upper').checked = upper;
            document.getElementById('pw-digits').checked = digits;
            document.getElementById('pw-symbols').checked = symbols;
        };
        pwHex = false;
        if (name === 'psk')   set(24, true, true, true, false);
        if (name === 'admin') set(32, true, true, true, true);
        if (name === 'pin')   set(8, false, false, true, false);
        if (name === 'hex')   { set(64, false, false, false, false); pwHex = true; }
        genPasswords();
    }

    function genPasswords() {
        const len = +document.getElementById('pw-len').value;
        document.getElementById('pw-len-val').textContent = len;
        const noAmb = document.getElementById('pw-noamb').checked;

        let groups;
        if (pwHex) groups = ['0123456789abcdef'];
        else {
            groups = ['lower', 'upper', 'digits', 'symbols']
                .filter(k => document.getElementById(`pw-${k}`).checked)
                .map(k => noAmb ? PW_SETS[k].replace(AMBIGUOUS, '') : PW_SETS[k]);
        }
        const info = document.getElementById('pw-info');
        const out = document.getElementById('pw-output');
        if (!groups.length) { info.innerHTML = '<span class="ck-error">Select at least one character set</span>'; out.innerHTML = ''; pwList = []; return; }

        const all = groups.join('');
        pwList = [];
        for (let n = 0; n < 5; n++) {
            let pw = '';
            for (let tries = 0; tries < 100; tries++) {
                pw = Array.from({ length: len }, () => all[randInt(all.length)]).join('');
                // Sørg for minst ett tegn fra hver valgte gruppe (når lengden tillater det)
                if (len < groups.length || groups.every(g => [...pw].some(c => g.includes(c)))) break;
            }
            pwList.push(pw);
        }

        const bits = Math.round(len * Math.log2(all.length));
        const strength = bits < 60 ? ['error', 'Weak'] : bits < 80 ? ['warn', 'OK'] : bits < 128 ? ['ok', 'Strong'] : ['ok', 'Very strong'];
        info.innerHTML = `${pwHex ? 'Charset: hex · ' : ''}${all.length} characters in set · ~${bits} bits of entropy <span class="pill ${strength[0]}">${strength[1]}</span>`;
        out.innerHTML = pwList.map((p, i) => `<div class="pw-row"><code class="mono">${esc(p)}</code><button class="mini-btn" data-action="copy-pw" data-idx="${i}" title="Copy"><i class="fas fa-copy"></i></button></div>`).join('');
    }

    // ---------------------------------------------------------------
    //  Config-diff
    // ---------------------------------------------------------------

    function diffPrepare(text, forti) {
        text = text.replace(/\r\n?/g, '\n');
        if (text && !text.endsWith('\n')) text += '\n';   // manglende siste linjeskift skal ikke gi falsk diff
        if (!forti) return text;
        return text
            .replace(/^#(config-version|conf_file_ver|buildno|global_vdom)=.*$/gim, '#$1=<ignored>')
            .replace(/^(\s*set uuid )\S+/gim, '$1<uuid>')
            .replace(/(\sENC\s+)\S+/g, '$1<secret>')
            .replace(/(set private-key ")[\s\S]*?(")/g, '$1<secret>$2');
    }

    function diffLinesOf(v) {
        if (v === '') return [];
        return v.replace(/\n$/, '').split('\n');
    }

    function runDiff(silent = false) {
        const out = document.getElementById('diff-output');
        const summary = document.getElementById('diff-summary');
        const rawA = document.getElementById('diff-a').value, rawB = document.getElementById('diff-b').value;
        if (!rawA && !rawB) { if (!silent) alert('Paste two configs to compare'); out.innerHTML = ''; summary.innerHTML = ''; return; }
        if (typeof Diff === 'undefined') { out.innerHTML = '<div class="ck-error">The diff library (jsdiff) could not be loaded from cdnjs.</div>'; return; }

        const forti = document.getElementById('diff-forti').checked;
        const ws = document.getElementById('diff-ws').checked;
        const fold = document.getElementById('diff-fold').checked;
        const a = diffPrepare(rawA, forti), b = diffPrepare(rawB, forti);
        const parts = Diff.diffLines(a, b, { ignoreWhitespace: ws });

        const rows = [];
        let ln = 1, rn = 1, added = 0, removed = 0;
        for (let i = 0; i < parts.length; i++) {
            const p = parts[i], lines = diffLinesOf(p.value);
            if (!p.added && !p.removed) {
                lines.forEach(t => rows.push({ type: 'same', l: t, r: t, ln: ln++, rn: rn++ }));
            } else if (p.removed && parts[i + 1]?.added) {
                const add = diffLinesOf(parts[i + 1].value);
                removed += lines.length; added += add.length;
                const n = Math.max(lines.length, add.length);
                for (let k = 0; k < n; k++) {
                    rows.push({ type: 'mod', l: lines[k], r: add[k], ln: k < lines.length ? ln++ : '', rn: k < add.length ? rn++ : '' });
                }
                i++;
            } else if (p.removed) {
                removed += lines.length;
                lines.forEach(t => rows.push({ type: 'del', l: t, r: undefined, ln: ln++, rn: '' }));
            } else {
                added += lines.length;
                lines.forEach(t => rows.push({ type: 'add', l: undefined, r: t, ln: '', rn: rn++ }));
            }
        }

        if (!added && !removed) {
            summary.innerHTML = `<span class="ck-ok"><i class="fas fa-circle-check"></i> No differences</span>${forti ? ' <span class="muted">(FortiOS noise ignored)</span>' : ''}`;
            out.innerHTML = '';
            return;
        }
        summary.innerHTML = `<span class="ck-ok">+${added}</span> &nbsp; <span class="ck-error">−${removed}</span> <span class="muted">lines</span>`;

        const cell = (n, html, cls) => `<td class="ln">${n}</td><td class="${cls}">${html}</td>`;
        const renderRow = row => {
            if (row.type === 'same') return `<tr>${cell(row.ln, esc(row.l), '')}${cell(row.rn, esc(row.r), '')}</tr>`;
            if (row.type === 'del')  return `<tr>${cell(row.ln, esc(row.l), 'd-del')}${cell('', '', 'd-empty')}</tr>`;
            if (row.type === 'add')  return `<tr>${cell('', '', 'd-empty')}${cell(row.rn, esc(row.r), 'd-add')}</tr>`;
            // mod: marker ordforskjeller
            if (row.l === undefined) return `<tr>${cell('', '', 'd-empty')}${cell(row.rn, esc(row.r), 'd-add')}</tr>`;
            if (row.r === undefined) return `<tr>${cell(row.ln, esc(row.l), 'd-del')}${cell('', '', 'd-empty')}</tr>`;
            const words = Diff.diffWordsWithSpace(row.l, row.r);
            const left = words.filter(w => !w.added).map(w => w.removed ? `<span class="hl-del">${esc(w.value)}</span>` : esc(w.value)).join('');
            const right = words.filter(w => !w.removed).map(w => w.added ? `<span class="hl-add">${esc(w.value)}</span>` : esc(w.value)).join('');
            return `<tr>${cell(row.ln, left, 'd-del')}${cell(row.rn, right, 'd-add')}</tr>`;
        };

        const CTX = 3;
        let html = '<table class="diff-table"><colgroup><col style="width:3.5em"><col><col style="width:3.5em"><col></colgroup>';
        if (!fold) html += rows.map(renderRow).join('');
        else {
            let i = 0;
            while (i < rows.length) {
                if (rows[i].type !== 'same') { html += renderRow(rows[i++]); continue; }
                let j = i;
                while (j < rows.length && rows[j].type === 'same') j++;
                const run = j - i;
                const keepHead = i === 0 ? 0 : CTX;
                const keepTail = j === rows.length ? 0 : CTX;
                if (run > keepHead + keepTail + 1) {
                    for (let k = i; k < i + keepHead; k++) html += renderRow(rows[k]);
                    html += `<tr class="d-fold"><td colspan="4">⋯ ${run - keepHead - keepTail} unchanged lines ⋯</td></tr>`;
                    for (let k = j - keepTail; k < j; k++) html += renderRow(rows[k]);
                } else {
                    for (let k = i; k < j; k++) html += renderRow(rows[k]);
                }
                i = j;
            }
        }
        out.innerHTML = html + '</table>';
    }

    function swapDiff() {
        const a = document.getElementById('diff-a'), b = document.getElementById('diff-b');
        [a.value, b.value] = [b.value, a.value];
        runDiff(true);
    }
    function clearDiff() {
        document.getElementById('diff-a').value = '';
        document.getElementById('diff-b').value = '';
        runDiff(true);
    }
    async function copyUnifiedDiff(btn) {
        if (typeof Diff === 'undefined') return alert('jsdiff not loaded');
        const forti = document.getElementById('diff-forti').checked;
        const a = diffPrepare(document.getElementById('diff-a').value, forti);
        const b = diffPrepare(document.getElementById('diff-b').value, forti);
        const patch = Diff.createTwoFilesPatch('before', 'after', a, b, '', '', { context: 3, ignoreWhitespace: document.getElementById('diff-ws').checked });
        flashCopied(btn, await copyText(patch), true);
    }

    // ---------------------------------------------------------------
    //  Modaler / CRUD
    // ---------------------------------------------------------------

    function openModal(i = null) {
        document.getElementById('modal-title').innerText = i ? 'Edit Link' : 'Add Link';
        ['id', 'client', 'title', 'url', 'category'].forEach(k => document.getElementById(`link-${k}`).value = i ? (i[k] ?? '') : '');
        document.getElementById('modal').style.display = 'flex';
        document.getElementById('link-client').focus();
    }
    function saveLink() {
        const d = { id: document.getElementById('link-id').value || Date.now() };
        ['client', 'title', 'url', 'category'].forEach(k => d[k] = document.getElementById(`link-${k}`).value.trim());
        if (!d.title || !d.url) return alert('Title and URL required');
        const idx = appData.links.findIndex(x => String(x.id) === String(d.id));
        if (idx > -1) appData.links[idx] = d; else appData.links.push(d);
        syncLinks(); closeModal();
    }
    function editLink(id)   { const l = appData.links.find(x => String(x.id) === String(id)); if (l) openModal(l); }
    function deleteLink(id) { if (confirm('Delete link?')) { appData.links = appData.links.filter(x => String(x.id) !== String(id)); syncLinks(); } }

    function openSnippetModal(i = null) {
        document.getElementById('snip-modal-title').innerText = i ? 'Edit Snippet' : 'Add Snippet';
        ['id', 'title', 'category', 'code'].forEach(k => document.getElementById(`snip-${k}`).value = i ? (i[k] ?? '') : '');
        document.getElementById('snippet-modal').style.display = 'flex';
        document.getElementById('snip-title').focus();
    }
    function saveSnippet() {
        const d = { id: document.getElementById('snip-id').value || Date.now() };
        ['title', 'category', 'code'].forEach(k => d[k] = document.getElementById(`snip-${k}`).value);
        if (!d.title.trim() || !d.code.trim()) return alert('Title and Code required');
        const idx = snippetsData.findIndex(x => String(x.id) === String(d.id));
        if (idx > -1) snippetsData[idx] = d; else snippetsData.push(d);
        syncSnippets(); closeModal();
    }
    function editSnippet(id)   { const s = snippetsData.find(x => String(x.id) === String(id)); if (s) openSnippetModal(s); }
    function deleteSnippet(id) { if (confirm('Delete snippet?')) { snippetsData = snippetsData.filter(x => String(x.id) !== String(id)); syncSnippets(); } }

    function closeModal() { document.querySelectorAll('.modal').forEach(m => m.style.display = 'none'); }
    window.addEventListener('click', e => { if (e.target.classList.contains('modal')) closeModal(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });

    // Enter i verktøyfeltene starter verktøyet
    [['ping-target', runPing], ['mail-domain', runMailCheck], ['mail-selectors', runMailCheck],
     ['dns-domain', runDnsLookup], ['ssl-target', runSslCheck]].forEach(([id, fn]) =>
        document.getElementById(id).addEventListener('keydown', e => { if (e.key === 'Enter') fn(); }));

    // Boot
    document.getElementById('status-btn').classList.toggle('active', liveStatus);
    fetchAll();
</script>
</body>
</html>
