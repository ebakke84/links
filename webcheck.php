<?php
// Link Portal – sjekk av nettjenestene i Links sett fra portalen: sertifikat, TLS-versjoner, kvantesikker nøkkelutveksling (PQC), kryptert tilgang og sikkerhetsheadere
//
// Bare det en vanlig nettleser også gjør: noen TLS-håndtrykk og inntil et par sidevisninger per tjeneste, én gang i døgnet.
// Det testes ikke etter hull, passord eller skjulte sider. Du velger selv hvilke lenker som er med (Security → Web services),
// fordi mange lenker går til tjenester andre drifter.
//
// Kjøres av bin/sec-maint.php (linkportal-sec.timer, og med en gang når webcheck.trigger skrives). Resultatet ligger i
// web-check.json, og sources/web.php gjør det om til enheter og funn i Security.
declare(strict_types=1);
require_once __DIR__ . '/monitor.php';
require_once __DIR__ . '/webserver.php';

const WEBC_FILE   = 'web-check.json';   // targets[ref] => resultat, internal[vert] => bool, ran => tid
const WEBC_EVERY  = 86400;
const WEBC_BUDGET = 240;                // sekunder per kjøring; resten tas neste time
const WEBC_MAX    = 150;
const WEBC_SOON   = 14 * 86400;

function webc_state(): array { return (array)read_json(WEBC_FILE, []); }
/** Lenke-id-ene som er valgt */
function webc_selected(): array { return array_values(array_filter((array)setting('webcheck', []), 'is_string')); }

/** Lenken som mål: ref, vert, port, https, sti – eller null hvis den ikke er http(s) */
function webc_target(array $l): ?array {
    $p = parse_url(trim((string)($l['url'] ?? ''))) ?: [];
    $sch = strtolower((string)($p['scheme'] ?? '')); $host = strtolower(trim((string)($p['host'] ?? ''), '[]'));
    if (!in_array($sch, ['http', 'https'], true) || $host === '' || !mon_valid_host($host)) return null;
    $port = (int)($p['port'] ?? ($sch === 'https' ? 443 : 80));
    if ($port < 1 || $port > 65535) return null;
    return ['ref' => "$sch:$host:$port", 'host' => $host, 'port' => $port, 'https' => $sch === 'https',
            'path' => preg_match('#^/[\x21-\x7e]*$#', (string)($p['path'] ?? '')) ? $p['path'] : '/',
            'name' => (string)($l['title'] ?? $host), 'client' => (string)($l['client'] ?? '')];
}
/** Alle nettlenker, eller bare de valgte. Flere lenker til samme tjeneste blir ett mål. */
function webc_targets(bool $onlySelected = true): array {
    $sel = array_flip(webc_selected()); $out = [];
    foreach (load_links() as $l) {
        $on = isset($sel[$l['id'] ?? '']);
        if (($onlySelected && !$on) || !($t = webc_target($l))) continue;
        if (!isset($out[$t['ref']])) $out[$t['ref']] = $t + ['ids' => [], 'on' => false];
        $out[$t['ref']]['ids'][] = (string)$l['id'];
        $out[$t['ref']]['on'] = $out[$t['ref']]['on'] || $on;
    }
    return $out;
}
/** Er adressen på et internt nett? null når navnet ikke kan slås opp */
function webc_internal(string $host): ?bool {
    $ip = filter_var($host, FILTER_VALIDATE_IP) ? $host : (gethostbynamel($host)[0] ?? null);
    if ($ip === null) foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $r) { $ip = $r['ipv6'] ?? null; break; }
    return $ip === null ? null : !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
}
function webc_trigger(): void { @file_put_contents(data_file('webcheck.trigger'), date('c') . "\n"); }
function webc_pending(): bool { return (int)@filemtime(data_file('webcheck.trigger')) > (int)(webc_state()['ran'] ?? 0); }

/** Lagre valget. Funnene til dem som tas bort, slettes. */
function webc_save(array $ids): void {
    $valid = [];
    foreach (webc_targets(false) as $t) $valid = array_merge($valid, $t['ids']);
    $ids = array_values(array_unique(array_intersect(array_map('strval', $ids), $valid)));
    if (count($ids) > WEBC_MAX) throw new RuntimeException('Choose at most ' . WEBC_MAX . ' services.');
    save_settings(['webcheck' => $ids]);
    settings(true);
    webc_prune();
}
/** Glem tjenester som ikke lenger er valgt, eller der lenken er slettet */
function webc_prune(): int {
    $gone = array_diff(array_map('strval', array_keys((array)(webc_state()['targets'] ?? []))), array_map('strval', array_keys(webc_targets())));
    foreach ($gone as $ref) sec_forget('web', $ref);
    if ($gone) update_json(WEBC_FILE, function ($d) use ($gone) { foreach ($gone as $r) unset($d['targets'][$r]); return $d; });
    return count($gone);
}

// ---------------------------------------------------------------------
//  Sjekkene
// ---------------------------------------------------------------------

/** TLS-håndtrykk. ['ok' => true|false|null, 'proto', 'cipher', 'cert']; null = vet ikke (nådde ikke fram, eller tidsavbrudd) */
function webc_tls(array $t, int $method, float $timeout = 6): array {
    $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true, 'capture_peer_cert' => true,
        'ciphers' => 'ALL:@SECLEVEL=0', 'SNI_enabled' => true] + (filter_var($t['host'], FILTER_VALIDATE_IP) ? [] : ['peer_name' => $t['host']])]);
    $h = str_contains($t['host'], ':') ? "[{$t['host']}]" : $t['host'];
    $s = @stream_socket_client("tcp://$h:{$t['port']}", $no, $err, $timeout, STREAM_CLIENT_CONNECT, $ctx);
    if (!$s) return ['ok' => null, 'err' => $err !== '' ? $err : 'could not connect'];
    stream_set_timeout($s, (int)$timeout);
    $t0 = microtime(true);
    $ok = @stream_socket_enable_crypto($s, true, $method);
    $m = stream_get_meta_data($s);
    $crt = stream_context_get_params($s)['options']['ssl']['peer_certificate'] ?? null;
    fclose($s);
    if ($ok) return ['ok' => true, 'proto' => (string)($m['crypto']['protocol'] ?? ''), 'cipher' => (string)($m['crypto']['cipher_name'] ?? ''), 'cert' => $crt];
    return ['ok' => microtime(true) - $t0 > $timeout - 0.5 ? null : false, 'err' => 'no TLS connection'];
}

// ---------------------------------------------------------------------
//  Kvantesikker nøkkelutveksling (PQC)
// ---------------------------------------------------------------------
// Vi sender samme slags ClientHello som nettleserne, med nøkler for både X25519MLKEM768 og X25519, og leser hvilken gruppe
// og hvilket chiffer serveren velger. Nøklene er tilfeldige, men gyldige, og håndtrykket fullføres ikke. Derfor virker det
// også når OpenSSL på portalserveren er for gammel til å kunne ML-KEM selv.
const PQC_GROUPS  = [0x11EC => 'X25519MLKEM768', 0x11EB => 'SecP256r1MLKEM768', 0x11ED => 'SecP384r1MLKEM1024', 0x0201 => 'MLKEM768', 0x0202 => 'MLKEM1024'];
const PQC_CLASSIC = [0x001D => 'X25519', 0x0017 => 'P-256', 0x0018 => 'P-384'];
const PQC_CIPHERS = [0x1301 => 'AES-128-GCM', 0x1302 => 'AES-256-GCM', 0x1303 => 'ChaCha20-Poly1305'];

/** En tilfeldig, gyldig offentlig nøkkel for ML-KEM-768 (FIPS 203): 768 tall under 3329, pakket i 12 bit, og 32 byte frø */
function pqc_mlkem_key(): string {
    $o = '';
    for ($i = 0; $i < 384; $i++) { $a = random_int(0, 3328); $b = random_int(0, 3328); $o .= chr($a & 255) . chr($a >> 8 | ($b & 15) << 4) . chr($b >> 4); }
    return $o . random_bytes(32);
}
/** ClientHello med gruppene i den rekkefølgen de er gitt. Uten nøkler ($keys = false) må serveren svare hvilken gruppe den vil ha (RFC 8446 4.2.8) */
function pqc_hello(string $host, array $groups, bool $keys = true): string {
    $v = fn(string $s, int $n) => ($n === 1 ? chr(strlen($s)) : pack('n', strlen($s))) . $s;   // lengde foran innholdet
    $ext = fn(int $t, string $s) => pack('n', $t) . $v($s, 2);
    $e = filter_var($host, FILTER_VALIDATE_IP) ? '' : $ext(0, $v("\0" . $v($host, 2), 2));
    $e .= $ext(10, $v(pack('n*', ...$groups), 2));
    $e .= $ext(13, $v(pack('n*', 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807), 2));
    $e .= $ext(16, $v($v('h2', 1) . $v('http/1.1', 1), 2)) . $ext(43, $v(pack('n', 0x0304), 1)) . $ext(45, $v("\1", 1)) ;
    $ks = '';
    if ($keys) foreach ($groups as $g) $ks .= match ($g) { 0x11EC => pack('n', $g) . $v(pqc_mlkem_key() . random_bytes(32), 2), 0x001D => pack('n', $g) . $v(random_bytes(32), 2), default => '' };
    $e .= $ext(51, $v($ks, 2));
    $b = "\3\3" . random_bytes(32) . $v(random_bytes(32), 1) . $v(pack('n*', ...array_keys(PQC_CIPHERS)), 2) . "\1\0" . $v($e, 2);
    $hs = "\1" . substr(pack('N', strlen($b)), 1) . $b;
    return "\x16\3\1" . $v($hs, 2);
}
/** Svaret: ['group' => int, 'cipher' => int], false når serveren sa nei, null når svaret ikke er forståelig */
function pqc_answer(string $d): array|false|null {
    if ($d === '' || $d[0] === "\x15") return false;   // lukket uten svar, eller alert
    if (strlen($d) < 48 || $d[0] !== "\x16" || $d[5] !== "\2") return null;
    $p = 5 + 4 + 2 + 32; $p += 1 + ord($d[$p]);
    if (strlen($d) < $p + 5) return null;
    $r = ['group' => 0, 'cipher' => unpack('n', $d, $p)[1]];
    $p += 3; $end = $p + 2 + unpack('n', $d, $p)[1]; $p += 2; $v13 = false;
    if ($end > strlen($d)) return null;
    while ($p + 4 <= $end) {
        ['t' => $t, 'l' => $l] = unpack('nt/nl', $d, $p); $p += 4;
        if ($p + $l > $end) return null;
        if ($t === 51 && $l >= 2) $r['group'] = unpack('n', $d, $p)[1];
        if ($t === 43 && $l === 2) $v13 = unpack('n', $d, $p)[1] === 0x0304;
        $p += $l;
    }
    return $v13 && $r['group'] ? $r : false;
}
function pqc_ask(array $t, array $groups, bool $keys = true, float $timeout = 6): array|false|null {
    $s = @stream_socket_client('tcp://' . (str_contains($t['host'], ':') ? "[{$t['host']}]" : $t['host']) . ":{$t['port']}", $no, $err, $timeout);
    if (!$s) return null;
    stream_set_timeout($s, (int)$timeout);
    @fwrite($s, pqc_hello($t['host'], $groups, $keys));
    $d = ''; $need = 5; $t0 = microtime(true);
    while (strlen($d) < $need && microtime(true) - $t0 < $timeout) {
        $x = @fread($s, $need - strlen($d));
        if ($x === false || $x === '') { if (feof($s) || stream_get_meta_data($s)['timed_out']) break; continue; }
        $d .= $x;
        if (strlen($d) >= 5 && $need === 5) $need = 5 + min(16640, unpack('n', $d, 3)[1]);
    }
    $slow = stream_get_meta_data($s)['timed_out'];
    fclose($s);
    return $slow ? null : pqc_answer($d);
}
/** Hva tjenesten gjør, eller null når det ikke kunne avgjøres. $best = beste TLS-versjon fra det vanlige håndtrykket */
function pqc_probe(array $t, string $best): ?array {
    if ($best !== 'TLS 1.3') return ['tls13' => false, 'group' => '', 'pq' => '', 'cipher' => ''];
    $like = [0x11EC, ...array_keys(PQC_CLASSIC)];   // slik nettleserne spør
    $a = pqc_ask($t, $like) ?: pqc_ask($t, $like, false);
    if (!$a) return null;
    $pq = PQC_GROUPS[$a['group']] ?? '';
    if ($pq === '') {   // valgte en vanlig gruppe: kan den kvantesikker i det hele tatt?
        $b = pqc_ask($t, array_keys(PQC_GROUPS));
        if ($b === null) return null;
        $pq = $b ? (PQC_GROUPS[$b['group']] ?? '') : '';
    }
    return ['tls13' => true, 'group' => PQC_GROUPS[$a['group']] ?? PQC_CLASSIC[$a['group']] ?? sprintf('0x%04x', $a['group']), 'pq' => $pq, 'cipher' => PQC_CIPHERS[$a['cipher']] ?? sprintf('0x%04x', $a['cipher'])];
}
/** ready = nettleserne får kvantesikker nøkkelutveksling, partial = tjenesten kan det, men velger det ikke, no = kan ikke */
function pqc_state(array $q): string { return $q['pq'] === '' ? 'no' : ($q['group'] === $q['pq'] ? 'ready' : 'partial'); }

/** Punktene i sjekklista: [navn, ok|bad|info, det vi så, hva som må gjøres] */
function pqc_list(array $q): array {
    $st = pqc_state($q); $c256 = str_contains($q['cipher'], '256') || str_starts_with($q['cipher'], 'ChaCha');
    $l = [$q['tls13'] ? ['TLS 1.3', 'ok', 'Used.', ''] : ['TLS 1.3', 'bad', 'Not offered. Quantum-safe key exchange only exists for TLS 1.3.', 'Turn on TLS 1.3 (ssl_protocols TLSv1.2 TLSv1.3 in nginx).']];
    $l[] = match ($st) {
        'ready' => ['Hybrid key exchange', 'ok', "{$q['group']} is used with current browsers.", ''],
        'partial' => ['Hybrid key exchange', 'bad', "The service supports {$q['pq']}, but chooses {$q['group']} when a browser offers both.", 'Put X25519MLKEM768 first in the list of groups, or remove the list so that the default is used.'],
        default => ['Hybrid key exchange', 'bad', ($q['group'] !== '' ? "The service uses {$q['group']}, which a quantum computer could break. " : '') . 'X25519MLKEM768 is not supported.',
            'Enable X25519MLKEM768 where TLS ends (web server, firewall, load balancer or CDN). nginx and Apache need OpenSSL 3.5 or newer, included in Debian 13 and Ubuntu 26.04. An ssl_ecdh_curve line without X25519MLKEM768 turns it off.'],
    };
    if ($q['cipher'] !== '') $l[] = $c256 ? ['256-bit cipher', 'ok', "{$q['cipher']} is used.", '']
        : ['256-bit cipher', 'info', "{$q['cipher']} is used with current browsers. NSM prefers 256 bits, but regards 128 as secure enough, so this does not count as missing.", 'To prefer 256 bits in nginx: ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;'];
    if (!empty($q['tls12'])) $l[] = ['TLS 1.2', 'info', 'Still accepted. Old clients that use it are not protected against later decryption.', 'Turn it off only when no old clients need it.'];
    $l[] = ['Certificate', 'info', 'The signature is not quantum-safe, and browsers do not support such public certificates yet. It cannot be used to decrypt recorded traffic, so it can wait.', ''];
    return $l;
}
/** Funnet i Security */
function pqc_finding(array $q): array|false {
    $bad = array_filter(pqc_list($q), fn($x) => $x[1] === 'bad');
    return $bad ? ['low', 'Not quantum-safe (PQC)', 'Traffic recorded today can be decrypted when large enough quantum computers exist. Missing: ' . implode(' ', array_map(fn($x) => "$x[0]: $x[2]", $bad)), implode(' ', array_column($bad, 3))] : false;
}

/** Én sidevisning uten å følge videresending. Bare headerne brukes. */
function webc_get(string $url, bool $verify = false): array {
    $hd = []; $n = 0;
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 12, CURLOPT_CONNECTTIMEOUT => 6, CURLOPT_USERAGENT => 'LinkPortal/1',
        CURLOPT_SSL_VERIFYPEER => $verify, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS, CURLOPT_NOPROXY => '*',
        CURLOPT_HTTPHEADER => ['Accept: text/html,*/*;q=0.8'],
        CURLOPT_HEADERFUNCTION => function ($c, $l) use (&$hd) {
            if (str_starts_with($l, 'HTTP/')) $hd = [];
            elseif (str_contains($l, ':')) { [$k, $v] = explode(':', $l, 2); $hd[strtolower(trim($k))][] = trim($v); }
            return strlen($l);
        },
        CURLOPT_WRITEFUNCTION => function ($c, $b) use (&$n) { $n += strlen($b); return $n > 65536 ? 0 : strlen($b); }]);   // innholdet trengs ikke
    curl_exec($ch);
    return ['code' => (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE), 'h' => $hd, 'errno' => curl_errno($ch), 'err' => curl_error($ch), 'verify' => (int)curl_getinfo($ch, CURLINFO_SSL_VERIFYRESULT)];
}

/** Absolutt adresse for en Location-header */
function webc_abs(string $base, string $loc): string {
    if (preg_match('#^https?://#i', $loc)) return $loc;
    $p = parse_url($base); $root = $p['scheme'] . '://' . (str_contains($p['host'], ':') && $p['host'][0] !== '[' ? "[{$p['host']}]" : $p['host']) . (isset($p['port']) ? ':' . $p['port'] : '');
    if (str_starts_with($loc, '//')) return $p['scheme'] . ':' . $loc;
    return $root . (str_starts_with($loc, '/') ? $loc : rtrim(dirname(($p['path'] ?? '/') . 'x'), '/') . '/' . $loc);
}

/** Sertifikatet vurdert: [sjekk => funn|false]. Eget kall, så reglene kan testes uten nett. */
function webc_cert(array $c, string $host, bool $internal, int $verify, int $now): array {
    $f = ['cert-expired' => false, 'cert-expiring' => false, 'cert-name' => false, 'cert-trust' => false, 'cert-weak' => false];
    $end = (int)($c['validTo_time_t'] ?? 0); $start = (int)($c['validFrom_time_t'] ?? 0);
    $self = ($c['issuer'] ?? 1) == ($c['subject'] ?? 2);
    $names = [];
    foreach (explode(',', (string)($c['extensions']['subjectAltName'] ?? '')) as $e) if (preg_match('/^\s*(?:DNS|IP Address):(.+?)\s*$/', $e, $m)) $names[] = $m[1];
    if (!$names && is_string($c['subject']['CN'] ?? null)) $names[] = $c['subject']['CN'];
    $date = date('d.m.Y H:i', $end);
    if ($end < $now) $f['cert-expired'] = ['high', 'Certificate has expired', "The certificate expired $date. Browsers show a warning, and users get used to clicking past it.", 'Renew the certificate and check why the automatic renewal stopped.'];
    // Sertifikater som bare varer noen dager, fornyes sent: da varsles det når en firedel av tiden er igjen
    elseif ($end - $now < min(WEBC_SOON, intdiv(max(0, $end - $start), 4))) $f['cert-expiring'] = ['medium', 'Certificate expires soon', "The certificate expires $date.", 'Renew the certificate, or check that the automatic renewal works.'];
    $sev = $internal ? 'low' : 'medium';
    if ($self) $f['cert-trust'] = [$sev, 'Self-signed certificate', 'The certificate is not issued by a certificate authority. Nobody can tell the real service from an imitation.', 'Use a certificate from a trusted authority, for example Let’s Encrypt.'];
    else {   // 10 = utløpt og 66–68 = svak nøkkel eller signatur: egne funn under
        if (!in_array($verify, [0, 10, 66, 67, 68], true)) $f['cert-trust'] = [$sev, 'Certificate is not trusted', $verify === 20 || $verify === 21
            ? 'The issuer is not known to the portal server. Either the server does not send the intermediate certificate, or the issuer is a private authority.'
            : "The certificate chain could not be verified (OpenSSL code $verify).", 'Install the full chain (certificate + intermediate) on the server.'];
        if (!cert_name_match($host, $names)) $f['cert-name'] = [$internal ? 'low' : 'high', 'Certificate is for another name', "The certificate is valid for: " . (implode(', ', array_slice($names, 0, 8)) ?: 'no names') . ", not $host.", "Get a certificate that includes $host."];
        if (preg_match('/sha1|md5/i', (string)($c['signatureTypeSN'] ?? ''))) $f['cert-weak'] = ['medium', 'Certificate with a weak signature', 'The certificate is signed with ' . $c['signatureTypeSN'] . ', which can be forged.', 'Get a new certificate signed with SHA-256 or better.'];
    }
    if (($c['key_type'] ?? null) === OPENSSL_KEYTYPE_RSA && ($c['key_bits'] ?? 4096) < 2048) $f['cert-weak'] = ['medium', 'Certificate with a short key', "The RSA key has {$c['key_bits']} bits. At least 2048 is required today.", 'Create a new key and certificate.'];
    return $f;
}

/** Headerne på siden vurdert: [sjekk => funn|false] */
function webc_headers(array $hd, bool $https): array {
    $one = fn(string $k) => strtolower(implode(', ', $hd[$k] ?? []));
    $miss = [];
    if (!str_contains($one('x-content-type-options'), 'nosniff')) $miss[] = 'X-Content-Type-Options: nosniff';
    if ($one('x-frame-options') === '' && !str_contains($one('content-security-policy'), 'frame-ancestors')) $miss[] = 'X-Frame-Options (or frame-ancestors in Content-Security-Policy)';
    if ($one('content-security-policy') === '') $miss[] = 'Content-Security-Policy';
    $f['headers'] = $miss ? ['low', 'Missing security headers', 'The page does not send: ' . implode(' · ', $miss) . '. They limit the damage of cross-site scripting and stop other sites from showing the page in a frame.', 'Add the headers in the web server or application. Test Content-Security-Policy before enforcing it.'] : false;
    $bad = [];
    foreach ($hd['set-cookie'] ?? [] as $ck) {
        $name = trim(explode('=', $ck, 2)[0]); $w = [];
        if ($https && !preg_match('/;\s*secure\b/i', $ck)) $w[] = 'Secure';
        if (preg_match('/sess|auth|token|sid\b/i', $name) && !preg_match('/xsrf|csrf/i', $name) && !preg_match('/;\s*httponly\b/i', $ck)) $w[] = 'HttpOnly';
        if ($w) $bad[] = str_cut($name, 60) . ' (' . implode(', ', $w) . ')';
    }
    $f['cookies'] = $bad ? ['low', 'Cookies without protection', 'Missing flags: ' . implode(' · ', array_slice(array_unique($bad), 0, 8)) . '.', 'Set Secure on all cookies, and HttpOnly on session cookies.'] : false;
    $ver = [];
    foreach (['server', 'x-powered-by', 'x-aspnet-version'] as $k) if (preg_match('/\d+\.\d+/', $one($k))) $ver[] = str_cut(implode(', ', $hd[$k]), 80);
    $f['version'] = $ver ? ['low', 'Shows its software version', 'The server tells everyone what it runs: ' . implode(' · ', $ver) . '. That makes it easier to find a matching vulnerability. The version alone does not say whether it is patched.', 'Hide the version (for example server_tokens off in nginx, expose_php = Off in PHP).'] : false;
    return $f;
}

/** Sjekk én tjeneste. Kunne noe ikke avgjøres denne gangen, beholdes forrige svar, så funn ikke hopper av og på. */
function webc_check(array $t, array $prev = [], ?int $now = null): array {
    $now ??= time();
    $internal = webc_internal($t['host']) ?? (bool)($prev['internal'] ?? false);
    $r = ['ts' => $now, 'ok' => false, 'err' => '', 'internal' => $internal, 'tls' => $prev['tls'] ?? null, 'cert' => $prev['cert'] ?? null, 'pqc' => $prev['pqc'] ?? null, 'srv' => $prev['srv'] ?? null, 'f' => (array)($prev['f'] ?? [])];
    $uh = str_contains($t['host'], ':') ? "[{$t['host']}]" : $t['host'];
    $def = $t['port'] === ($t['https'] ? 443 : 80);
    $url = ($t['https'] ? 'https' : 'http') . "://$uh" . ($def ? '' : ":{$t['port']}") . $t['path'];
    $set = function (array $f) use (&$r) { foreach ($f as $k => $v) $r['f'][$k] = $v; };

    if ($t['https']) {
        $any = webc_tls($t, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        if ($any['ok'] !== true) { $r['err'] = (string)($any['err'] ?? 'no TLS connection'); return $r; }
        $c = openssl_x509_parse($any['cert']) ?: [];
        $pub = openssl_pkey_get_public($any['cert']);
        $k = $pub ? (openssl_pkey_get_details($pub) ?: []) : [];
        $c += ['key_type' => $k['type'] ?? null, 'key_bits' => $k['bits'] ?? null];
        $v = webc_get($url, true);
        // Uten svar på kontrollen (nettfeil) vet vi ikke om kjeden er i orden
        $cf = webc_cert($c, $t['host'], $internal, $v['verify'], $now);
        if ($v['errno'] !== 0 && !in_array($v['errno'], [CURLE_WRITE_ERROR, CURLE_SSL_CACERT, 60], true) && $v['verify'] === 0) unset($cf['cert-trust']);
        $set($cf);
        $iss = $c['issuer']['O'] ?? $c['issuer']['CN'] ?? '';
        $r['cert'] = ['end' => (int)($c['validTo_time_t'] ?? 0), 'issuer' => str_cut(is_array($iss) ? (string)end($iss) : (string)$iss, 80)];
        $old = [];
        foreach (['TLS 1.0' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT, 'TLS 1.1' => STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT] as $n => $m) $old[$n] = webc_tls($t, $m)['ok'];
        $has = array_keys(array_filter($old));
        $best = str_replace('TLSv', 'TLS ', $any['proto']); $best = $best === 'TLS 1' ? 'TLS 1.0' : $best;
        $r['tls'] = ['best' => $best, 'old' => $has, 'cipher' => $any['cipher']];
        if ($has) $set(['tls-old' => in_array($best, ['TLS 1.0', 'TLS 1.1'], true)
            ? ['high', 'Only outdated encryption', "The best the service offers is $best. It was retired in 2021 (RFC 8996), and browsers refuse it.", 'Turn on TLS 1.2 and 1.3, and turn off everything older.']
            : ['medium', 'Accepts outdated TLS versions', 'The service still accepts ' . implode(' and ', $has) . ', which were retired in 2021 (RFC 8996).', 'Allow only TLS 1.2 and 1.3, for example ssl_protocols TLSv1.2 TLSv1.3 in nginx.']]);
        elseif (!in_array(null, $old, true)) $set(['tls-old' => false]);
        $q = pqc_probe($t, $best);
        if ($q) { $q['tls12'] = $best === 'TLS 1.3' && webc_tls($t, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT)['ok'] === true; $r['pqc'] = $q; $set(['pqc' => pqc_finding($q)]); }
    }

    // Siden selv: følg videresending på samme vert, men ikke til andre tjenester
    $cur = $url; $first = null; $last = null;
    for ($i = 0; $i < 5; $i++) {
        $g = webc_get($cur);
        if ($g['code'] === 0) break;
        $first ??= $g; $last = $g;
        $loc = $g['h']['location'][0] ?? '';
        if ($g['code'] < 300 || $g['code'] >= 400 || $loc === '') break;
        $next = webc_abs($cur, $loc); $np = parse_url($next) ?: [];
        $r['to'] = str_cut($next, 200);
        if (strtolower(trim((string)($np['host'] ?? ''), '[]')) !== $t['host']) { $last = null; break; }
        $cur = $next;
    }
    if ($first === null) { $r['err'] = $g['err'] !== '' ? $g['err'] : 'no answer'; if (!$t['https']) return $r; }
    $endsHttps = str_starts_with(strtolower($cur), 'https://') || str_starts_with(strtolower((string)($r['to'] ?? '')), 'https://');
    if ($t['https']) {
        if ($first !== null && !filter_var($t['host'], FILTER_VALIDATE_IP)) $set(['hsts' => preg_match('/max-age\s*=\s*"?[1-9]/i', implode(',', $first['h']['strict-transport-security'] ?? [])) ? false
            : ['low', 'No HSTS', 'Strict-Transport-Security is not sent, so a browser can be tricked into using unencrypted http the first time.', 'Send Strict-Transport-Security: max-age=31536000 when everything on the name works over https.']]);
        if ($t['port'] === 443) {   // svarer den også ukryptert på port 80?
            $g = webc_get("http://$uh/");
            if ($g['errno'] === CURLE_COULDNT_CONNECT) $set(['plain' => false]);
            elseif ($g['code'] > 0) {
                $loc = $g['h']['location'][0] ?? '';
                $open = $g['code'] < 300 || ($g['code'] < 400 && $loc !== '' && !str_starts_with(strtolower(webc_abs("http://$uh/", $loc)), 'https://'));
                $set(['plain' => $open ? [$internal ? 'low' : 'medium', 'Also answers without encryption', "http://{$t['host']}/ answers without sending the browser to https.", 'Redirect all of port 80 to https.'] : false]);
            }
        }
    } elseif ($first !== null) {
        $set(['plain' => $endsHttps ? false : [$internal ? 'low' : 'medium', 'Not encrypted', 'The service is used over http. Passwords and content can be read and changed on the way.', 'Set up https, and redirect http to it.']]);
    }
    if ($last !== null && $last['code'] < 500) $set(webc_headers($last['h'], $endsHttps));
    if ($first !== null || empty($prev['srv'])) $r['srv'] = webs_detect($t, array_merge((array)($first['h'] ?? []), (array)($last['h'] ?? [])));
    $r['ok'] = true;
    if ($first !== null) $r['err'] = '';
    return $r;
}

/** Sjekk alle som ikke er sjekket det siste døgnet (eller alle når det er bedt om det), eldste først */
function webc_run(bool $force = false): string {
    webc_prune();
    // Hvilke lenker peker ut på internett? Brukes i valglista, så den slipper å vente på DNS.
    $int = (array)(webc_state()['internal'] ?? []); $t0 = microtime(true); $all = webc_targets(false);
    foreach (array_unique(array_column($all, 'host')) as $h) { if (microtime(true) - $t0 > 40) break; $x = webc_internal($h); if ($x !== null) $int[$h] = $x; }
    $int = array_intersect_key($int, array_flip(array_column($all, 'host')));
    update_json(WEBC_FILE, function ($d) use ($int) { $d['internal'] = $int; return $d; });
    $force = $force || webc_pending(); $start = time();
    $sel = webc_targets(); $st = (array)(webc_state()['targets'] ?? []);
    if (!$sel) return 'not set up';
    $due = array_filter($sel, fn($t) => $force || (int)($st[$t['ref']]['tried'] ?? 0) < $start - WEBC_EVERY + 1800
        || ($t['https'] && !array_key_exists('srv', (array)($st[$t['ref']] ?? []))));   // sjekket før PQC og servertype kom med
    uasort($due, fn($a, $b) => (int)($st[$a['ref']]['tried'] ?? 0) <=> (int)($st[$b['ref']]['tried'] ?? 0));
    $t0 = microtime(true); $n = 0; $bad = 0;
    foreach ($due as $ref => $t) {
        if (microtime(true) - $t0 > WEBC_BUDGET) break;
        $r = webc_check($t, (array)($st[$ref] ?? []));
        if (!$r['ok']) { $bad++; $r['ts'] = (int)($st[$ref]['ts'] ?? 0); }
        $r['tried'] = time();
        update_json(WEBC_FILE, function ($d) use ($ref, $r) { $d['targets'][$ref] = $r; return $d; });
        $n++;
    }
    if ($n) update_json(WEBC_FILE, function ($d) use ($start) { $d['ran'] = $start; return $d; });
    return $n ? "$n checked" . ($bad ? ", $bad not reached" : '') . ($n < count($due) ? ', ' . (count($due) - $n) . ' left for the next run' : '') : 'fresh';
}
