<?php
// Link Portal – e-postvarsling over SMTP (uten eksterne biblioteker)
//
// Brukes av Security (nye funn, daglig oppsummering, agenter borte) og overvåkingen (nede/oppe).
// Oppsettet (inkludert SMTP-passordet) ligger bare på serveren i mail.json (0600) og sendes aldri til nettleseren.
// Støtter STARTTLS (587), implisitt TLS (465) og ukryptert (25, bare internt), med AUTH PLAIN/LOGIN.
declare(strict_types=1);

const MAIL_SECURITY = ['starttls' => 'STARTTLS (port 587)', 'tls' => 'TLS (port 465)', 'none' => 'None (port 25, internal relay only)'];

function mail_conf(): array {
    $c = read_json('mail.json', []);
    return array_merge(['enabled' => false, 'host' => '', 'port' => 587, 'security' => 'starttls', 'verify' => true,
                        'user' => '', 'pass' => '', 'from' => '', 'to' => []], is_array($c) ? $c : []);
}
function mail_ready(?array $c = null): bool {
    $c ??= mail_conf();
    return !empty($c['enabled']) && $c['host'] !== '' && $c['from'] !== '' && $c['to'];
}

/** Lagre fra skjema. Tomt passordfelt beholder passordet som er lagret. */
function mail_save(array $in): void {
    $c = mail_conf();
    $host = strtolower(trim((string)($in['host'] ?? '')));
    if ($host !== '' && !preg_match('/^[a-z0-9.-]{1,253}$/', $host) && filter_var($host, FILTER_VALIDATE_IP) === false) throw new RuntimeException('Invalid SMTP server.');
    $from = trim((string)($in['from'] ?? ''));
    if ($from !== '' && !filter_var($from, FILTER_VALIDATE_EMAIL)) throw new RuntimeException('Invalid sender address.');
    $to = [];
    foreach (preg_split('/[\s,;]+/', (string)($in['to'] ?? '')) ?: [] as $a) {
        if ($a === '') continue;
        if (!filter_var($a, FILTER_VALIDATE_EMAIL)) throw new RuntimeException("Invalid recipient: $a");
        $to[] = $a;
    }
    if (count($to) > 20) throw new RuntimeException('Max 20 recipients.');
    $sec = isset(MAIL_SECURITY[$in['security'] ?? '']) ? (string)$in['security'] : 'starttls';
    $port = (int)($in['port'] ?? 0) ?: ['starttls' => 587, 'tls' => 465, 'none' => 25][$sec];
    if ($port < 1 || $port > 65535) throw new RuntimeException('Invalid port.');
    $user = str_cut(trim((string)($in['user'] ?? '')), 200);
    $pass = (string)($in['pass'] ?? '');
    if (!empty($in['clear_pass'])) $pass = '';
    elseif ($pass === '') $pass = (string)$c['pass'];
    if ($user !== '' && $sec === 'none') throw new RuntimeException('Sign-in without encryption would send the password in clear text – choose STARTTLS or TLS.');
    $new = ['enabled' => !empty($in['enabled']), 'host' => $host, 'port' => $port, 'security' => $sec, 'verify' => !empty($in['verify']),
            'user' => $user, 'pass' => $pass, 'from' => $from, 'to' => $to];
    if ($new['enabled'] && !mail_ready($new)) throw new RuntimeException('Fill in the server, sender and at least one recipient – or turn e-mail off.');
    write_json('mail.json', $new);
    @chmod(data_file('mail.json'), 0600);
}

/**
 * Send en ren tekst-e-post. Kaster RuntimeException med SMTP-svaret ved feil.
 * $to = null → mottakerne fra oppsettet.
 */
function mail_send(string $subject, string $body, ?array $to = null, ?array $c = null): void {
    $c ??= mail_conf();
    $to ??= (array)$c['to'];
    if ($c['host'] === '' || $c['from'] === '' || !$to) throw new RuntimeException('E-mail is not set up.');
    $clean = fn(string $s) => trim(preg_replace('/[\r\n\x00]+/', ' ', $s) ?? '');
    $to = array_values(array_filter(array_map($clean, $to), fn($a) => filter_var($a, FILTER_VALIDATE_EMAIL)));
    $from = $clean((string)$c['from']);
    if (!$to || !filter_var($from, FILTER_VALIDATE_EMAIL)) throw new RuntimeException('Invalid sender or recipient.');

    $ctx = stream_context_create(['ssl' => ['verify_peer' => (bool)$c['verify'], 'verify_peer_name' => (bool)$c['verify'],
                                            'allow_self_signed' => !$c['verify'], 'peer_name' => $c['host'], 'SNI_enabled' => true]]);
    $proto = $c['security'] === 'tls' ? 'ssl' : 'tcp';
    $fp = @stream_socket_client("$proto://{$c['host']}:{$c['port']}", $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
    if (!$fp) throw new RuntimeException("Could not connect to {$c['host']}:{$c['port']}: $errstr");
    stream_set_timeout($fp, 20);
    $read = function () use ($fp): array {
        $lines = '';
        while (($l = fgets($fp, 2048)) !== false) {
            $lines .= $l;
            if (strlen($l) < 4 || $l[3] === ' ') break;
        }
        if ($lines === '') throw new RuntimeException('The SMTP server closed the connection.');
        return [(int)substr($lines, 0, 3), trim($lines)];
    };
    $cmd = function (string $line, array $ok, bool $secret = false) use ($fp, $read): string {
        fwrite($fp, $line . "\r\n");
        [$code, $msg] = $read();
        if (!in_array($code, $ok, true)) throw new RuntimeException(($secret ? 'AUTH' : strtok($line, ' ')) . ' failed: ' . str_cut($msg, 300));
        return $msg;
    };
    try {
        [$code, $msg] = $read();
        if ($code !== 220) throw new RuntimeException('Unexpected greeting: ' . str_cut($msg, 200));
        $helo = preg_replace('/[^A-Za-z0-9.-]/', '', (string)gethostname()) ?: 'linkportal';
        $ehlo = $cmd("EHLO $helo", [250]);
        if ($c['security'] === 'starttls') {
            if (!preg_match('/\bSTARTTLS\b/i', $ehlo)) throw new RuntimeException('The server does not offer STARTTLS.');
            $cmd('STARTTLS', [220]);
            if (!@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT))
                throw new RuntimeException('TLS handshake failed' . ($c['verify'] ? ' (certificate not trusted? turn off “verify certificate” only for internal servers)' : '') . '.');
            $ehlo = $cmd("EHLO $helo", [250]);
        }
        if ($c['user'] !== '') {
            if (preg_match('/AUTH[ =][^\r\n]*\bPLAIN\b/i', $ehlo)) $cmd('AUTH PLAIN ' . base64_encode("\0{$c['user']}\0{$c['pass']}"), [235], true);
            else { $cmd('AUTH LOGIN', [334]); $cmd(base64_encode($c['user']), [334], true); $cmd(base64_encode($c['pass']), [235], true); }
        }
        $cmd("MAIL FROM:<$from>", [250]);
        foreach ($to as $a) $cmd("RCPT TO:<$a>", [250, 251]);
        $cmd('DATA', [354]);
        $enc = fn(string $s) => preg_match('/[^\x20-\x7e]/', $s) ? '=?UTF-8?B?' . base64_encode($s) . '?=' : $s;
        $domain = substr(strrchr($from, '@') ?: '@linkportal', 1);
        $headers = [
            'Date: ' . date('r'), 'From: Link Portal <' . $from . '>', 'To: ' . implode(', ', $to), 'Subject: ' . $enc($clean($subject)),
            'Message-ID: <' . bin2hex(random_bytes(12)) . '@' . $domain . '>', 'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64', 'Auto-Submitted: auto-generated', 'X-Mailer: Link Portal',
        ];
        $data = implode("\r\n", $headers) . "\r\n\r\n" . rtrim(chunk_split(base64_encode(str_replace(["\r\n", "\r"], "\n", $body)), 76, "\r\n"));
        $cmd($data . "\r\n.", [250]);   // base64 har aldri en linje som starter med «.»
        fwrite($fp, "QUIT\r\n");
    } finally {
        fclose($fp);
    }
}
