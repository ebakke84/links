<?php
// Link Portal – husker sertifikatet til enheter der sertifikatkontrollen er av (Proxmox og lokale UniFi-kontrollere)
//
// Uten kontroll av sertifikatet kunne hvem som helst på nettet utgitt seg for å være enheten og fått API-nøkkelen.
// Første gang hentes fingeravtrykket av den offentlige nøkkelen (uten å sende noe hemmelig). Etter det godtar curl
// bare akkurat den nøkkelen, og API-nøkkelen sendes ikke hvis den er en annen. Et nytt sertifikat må godkjennes i admin.
//
// Lagres i tls-pins.json: ["uf:<id>" | "pve:<id>"] => host, port, pin, t (og new, new_t når enheten har byttet nøkkel).
declare(strict_types=1);

const TLS_PINS = 'tls-pins.json';

class TlsPinChanged extends RuntimeException {}

function tls_pins(): array { return (array)read_json(TLS_PINS, []); }

/** Fingeravtrykket av enhetens offentlige nøkkel, «sha256//<base64>» (samme format som curl), eller unntak */
function tls_pin_fetch(string $host, int $port): string {
    $h = trim($host, '[]');
    $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true, 'capture_peer_cert' => true,
        'SNI_enabled' => true] + (filter_var($h, FILTER_VALIDATE_IP) ? [] : ['peer_name' => $h])]);
    $s = @stream_socket_client('ssl://' . (str_contains($h, ':') ? "[$h]" : $h) . ":$port", $no, $err, 6, STREAM_CLIENT_CONNECT, $ctx);
    if (!$s) throw new RuntimeException('Could not read the certificate' . ($err !== '' ? ": $err" : ' (no TLS connection)'));
    $crt = stream_context_get_params($s)['options']['ssl']['peer_certificate'] ?? null;
    fclose($s);
    $pub = $crt ? openssl_pkey_get_public($crt) : false;
    $pem = $pub ? (openssl_pkey_get_details($pub)['key'] ?? '') : '';
    $der = base64_decode((string)preg_replace('/-----[^-]+-----|\s+/', '', $pem), true);
    if (!$der) throw new RuntimeException('Could not read the public key of the certificate.');
    return 'sha256//' . base64_encode(hash('sha256', $der, true));
}

/** curl-valg som låser forbindelsen til den kjente nøkkelen. Lærer nøkkelen første gang (eller når adressen er endret). */
function tls_pin_opts(string $key, string $host, int $port): array {
    $p = tls_pins()[$key] ?? null;
    if (!$p || ($p['host'] ?? '') !== $host || (int)($p['port'] ?? 0) !== $port) {
        $pin = tls_pin_fetch($host, $port);
        update_json(TLS_PINS, function ($d) use ($key, $host, $port, $pin) { $d[$key] = ['host' => $host, 'port' => $port, 'pin' => $pin, 't' => time()]; return $d; });
        $p = ['pin' => $pin];
    }
    return [CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_PINNEDPUBLICKEY => $p['pin']];
}

/** Kall når curl feilet: kaster TlsPinChanged hvis det var fordi nøkkelen er en annen (og husker den nye til godkjenning) */
function tls_pin_failed(string $key, int $errno, string $name): void {
    if ($errno !== CURLE_SSL_PINNEDPUBKEYNOTMATCH) return;
    $p = tls_pins()[$key] ?? null; $new = '';
    if ($p) { try { $new = tls_pin_fetch((string)$p['host'], (int)$p['port']); } catch (Throwable $e) { /* vises uten nytt fingeravtrykk */ } }
    if ($p && $new !== '' && $new !== $p['pin'] && ($p['new'] ?? '') !== $new) {
        update_json(TLS_PINS, function ($d) use ($key, $new) { if (isset($d[$key])) { $d[$key]['new'] = $new; $d[$key]['new_t'] = time(); } return $d; });
        lplog('system', 'err', "The certificate of $name has changed – the API key was not sent. Approve it in admin if you replaced it.", ['new' => $new]);
        try {
            require_once __DIR__ . '/vuln.php';
            require_once __DIR__ . '/sec_core.php';
            if (sec_notify_configured()) sec_notify_send('Link Portal: certificate changed', ["🔴 The certificate of $name has changed. The API key was not sent.", 'Approve the new certificate in admin if you replaced it yourself.'], [], null, 'high');
        } catch (Throwable $e) { lplog('system', 'warn', 'Notification could not be sent: ' . $e->getMessage()); }
    }
    throw new TlsPinChanged('The certificate has changed – the API key was not sent. Approve the new one in admin if you replaced it.');
}

/** Kall når forbindelsen gikk bra: er den gamle nøkkelen tilbake, er det ikke lenger noe å godkjenne */
function tls_pin_ok(string $key): void {
    if ((tls_pins()[$key]['new'] ?? '') !== '') update_json(TLS_PINS, function ($d) use ($key) { unset($d[$key]['new'], $d[$key]['new_t']); return $d; });
}

/** Godkjenn det nye fingeravtrykket som ble vist. Kaster hvis enheten nå viser noe annet enn det du så. */
function tls_pin_accept(string $key, string $seen): void {
    $p = tls_pins()[$key] ?? null;
    if (!$p || $seen === '' || ($p['new'] ?? '') !== $seen) throw new RuntimeException('There is no new certificate to approve – reload the page.');
    if (tls_pin_fetch((string)$p['host'], (int)$p['port']) !== $seen) throw new RuntimeException('The device now shows a different certificate than the one on the page. Nothing was changed.');
    update_json(TLS_PINS, function ($d) use ($key, $seen, $p) { $d[$key] = ['host' => $p['host'], 'port' => $p['port'], 'pin' => $seen, 't' => time()]; return $d; });
}
function tls_pin_forget(string $key): void {
    if (isset(tls_pins()[$key])) update_json(TLS_PINS, function ($d) use ($key) { unset($d[$key]); return $d; });
}
/** Alle som venter på godkjenning */
function tls_pins_changed(): array { return array_filter(tls_pins(), fn($p) => is_array($p) && ($p['new'] ?? '') !== ''); }

/** Under navnet i admin: kjent fingeravtrykk, eller at det er endret */
function tls_pin_html(string $key): string {
    $p = tls_pins()[$key] ?? null;
    if (!$p) return '';
    if (($p['new'] ?? '') !== '') return '<div class="small txt-err">certificate changed – see above</div>';
    return '<div class="muted small" title="' . h($p['pin']) . '">🔒 <span class="mono">' . h(substr($p['pin'], 8, 10)) . '…</span> since ' . h(date('d.m.Y', (int)$p['t'])) . '</div>';
}
/** Over tabellen i admin: skjema for å godkjenne nye sertifikater. $names = [id => navn] */
function tls_pin_alerts(string $kind, array $names, string $page): string {
    $out = '';
    foreach (tls_pins_changed() as $key => $p) {
        [$k, $id] = explode(':', $key, 2);
        if ($k !== $kind || !isset($names[$id])) continue;
        $out .= '<div class="pin-new"><b>' . h($names[$id]) . ': the certificate has changed.</b> The API key is not sent until you approve the new one.'
            . '<div class="small mono">old ' . h($p['pin']) . '<br>new ' . h($p['new']) . '</div>'
            . '<form method="post" data-confirm="Only approve this if you know the certificate was replaced. Trust the new certificate?">' . csrf_field()
            . '<input type="hidden" name="a" value="pin_accept"><input type="hidden" name="p" value="' . h($page) . '"><input type="hidden" name="key" value="' . h($key) . '"><input type="hidden" name="seen" value="' . h($p['new']) . '">'
            . '<button class="btn small">Trust the new certificate</button></form></div>';
    }
    return $out;
}
