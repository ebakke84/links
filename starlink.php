<?php
// Link Portal – telemetri fra Starlink-parabolen (gRPC-API-et på 192.168.100.1).
//
// Parabolen har ingen offisiell dokumentasjon. Feltnumrene under kommer fra det
// fellesskapet har funnet (starlink-grpc-tools m.fl.). «Test Starlink» i admin viser
// alt parabolen svarer, rått, slik at numrene kan justeres hvis firmware endrer dem.
//
// Ingen PHP-utvidelser trengs: protobuf kodes/leses her, og transporten er enten
//   gRPC-web over HTTP/1.1 (port 9201, standard) eller gRPC over HTTP/2 uten TLS (port 9200).
declare(strict_types=1);

const SL_REQ_STATUS   = 1004;   // Request.get_status
const SL_RESP_STATUS  = 2004;   // Response.dish_get_status
const SL_REQ_OBSMAP   = 2008;   // Request.dish_get_obstruction_map
const SL_RESP_OBSMAP  = 2008;   // Response.dish_get_obstruction_map

const SL_ALERTS = [
    1 => 'Motorene sitter fast', 2 => 'Avslått pga. varme', 3 => 'Strupet pga. varme', 4 => 'Uventet posisjon',
    5 => 'Masten står ikke loddrett', 6 => 'Treg ethernet (under 1 Gbit/s)', 7 => 'Roaming', 8 => 'Venter på installasjon av programvare',
    9 => 'Varmer (snø/is)', 10 => 'Strømforsyningen strupet pga. varme', 11 => 'Strømsparing', 12 => 'Flyttes, men har ikke mobilabonnement',
    13 => 'Flyttes for fort for abonnementet', 14 => 'Utdatert telemetri', 15 => 'Lav motorstrøm', 16 => 'Svakere signal enn forventet',
];
const SL_OUTAGE = [0 => 'ukjent', 1 => 'starter opp', 2 => 'pakket ned (stow)', 3 => 'avslått pga. varme', 4 => 'ingen tildelt satellitt',
    5 => 'ingen satellitter', 6 => 'hindring', 7 => 'ingen nedlink', 8 => 'ingen ping-svar', 9 => 'motorene beveger seg', 10 => 'kabeltest', 11 => 'dvale'];

// ---------------------------------------------------------------------
//  Protobuf (bare det vi trenger)
// ---------------------------------------------------------------------
function pb_varint(int $v): string {
    $o = '';
    do { $b = $v & 0x7F; $v = ($v >> 7) & (PHP_INT_MAX >> 6); $o .= chr($v ? $b | 0x80 : $b); } while ($v);
    return $o;
}
function pb_read_varint(string $b, int &$i): int {
    $v = 0; $shift = 0;
    while ($i < strlen($b)) {
        $c = ord($b[$i++]);
        $v |= ($c & 0x7F) << $shift;
        if (!($c & 0x80)) return $v;
        $shift += 7;
        if ($shift > 63) break;
    }
    throw new RuntimeException('Ugyldig protobuf (varint)');
}
/** Tom delmelding i felt $field: f.eks. Request{get_status: {}} */
function pb_empty_field(int $field): string { return pb_varint(($field << 3) | 2) . "\x00"; }

/** Les en melding: [felt => [[wiretype, verdi], …]] (verdi = int, float-bytes eller rå bytes) */
function pb_decode(string $b): array {
    $out = []; $i = 0; $n = strlen($b);
    while ($i < $n) {
        $key = pb_read_varint($b, $i);
        $f = $key >> 3; $wt = $key & 7;
        switch ($wt) {
            case 0: $v = pb_read_varint($b, $i); break;
            case 1: if ($i + 8 > $n) throw new RuntimeException('Ugyldig protobuf'); $v = substr($b, $i, 8); $i += 8; break;
            case 2: $len = pb_read_varint($b, $i); if ($i + $len > $n) throw new RuntimeException('Ugyldig protobuf'); $v = substr($b, $i, $len); $i += $len; break;
            case 5: if ($i + 4 > $n) throw new RuntimeException('Ugyldig protobuf'); $v = substr($b, $i, 4); $i += 4; break;
            default: throw new RuntimeException("Ukjent wiretype $wt");
        }
        $out[$f][] = [$wt, $v];
    }
    return $out;
}
function pb_f32(?array $m, int $f): ?float { $x = $m[$f][0] ?? null; return $x && $x[0] === 5 ? (float)unpack('g', $x[1])[1] : null; }
function pb_f64(?array $m, int $f): ?float { $x = $m[$f][0] ?? null; return $x && $x[0] === 1 ? (float)unpack('e', $x[1])[1] : null; }
function pb_num(?array $m, int $f): ?float {   // float, double eller heltall – det som står der
    $x = $m[$f][0] ?? null;
    if (!$x) return null;
    return match ($x[0]) { 5 => (float)unpack('g', $x[1])[1], 1 => (float)unpack('e', $x[1])[1], 0 => (float)$x[1], default => null };
}
function pb_int(?array $m, int $f): ?int { $x = $m[$f][0] ?? null; return $x && $x[0] === 0 ? $x[1] : null; }
function pb_bool(?array $m, int $f): bool { return (bool)(pb_int($m, $f) ?? 0); }
function pb_str(?array $m, int $f): string { $x = $m[$f][0] ?? null; return $x && $x[0] === 2 ? (string)$x[1] : ''; }
function pb_msg(?array $m, int $f): ?array {
    $x = $m[$f][0] ?? null;
    if (!$x || $x[0] !== 2) return null;
    try { return pb_decode($x[1]); } catch (Throwable) { return null; }
}

/** Lesbar dump av en melding (til «Test Starlink» i admin) */
function pb_dump(string $b, int $depth = 0, int $maxDepth = 3): string {
    try { $m = pb_decode($b); } catch (Throwable $e) { return str_repeat('  ', $depth) . '(ikke protobuf)' . "\n"; }
    $o = '';
    ksort($m);
    foreach ($m as $f => $vals) {
        foreach (array_slice($vals, 0, 4) as [$wt, $v]) {
            $pad = str_repeat('  ', $depth) . $f . ': ';
            if ($wt === 0) $o .= $pad . $v . "\n";
            elseif ($wt === 5) $o .= $pad . round((float)unpack('g', $v)[1], 4) . " (float)\n";
            elseif ($wt === 1) $o .= $pad . round((float)unpack('e', $v)[1], 4) . " (double)\n";
            else {
                $printable = $v !== '' && preg_match('/^[\x20-\x7e]+$/', $v);
                $sub = !$printable && $depth < $maxDepth && strlen($v) < 4000 ? (function ($v) { try { pb_decode($v); return true; } catch (Throwable) { return false; } })($v) : false;
                if ($printable) $o .= $pad . '"' . str_cut($v, 80) . "\"\n";
                elseif ($sub) $o .= $pad . "{\n" . pb_dump($v, $depth + 1, $maxDepth) . str_repeat('  ', $depth) . "}\n";
                else $o .= $pad . '(' . strlen($v) . " byte)\n";
            }
        }
        if (count($vals) > 4) $o .= str_repeat('  ', $depth) . $f . ': … (' . count($vals) . " verdier)\n";
    }
    return $o;
}

// ---------------------------------------------------------------------
//  Transport
// ---------------------------------------------------------------------
/** Kall Device/Handle med en tom forespørsel i felt $reqField. Returnerer rå protobuf for Response. */
function sl_call(string $host, int $port, int $reqField, float $timeout = 3.0): string {
    if (sl_mock()) return sl_mock_response($reqField);
    $payload = pb_empty_field($reqField);
    $frame = "\x00" . pack('N', strlen($payload)) . $payload;
    $h = strpos($host, ':') !== false ? "[$host]" : $host;
    $web = $port !== 9200;   // 9200 = ren gRPC (HTTP/2), ellers gRPC-web (HTTP/1.1)
    $grpcStatus = null; $grpcMsg = '';
    $ch = curl_init("http://$h:$port/SpaceX.API.Device.Device/Handle");
    curl_setopt_array($ch, [
        CURLOPT_POST => true, CURLOPT_POSTFIELDS => $frame, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT_MS => (int)min(1500, $timeout * 1000), CURLOPT_TIMEOUT_MS => (int)($timeout * 1000),
        CURLOPT_HTTP_VERSION => $web ? CURL_HTTP_VERSION_1_1 : CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE,
        CURLOPT_HTTPHEADER => $web
            ? ['Content-Type: application/grpc-web+proto', 'Accept: application/grpc-web+proto', 'X-Grpc-Web: 1', 'X-User-Agent: grpc-web-javascript/0.1']
            : ['Content-Type: application/grpc', 'TE: trailers'],
        CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$grpcStatus, &$grpcMsg) {
            if (preg_match('/^grpc-status:\s*(\d+)/i', $line, $m)) $grpcStatus = (int)$m[1];
            if (preg_match('/^grpc-message:\s*(.+)/i', $line, $m)) $grpcMsg = rawurldecode(trim($m[1]));
            return strlen($line);
        },
    ]);
    $res = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($res === false) throw new RuntimeException('Får ikke kontakt med Starlink på ' . "$host:$port" . ' (' . curl_error($ch) . ')');
    if ($code !== 200) throw new RuntimeException("Starlink svarte HTTP $code på $host:$port");
    // Rammer: 1 byte flagg + 4 byte lengde + data. Flagg 0x80 = trailere (gRPC-web).
    $data = ''; $i = 0; $n = strlen((string)$res);
    while ($i + 5 <= $n) {
        $flag = ord($res[$i]); $len = unpack('N', substr($res, $i + 1, 4))[1];
        $chunk = substr($res, $i + 5, $len); $i += 5 + $len;
        if ($flag & 0x80) {
            if (preg_match('/grpc-status:\s*(\d+)/i', $chunk, $m)) $grpcStatus = (int)$m[1];
            if (preg_match('/grpc-message:\s*([^\r\n]+)/i', $chunk, $m)) $grpcMsg = rawurldecode(trim($m[1]));
        } else $data .= $chunk;
    }
    if ($grpcStatus) throw new RuntimeException("Starlink svarte gRPC-feil $grpcStatus" . ($grpcMsg !== '' ? ": $grpcMsg" : '') . ($grpcStatus === 7 ? ' (forespørselen er ikke tillatt – nyere firmware krever kanskje innlogging for denne)' : ''));
    if ($data === '') throw new RuntimeException('Tomt svar fra Starlink');
    return $data;
}

// ---------------------------------------------------------------------
//  Status
// ---------------------------------------------------------------------
function sl_status(array $cfg): array {
    $raw = sl_call($cfg['host'], (int)$cfg['port'], SL_REQ_STATUS);
    $resp = pb_decode($raw);
    $s = pb_msg($resp, SL_RESP_STATUS);
    if ($s === null) {   // ukjent feltnummer i ny firmware: ta den største delmeldingen
        $best = null;
        foreach ($resp as $f => $vals) if ($vals[0][0] === 2 && strlen($vals[0][1]) > strlen((string)($best[1] ?? ''))) $best = [$f, $vals[0][1]];
        if (!$best) throw new RuntimeException('Fant ikke status i svaret fra Starlink');
        $s = pb_decode($best[1]);
    }
    $info = pb_msg($s, 1); $state = pb_msg($s, 2); $obs = pb_msg($s, 1004); $al = pb_msg($s, 1005);
    $gps = pb_msg($s, 1015); $out = pb_msg($s, 1014);
    $alerts = [];
    foreach ((array)$al as $f => $vals) if ($vals[0][0] === 0 && $vals[0][1]) $alerts[] = SL_ALERTS[$f] ?? "Varsel #$f";
    $outage = null;
    if ($out) {
        $cause = pb_int($out, 1) ?? 0;
        $outage = ['cause' => SL_OUTAGE[$cause] ?? "årsak $cause", 'code' => $cause, 'start' => (int)floor((pb_int($out, 2) ?? 0) / 1e9),
                   'dur' => round((pb_int($out, 3) ?? 0) / 1e9, 1)];
    }
    $v = [
        'ok' => true,
        'id' => pb_str($info, 1), 'hw' => pb_str($info, 2), 'sw' => pb_str($info, 3), 'country' => pb_str($info, 4),
        'uptime' => (int)(pb_num($state, 1) ?? 0),
        'drop' => pb_num($s, 1003), 'lat' => pb_num($s, 1009), 'down' => pb_num($s, 1007), 'up' => pb_num($s, 1008),
        'obs' => pb_num($obs, 1), 'cob' => pb_bool($obs, 5), 'obs_dur' => pb_num($obs, 6), 'obs_int' => pb_num($obs, 7),
        'az' => pb_num($s, 1011), 'el' => pb_num($s, 1012),
        'gps_ok' => $gps ? pb_bool($gps, 1) : null, 'gps_sats' => $gps ? pb_int($gps, 2) : null,
        'eth' => pb_int($s, 1016), 'snr_ok' => isset($s[1018]) ? pb_bool($s, 1018) : null,
        'alerts' => $alerts, 'outage' => $outage,
    ];
    $v['state'] = $outage ? 'Ute: ' . $outage['cause'] : ($v['cob'] ? 'Hindret' : 'Tilkoblet');
    $v['level'] = $outage ? 'dn' : (($v['cob'] || $alerts || ($v['drop'] ?? 0) > 0.05) ? 'wn' : 'ok');
    return $v;
}

/** Himmelkart over hindringer: rader × kolonner med SNR (−1 = ingen data) */
function sl_obstruction_map(array $cfg): ?array {
    try {
        $resp = pb_decode(sl_call($cfg['host'], (int)$cfg['port'], SL_REQ_OBSMAP, 4.0));
        $m = pb_msg($resp, SL_RESP_OBSMAP);
        if (!$m) return null;
        $rows = pb_int($m, 1) ?? 0; $cols = pb_int($m, 2) ?? 0;
        $vals = [];
        foreach ($m[3] ?? [] as [$wt, $v]) {
            if ($wt === 2) foreach (unpack('g*', $v) ?: [] as $x) $vals[] = round($x, 2);   // pakket liste
            elseif ($wt === 5) $vals[] = round(unpack('g', $v)[1], 2);
        }
        if ($rows < 2 || $cols < 2 || count($vals) !== $rows * $cols) return null;
        return ['rows' => $rows, 'cols' => $cols, 'snr' => $vals];
    } catch (Throwable) {
        return null;
    }
}

/** Test fra admin: tolket status + rå dump av svaret */
function sl_test(array $cfg): array {
    $raw = sl_call($cfg['host'], (int)$cfg['port'], SL_REQ_STATUS);
    return ['status' => sl_status($cfg), 'dump' => pb_dump($raw)];
}

// ---------------------------------------------------------------------
//  Testdata (LINKPORTAL_FGT_MOCK=1): koder et svar med de samme feltnumrene
// ---------------------------------------------------------------------
function sl_mock(): bool { return getenv('LINKPORTAL_FGT_MOCK') === '1'; }
function sl_mock_response(int $req): string {
    $t = microtime(true);
    $fld = fn(int $f, string $payload) => pb_varint(($f << 3) | 2) . pb_varint(strlen($payload)) . $payload;
    $f32 = fn(int $f, float $v) => pb_varint(($f << 3) | 5) . pack('g', $v);
    $vi  = fn(int $f, int $v) => pb_varint($f << 3) . pb_varint($v);
    if ($req === SL_REQ_OBSMAP) {
        $n = 61; $vals = '';
        for ($r = 0; $r < $n; $r++) for ($c = 0; $c < $n; $c++) {
            $dx = $c - 30; $dy = $r - 30; $d = sqrt($dx * $dx + $dy * $dy);
            $ang = atan2($dy, $dx);
            $vals .= pack('g', $d > 30 ? -1.0 : (($ang > 2.2 && $ang < 2.8 && $d > 18) ? 0.0 : (fmod($r * 7 + $c * 3, 11) < 4 ? 1.0 : -1.0)));
        }
        return $fld(SL_RESP_OBSMAP, $vi(1, $n) . $vi(2, $n) . $fld(3, $vals));
    }
    $wave = (sin($t / 37) + 1) / 2;
    $status = $fld(1, $fld(1, 'ut01000000-00000000-00abcdef') . $fld(2, 'rev4_prod1') . $fld(3, '2026.12.01.mr48210') . $fld(4, 'NO'))
        . $fld(2, $vi(1, 812345 + (int)$t % 1000))
        . $f32(1003, $wave > 0.92 ? 0.04 : 0.002) . $f32(1009, 28 + 14 * $wave)
        . $f32(1007, 2.0e6 + 9e7 * $wave) . $f32(1008, 4e5 + 9e6 * $wave)
        . $fld(1004, $f32(1, 0.0123) . $vi(5, $wave > 0.95 ? 1 : 0) . $f32(6, 2.1) . $f32(7, 1800))
        . $fld(1005, $wave > 0.97 ? $vi(9, 1) : '')
        . $f32(1011, 12.5) . $f32(1012, 67.2)
        . $fld(1015, $vi(1, 1) . $vi(2, 14)) . $vi(1016, 1000) . $vi(1018, 1);
    return $vi(1, 1) . $fld(SL_RESP_STATUS, $status);
}
