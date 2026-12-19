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
    1 => 'Motors stuck', 2 => 'Thermal shutdown', 3 => 'Thermal throttle', 4 => 'Unexpected location',
    5 => 'Mast not near vertical', 6 => 'Slow ethernet (below 1 Gbit/s)', 7 => 'Roaming', 8 => 'Software install pending',
    9 => 'Heating (snow/ice)', 10 => 'Power supply thermal throttle', 11 => 'Power save', 12 => 'Moving without a mobile plan',
    13 => 'Moving too fast for the plan', 14 => 'Stale telemetry', 15 => 'Low motor current', 16 => 'Low motor current',
    17 => 'Lower signal than predicted', 18 => 'Slow ethernet (100 Mbit/s)', 19 => 'Obstruction map was reset',
    20 => 'Water detected in the dish', 21 => 'Water detected in the router', 22 => 'Slow router port on the power supply',
    23 => 'No ethernet link',
];   // feltnumrene i DishAlerts (12, 13 og 15 finnes bare i eldre firmware)
const SL_OUTAGE = [0 => 'unknown', 1 => 'booting', 2 => 'stowed', 3 => 'thermal shutdown', 4 => 'no satellite scheduled',
    5 => 'no satellites', 6 => 'obstructed', 7 => 'no downlink', 8 => 'no ping replies', 9 => 'motors moving', 10 => 'cable test', 11 => 'sleeping'];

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
    throw new RuntimeException('Invalid protobuf (varint)');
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
            case 1: if ($i + 8 > $n) throw new RuntimeException('Invalid protobuf'); $v = substr($b, $i, 8); $i += 8; break;
            case 2: $len = pb_read_varint($b, $i); if ($i + $len > $n) throw new RuntimeException('Invalid protobuf'); $v = substr($b, $i, $len); $i += $len; break;
            case 5: if ($i + 4 > $n) throw new RuntimeException('Invalid protobuf'); $v = substr($b, $i, 4); $i += 4; break;
            default: throw new RuntimeException("Unknown wiretype $wt");
        }
        $out[$f][] = [$wt, $v];
    }
    return $out;
}
function pb_num(?array $m, int $f): ?float {   // float, double eller heltall – filtrer bort NaN/Inf (ellers feiler json_encode)
    $x = $m[$f][0] ?? null;
    if (!$x) return null;
    $v = match ($x[0]) { 5 => (float)unpack('g', $x[1])[1], 1 => (float)unpack('e', $x[1])[1], 0 => (float)$x[1], default => null };
    return ($v !== null && is_finite($v)) ? $v : null;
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
    try { $m = pb_decode($b); } catch (Throwable $e) { return str_repeat('  ', $depth) . '(not protobuf)' . "\n"; }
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
    if ($res === false) throw new RuntimeException('Cannot reach Starlink at ' . "$host:$port" . ' (' . curl_error($ch) . ')');
    if ($code !== 200) throw new RuntimeException("Starlink answered HTTP $code at $host:$port");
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
    if ($grpcStatus) throw new RuntimeException("Starlink returned gRPC error $grpcStatus" . ($grpcMsg !== '' ? ": $grpcMsg" : '') . ($grpcStatus === 7 ? ' (request not permitted – newer firmware may require sign-in for this)' : ''));
    if ($data === '') throw new RuntimeException('Empty response from Starlink');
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
        if (!$best) throw new RuntimeException('No status found in the response from Starlink');
        $s = pb_decode($best[1]);
    }
    $info = pb_msg($s, 1); $state = pb_msg($s, 2); $obs = pb_msg($s, 1004); $al = pb_msg($s, 1005);
    $gps = pb_msg($s, 1015); $out = pb_msg($s, 1014);
    $alerts = [];
    foreach ((array)$al as $f => $vals) if ($vals[0][0] === 0 && $vals[0][1]) $alerts[] = SL_ALERTS[$f] ?? "Alert #$f";
    $outage = null;
    if ($out) {
        $cause = pb_int($out, 1) ?? 0;
        $outage = ['cause' => SL_OUTAGE[$cause] ?? "cause $cause", 'code' => $cause, 'start' => (int)floor((pb_int($out, 2) ?? 0) / 1e9),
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
    // Nyere firmware har flyttet asimut/høyde inn i AlignmentStats; bruk dem når de gamle feltene mangler
    $v['align'] = sl_alignment($s);
    $v['mobile'] = pb_int($s, 1017) === 2;   // mobility_class MOBILE – Starlink-appen tillater da høyere vinkel
    if ($v['align']) { $v['az'] ??= $v['align']['az']; $v['el'] ??= $v['align']['el']; }
    if ($v['az'] !== null) $v['az'] = round(fmod($v['az'] + 360, 360), 1);
    if ($v['el'] !== null) $v['el'] = round($v['el'], 1);
    $v['state'] = $outage ? 'Outage: ' . $outage['cause'] : ($v['cob'] ? 'Obstructed' : 'Connected');
    $v['level'] = $outage ? 'dn' : (($v['cob'] || $alerts || ($v['drop'] ?? 0) > 0.05) ? 'wn' : 'ok');
    return $v;
}

/**
 * AlignmentStats (felt 1027 i statusen, bekreftet mot Starlink-appens egne protobuf-definisjoner):
 *   1 has_actuators, 2 actuator_state, 3 tilt_angle_deg, 4 boresight_azimuth_deg, 5 boresight_elevation_deg,
 *   6 attitude_estimation_state (0 reset, 1 unconverged, 2 converged, 3 faulted, 4 invalid), 7 attitude_uncertainty_deg,
 *   8 desired_boresight_azimuth_deg, 9 desired_boresight_elevation_deg
 */
const SL_ALIGN = 1027;
function sl_alignment(array $s): ?array {
    $m = pb_msg($s, SL_ALIGN);
    if (!$m) return null;
    $r = fn($v, int $d = 1) => $v === null ? null : round($v, $d);
    $a = ['tilt' => $r(pb_num($m, 3)), 'az' => $r(pb_num($m, 4)), 'el' => $r(pb_num($m, 5)), 'att' => pb_int($m, 6) ?? 0,
          'unc' => $r(pb_num($m, 7), 2), 'daz' => $r(pb_num($m, 8)), 'del' => $r(pb_num($m, 9)), 'act' => pb_int($m, 1)];
    foreach (['az', 'daz'] as $k) if ($a[$k] !== null) $a[$k] = round(fmod($a[$k] + 360, 360), 1);
    return $a;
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
            if ($wt === 2) foreach (unpack('g*', $v) ?: [] as $x) $vals[] = is_finite($x) ? round($x, 2) : -1.0;   // pakket liste
            elseif ($wt === 5) { $x = (float)unpack('g', $v)[1]; $vals[] = is_finite($x) ? round($x, 2) : -1.0; }
        }
        if ($rows < 2 || $cols < 2 || count($vals) !== $rows * $cols) return null;
        // 5 max_theta_deg: hvor langt fra senit kartet går (Starlink-appen bruker 80 når feltet mangler),
        // 6 map_reference_frame: 1 jorda (nord opp), 2 parabolens egen (må dreies etter asimut)
        return ['rows' => $rows, 'cols' => $cols, 'snr' => $vals, 'max_theta' => round(pb_num($m, 5) ?: 80.0, 2), 'frame' => pb_int($m, 6) ?? 0];
    } catch (Throwable) {
        return null;
    }
}

/**
 * Lite himmelkart til forsiden: nedskalert til $n×$n og kodet som tekst, ett tegn per rute
 * ('.' = ingen data, '0' = blokkert, '1'–'9' = signalkvalitet). Bufres i 10 min per FortiGate,
 * så forsidens polling hvert 10. sekund ikke spør parabolen hver gang. Feil bufres også (kortere).
 */
function sl_obstruction_mini(array $cfg, string $devId, int $n = 64): ?array {
    $f = data_file('sl-map-' . preg_replace('/[^a-z0-9]/', '', $devId) . '.json');
    $c = is_file($f) ? json_decode((string)file_get_contents($f), true) : null;
    if (is_array($c) && ($c['n'] ?? $n) === $n && (!($c['m'] ?? null) || isset($c['theta'])) && ($c['t'] ?? 0) > time() - (($c['m'] ?? null) ? 600 : 120)) return $c['m'] ? $c : null;
    $map = sl_obstruction_map($cfg);
    $out = ['t' => time(), 'm' => null];
    if ($map) {
        [$rows, $cols, $snr] = [$map['rows'], $map['cols'], $map['snr']];
        $s = ''; $okN = 0; $obsN = 0;
        for ($r = 0; $r < $n; $r++) for ($k = 0; $k < $n; $k++) {
            $r0 = intdiv($r * $rows, $n); $r1 = max($r0 + 1, intdiv(($r + 1) * $rows, $n));
            $c0 = intdiv($k * $cols, $n); $c1 = max($c0 + 1, intdiv(($k + 1) * $cols, $n));
            $obs = 0; $ok = 0; $mx = 0.0;
            for ($y = $r0; $y < $r1; $y++) for ($x = $c0; $x < $c1; $x++) {
                $v = $snr[$y * $cols + $x] ?? -1;
                if ($v < 0) continue;
                if ($v == 0) $obs++; else { $ok++; $mx = max($mx, (float)$v); }
            }
            if (!$obs && !$ok) { $s .= '.'; continue; }
            // Blokkert når minst en tredjedel av de målte rutene er blokkert – ellers beste kvalitet (så satellittbanene
            // ikke viskes ut av snittet når kartet skaleres ned)
            if ($obs * 3 >= $obs + $ok) { $s .= '0'; $obsN++; }
            else { $s .= (string)max(1, min(9, (int)round($mx * 9))); $okN++; }
        }
        $out['m'] = $s; $out['n'] = $n; $out['theta'] = $map['max_theta']; $out['frame'] = $map['frame']; $out['clear'] = $okN + $obsN ? round(100 * $okN / ($okN + $obsN), 1) : null;
    }
    $tmp = $f . '.tmp.' . getmypid();
    if (@file_put_contents($tmp, json_encode($out)) !== false) { @chmod($tmp, 0640); @rename($tmp, $f); }
    return $out['m'] ? $out : null;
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
    if ($req === SL_REQ_OBSMAP) {   // 123×123 som ekte parabler: buede satellittbaner, og en hindring lavt i sørvest
        $n = 123; $h = 61; $g = array_fill(0, $n * $n, -1.0);
        mt_srand(42);
        for ($k = 0; $k < 26; $k++) {   // buer: satellitter krysser himmelen omtrent nord–sør, bøyd mot øst eller vest
            $a0 = M_PI / 2 + (mt_rand(0, 100) - 50) / 120; $bend = (mt_rand(0, 1) ? 1 : -1) * (0.35 + mt_rand(0, 60) / 100); $off = (mt_rand(0, 140) - 70) / 100 * $h;
            $q = 0.93 + mt_rand(0, 7) / 100;   // ekte kart: rundt 1 der parabolen har sett satellitter
            for ($s = -1.0; $s <= 1.0; $s += 0.012) {
                $x = $s * $h; $y = $off + $bend * $x * $x / $h;
                $px = (int)round($h + $x * cos($a0) - $y * sin($a0)); $py = (int)round($h + $x * sin($a0) + $y * cos($a0));
                if ($px < 0 || $py < 0 || $px >= $n || $py >= $n || hypot($px - $h, $py - $h) > $h) continue;
                if (mt_rand(0, 100) < 22) continue;   // prikkete spor, som på parabolens egen side
                $dx = $px - $h; $dy = $py - $h; $ang = atan2($dy, $dx); $d = hypot($dx, $dy);
                $g[$py * $n + $px] = ($ang > 2.2 && $ang < 2.7 && $d > 44) || ($ang > -0.2 && $ang < 0.05 && $d > 50) ? 0.0 : $q;
            }
        }
        $vals = pack('g*', ...$g);
        return $fld(SL_RESP_OBSMAP, $vi(1, $n) . $vi(2, $n) . $fld(3, $vals) . $f32(5, 80.0) . $vi(6, 1));
    }
    $wave = (sin($t / 37) + 1) / 2;
    $status = $fld(1, $fld(1, 'ut01000000-00000000-00abcdef') . $fld(2, 'rev4_prod1') . $fld(3, '2026.12.01.mr48210') . $fld(4, 'NO'))
        . $fld(2, $vi(1, 812345 + (int)$t % 1000))
        . $f32(1003, $wave > 0.92 ? 0.04 : 0.002) . $f32(1009, 28 + 14 * $wave)
        . $f32(1007, 2.0e6 + 9e7 * $wave) . $f32(1008, 4e5 + 9e6 * $wave)
        . $fld(1004, $f32(1, 0.0123) . $vi(5, $wave > 0.95 ? 1 : 0) . $f32(6, 2.1) . $f32(7, 1800))
        . $fld(1005, $wave > 0.97 ? $vi(9, 1) : '')
        . $f32(1011, 12.5) . $f32(1012, 67.2)
        . $fld(SL_ALIGN, $vi(1, 1) . $vi(2, 0) . $f32(3, 22.4) . $f32(4, 12.5) . $f32(5, 67.2) . $vi(6, 2) . $f32(7, 0.8) . $f32(8, 8.0) . $f32(9, 65.5))
        . $fld(1015, $vi(1, 1) . $vi(2, 14)) . $vi(1016, 1000) . $vi(1018, 1);
    return $vi(1, 1) . $fld(SL_RESP_STATUS, $status);
}
