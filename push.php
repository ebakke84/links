<?php
// Link Portal – pushvarsler til mobilen (ntfy eller Pushover), med stille timer
//
// En kanal på linje med webhook og e-post: brukes av overvåkingen, Security og vakthunden via sec_notify_send().
// Oppsettet ligger i push.json (0600) og sendes aldri til nettleseren. I de stille timene legges varsler i
// push-queue.json og sendes samlet når de er over – unntatt utfall, hvis «Let outages through» er på.
declare(strict_types=1);

const PUSH_TYPES = ['ntfy' => 'ntfy (ntfy.sh or your own server)', 'pushover' => 'Pushover'];
const PUSH_QUEUE = 'push-queue.json';
const PUSH_MAX   = 1000;   // tegn i én melding (Pushover tar 1024)

function push_conf(): array {
    $c = read_json('push.json', []);
    return array_merge(['enabled' => false, 'type' => 'ntfy', 'server' => 'https://ntfy.sh', 'topic' => '', 'token' => '', 'app' => '', 'user' => '',
                        'quiet' => false, 'from' => '22:00', 'to' => '07:00', 'urgent' => true], is_array($c) ? $c : []);
}
function push_ready(?array $c = null): bool {
    $c ??= push_conf();
    return !empty($c['enabled']) && ($c['type'] === 'pushover' ? $c['app'] !== '' && $c['user'] !== '' : $c['server'] !== '' && $c['topic'] !== '');
}
/** Lagre fra skjema. Tomme nøkkelfelt beholder det som er lagret. */
function push_save(array $in): void {
    $c = push_conf();
    $type = isset(PUSH_TYPES[$in['type'] ?? '']) ? (string)$in['type'] : 'ntfy';
    $server = rtrim(trim((string)($in['server'] ?? '')), '/') ?: 'https://ntfy.sh';
    $topic = trim((string)($in['topic'] ?? ''));
    if (!preg_match('#^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._/-]*)?$#', $server)) throw new RuntimeException('The ntfy server must look like https://ntfy.sh');
    if ($topic !== '' && !preg_match('/^[A-Za-z0-9_-]{1,64}$/', $topic)) throw new RuntimeException('The topic can only have letters, numbers, - and _ (max 64).');
    $keep = function (string $k, string $re, string $msg) use ($in, $c, $server): string {
        $v = trim((string)($in[$k] ?? ''));
        // Et token hører til serveren det ble laget på: bytter du server, sendes det gamle aldri dit
        if ($v === '') return !empty($in['clear_token']) && $k === 'token' || $k === 'token' && $server !== $c['server'] ? '' : (string)$c[$k];
        if (!preg_match($re, $v)) throw new RuntimeException($msg);
        return $v;
    };
    $token = $keep('token', '/^[\x21-\x7e]{4,200}$/', 'That does not look like an ntfy access token.');
    $app = $keep('app', '/^[A-Za-z0-9]{30}$/', 'The Pushover application token has 30 letters and numbers.');
    $user = $keep('user', '/^[A-Za-z0-9]{30}$/', 'The Pushover user key has 30 letters and numbers.');
    if ($token !== '' && str_starts_with($server, 'http://')) throw new RuntimeException('Use https:// for the ntfy server – the access token would otherwise be sent unencrypted.');
    foreach (['from', 'to'] as $k) if (!preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', (string)($in[$k] ?? ''))) throw new RuntimeException('Quiet hours must be written as HH:MM.');
    $new = ['enabled' => !empty($in['enabled']), 'type' => $type, 'server' => $server, 'topic' => $topic, 'token' => $token, 'app' => $app, 'user' => $user,
            'quiet' => !empty($in['quiet']), 'from' => (string)$in['from'], 'to' => (string)$in['to'], 'urgent' => !empty($in['urgent'])];
    if ($new['enabled'] && !push_ready($new)) throw new RuntimeException($type === 'ntfy' ? 'Fill in the topic – or turn push off.' : 'Fill in the application token and user key – or turn push off.');
    write_json('push.json', $new);
    if (!$new['enabled']) write_json(PUSH_QUEUE, []);
}

/** Er det stille nå? Perioden kan gå over midnatt. */
function push_quiet(?array $c = null, ?int $now = null): bool {
    $c ??= push_conf();
    if (empty($c['quiet']) || $c['from'] === $c['to']) return false;
    $t = date('H:i', $now ?? time());
    return $c['from'] < $c['to'] ? $t >= $c['from'] && $t < $c['to'] : $t >= $c['from'] || $t < $c['to'];
}

/** Send, eller legg i kø hvis det er stille timer. $prio: high (utfall, kritisk) | normal | low. Returnerer 'sent' eller 'queued'. */
function push_send(string $title, array $lines, string $prio = 'normal', ?callable $post = null, ?int $now = null): string {
    $c = push_conf(); $now ??= time();
    if (push_quiet($c, $now) && !($prio === 'high' && !empty($c['urgent']))) {
        update_json(PUSH_QUEUE, function ($q) use ($title, $lines, $now) {
            foreach ($lines as $l) $q[] = ['t' => $now, 'title' => $title, 'line' => str_cut((string)$l, 300)];
            return array_slice(array_values($q), -200);
        });
        return 'queued';
    }
    ($post ?? 'push_post')($c, $title, implode("\n", $lines), $prio);
    return 'sent';
}

/** Kalles hvert minutt av overvåkingen: send det som ventet når de stille timene er over */
function push_flush(?callable $post = null, ?int $now = null): int {
    $q = (array)read_json(PUSH_QUEUE, []); $c = push_conf(); $now ??= time();
    if (!$q || !push_ready($c) || push_quiet($c, $now)) return 0;
    $n = count($q); $out = []; $len = 0;
    foreach (array_reverse($q) as $x) {   // nyeste først, så det viktigste får plass
        $l = date('H:i', (int)$x['t']) . ' ' . $x['line'];
        if ($len + mb_strlen($l) + 1 > PUSH_MAX - 60) break;
        $out[] = $l; $len += mb_strlen($l) + 1;
    }
    if (count($out) < $n) $out[] = '… and ' . ($n - count($out)) . ' more – see the portal';
    ($post ?? 'push_post')($c, "Link Portal: $n message" . ($n === 1 ? '' : 's') . ' from the quiet hours', implode("\n", $out), 'normal');
    // Bare de som ble lest, fjernes: noe kan ha kommet til imens
    update_json(PUSH_QUEUE, fn($d) => array_slice(array_values($d), $n));
    return $n;
}

/** Selve sendingen til tjenesten */
function push_post(array $c, string $title, string $msg, string $prio): void {
    $link = function_exists('sec_portal_url') ? sec_portal_url() : '';
    $title = str_cut($title, 200); $msg = str_cut($msg, PUSH_MAX);
    $o = [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15, CURLOPT_CONNECTTIMEOUT => 6, CURLOPT_FOLLOWLOCATION => false, CURLOPT_USERAGENT => 'LinkPortal/1'];
    if ($c['type'] === 'pushover') {
        $url = 'https://api.pushover.net/1/messages.json';
        $o[CURLOPT_POSTFIELDS] = http_build_query(array_filter(['token' => $c['app'], 'user' => $c['user'], 'title' => $title, 'message' => $msg,
            'priority' => (string)['high' => 1, 'normal' => 0, 'low' => -1][$prio], 'url' => $link, 'url_title' => $link !== '' ? 'Open Link Portal' : ''], fn($v) => $v !== ''));
    } else {
        $url = $c['server'] . '/';
        $o[CURLOPT_POSTFIELDS] = json_encode(['topic' => $c['topic'], 'title' => $title, 'message' => $msg, 'priority' => ['high' => 4, 'normal' => 3, 'low' => 2][$prio]]
            + ($link !== '' ? ['click' => $link] : []), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        $o[CURLOPT_HTTPHEADER] = array_merge(['Content-Type: application/json'], $c['token'] !== '' ? ['Authorization: Bearer ' . $c['token']] : []);
    }
    $ch = curl_init($url);
    curl_setopt_array($ch, $o);
    $r = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($r === false) throw new RuntimeException(curl_error($ch));
    if ($code < 200 || $code >= 300) {
        $j = json_decode((string)$r, true);
        $why = is_array($j) ? (string)($j['error'] ?? implode(', ', (array)($j['errors'] ?? []))) : '';
        throw new RuntimeException(PUSH_TYPES[$c['type']] . " answered HTTP $code" . ($why !== '' ? ': ' . str_cut($why, 160) : ''));
    }
}
