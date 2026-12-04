<?php
// Link Portal – intern DNS: soner og poster i PowerDNS via det lokale API-et.
// Oppsettet (API-adresse og nøkkel) skrives av install.sh til datamappen (dns.json).
declare(strict_types=1);

const DNS_TYPES = ['A', 'CNAME'];

function dns_cfg(): ?array {
    static $c = false;
    if ($c === false) {
        $c = read_json('dns.json', []);
        if (empty($c['api']) || empty($c['key'])) $c = null;
    }
    return $c;
}
function dns_enabled(): bool { return dns_cfg() !== null; }

/** Kall mot PowerDNS-API-et. Returnerer dekodet JSON (eller [] ved tomt svar). */
function pdns(string $method, string $path, ?array $body = null): array {
    $c = dns_cfg();
    if (!$c) throw new RuntimeException('Intern DNS er ikke installert.');
    if (!function_exists('curl_init')) throw new RuntimeException('PHP-utvidelsen curl mangler.');
    $ch = curl_init(rtrim($c['api'], '/') . $path);
    $headers = ['X-API-Key: ' . $c['key'], 'Accept: application/json'];
    if ($body !== null) { $headers[] = 'Content-Type: application/json'; curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body, JSON_UNESCAPED_SLASHES)); }
    curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 10, CURLOPT_CONNECTTIMEOUT => 3, CURLOPT_NOPROXY => '*']);
    $raw = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    if ($raw === false) throw new RuntimeException('DNS-serveren svarer ikke (' . $err . '). Sjekk: systemctl status linkportal-dns-auth');
    $d = $raw === '' ? [] : json_decode((string)$raw, true);
    if ($code >= 400) throw new RuntimeException('DNS-serveren avviste endringen: ' . (is_array($d) && isset($d['error']) ? $d['error'] : "HTTP $code"));
    return is_array($d) ? $d : [];
}

/** Ber systemd (path-unit) oppdatere resolveren – ingen cron, ingen root i PHP */
function dns_trigger(): void {
    $c = dns_cfg();
    @file_put_contents($c['trigger'] ?? data_file('dns-sync.trigger'), date('c') . "\n");
}

function dns_zone_id(string $zone): string { return rawurlencode(rtrim($zone, '.') . '.'); }

/** Gyldig sonenavn: minst to ledd, vanlige DNS-tegn */
function dns_valid_zone(string $z): bool {
    return strlen($z) <= 253 && (bool)preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $z);
}

/** Gjør et navn i sonen om til FQDN med punktum: '@' / '' = sonen selv, 'portal' = portal.sone. */
function dns_fqdn(string $name, string $zone): ?string {
    $name = strtolower(trim($name));
    $zone = rtrim($zone, '.');
    if ($name === '' || $name === '@') return $zone . '.';
    if (substr($name, -1) === '.') {
        $abs = rtrim($name, '.');
        if ($abs !== $zone && substr($abs, -strlen('.' . $zone)) !== '.' . $zone) return null;   // utenfor sonen
        $name = $abs === $zone ? '' : substr($abs, 0, -strlen('.' . $zone));
        if ($name === '') return $zone . '.';
    }
    if (substr($name, -strlen('.' . $zone)) === '.' . $zone) $name = substr($name, 0, -strlen('.' . $zone));
    $labels = explode('.', $name);
    foreach ($labels as $i => $l) {
        if ($l === '*' && $i === 0) continue;   // jokertegn bare først
        if (!preg_match('/^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$/', $l)) return null;
    }
    $fq = $name . '.' . $zone . '.';
    return strlen($fq) <= 254 ? $fq : null;
}

/** Relativt navn for visning */
function dns_rel(string $fqdn, string $zone): string {
    $fqdn = rtrim($fqdn, '.'); $zone = rtrim($zone, '.');
    return $fqdn === $zone ? '@' : (substr($fqdn, -strlen('.' . $zone)) === '.' . $zone ? substr($fqdn, 0, -strlen('.' . $zone)) : $fqdn . '.');
}

/** CNAME-mål: vertsnavn; uten punktum regnes det som et navn i sonen */
function dns_target(string $t, string $zone): ?string {
    $t = strtolower(trim($t));
    if ($t === '' || $t === '@') return rtrim($zone, '.') . '.';
    $abs = substr($t, -1) === '.' ? rtrim($t, '.') : (strpos($t, '.') === false ? $t . '.' . rtrim($zone, '.') : $t);
    if (strlen($abs) > 253 || !preg_match('/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$/', $abs)) return null;
    return $abs . '.';
}

function dns_zones(): array {
    $z = pdns('GET', '/zones');
    usort($z, fn($a, $b) => strcmp($a['name'] ?? '', $b['name'] ?? ''));
    return $z;
}
function dns_zone(string $zone): array { return pdns('GET', '/zones/' . dns_zone_id($zone)); }

function dns_add_zone(string $zone): string {
    $zone = strtolower(rtrim(trim($zone), '.'));
    if (!dns_valid_zone($zone)) throw new RuntimeException('Ugyldig sonenavn. Bruk f.eks. intern.firma.no.');
    foreach (dns_zones() as $z) if (rtrim($z['name'], '.') === $zone) throw new RuntimeException("Sonen $zone finnes allerede.");
    $ip = (string)(dns_cfg()['server_ip'] ?? '');
    $body = ['name' => "$zone.", 'kind' => 'Native', 'nameservers' => ["ns.$zone."]];
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $body['rrsets'] = [['name' => "ns.$zone.", 'type' => 'A', 'ttl' => 3600, 'records' => [['content' => $ip, 'disabled' => false]]]];
    }
    pdns('POST', '/zones', $body);
    dns_trigger();
    // Advarsel hvis navnet finnes på internett: VPN-klientene vil da bare se den interne versjonen
    $public = @dns_get_record($zone, DNS_SOA) ?: (@dns_get_record($zone, DNS_A) ?: []);
    return $public ? "Sonen $zone er opprettet. Merk: navnet finnes også i offentlig DNS – klienter som bruker denne serveren, ser bare den interne versjonen." : "Sonen $zone er opprettet.";
}

function dns_delete_zone(string $zone): void {
    pdns('DELETE', '/zones/' . dns_zone_id($zone));
    dns_trigger();
}

/** Legg til post. A: flere IP-er kan skilles med komma/mellomrom og legges til eksisterende. */
function dns_add_record(string $zone, string $name, string $type, string $value, int $ttl, bool $replace = false): string {
    $type = strtoupper($type);
    if (!in_array($type, DNS_TYPES, true)) throw new RuntimeException('Bare A og CNAME støttes.');
    $fq = dns_fqdn($name, $zone);
    if ($fq === null) throw new RuntimeException('Ugyldig navn. Bruk f.eks. «portal», «*.lab» eller «@» for selve sonen.');
    $ttl = max(30, min(86400, $ttl));
    $apex = rtrim($zone, '.') . '.';

    $existing = [];
    foreach (dns_zone($zone)['rrsets'] ?? [] as $rr) if (strtolower($rr['name']) === $fq) $existing[$rr['type']] = $rr;

    if ($type === 'A') {
        if (isset($existing['CNAME'])) throw new RuntimeException(dns_rel($fq, $zone) . ' har allerede et CNAME. Et navn med CNAME kan ikke ha andre poster.');
        $ips = array_values(array_filter(preg_split('/[\s,;]+/', trim($value)) ?: []));
        if (!$ips) throw new RuntimeException('Skriv inn en IPv4-adresse.');
        foreach ($ips as $ip) if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) throw new RuntimeException("«{$ip}» er ikke en gyldig IPv4-adresse.");
        $old = $replace ? [] : array_map(fn($r) => $r['content'], $existing['A']['records'] ?? []);
        $contents = array_values(array_unique(array_merge($old, $ips)));
    } else {
        if ($fq === $apex) throw new RuntimeException('CNAME kan ikke ligge på selve sonen (@). Bruk en A-post.');
        $others = array_diff(array_keys($existing), ['CNAME']);
        if ($others) throw new RuntimeException(dns_rel($fq, $zone) . ' har allerede ' . implode('/', $others) . '-post. Et CNAME kan ikke stå sammen med andre poster.');
        $t = dns_target($value, $zone);
        if ($t === null) throw new RuntimeException('Ugyldig mål for CNAME. Bruk et vertsnavn, f.eks. «portal» eller «server.firma.no».');
        if ($t === $fq) throw new RuntimeException('Et CNAME kan ikke peke på seg selv.');
        $contents = [$t];
    }
    pdns('PATCH', '/zones/' . dns_zone_id($zone), ['rrsets' => [[
        'name' => $fq, 'type' => $type, 'ttl' => $ttl, 'changetype' => 'REPLACE',
        'records' => array_map(fn($c) => ['content' => $c, 'disabled' => false], $contents),
    ]]]);
    dns_trigger();
    return dns_rel($fq, $zone) . " $type " . implode(', ', $contents) . ' er lagret.';
}

/** Slett én verdi; er det den siste, slettes hele posten */
function dns_delete_record(string $zone, string $fq, string $type, string $content): void {
    $type = strtoupper($type);
    $apex = rtrim($zone, '.') . '.';
    if ($type === 'SOA' || ($type === 'NS' && strtolower($fq) === $apex)) throw new RuntimeException('SOA og NS for sonen kan ikke slettes her.');
    foreach (dns_zone($zone)['rrsets'] ?? [] as $rr) {
        if (strtolower($rr['name']) !== strtolower($fq) || $rr['type'] !== $type) continue;
        $left = array_values(array_filter($rr['records'], fn($r) => $r['content'] !== $content));
        $change = $left
            ? ['name' => $rr['name'], 'type' => $type, 'ttl' => $rr['ttl'], 'changetype' => 'REPLACE', 'records' => $left]
            : ['name' => $rr['name'], 'type' => $type, 'changetype' => 'DELETE'];
        pdns('PATCH', '/zones/' . dns_zone_id($zone), ['rrsets' => [$change]]);
        dns_trigger();
        return;
    }
    throw new RuntimeException('Fant ikke posten.');
}

/** Slår opp navnet mot resolveren (samme vei som VPN-klientene) */
function dns_test(string $name, string $zone): string {
    $fq = dns_fqdn($name, $zone);
    if ($fq === null) throw new RuntimeException('Ugyldig navn.');
    $ip = (string)(dns_cfg()['server_ip'] ?? '127.0.0.1');
    if (!filter_var($ip, FILTER_VALIDATE_IP)) $ip = '127.0.0.1';
    if (!function_exists('exec')) throw new RuntimeException('exec() er slått av.');
    exec('nslookup -timeout=3 ' . escapeshellarg(rtrim($fq, '.')) . ' ' . escapeshellarg($ip) . ' 2>&1', $out);
    return implode("\n", $out);
}
