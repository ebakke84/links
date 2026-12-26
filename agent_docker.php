<?php
// Link Portal – containere på maskinene med agent (v16+), og om samme image har kommet i ny versjon.
//
// En gang i døgnet spør portalen registeret om hvilken sjekksum en tagg peker på nå (HEAD på manifestet, ingen nedlasting),
// og sammenligner med den containeren kjører. Bare kjente, offentlige registre spørres: navnet på imaget kommer fra maskinen,
// og portalen skal ikke kunne lokkes til å kontakte interne adresser. Private image og egne registre vises uten svar.
declare(strict_types=1);

const IMG_FILE = 'images.json';
const IMG_TTL  = 20 * 3600;
const IMG_MAX  = 80;             // oppslag per kjøring (jobben går hver time)
/** Register → [API-vert, verter som kan gi ut tilgangsnøkkel] */
const IMG_REGS = [
    'docker.io'           => ['registry-1.docker.io', ['auth.docker.io']],
    'ghcr.io'             => ['ghcr.io', ['ghcr.io']],
    'lscr.io'             => ['ghcr.io', ['ghcr.io']],
    'quay.io'             => ['quay.io', ['quay.io']],
    'mcr.microsoft.com'   => ['mcr.microsoft.com', ['mcr.microsoft.com']],
    'registry.k8s.io'     => ['registry.k8s.io', []],
    'gcr.io'              => ['gcr.io', ['gcr.io']],
    'public.ecr.aws'      => ['public.ecr.aws', ['public.ecr.aws']],
    'registry.gitlab.com' => ['registry.gitlab.com', ['gitlab.com']],
    'codeberg.org'        => ['codeberg.org', ['codeberg.org']],
];

/** «nginx:1.27» → ['docker.io', 'library/nginx', '1.27']. null når imaget er låst til en sjekksum eller mangler navn. */
function img_ref(string $image): ?array {
    if ($image === '' || str_contains($image, '@') || preg_match('/^(sha256:)?[a-f0-9]{12,64}$/', $image)) return null;
    $p = explode('/', $image, 2); $reg = 'docker.io'; $rest = $image;
    if (count($p) === 2 && (strpbrk($p[0], '.:') !== false || $p[0] === 'localhost')) { $reg = strtolower($p[0]); $rest = $p[1]; }
    if (in_array($reg, ['index.docker.io', 'registry-1.docker.io'], true)) $reg = 'docker.io';
    [$repo, $tag] = explode(':', $rest, 2) + [1 => 'latest'];
    if ($reg === 'docker.io' && !str_contains($repo, '/')) $repo = "library/$repo";
    if (!preg_match('/^[a-z0-9][a-z0-9.-]*(:\d+)?$/', $reg)) return null;
    if (!preg_match('#^[a-z0-9]+([._/-]+[a-z0-9]+)*$#', $repo) || !preg_match('/^\w[\w.-]{0,127}$/', $tag)) return null;
    return [$reg, $repo, $tag];
}
function img_http(string $url, array $hdr, bool $head): array {
    $out = []; $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_NOBODY => $head, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 12, CURLOPT_CONNECTTIMEOUT => 6, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_HTTPHEADER => array_merge(['User-Agent: linkportal'], $hdr), CURLOPT_HEADERFUNCTION => function ($c, $l) use (&$out) { $p = explode(':', $l, 2); if (count($p) === 2) $out[strtolower(trim($p[0]))] = trim($p[1]); return strlen($l); }]);
    $b = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($b === false) throw new RuntimeException('no answer from ' . parse_url($url, PHP_URL_HOST));
    return [$code, $out, (string)$b];
}
/** Sjekksummen taggen peker på nå. Unntak med en kort forklaring når registeret ikke sier det. */
function img_remote(string $reg, string $repo, string $tag): string {
    $test = getenv('LINKPORTAL_REGISTRY_URL') ?: '';   // bare til testene
    [$host, $auth] = IMG_REGS[$reg] ?? [null, []];
    if (!$host) throw new RuntimeException('own or unknown registry – not checked');
    $url = ($test ?: "https://$host") . "/v2/$repo/manifests/" . rawurlencode($tag);
    $acc = 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json';
    [$code, $h] = img_http($url, [$acc], true);
    if ($code === 401 && preg_match('/^Bearer\s+(.*)$/i', $h['www-authenticate'] ?? '', $m)) {
        preg_match_all('/(\w+)="([^"]*)"/', $m[1], $x); $p = array_combine($x[1], $x[2]); $realm = (string)($p['realm'] ?? '');
        if (!$test && (!str_starts_with($realm, 'https://') || !in_array(parse_url($realm, PHP_URL_HOST), $auth, true))) throw new RuntimeException('the registry asks for a login the portal does not use');
        [$c2, , $b] = img_http($realm . '?' . http_build_query(['service' => $p['service'] ?? '', 'scope' => "repository:$repo:pull"]), [], false);
        $j = json_decode($b, true); $tok = (string)($j['token'] ?? $j['access_token'] ?? '');
        if ($c2 !== 200 || $tok === '' || strpbrk($tok, "\r\n") !== false) throw new RuntimeException('private, or does not exist any more');
        [$code, $h] = img_http($url, [$acc, "Authorization: Bearer $tok"], true);
    }
    if ($code === 429) throw new RuntimeException('the registry says too many requests');
    if (in_array($code, [401, 403, 404], true)) throw new RuntimeException('private, or does not exist any more');
    $d = $h['docker-content-digest'] ?? '';
    if ($code !== 200 || !preg_match('/^sha256:[a-f0-9]{64}$/', $d)) throw new RuntimeException("the registry answered $code");
    return $d;
}
/** Alle containere: [[agent-id, navn på maskinen, container], …] */
function ctr_all(): array {
    $out = [];
    foreach (agents_conf()['agents'] as $id => $a) foreach (agent_data((string)$id)['report']['containers'] ?? [] as $c) $out[] = [(string)$id, agent_display($a), $c];
    return $out;
}
/** Døgnjobben (bin/sec-maint.php). Nylig sjekkede hoppes over. */
function img_run(?callable $remote = null): string {
    $refs = [];
    foreach (ctr_all() as [, , $c]) if ($r = img_ref($c['image'])) $refs[implode('|', $r)] = $r;
    if (!$refs) return 'ok';
    $cache = array_intersect_key((array)read_json(IMG_FILE, []), $refs); $n = 0; $now = time();
    foreach ($refs as $k => $r) {
        if (($cache[$k]['t'] ?? 0) > $now - IMG_TTL || $n >= IMG_MAX) continue;
        $n++;
        try { $cache[$k] = ['t' => $now, 'd' => ($remote ?? 'img_remote')(...$r), 'e' => '']; }
        catch (Throwable $e) {   // behold forrige svar, og prøv igjen om en stund
            $cache[$k] = ['t' => $now, 'd' => $cache[$k]['d'] ?? '', 'e' => str_cut($e->getMessage(), 120)];
            if (str_contains($e->getMessage(), 'too many')) break;
        }
    }
    if ($n) write_json(IMG_FILE, $cache);
    return $n ? "$n images checked" : 'fresh';
}
/** [tilstand, tekst] – new | ok | pinned | local | unknown */
function img_state(array $c): array {
    static $cache = null; $cache ??= (array)read_json(IMG_FILE, []);
    $r = img_ref($c['image']);
    if (!$r) return ['pinned', 'Locked to one exact version'];
    if ($c['digests'] === '') return ['local', 'Built on the machine'];
    $x = $cache[implode('|', $r)] ?? null;
    if (!$x) return ['unknown', isset(IMG_REGS[$r[0]]) ? 'Not checked yet' : 'Own or unknown registry – not checked'];
    if ($x['d'] === '') return ['unknown', ucfirst($x['e'])];
    if (str_contains($c['digests'], $x['d'])) return ['ok', 'Newest version of ' . $r[2] . ', checked ' . date('d.m H:i', $x['t'])];
    return ['new', 'There is a newer version of the tag ' . $r[2] . '. Pull the image and recreate the container.'];
}
/** Container-tilstand til visning: [prikk, tekst] */
function ctr_state(array $c): array {
    if ($c['state'] === 'running') return $c['health'] === 'unhealthy' ? ['down', 'Unhealthy'] : ['up', $c['health'] === 'starting' ? 'Starting' : 'Running'];
    if (in_array($c['state'], ['restarting', 'dead'], true)) return ['down', ucfirst($c['state'])];
    return ['off', ucfirst($c['state']) . ((int)$c['exit'] ? " (code {$c['exit']})" : '')];
}
