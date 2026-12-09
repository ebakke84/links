# Link Portal

Intern lenkeside til tjenester og kunder, med monitor, kalkulatorer, nettverksverktøy og config-diff. Samme design og samme type installasjon som [UniFi Spec](https://github.com/ebakke84/Unifi-spec).

- Laget i ren PHP. Lenker og innstillinger lagres som JSON. Ingen database, ingen Composer, ingen npm og ingen JS-rammeverk.
- Streng Content-Security-Policy. All JavaScript ligger i `app.js`, uten inline-skript eller -stil. Ingenting hentes fra CDN, heller ikke ikoner, fonter eller diff-biblioteket.
- **Låst som standard.** Rediger- og slett-knappene vises først når du låser opp med hengelåsen. Lås fester seg ikke: siden er låst igjen etter ny innlasting.
- **Admin-panel** for tekst på menyer og knapper, sidetittel, oppdateringsintervall, import/eksport, backup og MAC-produsentlisten.
- `install.sh` setter opp alt med ett skript: nginx, PHP-FPM, SSL eller Cloudflare/proxy, tilgangskontroll, rettigheter og passord. Skriptet sjekker konflikter først, så det kan kjøres trygt på en server med andre nettsteder.
- **Intern DNS (valgfritt).** Ja/nei i installasjonen: PowerDNS for VPN-klienter og interne navn, med soner og A/CNAME-poster fra admin.
- **Ingen cron-jobber.** Appen tar backup selv ved hver endring, og certbot fornyer sertifikatet selv. MAC-produsentlisten oppdateres når skriptet kjøres, eller med én knapp i admin.

**Kom i gang:** `git clone … && cd links && sudo ./install.sh --check && sudo ./install.sh`. Se [Installasjon](#installasjon).

---

## Innhold

| Fil / mappe | Innhold |
|---|---|
| `install.sh` | Installerer og oppdaterer alt på Ubuntu/Debian med nginx |
| `index.php` | Portalen (lenker, monitor, kalkulatorer, verktøy, diff) |
| `api.php` | JSON-API for lenker, statussjekk og nettverksverktøy |
| `admin.php` | Admin-panel: tekster, innstillinger og data |
| `lib.php` | Felles funksjoner: sikkerhetsheadere, datafiler, tekster, innlogging og layout |
| `dns.php` | Intern DNS: soner og poster via PowerDNS-API-et (bare aktiv når DNS er installert) |
| `config.php` | Stien til datamappen (standard: `/var/lib/linkportal`) |
| `app.js`, `theme.js`, `style.css` | Frontend |
| `vendor/diff.min.js` | jsdiff 4.0.4 (BSD-lisens, se `vendor/diff.LICENSE`), brukes av Diff |
| `bin/set-password.php` | CLI-skript som setter admin-passordet |
| `deploy/` | Maler for PHP-FPM-pool og logrotate, og `linkportal-dns-sync` for intern DNS. nginx-, DNS- og systemd-oppsett genereres av `install.sh`. |

---

## Funksjoner

| Fane | Innhold |
|---|---|
| **Lenker** | Lenker gruppert per kunde/site, med søk og kategori. Grønn/rød statusprikk per lenke (hvert 30. sekund, kan slås av med puls-knappen). Lenker med tjeneste (`https://`, `ssh://`, `rdp://`, egen port) sjekkes på tjenesteporten, mens rene IP-adresser pinges. |
| **Monitor** | Alle lenker med IP-adresse i én tabell, med status og svartidsgraf (hvert 5. sekund). «TJENESTE NEDE» betyr at verten svarer på ping, men ikke tjenesten. |
| **Kalkulatorer** | VLSM · IP-oppslag og summering av nett · maske/wildcard/ACL (Cisco og FortiGate) · MAC-formatering og produsent · passord/PSK |
| **Verktøy** | Portskanner (CIDR og område) · ping med tap og jitter · DNS · e-postsjekk (MX, SPF med telling av oppslag, DMARC, DKIM) · SSL for én vert · SSL-oversikt over alle https-lenker |
| **Diff** | Config-diff side om side med markering av endrede ord. Kan ignorere FortiOS-støy (header, `set uuid`, `ENC`-hemmeligheter) og kopiere som unified diff. |

Lagring er beskyttet mot samtidige endringer: har lista blitt endret i en annen fane eller av en annen bruker, avvises lagringen. Lista lastes da på nytt, og ingenting overskrives.

Kalkulatorene og verktøyene har hver sin undermeny, slik at bare ett verktøy vises om gangen. Valgt fane står i adressen (f.eks. `#tools/ping`), så den beholdes når du laster siden på nytt.

### Lås

Hengelåsen øverst bestemmer om lenkene kan endres. Er den låst, vises verken **Ny lenke**, **Rediger** eller **Slett**. Kopiering virker alltid. Låsen er en sperre mot uhell, ikke tilgangskontroll. Tilgangen styres av basic auth og IP-begrensning i nginx (se under). Om siden skal være låst når den åpnes, velger du i **Admin → Innstillinger**.

### Admin

`admin.php` krever appens eget admin-passord, som settes under installasjonen.

- **Tekster:** alle menyer, knapper og overskrifter kan få egen tekst. Tomt felt gir standardteksten.
- **Innstillinger:** sidetittel og undertittel, intervall for statussjekk, om siden er låst og om live status er på når den åpnes, og bytte av admin-passord.
- **DNS** (når intern DNS er installert): legg til og slett soner, legg inn A- og CNAME-poster, og test oppslag mot DNS-serveren. Se [Intern DNS](#intern-dns).
- **Data:** eksport og import av lenker (lim inn JSON, også fra den gamle portalen), gjenoppretting fra backup og oppdatering av MAC-produsentlisten.

---

## Krav

- **Ubuntu 26.04** (fungerer også på 24.04 og Debian 12/13)
- **nginx installert fra apt** (`sudo apt install nginx`)
- Et **DNS-navn** for siden

Skriptet installerer selv det som mangler, med `apt --no-upgrade`. Pakker som allerede er installert, oppgraderes aldri.

| Pakke | Hvorfor | Når |
|---|---|---|
| `php-fpm` (PHP 8.1+) | Kjører PHP-koden | Bare hvis ingen PHP-FPM ≥ 8.1 finnes. Ellers brukes eksisterende versjon. |
| `php<versjon>-curl` | Statussjekk av nettsider og nedlasting av MAC-lista | Hvis den mangler for valgt PHP-versjon |
| `iputils-ping`, `dnsutils` | Ping, statussjekk og DNS-verktøyet | Hvis `ping` eller `nslookup` mangler |
| `certbot` | Let's Encrypt | Bare med `--tls letsencrypt`, og bare hvis certbot ikke finnes fra før |
| `curl` | Nedlasting og kontroll | Hvis den mangler |

---

## Installasjon

```bash
sudo apt install git
git clone https://github.com/ebakke84/links.git ~/links
cd ~/links
sudo ./install.sh --check     # anbefalt først: kontroller + plan, endrer ingenting
sudo ./install.sh
```

Skriptet spør om:

1. **Domene**
2. **Skal serveren ha eget SSL-sertifikat?** Let's Encrypt, eget sertifikat (f.eks. Cloudflare Origin Certificate), eller ingen (proxy tar seg av SSL)
3. **Står det en proxy foran?** `none`, `cloudflare` eller `other`
4. **IP-begrensning** for hele siden
5. **Basic auth foran hele siden** (standard ja) og brukernavn
6. **IP-begrensning for admin** i tillegg (valgfritt)

Deretter vises en **plan** over hva som blir gjort. Ingenting endres før du svarer ja. Passord kan du skrive inn selv, eller la være tomme for å få dem generert. Genererte passord vises én gang.

### Tilgang – siden er låst som standard

Portalen kan skanne porter og pinge fra serveren, så skriptet nekter å legge den åpent ut. Minst ett av disse må være på:

| Oppsett | Hvordan |
|---|---|
| **Basic auth** (standard) | nginx krever brukernavn og passord for hele siden, før forespørselen når PHP |
| **IP-begrensning** | `--site-allow` slipper bare inn kontornett/VPN. Kan kombineres med basic auth. Da må begge krav oppfylles. |

`--site-open` overstyrer dette, men frarådes. Admin har i tillegg appens eget passord, og kan begrenses videre med `--admin-allow`.

### SSL og proxy

Samme valg som i UniFi Spec:

| Oppsett | Kommando |
|---|---|
| Direkte på nett, Let's Encrypt | `--tls letsencrypt` (standard, port 80 og 443 må være åpne inn) |
| Eget sertifikat | `--tls custom --cert /etc/ssl/... --key /etc/ssl/...` |
| Cloudflare, Full (strict) ⭐ | `--proxy cloudflare --tls custom --cert … --key …` |
| Cloudflare, Flexible | `--proxy cloudflare --tls none` |
| Annen proxy / load balancer | `--proxy other --trusted-proxies "10.0.0.5"` |

Bak proxy hentes ekte klient-IP fra proxyen, og trafikk som går utenom proxyen, avvises (origin-lås). Slå av låsen med `--no-origin-lock`.

### Alle flagg

| Flagg | Betydning |
|---|---|
| `--check` | Kjør alle kontroller og vis planen – **endrer ingenting** |
| `-y`, `--yes` | Ikke spør om bekreftelse (påkrevd ved ikke-interaktiv kjøring) |
| `--domain NAVN` | Domenet |
| `--tls letsencrypt\|custom\|none` | SSL-valg |
| `--cert FIL --key FIL` | Sertifikat/nøkkel for `--tls custom` |
| `--email ADRESSE` | E-post til Let's Encrypt |
| `--proxy none\|cloudflare\|other` | Proxy foran serveren |
| `--trusted-proxies LISTE` | IP-nett til proxyen ved `--proxy other` |
| `--no-origin-lock` | Tillat også direkte trafikk utenom proxyen (frarådes) |
| `--site-allow LISTE` | Begrens **hele** nettstedet til IP-nett (kommaseparert, IPv4/IPv6) |
| `--no-basic-auth` | Ingen basic auth (krever `--site-allow`) |
| `--basic-auth-user NAVN` | Brukernavn for basic auth (standard `admin`) |
| `--admin-allow LISTE` | Begrens `admin.php` til IP-nett |
| `--site-open` | Tillat siden uten basic auth og IP-begrensning (frarådes) |
| `--insecure-http` | Tillat `--tls none` uten proxy (kun test) |
| `--import-links FIL` | Importer `links.json` fra den gamle portalen ved første installasjon |
| `--no-oui` | Ikke last ned MAC-produsentlisten |
| `--reconfigure` | Endre lagrede valg |
| `--reset-passwords` | Sett nytt basic auth- og admin-passord |
| `--uninstall [--purge]` | Fjern appen (`--purge`: også lenker/data, logger, systembruker) |

Valgene lagres i `/etc/linkportal/install.conf` (root, 600) og brukes ved neste kjøring.

---

## Trygg på en server med andre nettsteder

Skriptet har de samme kontrollene som UniFi Spec og stopper med en forklaring **før noe endres** hvis noe ikke stemmer:

- `nginx -t` og `php-fpm -t` må gå gjennom på det eksisterende oppsettet
- domenet kan ikke allerede være i bruk av et annet nettsted
- nginx-navnene `linkportal_*`, poolen `linkportal` og socketen kan ikke finnes i annen konfig
- et annet program enn nginx (f.eks. apache2) kan ikke lytte på 80/443
- mapper, systembruker og egne filer kan ikke finnes uten å være laget av skriptet

**Det skriptet aldri gjør:** endrer `nginx.conf`, `php.ini`, andre nettsteder, andre PHP-pooler eller default-siten, oppgraderer eksisterende pakker, restarter tjenester (bare *graceful reload*), endrer brannmuren, rører andre sertifikater eller legger inn cron-jobber.

**Hvis noe feiler underveis**, legges forrige nginx- eller PHP-FPM-konfig tilbake, og ingenting lastes. En ny kjøring fullfører installasjonen når feilen er rettet.

### Hva skriptet setter opp

| Del | Resultat |
|---|---|
| Systembruker | `linkportal` uten innlogging. Appen kjører isolert fra andre nettsteder. |
| Kode | `/var/www/linkportal`, bare appfilene, eid av root og skrivebeskyttet (644/755) |
| Data | `/var/lib/linkportal` (750, `linkportal`): `links.json`, `settings.json`, `backups/`, `sessions/`, `oui.csv` |
| PHP-FPM | Egen pool med `open_basedir`. `exec` er på, fordi ping og nslookup trenger den. `shell_exec`, `system`, `proc_open`, `popen` o.l. er av. Det samme er `display_errors`, `allow_url_fopen` og filopplasting. |
| nginx | Egen fil `sites-available/linkportal`. **Bare** `index.php`, `api.php`, `admin.php`, `style.css`, `app.js`, `theme.js` og `vendor/diff.min.js` kan nås, og alt annet gir 404. Sikkerhetsheadere og HSTS (ved SSL), rate limiting på API og admin, og access-logg uten query-string. |
| Basic auth | `/etc/nginx/linkportal.htpasswd` (SHA-512, root:www-data 640) |
| Logrotate | `/etc/logrotate.d/linkportal` for PHP-feilloggen |
| Kontroll | Til slutt sjekker skriptet at interne filer og datafiler **ikke** kan nås, og at siden krever innlogging. |

---

## Intern DNS

Valgfri DNS-server for VPN-klienter og LAN, slik at interne navn som `portal.intern.firma.no` peker til nginx-sitene på serveren eller andre interne maskiner. Ingenting publiseres på internett.

```
VPN-klient ──DNS──▶  PowerDNS Recursor  (valgt LAN/VPN-IP, bare tillatte nett får spørre)
                       ├─ interne soner ──▶ PowerDNS Authoritative (127.0.0.1:5300, API på 127.0.0.1:8081)
                       └─ alt annet ──────▶ slås opp fra rot-serverne (eller videresendes med --dns-forward)
```

Fungerer både med **split DNS** (bare de interne sonene sendes hit) og med **full tunnel** (all DNS sendes hit).

### Installasjon

Svar **ja** på «Installere intern DNS-server?» (standard er nei), eller bruk flagg:

```bash
sudo ./install.sh --dns --dns-listen 10.0.0.5 --dns-allow "10.8.0.0/24,192.168.1.0/24" --dns-zone intern.firma.no
```

| Flagg | Betydning |
|---|---|
| `--dns` / `--no-dns` | Installer / fjern intern DNS (sonene beholdes ved fjerning) |
| `--dns-listen LISTE` | IP-adresse(r) DNS lytter på. Må finnes på serveren. |
| `--dns-allow LISTE` | Nett som får bruke DNS, f.eks. VPN-pool og LAN. Påkrevd, og `0.0.0.0/0` nektes (åpen resolver). |
| `--dns-forward LISTE` | Videresend øvrige oppslag hit (standard: serveren slår opp selv) |
| `--dns-zone NAVN` | Første interne sone |

DNS kan også legges til på en eksisterende installasjon med `sudo ./install.sh --dns`. Da spør skriptet bare om DNS-valgene.

### Kontroller før noe endres

| Kontroll | Stopper hvis … |
|---|---|
| **Port 53** | en annen tjeneste (bind9, dnsmasq, unbound, pdns …) lytter på samme IP eller på alle adresser. `systemd-resolved` på `127.0.0.53` er ingen konflikt og røres ikke. Tjenester på andre IP-er (f.eks. LXD sin dnsmasq) gir bare en advarsel. |
| **Lytte-IP** | adressen ikke finnes på serveren |
| **Port 5300 / 8081 på 127.0.0.1** | noe annet bruker dem |
| **Egne filer** | konfig, systemd-enheter eller hjelpeskript finnes uten skriptets markør |

### Hva skriptet setter opp

| Del | Resultat |
|---|---|
| Pakker | `pdns-server`, `pdns-backend-sqlite3`, `pdns-recursor`, `sqlite3`. De installeres **uten** å starte med standardoppsett, og distroens `pdns`/`pdns-recursor`-tjenester blir ikke aktivert. |
| Tjenester | Egne systemd-tjenester, `linkportal-dns-auth` og `linkportal-dns`, med egne konfigfiler (`/etc/powerdns/*-linkportal.conf`). Distroens oppsett røres ikke. |
| Sikkerhet | Resolveren svarer bare tillatte nett. Den autoritative serveren og API-et lytter bare på localhost. API-nøkkelen kan bare leses av appbrukeren. |
| Endringer fra admin | Virker med en gang. Admin skriver til en trigger-fil, og en systemd-path-unit (`linkportal-dns-sync.path`) laster sonene på nytt og tømmer cachen. **Ingen cron**, og PHP får aldri root. |
| Tilbakerulling | Starter en DNS-tjeneste ikke med ny konfig, legges forrige tilbake. |
| Brannmur | Endres ikke. Er ufw aktiv, viser skriptet hvilken regel som trengs (UDP/TCP 53 fra VPN-nettet). |

### Admin → DNS

- **Soner:** legg til og slett. NS og `ns.<sone>` lages automatisk. Finnes navnet også på internett, får du en advarsel.
- **Poster:** A (én eller flere IP-er) og CNAME, med navn som `portal`, `*.lab` eller `@`. Knappen **Denne serveren** fyller inn serverens IP.
- **Regler som sjekkes:** gyldig IPv4, ingen CNAME på roten av sonen, og CNAME kan ikke stå sammen med andre poster på samme navn.
- **Test oppslag:** spør DNS-serveren på samme måte som VPN-klientene gjør.

### Verdt å vite

- **Sonenavn:** bruk et underdomene av et domene dere eier, som `intern.firma.no`. Unngå `.local`, som brukes av mDNS på Mac og iPhone, og navn som finnes på internett.
- **DNSSEC-validering er av** i resolveren. Interne navn under et signert domene ville ellers blitt avvist.
- **SSL for interne navn:** Let's Encrypt via HTTP virker ikke, fordi navnene ikke kan nås utenfra. Bruk et wildcard-sertifikat (DNS-01, f.eks. via Cloudflare) med `--tls custom`.
- **Avinstallering:** `--no-dns` eller `--uninstall` fjerner tjenester og oppsett, men beholder sonene i `/var/lib/powerdns/linkportal.sqlite3` (`--purge` sletter dem). Pakkene avinstalleres ikke.
- **Test i en VM først**, for eksempel en ren Ubuntu i Proxmox med en VPN-klient, før du tar det i bruk på den delte serveren.

---

## Flytte fra den gamle portalen

Kjørte du portalen som én `index.php` (f.eks. i `/opt/links` med symlenke eller egen vhost):

```bash
# 1. Ta vare på lenkene
sudo cp /opt/links/links.json ~/links-gammel.json

# 2. Fjern den gamle vhosten/symlenken hvis den bruker samme domene (skriptet stopper ellers)
#    f.eks.: sudo rm /etc/nginx/sites-enabled/portal && sudo nginx -t && sudo systemctl reload nginx

# 3. Installer og importer
cd ~/links && git pull
sudo ./install.sh --import-links ~/links-gammel.json
```

Snippets er fjernet i denne versjonen, så `snippets.json` brukes ikke. Lenkene kan også limes inn senere under **Admin → Data → Import**.

## Oppdatering

```bash
cd ~/links
git pull
sudo ./install.sh
```

Lagrede valg, passord, lenker og innstillinger beholdes. Er MAC-produsentlisten eldre enn 30 dager, lastes den ned på nytt. Bak Cloudflare oppdateres også listen over IP-nett.

- **Endre oppsett:** `sudo ./install.sh --reconfigure`
- **Glemt passord:** `sudo ./install.sh --reset-passwords`

## Data og backup

Alt ligger i `/var/lib/linkportal`. Ved hver endring av lenkene tas en kopi i `backups/`, og de 10 siste beholdes. Lagring skjer atomisk (tmp-fil og så `rename`), så et krasj midt i en skriving ødelegger ikke filen. Under **Admin → Data** kan du laste ned alle lenker som JSON og gjenopprette fra en backup.

Vil du ha kopi utenfor serveren, holder det å ta med `/var/lib/linkportal` i den vanlige backupen.

## Lokal testing

```bash
export LINKPORTAL_DATA=/tmp/linkportal-test
printf 'testpassord1234\ntestpassord1234\n' | php bin/set-password.php
php -S 127.0.0.1:8080
# http://127.0.0.1:8080/ og /admin.php
```

`php -S` er bare for testing. Bruk aldri den innebygde serveren i drift.

## Sikkerhet

- **CSRF:** alle API-kall krever headeren `X-Portal: 1`, og admin-skjemaene har CSRF-token.
- **XSS:** all tekst escapes før visning. DNS-svar og sertifikatfelt, som andre styrer, vises som ren tekst. Lenker med `javascript:` o.l. blir blokkert. Streng CSP stopper i tillegg inline-skript.
- **Inndata:** hostnavn og IP-er valideres før de sendes til `ping`, `nslookup` og sockets. Det hindrer argument-injeksjon og prefiks som `unix://`.
- **Ressurser:** maks 50 porter per skannekall og maks 50 pakker per ping. nginx har rate limiting på API og admin.
- **Admin:** maks 5 feilede innlogginger per IP per 15 minutter, og utlogging etter 2 timer uten aktivitet. Session-cookien er `HttpOnly`, `SameSite=Strict` og `Secure` ved HTTPS.
