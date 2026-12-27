# Link Portal

Intern lenkeside til tjenester og kunder, med monitor, kalkulatorer, nettverksverktøy og config-diff. Samme design og samme type installasjon som [UniFi Spec](https://github.com/ebakke84/Unifi-spec).

- Laget i ren PHP. Lenker og innstillinger lagres som JSON. Ingen database, ingen Composer, ingen npm og ingen JS-rammeverk.
- Streng Content-Security-Policy. All JavaScript ligger i `app.js`, uten inline-skript eller -stil. Ingenting hentes fra CDN, heller ikke ikoner, fonter eller diff-biblioteket.
- **Låst som standard.** Rediger- og slett-knappene vises først når du låser opp med hengelåsen. Lås fester seg ikke: siden er låst igjen etter ny innlasting.
- **Admin-panel** for tekst på menyer og knapper, sidetittel, oppdateringsintervall, import/eksport, backup og MAC-produsentlisten.
- `install.sh` setter opp alt med ett skript: nginx, PHP-FPM, SSL eller Cloudflare/proxy, tilgangskontroll, rettigheter og passord. Skriptet sjekker konflikter først, så det kan kjøres trygt på en server med andre nettsteder.
- **Intern DNS (valgfritt).** Ja/nei i installasjonen: PowerDNS for VPN-klienter og interne navn, med soner og A/CNAME-poster fra admin.
- **Ingen cron-jobber.** Det som skal gå jevnlig, er systemd-timere som kjører som brukeren `linkportal` (aldri root): overvåking, FortiGate-historikk, Sikkerhet og skanneren. Appen tar backup selv ved hver endring, og certbot (eller timeren for selvsignert) fornyer sertifikatet selv. MAC-produsentlisten oppdateres når skriptet kjøres, eller med én knapp i admin.

**Kom i gang:** `git clone … && cd links && sudo ./install.sh --check && sudo ./install.sh`. Se [Installasjon](#installasjon).

---

## Innhold

| Fil / mappe | Innhold |
|---|---|
| `install.sh` | Installerer og oppdaterer alt på Ubuntu/Debian med nginx |
| `CHANGELOG.md` | Hva er nytt – oppdateres for hver versjon og vises som What's new når du klikker på versjonsnummeret nederst i sidemenyen (på engelsk) |
| `index.php` | Portalen: Overview, Links, Fleet, Monitor & Map, Starlink og NetOps & Tools |
| `api.php` | JSON-API for lenker, statussjekk og nettverksverktøy |
| `admin.php` | Admin-panel: tekster, innstillinger, data, DNS, FortiGate, UniFi, Meraki, Synology & Proxmox, overvåking, status, systemlogg og Hva er nytt |
| `status.php`, `bin/status-collect.php`, `views/adm-status.php` | Admin → Status: jobber og tjenester under panseret (systemd: `linkportal-status.timer`, hvert minutt) |
| `security.php` | Sikkerhet: samlet sårbarhetsoversikt – funn, enheter, nettverksskann, agenter, rapport og innstillinger |
| `sec_core.php`, `sources/` | Rammeverket bak Sikkerhet (funndatabase, enheter, frister, KEV/EPSS, varsler) og kildene som fyller det – se `sources/README.md` |
| `views/` | Fanene i Security: Network scan (`sec-net.php`), Web services (`sec-web.php`), Web traffic (`sec-traffic.php`) og Agents (`sec-agents.php`) |
| `bin/sec-maint.php` | Vedlikehold av Sikkerhet hver time (systemd: `linkportal-sec.timer`) |
| `monitor.php`, `bin/mon-check.php` | Overvåking fra serveren: ping, TCP, HTTP/HTTPS, avhengigheter og vedlikeholdsvinduer (systemd: `linkportal-mon.timer`, hvert minutt) |
| `fleet.php` | Fleet: alt utstyr fra alle plattformer i én liste, og hva som er stjernemerket (★) til forsiden |
| `snmphost.php`, `bin/snmp-collect.php` | Synology NAS og Proxmox VE over SNMP (og valgfritt Proxmox-API) hvert minutt (systemd: `linkportal-snmp.timer`) |
| `incidents.php` | Monitor → Incidents: grupperer samtidige og avhengige utfall til hendelser med rotårsak og MTTR (bygges fra monitorloggen, mellomlagres 30 s) |
| `store.php` | SQLite-databasen `linkportal.db`: funn, enheter, hendelser og overvåkingshistorikk |
| `backup.php`, `bin/backup.php` | Full backup av datamappen – nedlasting i Admin → Data og daglig kopi (systemd: `linkportal-backup.timer`) |
| `offsite.php`, `bin/offsite.php` | Kryptert kopi av backupen til en annen maskin over SFTP, med prøvelesing (systemd: `linkportal-offsite.timer`) |
| `mail.php` | E-postvarsling via SMTP (STARTTLS/TLS) |
| `webcheck.php`, `webserver.php`, `sources/web.php`, `views/sec-web.php` | Security → Web → Services & TLS: sjekk av nettjenester valgt fra Links |
| `push.php` | Pushvarsler til mobilen (ntfy eller Pushover) med stille timer |
| `attention.php` | «Needs a look» øverst på forsiden |
| `tlspin.php` | Husker sertifikatet til Proxmox og lokale UniFi-kontrollere når sertifikatkontrollen er av |
| `manifest.webmanifest`, `icons/` | App-ikon og fullskjerm når portalen legges på Hjem-skjermen |
| `fgt_vulns.php` | Kjente CVE-er i FortiOS (NVD) som kilde i Sikkerhet |
| `unifi.php`, `bin/unifi-collect.php` | UniFi-kontrollere: forsidekort, enheter i overvåkingen og fastvarefunn (systemd: `linkportal-unifi.timer`) |
| `agent_health.php`, `agent_docker.php`, `agent_changes.php`, `agent_actions.php`, `views/agent-ops.php` | Helse og varsler, containere, endringslogg og handlinger for maskinene med agent |
| `webtraffic.php`, `views/sec-traffic.php` | Security → Web → Traffic & Map: trafikk, status, angrepstegn og drill-ned for nettsidene på maskinene med agent (egen database `web.db`) |
| `geoip.php`, `vendor/world.json` | Land og nettverk for IP-adresser fra DB-IP Lite, slått opp lokalt, og verdenskartet (Natural Earth, public domain) |
| `search.php` | Innholdet i hurtigsøket (`api.php?a=search`), bare fra buffere og filer |
| `agent_live.php`, `bin/agent-wait.php` | Den åpne linjen til agentene, så de svarer med en gang (systemd: `linkportal-wait.service`) |
| `agent_diag.php` | Ping og traceroute fra en maskin med agent (NetOps & Tools) |
| `agent_auto.php` | Tolker innstillingene for automatiske oppdateringer fra agentene |
| `agent_pull.php`, `bin/agent-pull.php` | Agenter portalen kobler til selv, hvert minutt (systemd: `linkportal-agent-pull.timer`, og `.path` ved «Check now» og «Test connection») |
| `agent.php`, `agents.php`, `vuln.php` | Mottak fra agentene, behandling av rapporter (OSV.dev) og felles funksjoner for funn |
| `eol.php` | Livssyklus fra endoflife.date for operativsystemene og FortiOS (innebygd tabell som reserve) |
| `agent/` | Agentene: `linkportal-agent.sh` (Linux) og `linkportal-agent.ps1` (Windows) |
| `starlink.php`, `bin/fgt-collect.php` | Starlink-telemetri og FortiGate-historikk hvert minutt (systemd: `linkportal-fgt.timer`) |
| `lib.php` | Felles funksjoner: sikkerhetsheadere, datafiler, tekster, innlogging og layout |
| `dns.php` | Intern DNS: soner og poster via PowerDNS-API-et (bare aktiv når DNS er installert) |
| `fortigate.php` | Live data fra FortiGate via SNMPv3 (CPU, minne, sesjoner, HA, IPsec, trafikk per grensesnitt) |
| `scanner.php` | Felles funksjoner for sårbarhetsskanneren (mål, tidsplan, resultater) |
| `config.php` | Stien til datamappen (standard: `/var/lib/linkportal`) |
| `app.js`, `theme.js`, `style.css` | Frontend |
| `vendor/diff.min.js` | jsdiff 4.0.4 (BSD-lisens, se `vendor/diff.LICENSE`), brukes av Diff |
| `bin/set-password.php` | CLI-skript som setter admin-passordet |
| `bin/sign-agent.sh` | Signerer agentskriptene – kjøres på en maskin du stoler på, ikke på portalen (se [Signerte agentoppdateringer](#signerte-agentoppdateringer)) |
| `bin/scan.php` | Kjører sårbarhetsskanningen (nmap + Nuclei). Startes av systemd, aldri av webserveren |
| `deploy/` | Maler for PHP-FPM-pool og logrotate, og `linkportal-dns-sync` for intern DNS. nginx-, DNS- og systemd-oppsett genereres av `install.sh`. |

---

## Funksjoner

Hele portalen – forsiden (Links, Monitor, Tools), Admin og Security – er **bare på engelsk**, og det samme er agentene (v13) og «What's new» (CHANGELOG.md). Denne README-en er fortsatt på norsk, men knapper og menyer står med de engelske navnene.

| Fane | Innhold |
|---|---|
| **Overview** (forsiden) | Widgets i et rutenett: **Quick Launch** øverst i et 6-kolonners bento-rutenett for lenkene som er stjernemerket under **Links** (med live prikk og svartid), **Locations & Site-to-Site VPN Map** i full bredde med horisontale hub-/peer-kort, stiplede IPsec-linjer og automatisk UniFi-klienttall/enhetshelse når FortiGate er koblet til et site (også speilet i topplinja og sidemenyen), ett kort per FortiGate (CPU- og minneringer, IPsec, SD-WAN, sesjoner, HA og synk, oppetid, WAN-trafikkgraf og én brikke per WAN-grensesnitt, og Starlink-telemetri med et lite himmelkart når det finnes – oppdateres hvert 10. sekund), **UniFi Fleet** med helsestolper per site, **Services** (oppe / tjeneste nede / helt nede / svartid – klikk for filter), **Needs Attention** (samlet oversikt over FortiOS NVD, UniFi-fastvare, EOL, CISA KEV og frakoblede agenter) – lenkene selv ligger under **Links**, og brannmurer, UniFi/Meraki-sites og Synology/Proxmox vises bare når de er stjernemerket i **Fleet**. Se [Tilpasse forsiden](#tilpasse-forsiden). Bruk site-velgeren i topplinja for å filtrere Quick Launch, VPN-kart, FortiGate, lenker (også på Links) og Monitor-topologi på ett sted (*Home / Cabin / Apartment*) eller se alt samlet. |
| **Links** | Alle lenker gruppert per kunde/site, med søk, live status og redigering (når siden er ulåst). **★** på en lenke legger den i **Quick Launch** på forsiden – resten ligger bare her, så forsiden holdes ryddig. Stjernen virker også når siden er låst, som ★ i Fleet. Filtrer på **★ On Overview** for å se hva som vises på forsiden. Klikk på statusrutene (Up/Warning/Down) på forsiden for å åpne Links filtrert på den statusen. |
| **Fleet** | Alt utstyr fra alle plattformene i én liste: FortiGate (med Starlink, FortiSwitch og FortiAP), UniFi-sites, Meraki-nettverk, Synology og Proxmox. Søk på navn, site, IP eller modell, filtrer på plattform (også **✦ Starlink**), **Issues** eller **On Overview**, og klikk en rad for detaljvinduet. **★** bestemmer hva som vises på forsiden. Se [Fleet og forsiden](#fleet-og-forsiden). |
| **Monitor & Map** | Overvåking som kjøres fra serveren hvert minutt: alle lenker, tjenester valgt fra nettverksskannet og egne sjekker. **Live Dependency Topology** tegner et kompakt ovenfra-og-ned-avhengighetstre øverst med **All / Only issues**-bryter slik at den integrerte **Monitor Table** (med søk, filter og **Manage**) alltid er synlig under – klikk på en node eller rad for å åpne detaljvinduet med `Min / Avg / Max`-statistikk, klikkbar og fargekodet `Parent:`-brikke, 1-klikks **Mute 1h** (for innloggede) og **Activity & Events**. Tabellene er gruppert per lenkegruppe (UniFi per site) med status, svartid, oppetidsstolper (24 t / 14 d) og grafer. **Starlink** ligger som eget punkt i venstremenyen (med rammeløs topplinje, tidsvalg og **Recent Outages & Events**-logg) når minst én FortiGate har Starlink, med timeskalender for utfall og hindringer (30/90 d) og en **WAN failover**-tidslinje. **Incidents** samler samtidige og avhengige utfall til én hendelse med rotårsak, tidslinje og MTTR. Se [Overvåking](#overvåking-monitor). |
| **NetOps & Tools** | Alle verktøyene samlet, med en gruppert meny til venstre og «Finn verktøy …»: **Nettverk** (portskanner for CIDR og område, ping med tap og jitter, DNS) · **Kalkulatorer** (VLSM, IP-oppslag og summering av nett, maske/wildcard/ACL for Cisco og FortiGate, MAC-formatering og produsent) · **E-post og sertifikater** (MX, SPF med telling av oppslag, DMARC, DKIM; SSL for én vert; SSL-oversikt over alle https-lenker) · **Annet** (passord/PSK, og config-diff side om side med markering av endrede ord – kan ignorere FortiOS-støy som header, `set uuid` og `ENC`-hemmeligheter, og kopiere som unified diff). Adressen viser verktøyet (`#tools/vlsm`), så du kan bokmerke det. |

**På telefon** ligger hovedmenyen nederst: *Overview*, *Monitor*, *Search*, *Servers* og *More*, som åpner hele menyen. I Admin velger du side i en nedtrekksliste.

**Utseende og navigasjon (2.0):** «Obsidian Slate» med felles venstre **App-Rail** (med versjonsbrikke, **DNS**-snarvei når PowerDNS er aktivert, og 3-linjers telemetri nederst) og slank topplinje på tvers av **Overview**, **Monitor & Map**, **Starlink**, **NetOps & Tools**, **Security & EOL** og **Admin**. Sidemenyen kan kollapses til ikonfelt på desktop (huskes i nettleseren) og åpnes som skuff på mobil. Klikk på FortiGate-, UniFi- eller Monitor-rader åpner sentrerte detaljvinduer (fullskjerm på mobil). Trykk **TV Mode** oppe til høyre (eller tast `T`, eventuelt `?tv=1` / `#kiosk`) for wallboard-modus i full bredde med diskret klokke, valgfri **Auto-rotate 30s**-karusell (Overview → Monitor → Starlink) og **Exit TV mode** (`Esc`). I **Security & EOL → Overview** står **Security Posture** side om side med **Open Findings Trend (90 days)**, fulgt av **Sources, MTTR & Agents**, **Upcoming EOL**-nedtelling og et samlet to-linjers **Under the hood · System status**-banner nederst (lenket rett til **Admin → Status**). Uinnloggede sider (`Overview` og innloggingen på `Admin`) eksponerer ikke intern status, DNS-snarvei eller agent-telemetri. Alt er ren CSS og SVG/canvas uten inline-stil eller eksterne biblioteker, så den strenge CSP-en gjelder fortsatt, og oppgraderinger fungerer uendret med `git pull && sudo ./install.sh`. Bytt mellom mørk og lys modus med knappen øverst til høyre.

Lagring er beskyttet mot samtidige endringer: har lista blitt endret i en annen fane eller av en annen bruker, avvises lagringen. Lista lastes da på nytt, og ingenting overskrives.

### Hurtigsøk og hurtigtaster

Åpne søket med **Ctrl+K** (⌘K på Mac), **/** eller forstørrelsesglasset øverst. Det finnes på alle sider, også i Security og Admin, og fyller skjermen på mobil.

- **Dette finner det:** maskiner med agent, alt i Fleet, egne sjekker, nettsteder med webtrafikk, lenker, alle sider i Security og Admin, og verktøyene. Du kan søke på navn, IP-adresse, kunde og modell, og kombinere ord («check web01»).
- **Handlinger:** *Check now* og *Ping from* en maskin. *Updates and restart* åpner maskinsiden, der du velger og bekrefter som før. Den vises bare når handlinger er slått på på maskinen.
- **IP-adresse eller domene:** søket foreslår ping, DNS, portskann og sertifikatsjekk. Feltet fylles ut, men du starter testen selv.
- **Recent:** det du åpnet sist, ligger øverst. Det lagres bare i nettleseren.
- **Innsyn:** maskiner og nettsteder vises bare når du er logget inn i Admin. Uten innlogging finner søket det samme som allerede vises i Links, Fleet og Monitor.

| Tast | Gjør |
|---|---|
| `/` eller `Ctrl+K` | Åpner søket |
| `G` og så `O` `L` `F` `A` `M` `I` `T` `S` `D` | Overview, Links, Fleet, Servers & Agents, Monitor, Incidents, Tools, Security, Admin |
| `T` | TV-modus |
| `?` | Viser alle hurtigtastene. Her kan du også slå av enkelttastene i nettleseren |
| `Shift+Enter` i søket | Kopierer adressen til en lenke |

Kalkulatorene og verktøyene har hver sin undermeny, slik at bare ett verktøy vises om gangen. Valgt fane står i adressen (f.eks. `#tools/ping`), så den beholdes når du laster siden på nytt.

### Tilpasse forsiden

**Customize** på forsiden åpner en liste som virker likt på telefon og PC. Det du velger, gjelder for alle som bruker portalen.

- **Sections:** rekkefølgen på *Status*, *Quick buttons*, *Quick Launch* og *Cards*. De tre første kan også skjules.
- **Quick buttons:** inntil 12 egne knapper. Ingen vises før du legger til noen. **Add button** åpner hurtigsøket, og der kan du velge en maskin, en handling (*Check now*, *Ping from*), et verktøy, en lenke, utstyr eller en side. Knapper til maskiner og nettsteder vises bare når du er logget inn i Admin.
- **Cards:** rekkefølge og hva som vises. På PC gir **Move and resize on the page** flere valg, se under.

**Hva** som vises styres med stjerner: lenker med **★ under Links** (Quick Launch), og brannmurer, UniFi/Meraki-sites og Synology/Proxmox med **★ i Fleet**. Lenkegrupper legges ikke lenger på forsiden (tidligere lagrede plasseringer for dem ignoreres). **Hvordan** det ser ut (rekkefølge, bredde, kompakt, skjult) tilpasses slik:

Slik virker **Move and resize on the page** på PC:

- **Flytt:** dra et kort dit du vil ha det, eller bruk pilene ‹ ›.
- **Størrelse:** dra i håndtaket nede til høyre. Bredden snapper til kolonner (2–12 av 12), høyden er fri, og innholdet scroller hvis kortet blir lavere enn innholdet. Dobbeltklikk på håndtaket eller trykk «↕ auto» for automatisk høyde. Knappene ¼, ⅓, ½, ⅔ og 1/1 gir raske bredder. På smale skjermer legger kortene seg under hverandre med automatisk høyde.
- **Kompakt:** brannmur- og tjenestekortene kan vises uten graf og grensesnitt.
- **Skjul:** skjulte kort ligger i linja øverst og kan hentes fram igjen.
- **Reset** setter kortene tilbake til standard. **Reset everything** i lista tar også seksjonene og knappene.

Kortene pakkes som murstein, så korte kort fyller hullene under lange. Brannmur-, tjeneste- og site-kort på samme rad blir like høye. Oppsettet lagres på serveren (`settings.json`), så det er likt på alle enheter og kommer med i backupen. Nye kunder og brannmurer legges til bakerst.

### Lås

Hengelåsen øverst bestemmer om lenkene kan endres. Er den låst, vises verken **Ny lenke**, **Rediger** eller **Slett**. Kopiering virker alltid. Låsen er en sperre mot uhell, ikke tilgangskontroll. Tilgangen styres av basic auth og IP-begrensning i nginx (se under). Om siden skal være låst når den åpnes, velger du i **Admin → Settings**.

### Admin

`admin.php` krever appens eget admin-passord, som settes under installasjonen.

- **Tekster** (Settings → UI texts & labels): alle menyer, knapper og overskrifter på forsiden kan få egen tekst. Tomt felt gir standardteksten (engelsk). Har du lagret egne norske tekster fra før, vises de fortsatt – tøm feltene for å få engelsk.
- **Innstillinger:** sidetittel og undertittel, intervall for statussjekk, om siden er låst og om live status er på når den åpnes, og bytte av admin-passord.
- **FortiGate:** legg til brannmurer med SNMPv3-bruker (authPriv: SHA256/SHA512 + AES), test tilkoblingen og velg hvilke grensesnitt som vises. Siden viser også FortiOS-kommandoene som trengs. Passordene lagres bare på serveren (`fortigate.json`, 600) og sendes aldri til nettleseren.
- **Overvåking:** hva som overvåkes i Monitor & Map – alle lenker (kan slås av), tjenester fra nettverksskannet og egne sjekker – og når noe regnes som nede og skal varsles. Se [Overvåking](#overvåking-monitor).
- **Systemlogg:** endringer gjort i admin og Sikkerhet (med IP, og brukernavnet når nginx basic auth brukes – «by erik (10.0.0.5)»), innlogginger og feilede forsøk, og meldinger fra jobbene: nettverksskann, agentrapporter og avviste agenter, FortiGate-hendelser (SD-WAN, VPN, HA, Starlink, svarer ikke), synk/KEV/EPSS/varsler fra Sikkerhet, overvåking (nede/oppe) og installasjoner. Filtrer på kilde, nivå, periode og tekst; nye linjer dukker opp av seg selv. Lagres som én JSON-linje per hendelse i `/var/lib/linkportal/log/` (skanneren i `/var/lib/linkportal-scan/log/`) og ryddes etter 30 dager. Passord, nøkler og notater skrives aldri til loggen.
- **Status:** alt som går av seg selv under panseret, på én side. **Scheduled jobs** viser hver jobb (overvåking, FortiGate, UniFi, Sikkerhet, skann, backup, DNS-synk, sertifikat) med tidsplan, siste kjøring og hvor lang tid den tok, neste kjøring, resultatet, og den nyeste advarselen fra systemloggen det siste døgnet. **Services** viser det som kjører hele tiden (nginx, PHP-FPM, PowerDNS) med tilstand, oppetid, minne og omstarter. **Under the hood** viser versjon, PHP, ledig disk, databasestørrelse, siste backup, når sertifikatet går ut og hvor mange agenter som er på nett. En rød prikk på **Status** i menyen betyr at noe har feilet, gul at noe bør sjekkes (f.eks. en timer som ikke er slått på og stopper ved omstart). Siden oppdaterer seg hvert minutt. Dataene samles av `linkportal-status.timer`, som kjører `systemctl show` som portalbrukeren hvert minutt (bare lesing) – webserveren får ikke kjøre kommandoer selv.
- **What's new (Hva er nytt):** endringene i grove trekk, fra `CHANGELOG.md`. Åpnes ved å klikke på versjonsnummeret nederst i sidemenyen. En prikk der viser at det har kommet en ny versjon siden du så sist.
- **Hjelp:** små **?**-knapper ved valg og knapper som ikke sier seg selv – klikk for forklaring.
- **Sårbarheter** har flyttet til egen side: **Security & EOL** i sidemenyen. Se [Sikkerhet-siden](#sikkerhet-siden).
- **DNS** (når intern DNS er installert): legg til og slett soner, legg inn A- og CNAME-poster, og test oppslag mot DNS-serveren. Se [Intern DNS](#intern-dns).
- **Data:** eksport og import av lenker (lim inn JSON, også fra den gamle portalen), gjenoppretting fra backup, full backup, kopi til en annen maskin (se [Data og backup](#data-og-backup)) og oppdatering av MAC-produsentlisten.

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
| `openssh-client` | Kopi av backupen til en annen maskin (`sftp`) | Hvis `sftp` mangler |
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
| Internt nett uten offentlig DNS ⭐ | `--tls selfsigned` (portalens egen CA, se under) |
| Eget sertifikat | `--tls custom --cert /etc/ssl/... --key /etc/ssl/...` |
| Cloudflare, Full (strict) ⭐ | `--proxy cloudflare --tls custom --cert … --key …` |
| Cloudflare, Flexible | `--proxy cloudflare --tls none` |
| Annen proxy / load balancer | `--proxy other --trusted-proxies "10.0.0.5"` |

Bak proxy hentes ekte klient-IP fra proxyen, og trafikk som går utenom proxyen, avvises (origin-lås). Slå av låsen med `--no-origin-lock`.

### Selvsignert sertifikat (`--tls selfsigned`)

For en portal på et internt nett der Let's Encrypt ikke kommer til. `install.sh` lager:

- **En egen CA** for portalen (`/etc/linkportal/tls/ca.crt` og `ca.key`, bare root, 10 år). CA-en er **navnebegrenset** (X.509 Name Constraints) til portalens domene og IP-er. Selv om en maskin stoler på den, kan den ikke brukes til å utgi seg for andre nettsteder.
- **Et serversertifikat** for domenet, serverens IPv4-adresser og navnene i `--tls-san` (825 dager). `linkportal-tls-renew.timer` sjekker hver uke og fornyer 60 dager før utløp, med samme CA, så agentene merker ingenting.
- Den offentlige delen av CA-en ligger på `https://PORTAL/agent/linkportal-ca.crt`, og fingeravtrykket vises i **Security → Agents → Legg til agent**.

```bash
sudo ./install.sh --tls selfsigned                              # domenet + serverens IP-er
sudo ./install.sh --tls selfsigned --tls-san "portal,10.20.0.5"  # flere navn/IP-er
```

- **Agenter:** installasjonskommandoene henter CA-en, sjekker fingeravtrykket og bruker den til å sjekke sertifikatet, uten `--insecure`.
  - Linux lagrer CA-en bare for agenten (`/etc/linkportal-agent-ca.crt`).
  - Windows legger den i «Klarerte rotsertifiseringsinstanser», fordi PowerShell 5.1 ikke kan bruke en egen CA på annen måte. Navnebegrensningen gjør dette trygt.
- **Nettleseren:** last ned CA-en fra «Add agent» og importer den, så får du grønn hengelås. Hvordan står i ?-hjelpen ved lenken. Med selvsignert settes ikke HSTS, så du kan klikke deg forbi advarselen før CA-en er importert.
- **Nytt navn eller ny IP senere:** kjør `install.sh --tls selfsigned --tls-san …` på nytt. Dekker den gamle CA-en ikke det nye navnet, lages en ny CA, og agentene må installeres på nytt med den nye kommandoen.

### Alle flagg

| Flagg | Betydning |
|---|---|
| `--check` | Kjør alle kontroller og vis planen – **endrer ingenting** |
| `-y`, `--yes` | Ikke spør om bekreftelse (påkrevd ved ikke-interaktiv kjøring) |
| `--domain NAVN` | Domenet |
| `--tls letsencrypt\|selfsigned\|custom\|none` | SSL-valg |
| `--tls-san LISTE` | Ekstra navn/IP-er i det selvsignerte sertifikatet |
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
| `--scanner` / `--no-scanner` | Installer / fjern sårbarhetsskanneren |
| `--agent-allow LISTE` | Ekstra IP-begrensning i nginx for agent-endepunktet. Vanligvis styrer du dette i **Security → Agents → Tillatte nett** i stedet (se [Agenter](#agenter)) |
| `--backup-dir MAPPE` | Hvor den daglige backupen legges (standard `/var/backups/linkportal`) |
| `--backup-keep N` | Hvor mange daglige backuper som beholdes (standard 14) |
| `--backup-pass-file FIL` | Passfrase for kryptert backup (ved oppsett: kopieres til `/etc/linkportal-backup.pass`; ved `--restore`: brukes til å dekryptere) |
| `--no-backup` | Ingen daglig backup (fjerner timeren) |
| `--restore FIL` | Gjenopprett datamappen fra en full backup (`.tar.gz` eller `.tar.gz.enc`) – se [Data og backup](#data-og-backup) |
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
| Data | `/var/lib/linkportal` (750, `linkportal`): `links.json`, `settings.json`, `backups/`, `sessions/`, `oui.csv`, og etter hvert agenter, overvåking, Sikkerhet, FortiGate-historikk og systemlogg (`log/`) |
| PHP-FPM | Egen pool med `open_basedir`. `exec` er på, fordi ping og nslookup trenger den. `shell_exec`, `system`, `proc_open`, `popen` o.l. er av. Det samme er `display_errors`, `allow_url_fopen` og filopplasting. |
| nginx | Egen fil `sites-available/linkportal`. **Bare** `index.php`, `api.php`, `admin.php`, `security.php`, `agent.php`, `/agent-wait` (og agentskriptene og CA-en ved selvsignert), `style.css`, `app.js`, `theme.js`, `vendor/diff.min.js`, `manifest.webmanifest` og app-ikonene kan nås, og alt annet gir 404. App-ikonene (bare bilder) hentes uten basic auth, fordi telefonen ikke logger inn når den lager ikonet. Sikkerhetsheadere og HSTS (ved SSL), rate limiting på API og admin, og access-logg uten query-string. |
| Basic auth | `/etc/nginx/linkportal.htpasswd` (SHA-512, root:www-data 640) |
| Logrotate | `/etc/logrotate.d/linkportal` for PHP-feilloggen |
| systemd-timere | `linkportal-mon.timer` (overvåking, hvert minutt), `linkportal-status.timer` (status til Admin → Status, hvert minutt), `linkportal-fgt.timer` (FortiGate, hvert minutt), `linkportal-unifi.timer` (UniFi, hvert minutt – henter etter intervallet i Admin → UniFi), `linkportal-backup.timer` (full backup, hver natt), `linkportal-offsite.timer` (kopi til en annen maskin, hver natt – gjør ingenting før det er slått på i Admin → Data), `linkportal-sec.timer` (Sikkerhet, hver time, og nettjenestene én gang i døgnet), `linkportal-tls-renew.timer` (bare med `--tls selfsigned`, hver uke) og skannerens timere (bare med `--scanner`). Se alle med `systemctl list-timers 'linkportal-*'`. |
| systemd-tjeneste | `linkportal-wait.service` holder linjen til agentene åpen. Den kjører som portalens bruker, uten nettverk, og nås bare av nginx over `/run/linkportal-wait/wait.sock` (mappa lages av `/etc/tmpfiles.d/linkportal-wait.conf`). |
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
- **SSL for interne navn:** Let's Encrypt via HTTP virker ikke, fordi navnene ikke kan nås utenfra. Bruk `--tls selfsigned`, eller et wildcard-sertifikat (DNS-01, f.eks. via Cloudflare) med `--tls custom`.
- **Avinstallering:** `--no-dns` eller `--uninstall` fjerner tjenester og oppsett, men beholder sonene i `/var/lib/powerdns/linkportal.sqlite3` (`--purge` sletter dem). Pakkene avinstalleres ikke.
- **Test i en VM først**, for eksempel en ren Ubuntu i Proxmox med en VPN-klient, før du tar det i bruk på den delte serveren.

---

## FortiGate via SNMPv3

Portalen henter data direkte fra FortiGate med SNMPv3 (bare lesing). `install.sh` installerer `php-snmp` for PHP-versjonen portalen bruker.

På FortiGate (vises også i **Admin → FortiGate**):

```
config system snmp sysinfo
    set status enable
end
config system snmp user
    edit "linkportal"
        set queries enable
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd <autentiseringspassord>
        set priv-proto aes
        set priv-pwd <krypteringspassord>
    next
end
config system interface
    edit "internal"
        append allowaccess snmp
    next
end
```

Tillat SNMP bare på grensesnittet portalserveren når FortiGate gjennom. Begrens gjerne med en local-in-policy til portalserverens IP. Svarene caches i 8 sekunder, så flere åpne faner gir ikke mer SNMP-trafikk. En enhet som ikke svarer, vises med rødt kort og feilmelding.

### Detaljer og historikk

Klikk på et brannmurkort for detaljvinduet:

- Tilgjengelighet, trafikk inn og ut (snitt og topp), CPU, minne og oppetid for valgt periode: 1 t, 6 t, 24 t eller 7 d.
- **Synkronisert tidsmarkør:** hold musa over et tidspunkt i én graf, så vises streken og verdiene for samme tidspunkt i alle grafene – nyttig for å se om en trafikktopp hang sammen med CPU, et VPN-brudd eller Starlink. Det samme gjelder i UniFi- og Monitor-detaljene.
- Grafer for trafikk (sum WAN eller ett og ett grensesnitt), CPU og minne, sesjoner, nye sesjoner per sekund og VPN-tunneler, og for SD-WAN og Starlink når de finnes (se under). Hold musa over for verdier. Perioder uten svar er markert rødt.
- **Hendelser:** enheten svarer ikke / svarer igjen, VPN-tunnel nede/oppe, grensesnitt nede/oppe, omstart, ny FortiOS-versjon, HA ute av synk og høy CPU (≥ 90 %).
- Alle grensesnitt med hastighet og trafikk, alle IPsec-tunneler og HA-medlemmer.

Historikken samles av `linkportal-fgt.timer` (systemd, hvert minutt, kjører som portalens bruker) uavhengig av om noen har siden åpen. Hver brannmur hentes i sin egen prosess, parallelt (inntil 8 samtidig), så noen få som ikke svarer ikke forsinker de andre. En brannmur som ikke er ferdig etter 48 sekunder, stoppes og logges. Den lagres i 7 dager i `/var/lib/linkportal/fgt-hist/` (rundt 1–2 MB per brannmur).

### FortiSwitch og FortiAP

Svitsjer og aksesspunkter som FortiGate styrer (FortiLink og den innebygde trådløskontrolleren), leses over **den samme SNMPv3-brukeren** – ingen ekstra nøkkel eller oppsett på brannmuren. `linkportal-fgt.timer` henter dem én gang i minuttet sammen med resten og lagrer dem i `fgt-hist/<id>/fabric.json`; forsiden leser bare filen, så oppdateringen hvert 10. sekund gir ingen ekstra SNMP-trafikk.

- **Hva som leses:** FortiSwitch fra `fgSwDeviceTable` (navn, serienummer, plattform og fastvare, IP, status, autorisert, CPU og minne – FortiOS 6.4+) og porttabellen `fgSwPortTable` (oppe/nede, hastighet og PoE-effekt per port – FortiOS 7.0.1+). FortiAP fra `fgWcWtpConfigWtpTable` (navn og plassering) og `fgWcWtpSessionTable` (modell, IP, fastvare, CAPWAP-status, antall Wi-Fi-klienter, oppetid, CPU og minne).
- **Brannmurkortet:** en rad med `FortiSwitch 2/2 · FortiAP 3/3 · 29 clients` når noe er tilkoblet (rød når noe er nede).
- **Detaljvinduet:** tabeller for svitsjer (med et lite portkart – grønn = oppe, gul kant = PoE) og AP-er, og **Open in Monitor**.
- **Hendelser:** «FortiSwitch … went offline / is online again», «FortiAP …», ny enhet, ny fastvare og «was removed from the FortiGate» – i hendelseslisten, systemloggen og som nettverkshendelser i **Incidents**.
- **Overvåking:** FortiGate-en (svarer på SNMP) blir en egen sjekk, og hver autoriserte svitsj og hver AP som har vært tilkoblet, blir sjekker med FortiGate-en som forelder – svarer ikke FortiGate-en, blir de *Unreachable* i stedet for å sende hvert sitt varsel. Velg under **Admin → FortiGate → Display → Add to Monitoring** (alt / bare FortiGate og FortiSwitch / ingenting). Enkeltenheter slås av i Monitoring som andre automatiske sjekker. I et vedlikeholdsvindu dekker `fortinet` eller FortiGate-ens navn dem.
- **Sikkerhet:** svitsjene og AP-ene registreres i enhetsoversikten med modell, serienummer og fastvare (kilden FortiOS, som krever at FortiOS-feeden eller EOL er slått på).
- **Robusthet:** en tom tabell (for eksempel et tidsavbrudd midt i en SNMP-walk) godtas først etter 5 målinger på rad; frem til da beholdes forrige liste og Monitoring hopper over enhetene, så det kommer ikke falske «fjernet»-varsler. AP-er som bare er konfigurert, men aldri har vært tilkoblet, vises som *not connected* og overvåkes ikke.
- **Merk:** plattformen for FortiSwitch er koden fra fastvarestrengen (f.eks. `S124FP`), fordi tabellen ikke oppgir modellnavnet direkte. Navnet er switch-ID-en slik den står i FortiGate (som standard serienummeret).

### SD-WAN-helsesjekker

Bruker brannmuren SD-WAN med helsesjekker (Performance SLA), hentes forsinkelse, jitter, pakketap og status per WAN-medlem over den samme SNMPv3-tilkoblingen (`fgVWLHealthCheckLinkTable`). Det trengs ingen ekstra oppsett.

- På kortet står forsinkelse og tap ved hvert grensesnitt, i gult ved ≥ 2 % tap eller > 150 ms, og i rødt når medlemmet er nede.
- I detaljvinduet finnes en tabell over alle helsesjekker, og grafer for forsinkelse og pakketap per WAN.
- Hendelser: «SD-WAN: wan2 er nede», «pakketap 6 %» (fra ≥ 5 %, normalt igjen under 2 %).

### Starlink

Huk av **Starlink bak denne brannmuren** på enheten i **Admin → FortiGate**. Portalen henter da telemetri direkte fra parabolen hvert minutt, og hvert 10. sekund når forsiden er åpen:

- **Status:** tilkoblet, hindret eller ute (med årsak: hindring, ingen satellitt, oppstart, varme …), programvare, maskinvare og oppetid.
- **Ytelse:** ping og pakketap mot Starlink, og trafikk ned og opp målt av parabolen.
- **Hindringer:** andel av himmelen som er blokkert, om noe blokkerer akkurat nå, og et **himmelkart** i detaljvinduet som viser hvor hindringene står.
- **Varsler:** varme, snøsmelting, motorer, mast ikke i lodd, treg ethernet, roaming og mer.
- **GPS:** gyldig posisjon og antall satellitter.
- **Hendelser:** ute/tilkoblet igjen, hindret/fri sikt, nye og borte varsler, ny programvare og omstart av parabolen.

**På forsiden** får brannmurkortet et panel «Starlink telemetry»: status, ping, blokkert andel, ned/opp, GPS-satellitter, failover (de andre SD-WAN-medlemmene, f.eks. fiber eller 4G, og om de er oppe) og en liten jordklode med himmelkartet. Kartet hentes fra parabolen høyst hvert 10. minutt, nedskaleres til 32×32 og lagres i `sl-map-<id>.json`, så forsidens oppdatering hvert 10. sekund forblir lett. Panelet skjules når kortet er i kompakt modus. I detaljvinduet står Starlink-grafene til venstre og himmelkartet som en stor, glødende jordklode til høyre: høydegrader (75°, 45°, 30°, 15°), kompass, blokkerte felt i glødende rødt med en merkelapp (retning, andel og høyde), en grønn prikk der parabolen peker (azimut/elevasjon), og under kloden antall GPS-satellitter, azimut, elevasjon og hvor stor del av himmelen som er klar. Kartet tegnes på samme måte som på parabolens egen statusside (samme matematikk som Starlink-appen): 6500 punkter jevnt fordelt over himmelen, sett ovenfra som en kule. Grått = ingen data, hvitt = parabolen har sett satellitter der (de faktiske sporene), rødt = blokkert. Kartet dekker himmelen ut til `max_theta` (80° fra senit når parabolen ikke oppgir noe), og vris riktig også når parabolen leverer kartet i sitt eget retningssystem. Merkelappen viser den største hindringen. Under kloden viser **Rotation** og **Tilt** hvor parabolen peker (oransje strek) og målet (grå kile), og om den er «aligned» etter Starlink-appens regler: innenfor 5° av målet, ønsket høyde høyst 70°. Feltnumrene (AlignmentStats = felt 1027, ønsket retning i felt 8 og 9) er hentet fra Starlink-appens egne protobuf-definisjoner. Miniatyren på kortet bruker det samme, med 64×64 ruter.

**Oppsett på FortiGate:** alle paraboler har adressen 192.168.100.1. Portalen når derfor parabolen via en port på brannmuren: en VIP på `internal` port 9201 → 192.168.100.1:9201, og en regel som bare slipper portalserveren gjennom til wan2. Ferdige kommandoer står i Admin → FortiGate. Standard er gRPC-web på port 9201. Port 9200 (gRPC over HTTP/2) kan også brukes.

**Om tolkningen:** Starlink har ikke dokumentert dette API-et. Feltene er tolket ut fra det fellesskapet har funnet ut (bl.a. starlink-grpc-tools). **Test Starlink** viser både tolket status og hele det rå svaret, så feltene kan justeres hvis en firmware endrer dem. PHP trenger ingen ekstra utvidelser, fordi protobuf og gRPC-web gjøres i `starlink.php`.

Hentes: sysName, FortiOS-versjon, serienummer, oppetid, CPU, minne, disk, sesjoner og sesjoner/s, HA-modus og medlemmer med synkstatus, IPsec-tunneler (fase 1, oppe/nede) og 64-bits trafikktellere per grensesnitt (`ifHCInOctets`/`ifHCOutOctets`). Uten valg i admin vises alle `wan*`-grensesnitt.

---

## Sårbarhetsskanner

Valgfritt. Installeres med `sudo ./install.sh --scanner` (eller svar ja under installasjonen).

- **nmap** finner verter, åpne porter (de 1000 eller 100 vanligste) og versjoner.
- **[Nuclei](https://github.com/projectdiscovery/nuclei)** sjekker det som svarer mot tusenvis av maler for kjente sårbarheter (CVE), feilkonfigurasjon, eksponerte paneler og utdatert programvare. **Malene oppdateres automatisk før hver skanning**, så nye CVE-er kommer med uten at du gjør noe.

Nett, unntak og tidsplan velges i **Sikkerhet → Nettverksskann**. Maks /20 (4096 adresser) per mål, så legg inn flere mål for større nett.

### Omfang og tid

Under **Tidsplan og valg** velger du hvor mye Nuclei skal sjekke:

| Omfang | Hva | Typisk tid |
|---|---|---|
| **Kjente sårbarheter** (standard) | maler merket `cve`, `kev` (CISA), `vuln`, `exposure` og `misconfig` | 5–20 min |
| **Smart** | finner teknologien på hver webport og kjører bare maler for den (`-as`) | ofte under 5 min |
| **Alt** | alle maler fra lav alvorlighet og opp (~15 000) | kan ta flere timer med mange porter |

Mens skanningen går, viser siden fase, prosent, ca. gjenstående tid og hvor mange forespørsler Nuclei har gjort av totalt. Med **■ Stopp** avsluttes den innen et sekund, og resultatene fra forrige fullførte skanning beholdes.

### Skånsom som standard

- Ingen maler merket `dos`, `fuzz`, `intrusive` eller `bruteforce`. Test av standardpassord (`default-login`) er av, fordi det kan låse kontoer. Det kan slås på under **Sikkerhet → Nettverksskann**.
- Nuclei kjører med `-ni`: ingen tilbakekall til eksterne OAST-tjenester (interactsh). Ingenting om nettet ditt sendes ut.
- Hastigheten er begrenset (standard 300 pakker/s i nmap, maks 150 forespørsler/s i Nuclei).
- Skanningen kjører med `nice` og idle-I/O, og har et minnetak på 1,5 GB.

### Hva skriptet setter opp

| Hva | Detaljer |
|---|---|
| `nmap`, `unzip` | fra apt |
| `/usr/local/lib/linkportal/bin/nuclei` | lastes ned fra GitHub, SHA256-sjekksummen kontrolleres. Ny versjon: kjør `install.sh` på nytt |
| Systembruker `linkportal-scan` | ingen innlogging. Får `CAP_NET_RAW`/`CAP_NET_ADMIN` bare mens skanne-tjenesten kjører (ingen setuid) |
| `/var/lib/linkportal-scan` | resultater (`latest.json`, de 20 siste kjøringene i `runs/`), Nuclei-maler og logg. Portalen leser via gruppa `linkportal` |
| `linkportal-scan.service` | kjører `bin/scan.php` med `ProtectSystem=strict`, `NoNewPrivileges` og egen `/tmp` |
| `linkportal-scan.timer` | hvert 15. min: skanner bare hvis tidsplanen sier det. Ingen cron |
| `linkportal-scan-now.path` | «Scan now» i admin skriver en trigger-fil som starter skanningen |

PHP-FPM får aldri kjøre nmap eller Nuclei. Portalen leser bare resultatfilene. Resultatene vises bare i admin. Forsiden viser kun antall funn.

```bash
journalctl -u linkportal-scan -f        # følg en skanning
sudo -u linkportal touch /var/lib/linkportal/scan-now.trigger   # skann nå (samme som knappen)
sudo ./install.sh --no-scanner          # fjern (resultatene beholdes)
```

> Skann bare nett du selv har ansvar for.

---

## Agenter

En liten agent på Linux- og Windows-maskiner samler inn sikkerhetsstatus og sender den til portalen hver time. Agenten trenger ingen ekstra programvare: bare bash og curl/wget på Linux, og PowerShell 5.1 på Windows.

| Hva | Linux (Debian, Ubuntu, RHEL-familien) | Windows (10/11, Server 2016+) |
|---|---|---|
| OS og versjon | `/etc/os-release`, kjerne, oppetid, maskinvare | versjon, bygg (UBR), domene, maskinvare |
| Kjente sårbarheter (CVE) | installerte pakker matches mot [OSV.dev](https://osv.dev) (Debian og Ubuntu) | manglende oppdateringer fra Windows Update, med CVE-ene Microsoft oppgir |
| Oppdateringer | ventende og sikkerhetsoppdateringer (apt/dnf), omstart kreves | manglende KB-er med alvorlighet, omstart kreves |
| Herding | brannmur, SSH root/passord, automatiske oppdateringer, UID 0, kontoer uten passord, telnet/FTP/rsh, diskkryptering | brannmurprofiler, SMBv1, RDP uten NLA, BitLocker, Defender og definisjoner, UAC, gjestekonto |
| Brukere | kontoer med innlogging og sudo/wheel | lokale brukere og medlemmer av Administratorer (også domene) |
| Porter | lyttende TCP/UDP med prosess | lyttende TCP/UDP med prosess |
| Programvare | alle pakker | installerte programmer (register) |

Portalen varsler også når et OS ikke lenger får sikkerhetsoppdateringer, eller når støtten slutter om under 120 dager.

### Installere

Trykk **Legg til agent** i **Security → Agents**. Der ligger kommandoene ferdig utfylt med URL og registreringsnøkkel, og der stiller du inn tillatte nett. Oversikten viser bare maskinene.

```bash
# Linux (root)
curl -fsSL https://portal/agent/linkportal-agent.sh | sudo bash -s -- --install --url https://portal --key NØKKEL
```
```powershell
# Windows (PowerShell som administrator)
iwr https://portal/agent/linkportal-agent.ps1 -UseBasicParsing -OutFile $env:TEMP\lpa.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\lpa.ps1 -Install -Url https://portal -Key NØKKEL
```

- Linux: `/usr/local/sbin/linkportal-agent`, `/etc/linkportal-agent.conf` (600), `linkportal-agent.timer` (hvert minutt; cron hvis systemd mangler), `linkportal-agent-wait.service` (den åpne linjen) og en apt-hook i `/etc/apt/apt.conf.d/99linkportal-agent`.
- Windows: `C:\ProgramData\LinkPortalAgent` (bare SYSTEM og administratorer har tilgang) og de planlagte oppgavene «Link Portal Agent» (hvert 2. minutt), «Link Portal Agent live line» (går hele tiden) og «Link Portal Agent report» (startes av den første), alle som SYSTEM.

### Automatiske oppdateringer på maskinene

Siden til hver agent har kortet **Automatic updates**, og maskinlisten har en kolonne med det samme i kortform (krever agent v15). Portalen leser bare innstillingene og endrer ingenting.

| Status | Betyr |
|---|---|
| **On** | Oppdateringer installeres av seg selv |
| **On, check** | På, men noe er galt: siste kjøring feilet, den har ikke fullført på over to døgn etter planen, sikkerhetskilden mangler, eller oppdateringer er satt på pause |
| **Not installed automatically** (listen: **Manual**) | Maskinen laster bare ned eller varsler |
| **Off** | Slått av, ikke installert, eller timeren går ikke. Årsaken står på kortet |

Kortet viser også hva som dekkes, når det kjører, unntak, siste kjøring, hva som er installert, og om maskinen starter på nytt av seg selv (og en omstart som alt er bestilt).

- **Debian/Ubuntu:** innstillingene leses med `apt-config dump`, altså slik apt selv ser dem. Listen over installerte pakker er bare det unattended-upgrades har gjort, fra apt-historikken for denne og forrige måned.
- **RHEL-familien:** `dnf-automatic`, `dnf5-automatic` og `yum-cron`. Her kan ikke agenten skille automatiske installasjoner fra manuelle, så bare siste kjøring vises.
- **Windows:** gruppepolicy, MDM (Intune), WSUS og maskinens egne innstillinger, og historikken i Windows Update uten antivirusdefinisjoner. Under hver installasjon står programmet som gjorde den. `UpdateOrchestrator` er Windows selv, men brukes også når noen trykker «Check for updates». Et RMM-verktøy som patcher utenom Windows Update, vises ikke.

For å slå på i Ubuntu/Debian: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades`. Automatisk omstart settes i `/etc/apt/apt.conf.d/50unattended-upgrades`:

```
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "03:30";
```

### Helse, containere, endringer og handlinger

Krever agent v16. **Agents** har tre faner: *Machines*, *Containers* og *What changed*.

**Health** måles hver gang agenten tar kontakt (Linux hvert minutt, Windows hvert annet). Du varsles når et problem har vart i 5 minutter, og når det er løst, gjennom kanalene under *Admin → Notifications*. Det vises også under «Needs a look» på forsiden, der navn på maskin og problem er synlig uten innlogging.

| Varsler når | Gul | Rød |
|---|---|---|
| Disk | over 90 % og under 50 GB igjen, eller full innen 14 dager i samme tempo | over 95 % og under 20 GB igjen, eller over 97 % |
| Inoder (Linux) | 90 % | 97 % |
| Minne, CPU/last | over 95 % minne eller CPU, eller last over to ganger antall kjerner, i en halv time | – |
| Tjenester | en systemd-enhet har feilet, eller en Windows-tjeneste med automatisk start stoppet med feil | – |
| Containere | `unhealthy` | starter på nytt hele tiden, eller `dead` |

Prognosen trenger minst fire dager med tall. **Ignore** gjør at en advarsel ikke varsles på den maskinen.

**Containers** viser Docker-containere på Linux. En gang i døgnet spør portalen registeret om samme tagg peker på et nytt image. Den spør bare kjente, offentlige registre (Docker Hub, GitHub, Quay, Microsoft, GitLab m.fl.), og laster ikke ned noe. En fast tagg som `1.27.3` endres sjelden, så nye versjonsnumre oppdages ikke. Portalen trenger utgående HTTPS til registrene.

**What changed** sammenligner hver rapport med den forrige. Tidspunktet er når portalen så endringen, så det kan være opptil en time etter at den skjedde. Dynamiske porter tas ikke med. De siste 500 endringene per maskin beholdes.

**Actions** er av som standard, og kan bare slås på lokalt på maskinen:

```bash
sudo linkportal-agent --actions on      # av igjen: --actions off
```
```powershell
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\LinkPortalAgent\linkportal-agent.ps1" -Actions on
```

- Agenten godtar bare tre ting: installer sikkerhetsoppdateringer, start på nytt (nå eller et klokkeslett i maskinens egen tid) og avbryt omstart. Ingenting fra portalen kjøres som en kommando.
- Det krever HTTPS med sjekket sertifikat, eller at portalen kobler til agenten. Med HTTP eller `--insecure` nekter agenten.
- Hver bestilling varer i 15 minutter og kan bare brukes én gang. Den logges i systemloggen og under *What changed*.
- På Debian/Ubuntu beholdes egne konfigurasjonsfiler, og ingen pakker fjernes. Loggen ligger i `/var/lib/linkportal-agent/action.log`. Maskinen startes ikke på nytt etter installasjonen.
- **Alle som kan logge inn i Security, kan da bruke knappene.** Slå på signerte agentoppdateringer også: uten signering kan en portal på avveie uansett sende ny agentkode til maskinene.

### Åpen linje til agentene

Agenten (v19 og nyere) holder en forbindelse til portalen åpen. Trykker du på noe i portalen, får maskinen beskjed på den linjen og tar kontakt med en gang. Maskinen er da merket **Live**.

- **Ingen porter åpnes på maskinene.** Det er fortsatt agenten som kobler ut til portalen, på samme adresse og port som før.
- **Bare «ta kontakt nå» går over linjen.** Selve bestillingen hentes som ellers via `agent.php`, med de samme kontrollene.
- Forespørselen holdes i 45 sekunder og fornyes. Får agenten ikke holdt linjen, for eksempel bak en streng proxy, spør den hvert minutt som før (Windows: hvert 2. minutt). `sudo linkportal-agent --status` viser det under *Live line*.
- Inntil 900 agenter kan være på linjen samtidig. Resten spør hvert minutt.
- Er portalen bak en annen proxy, må den tillate at `/agent-wait` venter i 60 sekunder på svar.

**Varsel når en server blir borte:** når en maskin har vært av linjen i 3 minutter, varsles du gjennom kanalene under *Admin → Notifications*, og med en gang den er tilbake. Den vises også i *Needs a look*. Tiden (1–60 minutter eller av) velges i **Admin → Notifications → Server offline**. En omstart bestilt i portalen varsles ikke før det har gått 15 minutter, og vanlige Windows-PC-er varsles ikke. **Ignore** under *Health* slår det av for én maskin. Går hele portalen ned, varsles ingenting.

Agenter portalen kobler til, har ikke linjen, men ser etter bestillinger hele tiden og svarer også i løpet av noen sekunder. De varsles som før (*Agent missing for*, i timer).

### Ping og traceroute fra en agent

**NetOps & Tools → Ping & Traceroute → Via agent** kjører testen fra maskinen du velger, for eksempel for å se om en server på et kundenett når en adresse. Krever innlogging og agent v18. Lenken *Ping & traceroute* på siden til en agent åpner verktøyet med maskinen valgt.

- **Ventetid:** testen starter etter et sekund eller to når maskinen er merket **Live** (se [Åpen linje](#åpen-linje-til-agentene)), litt mer på Windows og for agenter portalen kobler til. Uten åpen linje venter den første til agenten spør, altså inntil ett minutt på Linux og to på Windows, og så er maskinen tilkoblet i fem minutter.
- **Traceroute** bruker ICMP. På Linux brukes `traceroute` hvis det er installert, ellers `tracepath`, ellers ping med økende TTL (da vises veien, men ikke svartiden til hvert ledd). Windows trenger ingenting ekstra.
- Et ledd uten svar er vanlig og betyr sjelden feil. Eieren av nettet vises når landdatabasen er lastet ned (se [Webtrafikk](#webtrafikk-web-traffic)).
- De 15 siste testene per maskin beholdes. Hvem som kjørte hva, står i systemloggen.

**Sikkerhet:** testene endrer ingenting, så de krever ikke `--actions on`. Men den som er logget inn, kan se hva maskinene når på sine nett. Agenten godtar bare ping og traceroute mot én adresse eller ett navn, aldri kommandoer eller egne valg, og nekter over HTTP eller uten sjekket sertifikat. Slå det av for godt på en maskin med `sudo linkportal-agent --tests block` (`--tests allow` angrer; Windows: `-Tests block`).

### Webtrafikk (Web traffic)

**Security → Web → Traffic & Map** viser om nettsidene på maskinene med agent er i bruk, feiler eller blir angrepet, og hvor trafikken kommer fra. Krever agent v17. Agenten leser tilgangsloggene til nginx og Apache (Linux) og IIS (Windows).

Det er av som standard. Slå det på per maskin nederst på siden. Første gang tas inntil ett døgn av loggene med, så kurven har innhold etter et par minutter.

| Status | Betyr |
|---|---|
| **Possible attack** | Én adresse med minst 30 innloggingsforsøk på 20 minutter (eller 100 til sammen), minst 20 forsøk på injeksjon, over 600 forespørsler i minuttet fra én adresse, eller svar 200 på en fil som aldri skal ut (`.env`, `.git`, databasekopi) |
| **Failing** | Minst 5 % av forespørslene, og minst 10, ga serverfeil (5xx) siste kvarter |
| **Stopped** | Ingen besøk på en halv time, på et tidspunkt der det har vært trafikk hver dag |
| **Unusual traffic** | Over tre ganger den travleste timen siste to uker, eller et land som ellers ikke er innom, står for over 60 % |
| **In use** / **Quiet** | Besøk siste time / ingen besøk siste time |

Problemer som varer i 5 minutter, varsles som resten av helsen, og kan ignoreres per nettside. *Stopped* og *Unusual traffic* trenger minst tre dager med tall. Leting etter svake punkter (`wp-login`, phpMyAdmin og lignende) vises, men varsles ikke, for det skjer hele døgnet på alt som er åpent mot internett. På forsiden, som kan ses uten innlogging, står bare navnet på nettsiden og hva slags problem det er.

**Drill-ned:** nettside → stolpe i kurven (dag, så time) → land, adresse, side, svarkode eller angrepstype. En adresse kan ses på tvers av alle nettsidene.

**Dette vet den ikke:**

- Den viser forsøk, ikke om de lyktes, og finner ikke angripere som oppfører seg som vanlige besøkende. Portalen blokkerer ingenting; det gjøres i brannmuren.
- Land er som regel riktig, men VPN, Tor og skytjenester skjuler hvor folk er. Bak Cloudflare eller en annen proxy må webserveren logge den ekte adressen. Siden til nettsiden sier fra når det trengs, og viser oppsettet.
- Listene over adresser og sider er de mest aktive per time. Summene er fullstendige.

**Personvern:** besøkendes IP-adresser er personopplysninger.

- Bare sammendrag forlater maskinen, aldri hele logglinjer. Alt etter `?`, brukernavn, nettleser og henvisning sendes aldri, og deler av adressen som ligner nøkler eller e-postadresser byttes med `*`.
- Adresser og sider slettes etter 14 dager (3, 7, 14 eller 30 kan velges), summene uten adresser etter 90. De ligger i `web.db` i datamappen, som **ikke** er med i backupen.
- Agenten nekter med HTTP eller uten sjekket sertifikat. `sudo linkportal-agent --web block` på maskinen gjør at portalen aldri kan slå det på (`--web allow` angrer; Windows: `-Web block`).

**Logger som leses:** agenten finner dem selv fra oppsettet til nginx, Apache og IIS. `sudo linkportal-agent --web show` viser hvilke, og hva som ville blitt sendt. En logg til legges til med `sudo linkportal-agent --web-log NAVN=/sti/access.log` (Linux). Loggen må være i det vanlige formatet («combined») eller W3C for IIS; JSON, Caddy, Traefik og Nginx Proxy Manager støttes ikke.

Svartid finnes i IIS fra før. I nginx og Apache må den legges til i loggformatet. Bytt ut den eksisterende `access_log`- eller `CustomLog`-linjen, ellers skrives hver forespørsel to ganger:

```nginx
log_format portal '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time host=$host';
access_log /var/log/nginx/access.log portal;
```
```apache
LogFormat "%h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\" rtus=%D host=%v" portal
CustomLog /var/log/apache2/access.log portal
```

`host=` skiller nettsider som deler samme logg.

**Belastning:** 83 000 linjer (16 MB) tok under 2 sekunder på testmaskinen, og et vanlig minutt noen hundredeler. Det leses høyst 16 MB i minuttet på Linux, og 60 000 linjer eller 25 sekunder per gang på Windows; resten tas neste gang.

**Land og nettverk** slås opp i databasene *IP to Country Lite* og *IP to ASN Lite* fra [DB-IP](https://db-ip.com) (CC BY 4.0), som lastes ned til `geo/` i datamappen og fornyes hver måned. Ingen adresser sendes ut. Serveren må nå `download.db-ip.com`. Lisensen krever lenken «IP Geolocation by DB-IP» på sidene som bruker dem.

### Når serveren ikke når portalen: portalen kobler til agenten

Vanligvis kontakter agenten portalen. For enkelte servere kan du snu det: agenten lytter på én TCP-port, brannmuren der serveren står sender porten inn til den (NAT), og portalen kobler til hvert minutt, og med en gang når du trykker på noe. Andre agenter berøres ikke.

1. **Security → Agents → Add agent → The portal connects to the agent.** Fyll inn navn, system, adressen portalen skal koble til (offentlig IP eller vertsnavn) og porten (forslag: 28443). «The agent answers only» er adressen *serveren* ser at portalen kommer fra, normalt den offentlige IP-en til nettet portalen står i.
2. **Last ned installasjonsfilen** og kopier den til serveren. Den inneholder agenten og nøkkelen til denne ene serveren, så ikke del den. Den kan bare lastes ned til agenten har svart første gang.
3. **Kjør den på serveren.** Linux: `sudo bash linkportal-agent-NAVN.sh` (krever systemd, OpenSSL 1.1.1+ og gzip; filen sletter seg selv etterpå). Windows, i PowerShell som administrator: `powershell -ExecutionPolicy Bypass -File .\linkportal-agent-NAVN.ps1` (slett filen selv).
4. **Åpne lokalt på serveren.** Windows: installasjonen lager regelen «Link Portal Agent» i Windows-brannmuren. Linux: er ufw eller firewalld på, viser installasjonen kommandoen, men den kjører den ikke.
5. **Lag port-forward i brannmuren**, med bare portalens offentlige adresse som kilde. Trykk så **Test connection**.

Eksempel på FortiGate (bytt ut adresser, grensesnitt og navn):

```
config firewall address
    edit "linkportal"
        set subnet 198.51.100.7 255.255.255.255
    next
end
config firewall service custom
    edit "tcp-28443"
        set tcp-portrange 28443
    next
end
config firewall vip
    edit "linkportal-web01"
        set extip 203.0.113.10
        set extintf "wan1"
        set portforward enable
        set extport 28443
        set mappedip "10.0.0.10"
        set mappedport 28443
    next
end
config firewall policy
    edit 0
        set name "linkportal-web01"
        set srcintf "wan1"
        set dstintf "internal"
        set srcaddr "linkportal"
        set dstaddr "linkportal-web01"
        set action accept
        set schedule "always"
        set service "tcp-28443"
    next
end
```

Flere servere bak samme adresse trenger hver sin port utvendig. Porten på serveren kan være den samme (feltet «Port on the server»).

**Sikkerhet:**
- Hver agent har sin egen tilfeldige 256-bits nøkkel. Portalen lagrer den i `agents.json` (0600), agenten i `/etc/linkportal-agent.conf` (600) eller `C:\ProgramData\LinkPortalAgent`.
- Begge sider beviser at de har nøkkelen (HMAC-SHA256, med et nytt tilfeldig tall hver gang). Innholdet er kryptert med AES-256. Den som ikke har nøkkelen, får ikke noe svar. Protokollen er portalens egen, ikke TLS, og en nøkkel som kommer på avveie, kan også åpne trafikk noen har tatt opp før. Bytt den da med **New install file**.
- Delen som lytter, er en egen liten fil som kjører som brukeren `lpagent` (Windows: LOCAL SERVICE). Den kan ikke lese rapporten, lage en falsk en eller få noe installert. På Linux er den også avskjermet av systemd; i containere der noe av dette ikke finnes, sier installasjonen fra om hva den kjører uten.
- Oppdateringer leveres over samme forbindelse og sjekkes av agenten selv, både med nøkkelen og mot signaturen når du signerer.

**Feilsøking:** siden til agenten viser siste feil fra tilkoblingen. På serveren viser `sudo linkportal-agent --status` om lytteren går, og hvem den har avvist (Windows: `C:\ProgramData\LinkPortalAgentPull\spool\refused.log`).

| Portalen sier | Sjekk |
|---|---|
| `No answer from …` | Port-forward, regelen i brannmuren og den lokale brannmuren på serveren |
| `Connection refused by …` | Kjører agenten, og går port-forward til riktig port på serveren? |
| `… closed the connection without answering` | Er portalens adresse riktig i «The agent answers only»? Er det den siste installasjonsfilen som er kjørt? |
| `The agent answers, but its own job has not run since …` | `systemctl status linkportal-agent.timer` på Linux, oppgaven «Link Portal Agent» på Windows |

**Check now** tar 2–4 minutter her, fordi portalen først må levere beskjeden og så hente rapporten. For å bytte en agent som er installert fra før: legg den til på nytt med dette valget, kjør filen på serveren, og slett den gamle i portalen. For å gå tilbake: kjør den vanlige kommandoen fra «Add agent». Da fjernes lytteren.

### Feilsøking

En agent med åpen linje regnes som borte etter halvannet minutt. Uten linje regnes den som **på nett** når portalen har hørt fra den de siste 10 minuttene. Agenten spør hvert minutt (Windows: annethvert) og sender samtidig versjon, når maskinen startet, siste rapport og siste feil. Full rapport sendes hver time. Omstarter, feil agenten melder og når kontakten kommer tilbake, havner i systemloggen (**Admin → System log**, kilde «Agenter»). Detaljsiden for agenten viser «sist kontakt», «sist rapport», når maskinen startet og siste feil.

**Start alltid med `--status` på maskinen.** Den viser det meste i én oversikt:

**Agentloggen i portalen (fra v11):** hver rapport tar med de siste 80 linjene av agentens egen logg – `journalctl -u linkportal-agent` på Linux (uten systemds start/stopp-linjer for vellykkede kjøringer) og `agent.log` på Windows. Den vises under **Security → Agents → maskinen → Agent log** med de nyeste linjene øverst, og åpnes av seg selv når de siste linjene inneholder en feil. Trykk **Check now** for en fersk kopi. **Check now** (og `linkportal-agent --run`) oppdaterer også pakkelistene først – `apt-get update` eller `dnf --refresh` – hvis det ikke er gjort de siste 10 minuttene. Ellers gjør agenten det bare når listene er over et døgn gamle (apt-daily tar dem vanligvis før det). Windows spør alltid Windows Update direkte. Alt som ligner en token, et passord eller en nøkkel (`token=…`, `password: …`, `Bearer …`), skjules både i agenten og i portalen. Kommer ikke agenten i kontakt i det hele tatt, må loggen fortsatt leses på maskinen (se under).

```bash
sudo /usr/local/sbin/linkportal-agent --status
```

```
Agent        : v16, portal https://portal.example.no (https-pinned)
Timer        : enabled / active
Next         : Tue 2026-12-15 07:31:00 CET
Last run     : Tue 2026-12-15 07:30:04 CET (status 0)
Last report  : 15.12.2026 07:05:41
Last step    : 15.12 07:05:12 – sending report to https://portal.example.no
Contact now  : HTTP 200 OK
```

| Ser du dette | Betyr | Gjør dette |
|---|---|---|
| `Timer: disabled` eller `inactive` | Timeren er ikke slått på og starter ikke etter omstart | `sudo systemctl enable --now linkportal-agent.timer` (fra v4 gjør agenten det selv) |
| `Next:` er tom, eller `systemctl status linkportal-agent.timer` viser `Trigger: n/a` | En kjøring henger, så timeren starter ikke en ny | Se «Agenten henger» under |
| `Contact now: HTTP 000` | Får ikke kontakt med portalen: nett, DNS, brannmur eller sertifikat | `curl -v https://portal/agent/linkportal-agent.sh -o /dev/null` viser hvor det stopper. Ved selvsignert portal: legg til `--cacert /etc/linkportal-agent-ca.crt` |
| `Contact now: HTTP 301/308` | Agenten bruker `http://`, men portalen har fått HTTPS | Kjør installasjonskommandoen fra «Add agent» på nytt |
| `Contact now: HTTP 401` | Agenten er slettet i portalen, eller tokenet er ugyldig | Kjør installasjonskommandoen fra «Add agent» på nytt |
| `Contact now: HTTP 403` | IP-en er ikke blant tillatte nett (f.eks. ny IP etter omstart) | Legg til nettet under **Security → Agents → Add agent → Allowed networks**. Bruker du `--site-allow`, også `install.sh --agent-allow` |
| `Last error: … certificate …` / curl-feil 60 | Sertifikatet godtas ikke (ny CA, eller feil navn) | Kjør installasjonskommandoen på nytt, så hentes portalens CA |
| `Last report` er gammel, men `Contact now` er OK | Rapporten feiler, mens livstegnene kommer frem | `sudo /usr/local/sbin/linkportal-agent --run` viser hvert steg og feilen |

**Agenten henger** («already running» hver gang): en tidligere kjøring står fast. Fra v6 har alle kommandoene agenten kjører, tidsavbrudd. Fra v7 tar agenten selv over en lås som har stått fast i over 30 minutter. Med eldre agenter, eller for å rydde med en gang:

```bash
sudo systemctl kill --signal=KILL linkportal-agent.service   # dreper alt i tjenesten
sudo pkill -9 -f linkportal-agent
sudo fuser -v /run/linkportal-agent.lock                     # viser om noe fortsatt holder låsen (pakken psmisc)
sudo fuser -k -9 /run/linkportal-agent.lock                  # … og stopper det
sudo systemctl reset-failed linkportal-agent.service
sudo systemctl --no-block restart linkportal-agent.timer
sudo /usr/local/sbin/linkportal-agent --run                  # viser hvert steg: machine info, packages, updates …
```

Henger `--run` lenge på samme steg, er det den kommandoen som er treg på maskinen:
- **Oppdateringer:** apt er låst, ofte av unattended-upgrades rett etter omstart, eller pakkekildene svarer ikke.
- **Maskininfo:** DNS (`hostname -f`) eller en nettverksdisk som ikke svarer (`df`).
- **Brukere:** LDAP/SSSD.
- **Herding:** brannmurverktøyene eller `sshd -T`.

Agenten går videre etter tidsavbruddet, og rapporten kommer likevel.

**Andre nyttige kommandoer:**

```bash
systemctl status linkportal-agent.timer linkportal-agent.service --no-pager
journalctl -u linkportal-agent -b --no-pager | tail -30      # det agenten har skrevet siden oppstart
sudo /usr/local/sbin/linkportal-agent --print | less         # rapporten den ville sendt, uten å sende den
sudo cat /etc/linkportal-agent.conf                          # URL og innstillinger (inneholder tokenet – ikke del)
```

**Legge inn nyeste agent for hånd** (f.eks. når en gammel agent ikke klarer å oppdatere seg selv):

```bash
sudo curl -fsS --cacert /etc/linkportal-agent-ca.crt -o /usr/local/sbin/linkportal-agent https://portal/agent/linkportal-agent.sh
sudo chmod 750 /usr/local/sbin/linkportal-agent
sudo /usr/local/sbin/linkportal-agent --setup && sudo /usr/local/sbin/linkportal-agent --run
```

`--cacert` gjelder bare selvsignert portal. Med Let's Encrypt eller eget sertifikat dropper du det.

**Windows:**
- Loggen ligger i `C:\ProgramData\LinkPortalAgent\agent.log`, og den siste feilen i `last-error` i samme mappe.
- Den planlagte oppgaven heter «Link Portal Agent»: `Get-ScheduledTask "Link Portal Agent" | Get-ScheduledTaskInfo` viser siste og neste kjøring.
- Kjør for hånd som administrator med `powershell -ExecutionPolicy Bypass -File C:\ProgramData\LinkPortalAgent\linkportal-agent.ps1 -Run`.

### Kryptering

Agenten krever **HTTPS**.
- **`http://`:** installasjonen stopper med en forklaring, med mindre du legger til `--allow-http` / `-AllowHttp`. Da går token og rapporter i klartekst.
- **Uten HTTPS:** «Add agent» viser en rød advarsel når portalen ikke har HTTPS.
- **Selvsignert portal:** kommandoene sjekker sertifikatet mot portalens CA (se [Selvsignert sertifikat](#selvsignert-sertifikat---tls-selfsigned)).
- **`--insecure` / `-Insecure`:** finnes fortsatt for andre sertifikater maskinen ikke stoler på. Da er trafikken kryptert, men sertifikatet sjekkes ikke.

Agentlisten viser hvordan hver agent snakker med portalen: **HTTP** (rød) eller **Ikke verifisert** (gul). Detaljsiden viser «Tilkobling». Du bytter ved å kjøre installasjonskommandoen på nytt; agenten beholder id-en.

### Signerte agentoppdateringer

Agentene kjører som root/SYSTEM og oppdaterer seg selv fra portalen. Med signering installerer en agent bare en ny versjon som er signert med **din** nøkkel. Da kan verken en kompromittert portal eller et kompromittert repo sende kode til maskinene.

- **Nøkkelen er aldri på portalen.** Kjør `./bin/sign-agent.sh` i repoet på en maskin du stoler på (f.eks. Mac-en). Første gang lages en RSA-3072-nøkkel i `~/.linkportal-signing/` (eller `$LINKPORTAL_SIGN_DIR`). **Ta backup av den** – uten den kan du ikke signere nye agentversjoner.
- Skriptet skriver `agent/signing-pub.pem`, `agent/signing-pub.xml` og `agent/*.sig`. Commit og push dem, og kjør `git pull && sudo ./install.sh` på portalen som vanlig. `*.key` står i `.gitignore`.
- **Hver gang agentene endres** (ny versjon), må de signeres på nytt før du deployer. Stemmer ikke signaturene, sier install.sh fra, Security → Agents viser «Signatures do not match», og agentene får **ikke** tilbud om oppdatering.
- **Nye maskiner:** kommandoene under «Add agent» henter skriptet, sjekker nøkkelens fingeravtrykk og signaturen, og kjører det først når alt stemmer. Agenten fester nøkkelen (`--sign-fp` / `-SignFp`).
- **Maskiner som er installert fra før** fester nøkkelen selv ved neste timesrapport etter at portalen har fått den (første bruk). Fra da av nekter de usignerte oppdateringer.
- `sudo linkportal-agent --status` viser `Signing`, og detaljsiden for agenten viser «Update signing». Kortet «Signed agent updates» viser hvor mange agenter som har festet nøkkelen.
- **Ny nøkkel** (mistet eller lekket): agenter med den gamle nøkkelen nekter oppdateringer signert med den nye. Kjør installasjonskommandoen på nytt på maskinene; da festes den nye.
- `./bin/sign-agent.sh --check` sjekker signaturene, og `--fp` viser fingeravtrykket.

### Sjekk nå og automatisk oppdatering

- **Full rapport hver time**, i en egen jobb i bakgrunnen. Timeren starter agenten hvert minutt (Windows: hvert 2. minutt), i tillegg til den [åpne linjen](#åpen-linje-til-agentene). Det meste av tiden gjør den bare en liten spørring: «skal jeg sende nå?». Samtidig sender den et livstegn, som portalen lagrer i en liten fil per agent (`agents/<id>.contact.json`).
- **Sjekk nå:** knappen på en maskin (eller «Sjekk alle» i oversikten) ber agenten sende ny rapport. Med åpen linje begynner den med en gang, og rapporten kommer når den er ferdig laget (Windows bruker lengst tid, fordi Windows Update-søket tar tid). Ellers kommer den innen 1–2 minutter. Siden viser at den venter, og laster på nytt av seg selv når rapporten er behandlet.
- **Etter apt upgrade/install** (Debian/Ubuntu): apt-hooken sender ny rapport ca. 30 sekunder etter at pakkene er ferdig installert, så du ser resultatet uten å trykke noe.
- **Selvoppdatering:** portalen forteller agenten hvilken versjon som er nyest. Er agenten eldre, laster den ned ny versjon fra portalen, sjekker den, bytter seg selv ut og oppdaterer timer/oppgave. Agenter fra før denne funksjonen (v1) må installeres på nytt én gang med installasjonskommandoen. Samme vertsnavn gir samme maskin i portalen.
- Avinstaller med `linkportal-agent --uninstall` eller `-Uninstall`, og slett maskinen i **Security → Agents**.

### Tillatte nett

Hvilke IP-adresser som kan registrere seg og sende rapporter, styres i **Security → Agents → Add agent → Allowed networks**. Lenken «Tillatte nett» øverst i oversikten går rett dit.

- **Tom liste:** alle maskiner som når `agent.php`, slipper til, men de må ha gyldig token.
- **Med nett** (f.eks. `10.20.0.0/16`, `172.16.5.0/24`, `192.168.10.15`, også IPv6): bare disse slipper til. Andre får 403 med en melding om hvorfor.
- Endringen gjelder med en gang, uten omstart og uten å røre nginx. Siden viser også hvilke registrerte agenter som havner utenfor listen.
- Bak en proxy brukes klientens ekte IP. Det gjelder bare når proxyen er klarert i installasjonen (`--proxy`/`--trusted-proxies`).

**Forholdet til nginx:** listen i admin sjekkes i PHP, etter nginx. Har du begrenset hele portalen med `--site-allow`, stopper nginx agentene fra andre nett før de når PHP. Da må de også slippes inn i nginx:

```bash
sudo ./install.sh --agent-allow 10.20.0.0/16,172.16.5.0/24   # nginx slipper disse nettene til agent.php
sudo ./install.sh --agent-allow ""                           # tilbake til samme regel som resten av nettstedet
```

Bruker du bare basic auth (ingen `--site-allow`), trenger du ikke `--agent-allow`. Da styres alt fra admin.

### Sikkerhet

- Registreringsnøkkelen brukes bare første gang. Hver maskin får sin egen token, som lagres som SHA-256 i portalen. Sletter du maskinen i admin, slutter tokenet å virke. Nøkkelen kan byttes uten at installerte agenter påvirkes.
- `agent.php` ligger utenfor basic auth, fordi agentene ikke kan logge inn der. Den krever token, rapporten er maks 8 MB, og samme agent kan ikke rapportere oftere enn hvert 20. sekund.
- Agenten sender aldri passord, hasher eller filinnhold. Unntaket er sammendrag av webloggene, når du har slått på [Webtrafikk](#webtrafikk-web-traffic) for maskinen. På Linux leser den `/etc/shadow` bare for å se om kontoer er låst eller mangler passord.
- CVE-matchingen skjer på portalserveren mot `api.osv.dev`, så serveren må nå den. Svarene caches (12 t per pakkeversjon, 14 d per sårbarhet). Agenten selv snakker bare med portalen.
- Bare sårbarheter som distroen har rettet, blir funn. Kjente CVE-er uten rettelse vises bare som et tall, ellers drukner det i støy.

---

## Fleet og forsiden

### Needs a look

Statusboksen øverst på forsiden samler det som er galt akkurat nå, og sikkerheten: karakter, åpne funn, og agenter som er borte eller mangler oppdateringer. Trykk på et tall for å se hva det gjelder.

Øverst på forsiden står det som er galt akkurat nå, de fem viktigste først. Er alt i orden, står det «Nothing needs a look».

- **Med:** pågående hendelser, advarsler fra Monitoring, feil på utstyret (disk, RAID, vifte, ZFS, full lagring, VPN, SD-WAN, HA), kontrollere som ikke svarer, stoppede bakgrunnsjobber, endret sertifikat, og kopi av backupen som har feilet eller er over 3 døgn gammel.
- **Ikke med:** kvitterte feil (*Known issue*), utstyr i vedlikehold og ventende oppdateringer (de står i Security).
- Klikk en linje for å gå rett til saken. **×** skjuler den i denne nettleseren til feilen er borte; «N dismissed» viser de skjulte igjen.
- Er utstyret med i Monitoring, kommer «nede» derfra og vises én gang. Lista oppdateres hvert 30. sekund og følger site-filteret.

### På telefonen

- **App-ikon:** åpne portalen i Safari, trykk **Del → Legg til på Hjem-skjerm**. Den åpnes da i fullskjerm. (Android/Chrome: **⋮ → Legg til på startsiden**.) Du må fortsatt logge inn med basic auth hvis det er på.
- **Monitor** viser ett kort per sjekk. Topologikartet er skjult til du trykker **Topology**.

### Fleet

Med mange sites og brannmurer blir forsiden fort uoversiktlig. Derfor vises bare det som er **stjernemerket (★) i Fleet** på forsiden – alt annet finnes i **Fleet** (venstremenyen, `#fleet`, eller «Fleet» med Ctrl+K).

- **Fleet** er én tabell over alt: hver FortiGate (CPU, RAM, VPN, FortiSwitch/FortiAP og Starlink-status), hver UniFi-site og hvert Meraki-nettverk (enheter online, klienter, fastvare), og hver Synology og Proxmox (CPU, RAM, lagring, temperatur, VM-er). Det som har problemer, står øverst, med første problem i klartekst og antall åpne sikkerhetsfunn (bare antall og verste alvorlighet – detaljene ligger i Security). Øverst er én rute per plattform med antall og hvor mange som har problemer; klikk for å filtrere.
- **Søk** på navn, site, kontroller/organisasjon, IP, modell eller problemtekst (flere ord = alle må treffe). Filtrer på plattform, **✦ Starlink** (FortiGate-er med Starlink, med status og ping), **Issues** eller **★ On Overview**.
- **Klikk en rad** for det vanlige detaljvinduet (FortiGate, UniFi-site, Meraki-nettverk, Synology/Proxmox).
- **★** legger enheten/siten på forsiden eller tar den bort (lagres i `settings.json`, likt for alle som bruker portalen, som resten av forsideoppsettet). Gå tilbake til Overview, så bygges forsiden på nytt.
  - FortiGate og Synology/Proxmox: ett kort per stjernemerket enhet. Bare stjernemerkede FortiGate-er spørres live hvert 10. sekund; resten vises i Fleet fra minuttmålingen til `linkportal-fgt.timer`, så 50 brannmurer gir ikke 50 SNMP-spørringer hvert 10. sekund.
  - UniFi og Meraki stjernemerkes **per site/nettverk**. Kortet per kontroller/konto viser bare de stjernemerkede, med «+ N more sites in Fleet →» nederst; kontrollere uten stjernemerkede sites vises ikke.
- **Første gang** (før noe er stjernemerket) står Synology/Proxmox på forsiden, FortiGate-er hvis det er 12 eller færre, og UniFi-sites og Meraki-nettverk hvis det til sammen er 12 eller færre.
- **Mange eller døde FortiGate-er:** forsiden bruker høyst ca. 3 sekunder på å spørre live, eldste først. Resten, og enheter som nettopp ikke svarte, vises fra minuttmålingen.
- **Monitor → Starlink** viser fortsatt alle FortiGate-er med Starlink, uansett stjerne.
- Fleet leser bare bufferne som bakgrunnsjobbene skriver (ingen SNMP- eller API-kall fra siden), og oppdaterer seg hvert 30. sekund.

## Synology og Proxmox

Legg til verter under **Admin → Synology & Proxmox**. `linkportal-snmp.timer` leser dem hvert minutt som portalens bruker (hver vert i sin egen prosess, maks 8 samtidig); sidene leser bare resultatet i `snmp-hosts/<id>/`. SNMPv3 (authPriv) anbefales, v2c støttes. Passord, community og API-token ligger bare i `snmphosts.json` (0600) og sendes aldri til nettleseren eller loggen.

- **Felles over SNMP:** CPU (`ssCpuIdle`), last, minne (UCD-SNMP), volumer/filsystemer (`hrStorageTable`, faste disker), nettverkstrafikk på fysiske grensesnitt (IF-MIB), oppetid. Historikk lagres i 7 dager (ett punkt i minuttet).
- **Synology** (SYNOLOGY-SYSTEM/DISK/RAID-MIB): modell, serienummer, DSM-versjon, om en DSM-oppdatering er klar, systemstatus, strømforsyning, vifter, temperatur, hver disk (status og temperatur) og hvert lagringsområde (normal/degraded/crashed …). Slå på SNMP i DSM: *Control Panel → Terminal & SNMP → SNMP*.
- **Proxmox VE** over SNMP gir bare verten (net-snmp på noden). Debians standard-`snmpd.conf` viser bare systemgruppen (`view systemonly`), så legg til `view all included .1` og `rouser <bruker> authpriv -V all` (v2c: `rocommunity <community> <portal-ip> -V all`) – ellers ser portalen bare navn og oppetid, og melder det som et problem. Med en **skrivebeskyttet API-token** (rollen PVEAuditor, oppskrift i admin) leses i tillegg – hvert 5. minutt – Proxmox VE-versjon, noder, alle VM-er og containere (status, CPU, RAM, oppetid), ventende pakkeoppdateringer per node og ZFS-helse. TLS-sertifikatet sjekkes bare hvis du huker av (Proxmox bruker selvsignert sertifikat som standard) – ellers huskes det, se [Når sertifikatkontrollen er av](#når-sertifikatkontrollen-er-av).
- **Forsiden** (når stjernemerket): kort med CPU/RAM-ringer, lagring, temperatur/disker (Synology) eller VM-er/oppdateringer (Proxmox), volumstolper og problemer. **Detaljvinduet**: tilgjengelighet, grafer for CPU/minne, nettverk, temperatur og kjørende VM-er (1 t–7 d), lagringsområder og disker eller noder og VM-er, volumer og hendelser.
- **Klynger:** legger du til flere noder i samme Proxmox-klynge, viser hver vert bare sin egen node og VM-ene der, så ingenting telles dobbelt. Noder du ikke har lagt til, vises under den første verten.
- **Avbrutte lesinger:** mangler disk-, RAID- eller statusverdier som fantes sist (tidsavbrudd), beholdes de forrige i inntil 5 målinger, så en degradert RAID ikke ser ut som løst.
- **Hendelser** (detaljvinduet og systemloggen, kilde «Synology & Proxmox»): svarer ikke/igjen, omstart, ny versjon, nye og løste problemer (degradert RAID, krasjet disk, DSM-oppdatering, ZFS, node offline, volum over 90 %), VM startet/stoppet.
- **Overvåking:** hver vert blir en sjekk (svarer på SNMP). Velg «Hosts and Proxmox VMs» for også å overvåke VM-er og containere som har vært i gang – de avhenger av verten (*Unreachable* når verten er nede). Vedlikeholdsvindu: `synology`, `proxmox` eller vertsnavnet.
- **Sikkerhet** (kilden «Synology & Proxmox», kan slås av i Security → Settings): vertene registreres som enheter med modell, serienummer og versjon. Funn: DSM-oppdatering klar (medium), degradert/krasjet lagringsområde og krasjet disk (high), strøm-/vifte-/systemfeil (medium), ventende Proxmox-pakkeoppdateringer (low, medium fra 25), ZFS-pool som ikke er ONLINE (high), og **Proxmox VE end of life** fra endoflife.date (`proxmox-ve`). Synology DSM finnes ikke på endoflife.date, så livssyklus for DSM vurderes ikke – DSM-oppdateringer fanges av «update available».

### Når sertifikatkontrollen er av

Gjelder Proxmox-API-et og lokale UniFi-kontrollere med selvsignert sertifikat. Første gang leser portalen den offentlige nøkkelen i sertifikatet (uten å sende noe hemmelig) og husker den i `tls-pins.json`. Etter det godtas bare den nøkkelen.

- Viser enheten et annet sertifikat, **sendes ikke API-nøkkelen**. Du får ett varsel, og saken står øverst på forsiden.
- Har du byttet sertifikatet selv, trykker du **Trust the new certificate** i Admin → Synology & Proxmox eller Admin → UniFi. Gammelt og nytt fingeravtrykk vises, og bare det du ser, blir godkjent.
- Har enheten et ekte sertifikat som fornyes jevnlig (f.eks. Let's Encrypt), bør du heller slå **på** sertifikatkontrollen.
- Den aller første forbindelsen er ikke beskyttet, så legg til enheten fra et nett du stoler på.

## Overvåking (Monitor)

**Monitor & Map** viser overvåking som kjøres **fra serveren** av `linkportal-mon.timer`. Den kjører hvert minutt som brukeren `linkportal`, og går også når ingen har siden åpen.

| Type | Sjekker | Oppe når |
|---|---|---|
| Ping | at verten svarer | svar på ping |
| TCP-port | at porten er åpen | tilkoblingen godtas |
| HTTP / HTTPS | at webserveren svarer | alle svar, eller bare under 400 (valg). For HTTPS sjekkes også når sertifikatet utløper (advarsel 14 dager før). |

**Hva som overvåkes** (Admin → Monitoring):
- **Alle lenker**, automatisk, både IP-adresser og vertsnavn (også eksterne som `www.google.com`). Tjenesten i adressen sjekkes (https://, ssh:// …), og ping brukes når adressen bare er et navn eller en IP. De kan slås av hver for seg, eller samlet.
- **Fra nettverksskannet:** hver vert med tjenestene skannet fant, med forslag til type (ping, HTTP/HTTPS for webporter, TCP for resten). Huk av og trykk «Monitor selected».
  - Lenken «Monitor →» i Sikkerhet → Nettverksskann og på en enhet går rett til den verten.
- **Egne sjekker** med vert, type, port, sti og intervall (30 s, 1, 2 eller 5 min).

**I Monitor & Map:** sjekkene er gruppert per lenkegruppe (UniFi-enheter per site), med det som er nede eller har advarsel øverst i hver gruppe. Hver sjekk viser status, svartid og sparkline, oppetidsstolper og hvor lenge statusen har vart. Klikk på en gruppe (eller Enter) for å klappe den sammen – da viser overskriften bare antall oppe/nede og vertene – eller bruk **Collapse all / Expand all**. Valget huskes i nettleseren; med søk eller filter vises alt.

**Starlink** (eget valg i sidemenyen, vises når en FortiGate har Starlink): ett fullt panel per parabol – tilgjengelighet, ping, blokkert andel, ned/opp, GPS og firmware, grafer for trafikk, ping og pakketap/hindringer, og himmelkartet med Rotation og Tilt. Velg periode (1 t–7 d); siden oppdaterer seg hvert minutt, og himmelkartet hentes høyst hvert 10. minutt. **FortiGate details** åpner hele brannmurvisningen. Direktelenke: `#monitor/starlink`, eller søk «Starlink» med Ctrl+K.

**Starlink-kalender:** under hvert parabolpanel vises en kalender med én rute per time og én rad per dag (nyeste øverst), for siste **30 d** eller **90 d**. Velg **Outages** (minutter uten Starlink i timen), **Obstruction** (snitt blokkert andel) eller **Ping**. Til høyre står minutter ute per dag, og nederst en døgnprofil som summerer alle dagene per klokketime – et utfall som gjentar seg samme tid hver dag (et tre, et bygg eller solens bane) blir da lett å se, og portalen skriver det i klartekst når over 20 % av utfallene skjer i samme time. Hold musa over en rute for detaljer. Grunnlaget er et timessammendrag per parabol i `fgt-hist/<id>/sl-hourly.json` som innsamlingen oppdaterer hvert minutt og som beholdes i 90 dager (minuttdataene beholdes fortsatt i 7). Første gang fylles det fra minuttfilene som finnes; dager før det vises ikke.

**WAN failover:** både Starlink-panelet og FortiGate-detaljen viser en tidslinje for SD-WAN: øverst andelen av WAN-trafikken per grensesnitt, under ett spor per SD-WAN-medlem (grønt = oppe, gult = helsesjekker feiler eller ≥ 5 % tap, rødt = nede, fra FortiGates egne helsesjekker), og stiplede streker der en annen lenke tok over mesteparten (≥ 60 %) av trafikken. Overskriften teller antall failovers i perioden, og forklaringen viser hvor stor del av trafikken hver lenke bar og hvor lenge den var nede. Krever at FortiGate har minst to SD-WAN-medlemmer med helsesjekker.

**Incidents** (`#monitor/incidents`, en fane under Monitor & Map, som får rød prikk i sidemenyen når noe pågår): samtidige og avhengige utfall slås sammen til én hendelse. Et utfall regnes med i en åpen hendelse når det starter innen 3 minutter etter forrige, er forelder eller barn av en sjekk som allerede er nede, eller ligger i samme gruppe som en sjekk som fortsatt er nede. Går en sjekk ned igjen innen 5 minutter etter at hendelsen ble lukket, gjenåpnes den (flapping) i stedet for å telle som ny. **Rotårsaken** er sjekken uten forelder i hendelsen (ekte «nede» foran «Unreachable», deretter den med flest avhengige). Hendelser med minst tre sjekker, eller der rotårsaken tok andre med seg, merkes **Major**; hendelser som skjedde helt i vedlikeholdsvindu merkes og kan filtreres bort. Hvert kort viser varighet, rotårsak, et Gantt-diagram for hver sjekk, FortiGate-hendelser fra samme tidsrom (SD-WAN, Starlink, VPN, grensesnitt, omstart, HA) og hele tidslinjen; klikk på en sjekk for å åpne detaljvinduet. Øverst står antall, pågående, total nedetid, **MTTR** (median varighet) og lengste hendelse, de mest ustabile gruppene og hyppigste rotårsaker, og en stolpe per dag (eller time for 24 h). Velg 24 h / 7 d / 30 d / 90 d (huskes i nettleseren); historikken begrenses av at monitorloggen holder de siste 5000 hendelsene. Pågående hendelser vises også som et banner øverst i Monitor. **Kjent feil (Acknowledge):** er noe nede over tid og du vet om det (f.eks. utstyr på en stengt hytte), kvitterer du det ut fra hendelseskortet (admin) med et valgfritt notat og varighet – *til det er oppe igjen*, eventuelt høyst 1 dag, 1 uke, 30 eller 90 dager – eller med **Acknowledge** i detaljvinduet til sjekken. Hendelsen merkes **Known issue**, teller ikke som pågående, gir ikke banner eller rød prikk, og sjekken sender ingen nye varsler (den får taggen KNOWN i Monitor). Kvitteringen fjernes av seg selv når sjekken er oppe igjen eller tiden går ut (det som kommer først), og kan fjernes for hånd. Går tiden ut mens sjekken er nede, varsles det på nytt. Et nytt utfall i samme gruppe blir en egen hendelse, så det ikke gjemmes i den kjente feilen. Pågående hendelser vises alltid, også når de startet før den valgte perioden. Alt logges i systemloggen. Uinnlogget ser du kvitteringen, men kan ikke endre den.

**Oppetidsstolper:** én stolpe per halvtime siste 24 timer, eller per 6 timer siste 14 dager (velg med **24 h / 14 d** i kolonneoverskriften – valget huskes i nettleseren). Stolpen viser det verste som skjedde i perioden: grønn = oppe, gul = feilede sjekker eller advarsel, rød = nede, grå = unreachable, skravert = vedlikehold. Hold musa over en stolpe for tid og oppetid. Prosenten ved siden av regner ikke med feil i vedlikeholdsvinduer. Mønstre som «faller ut hver natt kl. 03» blir synlige med en gang. Klikk en rad for graf over svartid og tilgjengelighet (1 t, 6 t, 24 t eller 7 d) og hendelsene.

**Nede og varsling:**
- En tjeneste regnes som nede etter et valgt antall feilede sjekker på rad (standard 2), så enkeltstående tap ikke gir alarm.
- Endringer logges i systemloggen og sendes med en gang til webhooken og/eller e-post (Admin → Notifications). Kan slås av.

**Avhengigheter (Unreachable):**
- Hver sjekk kan avhenge av en annen («Depends on» i Admin → Monitoring). Standard er **Automatic**: ping-sjekken for samme vert. Er forelderen nede, vises sjekken som **Unreachable** i stedet for nede, og det sendes ikke varsel for den – du får ett varsel for brannmuren, ikke tjue for alt bak den.
- Kjeder fungerer (svitsj → brannmur), inntil 6 ledd. Kan slås av med «Use dependencies».

**Vedlikeholdsvinduer:**
- Admin → Monitoring → Maintenance windows: **én gang** (fra–til, maks 31 dager) eller **ukentlig** (dager og klokkeslett, kan gå over midnatt, f.eks. søn 23:00–02:00).
- Gjelder alt, eller en liste med verter, IP-er, nett (`10.1.0.0/16`) eller enhetsnavn.
- I vinduet sjekkes det som vanlig og historikken lagres, men det sendes ikke varsler. Merket **MAINT** vises på forsiden og i Admin. Er noe fortsatt nede når vinduet slutter, kommer det ett varsel «Still down».

**Lagring og tilgang:**
- Oppsett i `/var/lib/linkportal/monitors.json` og `mon-state.json`. Svartider (14 dager) og hendelser ligger i `linkportal.db`.
- Tjenesten har bare `CAP_NET_RAW`, som `ping` trenger.

---

### Når en bakgrunnsjobb stopper

Portalen passer også på seg selv: har overvåkingen, en innsamler (FortiGate, UniFi, Meraki, Synology/Proxmox), sikkerhetsjobben, backupen, kopien av backupen eller statusinnsamlingen vært stoppet, feilet eller forsinket i 5 minutter, sendes ett varsel (samme kanaler og av/på-valg som Monitoring), og ett når den går igjen. `linkportal-mon` og `linkportal-status` passer på hverandre. Er hele serveren nede, kan den selvsagt ikke varsle.

## Sikkerhet-siden

`security.php` (**Security & EOL** i sidemenyen) samler alt om sårbarheter på ett sted og krever admin-innlogging. Forsiden viser bare antall og karakter.

| Fane | Innhold |
|---|---|
| **Overview** | Sikkerhetsscore (0–100, karakter A–E), åpne funn per alvorlighet, aktivt utnyttede (KEV), over frist, «Prioriter først», trend siste 90 dager (lagdelt per alvorlighet), tid til løst (median og snitt per alvorlighet, rødt når medianen er over fristen), åpne funn per kilde, mest utsatte enheter, dekning (maskiner uten agent, agenter som er borte), per kunde og siste hendelser |
| **Findings** | Alle funn fra alle kilder i én liste. Filtrer på status, alvorlighet, kilde, kunde, lokasjon, KEV, over frist og fritekst/CVE. Velg flere og godkjenn eller gjenåpne på én gang. CSV-eksport. Hvert funn har egen side med detaljer, ansvarlig, notat og historikk |
| **Devices** | Én enhet per maskin, satt sammen fra skann og agenter. Navn, hvor kritisk den er, lokasjon, merker og notat. Viser porter sett utenfra og porter som lytter på maskinen – og hvilke som lytter men ikke nås av skannet |
| **Network scan** | Som før (status live, Skann nå/Stopp, mål, tidsplan), nå med kolonnen **Enhet**: har IP-en en agent, vises det med lenke og antall sikkerhetsoppdateringer; ser maskinen ut som en server/PC (SSH, RDP, SMB) uten agent, står det «ingen agent». Pluss **Sammenlign skanninger** mellom to lagrede kjøringer |
| **Web → Services & TLS** | Nettjenester valgt fra **Links**, sjekket én gang i døgnet: sertifikat, TLS-versjoner, ukryptert tilgang og sikkerhetsheadere. Se [Nettjenester](#nettjenester-web-services) |
| **Web → Traffic & Map** | Trafikk, status, angrepstegn og land for nettsidene på maskinene med agent. Se [Webtrafikk](#webtrafikk-web-traffic) |
| **Agents** | Som før, med lenke til enheten (alle funn, også fra skann) |
| **Report** | Utskriftsvennlig rapport (Skriv ut / PDF) for en periode og eventuelt én kunde: score, sammendrag, nye og løste funn, viktigste åpne funn, enheter og akseptert risiko |
| **Settings** | Frister, varsling (webhook og e-post), KEV/EPSS, leverandørsårbarheter (FortiOS, UniFi), kunder og lokasjoner, og hvilke kilder som er i bruk |

**Sortering og filter:** klikk på en kolonneoverskrift for å sortere (▲/▼). IP-adresser sorteres som tall og datoer etter tid. Lengre lister har et søkefelt rett over tabellen, som filtrerer mens du skriver. Funn og Enheter har i tillegg filtre øverst, som går på hele databasen: status, alvorlighet, kilde, kunde, lokasjon, KEV, over frist, og med eller uten agent eller åpne funn.

### Livsløp for funn

Hvert funn har status **åpen**, **godkjent** eller **løst**, med først sett, sist sett og historikk.

- Forsvinner et funn i neste skanning eller agentrapport, blir det **løst** – men bare hvis kilden faktisk så på maskinen (et skann av et annet nett løser ikke funn i dette nettet). Kommer det tilbake, blir det **gjenåpnet**.
- **Godkjenn** med årsak (akseptert risiko, kompenserende tiltak eller falsk positiv), kommentar og varighet (30/90/180 dager, 1 år eller for alltid). Når godkjenningen utløper, blir funnet åpent igjen og du kan få varsel.
- **Frist** fra funnet ble oppdaget: kritisk 7, høy 30, middels 90 og lav 180 dager (kan endres). Står sårbarheten i CISA KEV med kortere frist, gjelder den.
- Godkjenninger fra før (`accepted.json`) tas med automatisk.

### Prioritering: KEV, EPSS og risiko

- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** – sårbarheter som utnyttes aktivt. Hentes daglig.
- **[EPSS](https://www.first.org/epss/)** – sannsynligheten for at en CVE utnyttes de neste 30 dagene. Bare CVE-numrene du har, sendes til api.first.org.
- **Risiko (0–10)** = alvorlighet + KEV + EPSS + over frist, justert for hvor kritisk enheten er. Listene sorteres på dette, så det viktigste kommer først selv med mange funn.

Begge kan slås av i **Security → Settings**. Serveren må nå `www.cisa.gov` og `api.first.org` (HTTPS ut).

### FortiOS-sårbarheter (Fortinet PSIRT via NVD)

For hver FortiGate under **Admin → FortiGate** leses FortiOS-versjonen over SNMP. Én gang i døgnet (eller hver 6., 12. eller 48. time – velges under Security → Settings → Vendor vulnerabilities) henter portalen **alle** FortiOS-CVE-er fra [NVD](https://nvd.nist.gov/), med versjonsintervallene (hvilke versjoner som er sårbare og fra hvilken versjon det er rettet). Portalen avgjør selv hvilke som gjelder versjonen hver brannmur kjører. Ingenting om brannmurene sendes.

- En CVE regnes bare med når versjonen ligger innenfor et intervall som er merket sårbart for FortiOS, eller er nevnt eksplisitt. CVE-er der FortiOS bare er plattform (f.eks. FortiAnalyzer), og oppføringer uten versjonsgrenser, tas ikke med.
- Hver CVE blir et funn på brannmuren, med alvorlighet fra Fortinets CVSS-vurdering, lenke til Fortinet-rådet (`FG-IR-…`) og NVD, og KEV/EPSS som alt annet.
- Oppgraderer du FortiOS, blir funnene som ikke gjelder den nye versjonen løst ved neste kjøring.
- Feiler oppslaget, beholdes forrige svar – funnene blir ikke løst av en nettfeil.
- Uten API-nøkkel tillater NVD 5 kall per 30 sekunder, som holder godt for noen få versjoner. En gratis nøkkel kan legges inn under **Security → Settings → Vendor vulnerabilities** (lagres bare i `nvd.json`, 0600).
- Serveren må nå `services.nvd.nist.gov` (HTTPS ut). Hele listen er noen hundre CVE-er og hentes i noen få kall.

### Nettjenester (Web services)

**Security → Web → Services & TLS** sjekker tjenester du velger fra **Links**, sett fra portalserveren. Ingen er med før du velger dem. **Select all external** velger alle lenker som peker ut på internett. Velg bare tjenester du drifter selv – feil hos andre får du ikke rettet, og de trekker bare ned scoren.

| Sjekk | Alvorlighet (ekstern / intern) |
|---|---|
| Sertifikatet er utløpt | høy |
| Sertifikatet utløper innen 14 dager (kortlevde: når en firedel av tiden er igjen) | middels |
| Sertifikatet gjelder et annet navn | høy / lav |
| Selvsignert sertifikat, eller ukjent utsteder / manglende mellomsertifikat | middels / lav |
| RSA-nøkkel under 2048 bit, eller SHA-1/MD5-signatur | middels |
| Godtar TLS 1.0 eller 1.1 (høy hvis det er det beste tjenesten har) | middels |
| Svarer uten kryptering | middels / lav |
| Ikke kvantesikker nøkkelutveksling (PQC), se under | lav |
| Mangler HSTS eller sikkerhetsheadere, informasjonskapsler uten `Secure`/`HttpOnly`, eller viser programvareversjon | lav |

- **Skånsom:** noen få tilkoblinger og sidevisninger per tjeneste, én gang i døgnet. Den leter ikke etter hull, prøver ikke passord og ser ikke etter skjulte sider. Den finner derfor ikke kjente sårbarheter (CVE-er) i programvaren bak.
- **Kan ikke sjekkes:** SSLv2, SSLv3 og gamle chiffer som RC4 og 3DES, fordi OpenSSL på serveren ikke støtter dem lenger.
- Er en tjeneste nede, beholdes funnene til den svarer igjen. Tar du den bort fra valget, slettes de.
- Kjøres av `linkportal-sec.timer`, og med en gang når du lagrer eller trykker **Check now** (`linkportal-sec-now.path`). Resultatet ligger i `web-check.json`.

#### Kvantesikker kryptering (PQC)

Trafikk som tas opp i dag, kan dekrypteres når kvantedatamaskinene blir store nok («harvest now, decrypt later»). Kortet **Quantum-safe encryption (PQC)** viser per tjeneste hva en nettleser får, og hva som mangler:

| Punkt | Krav? |
|---|---|
| TLS 1.3 | Ja. Kvantesikker nøkkelutveksling finnes bare der |
| Hybrid nøkkelutveksling: `X25519MLKEM768` (eller en annen med ML-KEM-768/1024), og at tjenesten faktisk velger den | Ja |
| 256-bits chiffer | Nei, bare informasjon. NSM har AES-256 som førstevalg, men regner AES-128 som sikkert nok |
| TLS 1.2 er fortsatt på | Nei, bare informasjon. Gamle klienter som bruker det, er ikke beskyttet |
| Sertifikat med kvantesikker signatur | Nei, bare informasjon. Nettleserne støtter det ikke ennå, og signaturen kan ikke brukes til å dekryptere opptak |

- **Ready** = nettleserne får det. **Partial** = tjenesten kan det, men velger noe annet. **Not ready** = kan det ikke, og gir et funn (lav).
- **Målestokk:** [NSMs kryptografiske anbefalinger](https://nsm.no/kvantemigrasjon). Det finnes ingen offisiell godkjenning som heter «PQC compliant» for nettsteder. Strengere krav, som CNSA 2.0 i USA (ML-KEM-1024), sjekkes ikke, men valgt gruppe vises.
- **Slik rettes det:** åpne tjenesten på kortet. Under **Server** står det hva den kjører, og stegene for akkurat den typen med kommandoer. Portalen endrer ingenting på serveren.

| Server | Hva som trengs |
|---|---|
| nginx, Apache | OpenSSL 3.5 eller nyere (Ubuntu 26.04, Debian 13), og ingen `ssl_ecdh_curve` / `SSLOpenSSLConfCmd Groups` uten `X25519MLKEM768` |
| IIS | Windows Server 2025 med KB5099536 (juli 2026) eller nyere, og `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`. Eldre Windows Server kan det ikke |
| Caddy / Traefik | Caddy 2.10 / Traefik 3.4.2 eller 2.11.26, eller nyere. På som standard |
| HAProxy | Bygget med OpenSSL 3.5 eller AWS-LC, og `ssl-default-bind-curves` |
| Java / Node.js | JDK 27 / Node.js 24.5 eller nyere |
| FortiGate | FortiOS 7.6.5 for adminsiden og agentless VPN, 8.0 for virtual server |
| CDN og skytjenester | Cloudflare, CloudFront, AWS-lastbalanserer, Azure Front Door, Akamai: innstilling hos leverandøren |

- **Slik finner portalen servertypen**, sikreste kilde først:
  1. **Agenten** på maskinen med samme IP: hvilken prosess som lytter på porten, operativsystemet og OpenSSL-versjonen. Kjører tjenesten i en container, brukes ikke OpenSSL-versjonen til verten.
  2. **Svaret fra tjenesten** (`Server` og lignende headere). Kan være skjult, eller komme fra noe bak en proxy.
  3. **Utstyr i portalen** med samme adresse (FortiGate, Proxmox, Synology).

  Stemmer det ikke, velger du typen selv på tjenesten.
- **Slik sjekkes det:** portalen sender starten på et TLS 1.3-håndtrykk og leser hva tjenesten velger. Det virker også når OpenSSL på portalserveren er for gammel til å kunne ML-KEM.

### Livssyklus (End of life)

Portalen henter støttedatoer fra [endoflife.date](https://endoflife.date) én gang i uka for operativsystemene agentene rapporterer – Ubuntu, Debian, RHEL, Rocky Linux, AlmaLinux, Windows (10/11, per versjon som 23H2, Enterprise/Education eller Home/Pro) og Windows Server – og for FortiOS-grenen på hver FortiGate (f.eks. 7.2). Bare produktnavnene sendes.

- **Funn:** støtten er ute = høy, slutter innen 90 dager = middels, innen 180 dager = lav. Funnet ligger på maskinen eller brannmuren.
- **Ubuntu:** funnet nevner når Ubuntu Pro (ESM) slutter, i tillegg til vanlig støtte.
- **Uten data** (første kjøring, ingen nettilgang) brukes den innebygde tabellen for Ubuntu, Debian og Windows som før.
- Når nye datoer kommer, regner timesjobben ut agentfunnene på nytt fra lagrede rapporter, så de ikke venter på neste agentrapport.
- Slås av og på under **Security → Settings → Vendor vulnerabilities** (End of life), der status og **Check now** også ligger. Serveren må nå `endoflife.date` (HTTPS ut).

### Hvem gjorde endringen

Bruker du nginx basic auth med én bruker per person, logges brukernavnet sammen med IP-adressen: i systemloggen («by erik (10.0.0.5)»), ved godkjenning av funn («Accepted 16.12.2026 by erik») og i historikken på hvert funn (godkjent, gjenåpnet, notat, eier). Uten basic auth står IP-adressen der. nginx sender brukernavnet til PHP av seg selv (`REMOTE_USER`), så ingenting må settes opp.

### UniFi

UniFi er en egen integrasjon på linje med FortiGate, satt opp under **Admin → UniFi**. Den gir tre ting:

- **Forsiden:** ett kort per kontroller med enheter online/totalt, antall offline, klienter og fastvareoppdateringer, og én rad per site. Enheter som er offline, står under siten med modell og IP. Klikk en site for detaljer: klienter (snitt og topp), enheter online og offline over tid (24 t, 7 d eller 30 d), og alle enhetene med status og fastvare. **Open in Monitor** filtrerer Monitor på siten. Historikken lagres som ett punkt per site hvert 5. minutt i `linkportal.db` (30 dager).
- **Overvåking:** hver enhet blir en sjekk under Monitoring, gruppert per site (alle enheter, bare gatewayer og svitsjer, eller ingen). Status kommer fra kontrolleren – portalen pinger ikke enhetene selv, så det virker også for kunder bak NAT. Du får varsel når noe går offline, med samme regler som ellers:
  - **Avhengigheter:** alt på en site avhenger av gatewayen der. Er gatewayen nede, er resten «Unreachable» og varsles ikke hver for seg.
  - **Vedlikeholdsvinduer:** `unifi` eller et site-navn i «Applies to» dekker enhetene.
  - Svarer ikke kontrolleren, eller dataene er for gamle, står enhetene på sist kjente status – de blir ikke «nede» fordi portalen ikke når kontrolleren. Kortet på forsiden sier fra.
- **Sikkerhet:** enhetene vises under Devices, og en tilgjengelig fastvareoppdatering blir et funn (middels). Kan slås av under Security → Settings → Vendor vulnerabilities.

Oppsett (støtter både **UniFi Site Manager** i skyen og **lokal kontroller** – kan kombineres):
- **UniFi Site Manager (`unifi.ui.com`):** logg inn med eierkontoen på `unifi.ui.com`, gå til **API** (eller **Settings → API Keys**) → **Create API Key**, velg *UniFi Site Manager (unifi.ui.com)* under **Admin → UniFi** og lim inn nøkkelen. Én lesetilgang-nøkkel henter alle konsoller, sites og enheter på kontoen via `https://api.ui.com/v1/` (også fjerne lokasjoner bak Starlink/CGNAT uten VPN eller portåpning). Standard-sites som heter «Default» vises automatisk med konsollnavnet.
- **Lokal kontroller (Integration API):** lag en API-nøkkel i UniFi Network under **Settings → Control Plane → Integrations** (på HostiFi/frittstående kontroller: **Settings → Integrations**). Krever UniFi Network 9.0 eller nyere. Lim inn navn, adressen du åpner UniFi med (uten sti) og nøkkelen. Både UniFi OS-konsoller (`/proxy/network/integration/v1`) og frittstående kontrollere (`/integration/v1`) støttes – riktig sti finnes automatisk.
- Portalen bare leser: sites, enheter (navn, modell, MAC, IP, status, fastvare) og antall klienter.
- `linkportal-unifi.timer` leser kontrollerne hvert 2. minutt (1, 2, 5 eller 10 min kan velges), som brukeren `linkportal`. Flere kontrollere hentes parallelt, så en som ikke svarer, ikke holder igjen de andre.
- Nøklene ligger bare i `unifi.json` (0600) og vises aldri igjen. For lokale kontrollere må `https://` brukes; «Verify the certificate» kan slås av for en konsoll med selvsignert sertifikat på lokalnettet (`api.ui.com` verifiserer alltid TLS).
- UniFi-enheter kobles til andre enheter i Sikkerhet bare på **MAC**, ikke IP, fordi samme private IP ofte finnes hos flere kunder.

### Cisco Meraki

Cisco Meraki settes opp under **Admin → Meraki** med en vanlig Meraki Dashboard API-nøkkel (én nøkkel kan lese alle organisasjoner kontoen har tilgang til, eller et valgfritt utvalg org-ID-er):
- **Forsiden:** ett **Meraki Fleet**-kort per konto med online/offline/alerting-tall, organisasjonstelling, helseindikator per nettverk og live WAN-uplink-status (`wan1`/`wan2`/`cellular`) fra MX/Z/MG-enheter. Klikk et nettverk for enhetsliste med modell, serienummer, LAN/WAN-IP, fastvare og uplinks.
- **Overvåking:** enhetene legges automatisk inn i **Monitoring** (alle enheter, bare gatewayer og svitsjer, eller av) med automatisk avhengighet til nettverkets MX/Z/MG-gateway og støtte for vedlikeholdsvinduer (`meraki`, org-navn eller nettverksnavn).
- **Sikkerhet:** egen kilde (`sources/meraki.php`) som registrerer enhetene på MAC og oppretter funn ved fastvareavvik (*Not running configured version*) og enheter i *alerting*-tilstand.
- **Bakgrunnsjobb:** `install.sh` setter opp `linkportal-meraki.timer` (henter hvert 5. minutt som standard; 2, 5 eller 10 min kan velges). Nøkkelen lagres kun på serveren i `meraki.json` (0600), og Merakis regionale `n*.meraki.com`-omdirigeringer og `429 Retry-After` håndteres automatisk.

### Varsling

Webhook til **Microsoft Teams** (Workflows / «Post to a channel when a webhook request is received»), **Slack** eller generisk JSON settes opp under **Admin → Notifications**. Varsler om nye og gjenåpnede funn fra valgt alvorlighet, alltid om KEV (valgfritt), utløpte godkjenninger og agenter som har vært borte lenger enn valgt antall timer – samlet i én melding per time. Valgfri daglig oppsummering. Webhook-adressen lagres bare på serveren.

**E-post (SMTP)** kan brukes i tillegg til eller i stedet for webhooken – både for Sikkerhet og overvåking. Sett opp server, port, sikkerhet (STARTTLS, TLS eller ingen), brukernavn/passord, avsender og mottakere under **Admin → Notifications → E-mail (SMTP)**, og trykk **Send test e-mail**. Passordet lagres bare i `mail.json` (0600) og vises aldri igjen. Innlogging uten kryptering blir avvist.

**Push til mobilen** settes opp under **Admin → Notifications → Push to your phone**, og får de samme varslene som webhook og e-post:

- **ntfy:** installer ntfy-appen, velg *Subscribe to topic* og skriv inn topic-navnet fra portalen. På ntfy.sh kan **alle som kjenner topic-navnet, lese meldingene** (navn på utstyr og tjenester, og IP-adresser). Behold det lange tilfeldige navnet portalen foreslår, eller bruk egen ntfy-server med token.
- **Pushover:** lag en *application* på pushover.net og lim inn application token og user key.
- **Quiet hours:** varsler i tidsrommet venter og kommer samlet når det er over. Med «Let outages and critical findings through» kommer utfall, stoppede jobber, endret sertifikat, og kritiske eller aktivt utnyttede funn likevel med en gang.
- Trykk **Send test** etter lagring. Nøklene ligger bare i `push.json` (0600) og vises aldri igjen.

### Kunder og lokasjoner

Lag kunder og lokasjoner med nett (f.eks. `10.20.0.0/16`). Enheter knyttes automatisk til lokasjonen ut fra IP (mest spesifikke nett vinner), eller manuelt på enheten. Funn, enheter og rapport kan filtreres per kunde.

### Flere kilder

Sikkerhet er bygget som et rammeverk: nettverksskann, agenter, FortiOS og UniFi er **kilder** (`sources/net.php`, `sources/agents.php`, `sources/fortinet.php`, `sources/unifi.php`). En ny kilde er én fil som leverer enheter og funn – resten (livsløp, frister, KEV/EPSS, enheter, varsler, rapport) får den gratis. Enheter slås sammen på MAC, IP, agent og vertsnavn, så en UniFi-enhet og et skannet IP blir samme enhet. Se [`sources/README.md`](sources/README.md).

### Hva skriptet setter opp

- `linkportal-sec.timer` (hver time, som brukeren `linkportal`, ikke root): henter KEV/EPSS og FortiOS-CVE-er, synker kildene, sjekker frister og utløpte godkjenninger, og sender varsler. Ingen cron.
- `security.php` i nginx med samme beskyttelse som `admin.php` (`--admin-allow`, rate limiting).
- Data i `/var/lib/linkportal`: funn, enheter og hendelser i `linkportal.db` (SQLite), og `sec-orgs.json`, `sec-trend.json`, `sec-kev.json`, `sec-epss.json`, `sec-state.json`, `fgt-vulns.json`, `unifi-cache.json`. Hemmeligheter: `mail.json`, `nvd.json`, `unifi.json` (alle 0600).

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

### Teste en versjon som ikke er i `main` ennå

Nye funksjoner kommer først i en egen gren (en pull request). Slik prøver du den før den er merget:

```bash
cd ~/links
git fetch origin                          # henter nye grener – ellers: «pathspec … did not match»
git checkout <gren>                       # navnet på grenen står i pull requesten
git pull                                  # hent siste endring i grenen
sudo ./install.sh
```

Etter at pull requesten er merget, går du tilbake til `main`:

```bash
git checkout main && git pull
sudo ./install.sh
```

Gå tilbake til forrige versjon hvis noe ikke virker:

```bash
git checkout main          # eller en bestemt versjon: git checkout <commit>
sudo ./install.sh
```

Data i `/var/lib/linkportal` (lenker, innstillinger, oppsett, historikk) røres ikke av `git checkout` eller `install.sh`. Det er bare koden i `/var/www/linkportal` som byttes ut. Ny data som en nyere versjon har laget (f.eks. `agents.json` eller `fgt-hist/`), blir bare liggende ubrukt i en eldre versjon.

### Oppgradere til 1.21 (agent v13, Admin → Status)

1. Har du slått på signering: kjør `./bin/sign-agent.sh` på Mac-en, og commit og push `agent/*.sig`. Inntil da tilbyr portalen ingen oppdatering, så agentene blir stående på v9.
2. `git pull && sudo ./install.sh` på portalen. Skriptet setter også opp `linkportal-status.timer` for Admin → Status. Agentene oppdaterer seg selv til v13 ved neste kontakt, og herdingsfunn som har blitt løst og gjenåpnet om og om igjen, løses ved neste rapport.

### Oppgradere til 1.17 (backup, SQLite, FortiOS, UniFi, avhengigheter, vedlikehold, e-post)

1. `git pull && sudo ./install.sh`. Skriptet installerer `php-sqlite3` og setter opp `linkportal-backup.timer` (daglig, `/var/backups/linkportal`, 14 beholdes). Vil du ikke ha det: `--no-backup`.
2. Første gang portalen kjører, flyttes funn, enheter, hendelser og overvåkingshistorikk fra JSON-filene til `linkportal.db`. Det tar under et sekund. **JSON-filene blir liggende urørt**, så du kan gå tilbake til 1.16 med `git checkout` (endringer etter oppgraderingen kommer da ikke med).
3. Kryptert daglig backup (anbefalt – backupen inneholder passord og nøkler): `sudo ./install.sh --backup-pass-file /sti/til/passfrase`. Ta vare på passfrasen et annet sted enn på serveren.
4. **FortiOS-sårbarheter** er på som standard når du har FortiGates – funnene kommer innen en time (eller trykk **Check now** under Security → Settings). Serveren må nå `services.nvd.nist.gov`.
5. **UniFi**: legg til kontrollerne under Admin → UniFi. `install.sh` setter opp `linkportal-unifi.timer`.
6. **E-post**: Admin → Notifications → E-mail (SMTP).
7. Overvåking: avhengigheter er på (Automatic = ping-sjekken for samme vert). Status fra før gir ikke nye varsler ved oppgraderingen.

### Oppgradere til 1.16 (signerte agentoppdateringer, agent v9)

1. `git pull && sudo ./install.sh` på portalen. Agentene oppdaterer seg selv til v9 som før (ingen signering ennå).
2. Slå på signering når du vil: `./bin/sign-agent.sh` på Mac-en, commit og push `agent/signing-pub.*` og `agent/*.sig`, og kjør `git pull && sudo ./install.sh` igjen.
3. Agentene fester nøkkelen ved neste timesrapport. Følg med på kortet «Signed agent updates» under Security → Agents.

Husk å signere på nytt hver gang agentskriptene endres – ellers står agentene på gammel versjon til du gjør det.

### Eldre versjoner (1.15 og tidligere)

Ingen manuelle steg: `git pull && sudo ./install.sh` legger inn nye filer, nginx-endringer og systemd-timere, og agentene oppdaterer seg selv. Tekster som allerede er lagret (systemlogg, hendelser, notater, gamle funn), beholder språket de ble skrevet med. Har en Linux-agent hengt seg opp etter en omstart («already running»), se [Feilsøking](#feilsøking).

## Data og backup

**Vern mot ødelagte filer:** kan noe ikke lagres, blir den gamle filen stående. Finner portalen en skadet datafil når den skal lagre, legges den til side som `<fil>.broken-<tid>`, siste gyldige kopi i `backups/` brukes hvis den finnes, og det logges som feil under *Admin → Log*. Filer med passord, nøkler og tokens er alltid 0600.

Alt ligger i `/var/lib/linkportal`. Ved hver endring av lenkene tas en kopi i `backups/`, og de 10 siste beholdes. Lagring skjer atomisk (tmp-fil og så `rename`), så et krasj midt i en skriving ødelegger ikke filen. Under **Admin → Data** kan du laste ned alle lenker som JSON og gjenopprette fra en backup.

Funn, enheter, hendelser og overvåkingshistorikk ligger i SQLite-databasen `linkportal.db` (WAL, tåler at timere og webserveren skriver samtidig). Størrelse og antall rader vises i Admin → Data.

### Full backup

**Admin → Data → Full backup** laster ned hele datamappen som én fil: lenker, innstillinger, oppsett (DNS, FortiGate, overvåking, agenter), databasen og historikk. Sesjoner, låsefiler, cache og MAC-produsentlisten `oui.csv` og landdatabasen (lastes ned på nytt) tas ikke med, og heller ikke webtrafikken (`web.db`), fordi den har besøkendes adresser. Backupen bygges og krypteres i `tmp/` i datamappa, i biter, så den virker innenfor PHP-FPMs `open_basedir` og minnegrense uansett størrelse. Databasen kopieres konsistent (`VACUUM INTO`), også mens den er i bruk.

- **Med passfrase** (minst 12 tegn, anbefalt): filen krypteres med AES-256 og kan bare åpnes med passfrasen. Den kan også dekrypteres uten portalen:
  ```bash
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 -in linkportal-backup-….tar.gz.enc -out backup.tar.gz
  ```
- **Uten passfrase** inneholder filen SNMP-passord, SMTP-passord, API-nøkler og agentnøkler i klartekst – behandle den deretter.

**Daglig backup:** `linkportal-backup.timer` legger en kopi i `/var/backups/linkportal` hver natt (ca. 02:47) og beholder de 14 siste (`--backup-dir`, `--backup-keep`). Med `--backup-pass-file` krypteres de. Listen, nedlasting og **Back up now** finnes i Admin → Data. Ta gjerne mappen med i den vanlige backupen av serveren.

**Gjenopprette:**
```bash
sudo ./install.sh --restore /var/backups/linkportal/linkportal-backup-20261216-024712-ab12cd.tar.gz.enc
```
Skriptet dekrypterer (passfrase fra `--backup-pass-file`, `/etc/linkportal-backup.pass` eller spørsmål), sjekker innholdet, stopper timerne, flytter den nåværende datamappen til `/var/lib/linkportal.pre-restore-<tid>` og pakker ut. TLS- og backupoppsettet på denne serveren beholdes. Den gamle mappen kan slettes når alt virker.

### Kopi på en annen maskin

**Admin → Data → Off-site copy** sender backupen til en annen maskin over SFTP hver natt (ca. 03:20), f.eks. en Synology. Da har du den også om serveren ryker.

- **Alltid kryptert.** Er de lokale backupene kryptert med `--backup-pass-file`, brukes samme passfrase, ellers velger du en i skjemaet. **Oppbevar passfrasen et annet sted enn på serveren** – uten den kan ikke kopien åpnes.
- **Prøves hver gang:** kopien hentes tilbake, sammenlignes, dekrypteres og pakkes ut, og JSON-filer og databaser kontrolleres. Først da står det *Sent and tested*.
- **Rydding:** de 14 nyeste beholdes (kan endres). Bare filer med portalens eget filnavn slettes.
- **Vertsnøkkelen** til mottakeren huskes første gang. Endres den, sendes ingenting før du trykker **Forget**.
- Feiler jobben, får du varsel, og det står øverst på forsiden.

Oppsett på Synology:

1. *Control Panel → File Services → FTP* → slå på **SFTP** (port 22).
2. Lag en bruker som bare har skrivetilgang til én delt mappe, f.eks. `backup`, og tillat **SFTP** for den under *Applications*.
3. Fyll inn adresse, bruker, passord og mappe (`/backup/linkportal`) i portalen, og trykk **Save and test**. Laster du siden på nytt etter et minutt, ser du resultatet.

Vil du bruke SSH-nøkkel i stedet for passord, står portalens offentlige nøkkel nederst på kortet etter første forsøk.

Gjenopprett med samme kommando som over: kopier filen tilbake til en server og kjør `sudo ./install.sh --restore FIL`.

## Lokal testing

**Automatiske tester:** `php tests/run.php` kjører testene mot en midlertidig datamappe med simulert utstyr (ingen avhengigheter, bare lokale forbindelser, rører aldri ekte data). De dekker lagring og filrettigheter, avhengigheter i overvåkingen, hendelser og kvittering, Synology/Proxmox-lesing og klynger, Fleet, vakthunden, push og stille timer, «Needs a look», sertifikatlåsing, nettjenester, kryptert kopi av backupen, CSP-reglene og at `install.sh` tar med alle filene. GitHub kjører dem sammen med syntakssjekk på hver PR (`.github/workflows/test.yml`).

```bash
export LINKPORTAL_DATA=/tmp/linkportal-test
printf 'testpassord1234\ntestpassord1234\n' | php bin/set-password.php
php -S 127.0.0.1:8080
# http://127.0.0.1:8080/ og /admin.php
```

Testdata uten utstyr (miljøvariabler, kan ikke slås på fra nett):

| Variabel | Gir |
|---|---|
| `LINKPORTAL_FGT_MOCK=1` | Simulerte FortiGate-er med Starlink (telemetri og himmelkart) |
| `LINKPORTAL_SNMP_MOCK=1` | Simulerte Synology- og Proxmox-verter (SNMP og Proxmox-API) |
| `LINKPORTAL_UNIFI_MOCK=mappe` | UniFi-svar fra JSON-filer, én per API-sti |
| `LINKPORTAL_NVD_MOCK=fil.json` | FortiOS-CVE-er fra en lagret NVD-respons |
| `LINKPORTAL_EOL_MOCK=mappe` | endoflife.date-svar fra `<produkt>.json` |
| `LINKPORTAL_STATUS_MOCK=mappe` | Admin → Status uten systemd: `list.txt` (list-unit-files) og `show.txt` (systemctl show) – kjør `php bin/status-collect.php` |

`PHP_CLI_SERVER_WORKERS=6` gjør at forsiden ikke venter på de parallelle kallene.

`php -S` er bare for testing. Bruk aldri den innebygde serveren i drift.

## Sikkerhet

- **CSRF:** alle API-kall krever headeren `X-Portal: 1`, og admin-skjemaene har CSRF-token.
- **XSS:** all tekst escapes før visning. DNS-svar og sertifikatfelt, som andre styrer, vises som ren tekst. Lenker med `javascript:` o.l. blir blokkert. Streng CSP stopper i tillegg inline-skript.
- **Inndata:** hostnavn og IP-er valideres før de sendes til `ping`, `nslookup` og sockets. Det hindrer argument-injeksjon og prefiks som `unix://`.
- **Ressurser:** maks 50 porter per skannekall og maks 50 pakker per ping. nginx har rate limiting på API og admin.
- **Admin:** maks 5 feilede innlogginger per IP per 15 minutter, og utlogging etter 2 timer uten aktivitet. Session-cookien er `HttpOnly`, `SameSite=Strict` og `Secure` ved HTTPS.
