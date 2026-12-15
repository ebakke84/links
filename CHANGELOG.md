# Hva er nytt

Endringer i grove trekk, nyeste først. Oppdateres for hver versjon.

## 1.13.0 – 2026-12-15

- **Forsiden er nå på engelsk – og bare engelsk.** Links, Monitor og Tools med alle widgets, verktøy, dialoger, hurtigsøket (⌘K), FortiGate-kort og -detaljer, Starlink og overvåkingsdialogen.
  - Tall og datoer vises på engelsk (punktum som desimaltegn, «h» for timer).
  - Feilmeldinger fra verktøyene (portskanner, ping, DNS, e-post- og SSL-sjekk) er også på engelsk.
  - Nye hendelser fra overvåkingen og FortiGate/Starlink skrives på engelsk. Eldre hendelser beholder den teksten de ble lagret med.
- **Admin og Sikkerhet er fortsatt på norsk** inntil videre.
- Standardtekstene under Admin → Tekster er nå engelske. Egne tekster du har lagret fra før vinner fortsatt – tøm feltet for å få engelsk.

## 1.12.0 – 2026-12-15

- **Verktøy samlet:** Kalkulatorer og Diff ligger nå under **Verktøy**, så toppmenyen er Lenker · Monitor · Verktøy.
  - Verktøyene står i en meny til venstre, gruppert som Nettverk, Kalkulatorer, E-post og sertifikater, og Annet. Hvert verktøy har en kort beskrivelse.
  - **«Finn verktøy …»** filtrerer menyen mens du skriver, og Enter åpner det første treffet.
  - På mobil blir menyen en rad du kan bla sidelengs i.
- Gamle lenker og bokmerker (`#calc/vlsm`, `#diff`) virker fortsatt og åpner riktig verktøy. Hurtigsøket (⌘K) går også dit.
- Gruppenavn og beskrivelser kan endres under Admin → Tekster («Verktøy – meny og beskrivelser»).

## 1.11.0 – 2026-12-15

- **Sortering og filter i Sikkerhet:** klikk på en kolonneoverskrift for å sortere. Funn, Enheter, nettverksskannets verter, agenter, brukere, oppdateringer, pakker og sjekkene under Admin → Overvåking kan sorteres. IP-adresser sorteres som tall og datoer etter tid. Lengre lister har også et søkefelt rett over tabellen som filtrerer mens du skriver.
- **Enheter kan filtreres** på med eller uten agent, bare sett i skann, med eller uten åpne funn, laveste alvorlighet, lokasjon og kunde.
- **Ryddigere visning:** kolonnen med alvorlighet er smal overalt, så teksten står rett ved siden av (Prioriter først, Funn og Rapport). Tallene i rapporten står på én rad, og det er bedre luft under tabeller.
- **Retting:** agentsiden sa at en v4-agent «ikke kan Sjekk nå eller oppdatere seg selv». Den meldingen gjelder bare v1. Nyere agenter får i stedet beskjed om at de oppdaterer seg selv.
- Små rettinger: «1 sikkerhetsoppdatering» i entall, og «0» i stedet for «−0» i rapporten.

## 1.10.4 – 2026-12-15

- **Dokumentasjon gjennomgått:** filoversikten, Monitor, timerne skriptet setter opp, og et nytt og utvidet avsnitt om feilsøking av agenter. Det har en tabell over hva `--status` viser og hva du gjør, hvordan du rydder en agent som henger, og hvordan du legger inn nyeste agent for hånd.
- **Retting:** «Kjør alle nå» under Admin → Overvåking ga feilaktig «svarer ikke på ping». Ping virket ikke fra webserveren, bare fra timeren. Nå pinges det også derfra.

## 1.10.3 – 2026-12-15

- **Retting (agent v7, Linux):** kommandoer agenten starter, arver ikke lenger låsen. Før kunne en kommando som hang (f.eks. apt-get), holde låsen etter at agenten selv var stoppet, og alle nye kjøringer svarte «kjører allerede». Står låsen fast i over 30 minutter, tar agenten den over selv.

## 1.10.2 – 2026-12-15

- **Retting (agent v6, Linux):** alle kommandoene agenten bruker for å samle inn data, kjøres nå med tidsavbrudd: apt, dpkg, rpm, ss, getent, ufw/nft/iptables, sshd, df, hostname og lsblk. Én kommando som henger (apt-lås etter omstart, nettverksdisk, LDAP eller DNS), kan ikke lenger stoppe hele agenten.
- `--run` i terminal viser hvert steg, og `--status` viser hvor agenten sist var.
- Svarer en annen kjøring allerede, sier agenten hvilket steg den står på og hvordan den stoppes.

## 1.10.1 – 2026-12-15

- **Retting (agent v5, Linux):** når agenten oppdaterte seg selv, kunne den henge for godt. Den kjørte `systemctl enable --now` på sin egen timer fra innsiden av tjenesten, og ventet dermed på seg selv. Timeren viste da `Trigger: n/a`, og `--run` svarte «kjører allerede». Nå settes timeren opp i bakgrunnen, og systemctl-kall har tidsavbrudd.

## 1.10.0 – 2026-12-15

- **Retting for agenter som ble «borte» etter omstart (Linux, agent v4):**
  - Timeren fyrer nå på klokka hvert minutt (`OnCalendar`) og 45 sekunder etter oppstart, i stedet for å regne fra forrige kjøring. Den starter derfor alltid igjen etter en omstart.
  - Agenten sjekker selv at timeren er slått på, og slår den på igjen ved behov.
  - Installasjonen sier fra hvis timeren ikke kan slås på.
- **Livstegn hvert minutt:** agenten melder versjon, når maskinen startet, siste rapport og siste feil.
  - En agent regnes som «på nett» når portalen har hørt fra den de siste 10 minuttene. Før var det siste rapport de siste 3 timene.
  - Systemloggen viser omstarter, feil agenten melder og når kontakten kommer tilbake.
- **Feilsøking:** `sudo linkportal-agent --status` viser timeren, siste rapport, siste feil og tester kontakten med portalen. Detaljsiden for agenten viser feil og når portalen sist hørte fra den.
- Agentene oppdaterer seg selv til v4. Windows-agenten sender også livstegn.

## 1.9.1 – 2026-12-15

- **Retting:** alle lenker overvåkes nå, også de med vertsnavn (f.eks. `https://www.google.com` eller `https://nas.bakke.lan`). Før kom bare lenker med IP-adresse med. Derfor dukket nye lenker og eksterne tjenester ikke opp i Monitor.
- En ny lenke vises i Monitor med en gang («Venter») og får første resultat innen et minutt.
- Admin → Overvåking viser feilmeldingen rett under sjekker som er nede.

## 1.9.0 – 2026-12-15

- **Monitor er nå ekte overvåking fra serveren**: sjekkene kjøres hvert minutt av `linkportal-mon.timer`, også når ingen har siden åpen. De lagres i 14 dager.
- **Velg tjenester fra nettverksskannet** (Admin → Overvåking): portalen foreslår ping for verten, HTTP/HTTPS for webporter og TCP for resten. Huk av og trykk «Overvåk valgte». «Overvåk →» i nettverksskannet og på enheter går rett dit.
- Typer: ping, TCP-port, HTTP og HTTPS. For HTTPS sjekkes også når sertifikatet utløper (advarsel 14 dager før). Intervall 30 s–5 min, og egne sjekker kan legges til for hånd.
- Monitor-fanen grupperer per enhet, med status, svartid, sparkline, oppetid 24 t og 7 d, og hvor lenge statusen har vart. Klikk en rad for graf over svartid og tilgjengelighet (1 t–7 d) og hendelser.
- Lenker med IP overvåkes automatisk som før, og kan slås av hver for seg.
- Varsel med en gang når noe går ned eller kommer opp igjen, til samme webhook som Sikkerhet. Endringene havner også i systemloggen (kilde «Overvåking»).

## 1.8.0 – 2026-12-15

- **Selvsignert sertifikat**: `install.sh --tls selfsigned` lager en egen CA for portalen (navnebegrenset til portalens navn og IP-er) og et serversertifikat som fornyes automatisk. Ekstra navn og IP-er med `--tls-san`.
- **Agentene krever HTTPS**: de nekter `http://` uten `--allow-http`. Med selvsignert portal sjekker installasjonskommandoene CA-ens fingeravtrykk og bruker CA-en til å sjekke sertifikatet, så `--insecure` ikke trengs.
- «Legg til agent» viser en rød advarsel når portalen ikke har HTTPS, og kommandoene har en Kopier-knapp.
- Agentlisten og oversikten viser agenter som rapporterer ukryptert eller uten sertifikatsjekk. Agentene oppdaterer seg selv til v3, som melder dette.

## 1.7.0 – 2026-12-14

- **Systemlogg** (Admin → Systemlogg): endringer gjort i admin og Sikkerhet, og meldinger fra jobbene som går av seg selv: nettverksskann, agentrapporter og avviste agenter, FortiGate-hendelser (SD-WAN, VPN, HA, Starlink), synk og varsler fra Sikkerhet, og installasjoner og oppdateringer. Filtrer på kilde, nivå og tekst. Nye linjer dukker opp av seg selv (Live). Linjene beholdes i 30 dager.
- **Hjelp**: små **?**-knapper med forklaring ved knapper og valg som ikke sier seg selv.
- **Ryddigere Sikkerhet**: Oversikt og Innstillinger har faste kolonner uten hull, og kunder og lokasjoner vises som lister og en tabell med redigering på plass.
- **Hva er nytt**: denne siden. En prikk i menyen viser at det har kommet noe nytt siden du var her sist.

## 1.6.0 – 2026-12-14

- **Sikkerhet** er nå en egen side med fanene Oversikt, Funn, Enheter, Nettverksskann, Agenter, Rapport og Innstillinger.
- Én felles liste over funn fra alle kilder. Hvert funn har status (åpen, godkjent eller løst), historikk, ansvarlig og notat.
- Godkjenning med årsak og varighet. Når godkjenningen utløper, blir funnet åpent igjen.
- Frister per alvorlighet, CISA KEV (sårbarheter som utnyttes aktivt), EPSS, risikoscore og sikkerhetsscore A–E med trend.
- Enheter settes sammen på tvers av skann og agenter. Nettverksskannet viser om en IP har agent, og maskiner uten agent flagges.
- Varsler til Teams, Slack eller som JSON, kunder og lokasjoner, utskriftsvennlig rapport, CSV-eksport og sammenligning av skanninger.
- Klart for flere kilder (f.eks. UniFi) i `sources/`.

## 1.5.0 – 2026-12-13

- **Agenter** for Linux og Windows: pakker og kjente CVE-er, oppdateringer, herding, brukere og porter. «Sjekk nå» og automatisk oppdatering av agenten.
- Tillatte nett for agenter kan endres i GUI.
- **FortiGate**: klikk på en brannmur for detaljer og 7 dagers historikk, SD-WAN-helsesjekker og Starlink-telemetri.
- Nettverksskann: live status, stoppknapp, valg av omfang og anslått tid.
- Widgets på forsiden kan endre størrelse i bredde og høyde.

## 1.4.0 – 2026-12-13

- Forsiden er bygget som widgets: flytt, endre bredde, kompakt visning og skjul.

## 1.3.0 – 2026-12-13

- **Sårbarhetsskanner** (nmap + Nuclei) med tidsplan, funn og godkjenning.
- Live FortiGate-data via SNMPv3 på forsiden.

## 1.2.0 – 2026-12-09

- Nytt design (NOC Obsidian Glass), hurtigsøk (⌘K) og en rekke forbedringer etter gjennomgang.

## 1.1.0 – 2026-12-04

- **Intern DNS** (valgfritt): PowerDNS for VPN-klienter, med soner og A/CNAME-poster fra admin.

## 1.0.0 – 2026-12-04

- Link Portal med lenker, monitor, kalkulatorer, nettverksverktøy og config-diff, lås, admin-panel og `install.sh`.
