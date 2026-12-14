# Hva er nytt

Endringer i grove trekk, nyeste først. Oppdateres for hver versjon.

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
