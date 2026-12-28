# links

Lenkeportalen bruker PHP, JavaScript og SQLite. Følg data fra `app.js` via `api.php` til `store.php` når et felt endres.

## Arbeidsflyt

- Sjekk `git status` først og les relevante deler av `README.md`. Bevar andres lokale endringer.
- Hold hemmeligheter og reelle kundedata utenfor Git. Bruk lokale testdata som standard.
- Oppdater README når bruksmåten endres. Oppgi hvilke kontroller du kjørte og hva som gjenstår.

## Kontekst og sikkerhet

- Les kun filer og dokumentasjon relevante for oppgaven; unngå full repoanalyse med mindre det er nødvendig.
- Gjør små, målrettede endringer. Kjør relevante tester og utvid testdekningen ved behov.
- Unngå unødvendig kommandoutskrift og hold svar korte.
- Ikke rull ut eller endre produksjonssystemer eller nettverksutstyr uten eksplisitt godkjenning.
- Begrens endringer til berørt funksjonsmodul. Skill JSON-lagring av lenker/innstillinger fra SQLite for historikk og sikkerhetsdata.

## Kontroll

Kjør `php -l` på endrede PHP-filer og `node --check app.js` ved JavaScript-endringer. Bruk en midlertidig database og kontroller både tom og eksisterende historikk.
