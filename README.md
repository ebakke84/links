# MSP Management Portal

Intern lenkeside med nettverksverktøy, samlet i én PHP-fil (`index.php`). Den er laget for eget bruk på et internt nett og har **ingen innlogging**.

## Funksjoner

**Lenker og snippets**
- Lenker gruppert i kategorier, med søk, egen tittel og lyst/mørkt tema
- Live status for lenkene (ping, TCP-port, og HTTP for nettsider)
- Snippets: tekst og kommandoer du ofte kopierer

**Verktøy som kjører i nettleseren**
- VLSM-subnettkalkulator
- IP-oppslag og summering av nett
- Konvertering mellom maske, wildcard og ACL
- MAC-formatering og leverandøroppslag (OUI)
- Passord- og PSK-generator
- Config Diff, med valg for å ignorere støy fra FortiOS (header, uuid, ENC-hemmeligheter)

**Verktøy som kjører på serveren**
- Mass TCP Scanner (opptil 50 porter per kall)
- Ping med pakketap og jitter
- Målrettet DNS-oppslag (valgfri DNS-server)
- Mail Security Check: MX, SPF (med telling av DNS-oppslag), DMARC og DKIM
- SSL Certificate Inspector, og oversikt over sertifikatene til alle HTTPS-lenker

## Krav

- PHP 7.4 eller nyere, med `exec()` tillatt (brukes av ping og DNS)
- Valgfritt: PHP-utvidelsen `curl` (bedre status for nettsider)
- `ping` og `nslookup` på serveren (`iputils-ping` og `dnsutils` på Ubuntu/Debian)
- Nettleseren henter fonter og ikoner fra Google Fonts og cdnjs, så den trenger internett

## Installasjon

```bash
sudo apt install php-cli php-curl iputils-ping dnsutils   # pluss webserver med PHP (Apache/Nginx + php-fpm)
sudo git clone https://github.com/ebakke84/links.git /opt/links
sudo ln -s /opt/links /var/www/html/portal                 # eller pek en vhost mot /opt/links
sudo chown www-data /opt/links                             # portalen må kunne skrive sine JSON-filer
```

Klon utenfor webroot og pek inn med symlenke eller vhost. Blokker `.git` i webserveren, slik at historikken ikke kan lastes ned:

```apache
# Apache
<DirectoryMatch "/\.git">
    Require all denied
</DirectoryMatch>
```

```nginx
# Nginx
location ~ /\.git { deny all; }
```

### MAC-leverandører (valgfritt)

Leverandøroppslag trenger IEEE-lista ved siden av `index.php`:

```bash
sudo curl -fsSL -o /opt/links/oui.csv https://standards-oui.ieee.org/oui/oui.csv
```

## Data og backup

Portalen lagrer det du legger inn i filer ved siden av `index.php`. Ingen av dem ligger i Git (se `.gitignore`):

| Fil | Innhold |
|---|---|
| `links.json` | Lenker, kategorier, tittel og tema |
| `snippets.json` | Snippets |
| `backups/` | De 10 siste versjonene av hver fil, lagret automatisk ved hver endring |
| `oui.csv` | IEEE-lista over MAC-leverandører |

Ta backup av `links.json` og `snippets.json` sammen med resten av serveren.

## Oppdatering

```bash
cd /opt/links && sudo git pull
```

Dataene dine blir liggende urørt, fordi Git ikke kjenner til dem.

## Sikkerhet

- **Ingen innlogging.** Portalen kan skanne porter og kjøre ping og DNS fra serveren. Den må bare være tilgjengelig fra et internt nett eller VPN. Begrens tilgang i webserveren (`Require ip …` eller `allow/deny`) eller i brannmuren.
- API-et krever headeren `X-Portal: 1`. Det stopper CSRF fra fremmede nettsider, men er ingen tilgangskontroll.
- Alle vertsnavn og IP-adresser valideres, og argumenter til `ping` og `nslookup` escapes.
