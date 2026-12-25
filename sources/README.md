# Kilder til Sikkerhet

Alt som finner sårbarheter eller enheter, kobles inn som en **kilde**. Hver kilde er én PHP-fil i
denne mappen som kaller `sec_register_source()`. Resten – felles funndatabase med livsløp
(åpen → godkjent/løst → gjenåpnet), frister, CISA KEV/EPSS-prioritering, risikoscore, livssyklus (EOL), enheter,
kunder/lokasjoner, varsler, trend, løsningstid (MTTR) og rapport – kommer gratis fra `sec_core.php`.

I dag finnes:

| Fil | id | Hva |
|---|---|---|
| `net.php` | `net` | Nettverksskann (nmap + Nuclei) |
| `agents.php` | `agent` | Agenter på Linux og Windows: pakker (OSV.dev), oppdateringer, herding og livssyklus for OS-et (`eol.php`) |
| `fortinet.php` | `fortinet` | Kjente CVE-er i FortiOS-versjonen på hver FortiGate (versjon fra SNMP, CVE-er fra NVD), og livssyklus for FortiOS-grenen (`eol.php`). Registrerer også FortiSwitch og FortiAP som FortiGate styrer (fra `fabric.json`) som enheter |
| `unifi.php` | `unifi` | Enheter og tilgjengelige fastvareoppdateringer fra UniFi-kontrollere (Integration API) |
| `meraki.php` | `meraki` | Cisco Meraki-enheter, fastvareavvik og enheter i *alerting* |
| `snmphost.php` | `snmp` | Synology og Proxmox (SNMP + valgfritt Proxmox-API): enheter, DSM-oppdatering, lagrings-/diskfeil, maskinvarefeil, Proxmox-pakkeoppdateringer, ZFS-helse og Proxmox VE-livssyklus |
| `web.php` | `web` | Nettjenester valgt fra Links: sertifikat, TLS-versjoner, kvantesikker nøkkelutveksling (PQC), HSTS, ukryptert tilgang, sikkerhetsheadere og informasjonskapsler (`webcheck.php`), og råd per servertype (`webserver.php`) |

## En kilde

```php
<?php
declare(strict_types=1);

sec_register_source([
    'id'      => 'unifi',                       // kort og fast – inngår i id-en til funnene
    'label'   => 'UniFi',
    'enabled' => fn() => (bool)setting('unifi', []),              // er kilden satt opp?
    'version' => fn() => (int)@filemtime(data_file('unifi-cache.json')),   // endres når det er nye data
    'status'  => fn() => ['text' => '3 controllers · 212 devices', 'level' => 'ok', 'link' => 'admin.php?p=unifi'],
    'collect' => function (?string $only) {
        return [
            'ran'    => time(),
            // Enheter: slås sammen med det skann og agenter ser (samme MAC, IP eller agent = samme maskin)
            'assets' => [
                ['ref' => 'mac:f4:92:bf:aa:bb:cc', 'name' => 'AP Warehouse', 'ips' => ['10.1.4.20'],
                 'macs' => ['f4:92:bf:aa:bb:cc'], 'os' => 'UniFi U6-Pro 6.6.77', 'data' => ['site' => 'Warehouse']],
            ],
            // Funn: key må være stabil mellom kjøringer, ref peker på en enhet over
            'findings' => [
                ['key' => 'fw:f4:92:bf:aa:bb:cc', 'ref' => 'mac:f4:92:bf:aa:bb:cc',
                 'title' => 'Firmware update available: AP Warehouse', 'severity' => 'medium', 'cves' => [],
                 'detail' => 'Running 6.6.77, latest is 6.7.10', 'fix' => 'Update from UniFi Network', 'kind' => 'firmware'],
            ],
            // Hvilke enheter kilden faktisk så på nå: bare deres funn markeres som løst når de forsvinner
            'covers' => fn(string $ref) => true,
        ];
    },
]);
```

Tekstene i funn og status vises i Security og skrives på engelsk, som resten av portalen.

Feltene i et funn: `key`, `ref`, `title`, `severity` (`critical|high|medium|low`) og valgfritt `cves`,
`detail`, `fix`, `kind`, `where`, `refs` (lenker).

Enheter matches i denne rekkefølgen (en kilde med enheter hos flere kunder kan sette `'ip_match' => false` på enheten, så bare MAC/referanse brukes): samme kilde og `ref` → samme agent → samme MAC → samme IP
(en med agent foretrekkes) → samme vertsnavn (bare for agenter). En enhet som bare er sett i skann,
slås automatisk sammen med agenten når agenten rapporterer samme IP.

## Når synkes det?

* Når Sikkerhet eller forsiden åpnes og `version` har endret seg (billig ellers).
* Hver time fra `linkportal-sec.timer` (`bin/sec-maint.php`), som også henter KEV/EPSS og sender varsler.
* En kilde kan synke én referanse med en gang: `sec_sync('agent', $agentId)` (gjøres etter hver agentrapport).

## Husk

* Legg filen i `APP_FILES` i `install.sh`, ellers kommer den ikke med i installasjonen.
* Hemmeligheter (API-nøkler, passord) lagres i datamappen med `0600`, aldri i nettleseren.
* `collect` kjører som webserver-brukeren eller som `linkportal` (timer) – ikke som root.
