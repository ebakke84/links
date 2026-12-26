<#
  Link Portal agent for Windows (Windows 10/11, Windows Server 2016 and newer, PowerShell 5.1+)

  Collects: OS and build, installed software, missing Windows updates (with CVEs),
  hardening (firewall, SMBv1, RDP/NLA, BitLocker, Defender, UAC, guest account), local
  administrators and listening ports - and sends them to the portal every hour.
  Keeps a connection to the portal open, so it answers at once when something is pressed there, asks every 2 minutes
  in any case, and updates itself when the portal has a newer version.
  No passwords or file contents are sent.
  Web traffic (off by default, turned on per server in the portal): summaries of the IIS logs, never whole lines.

  Install (PowerShell as administrator):
    iwr https://PORTAL/agent/linkportal-agent.ps1 -UseBasicParsing -OutFile $env:TEMP\lpa.ps1
    powershell -ExecutionPolicy Bypass -File $env:TEMP\lpa.ps1 -Install -Url https://PORTAL -Key KEY
  Self-signed portal: use the commands in "Add agent" - they check the CA fingerprint (-CaSha256).
  Plain http:// requires -AllowHttp.
  Signed updates: -SignFp FINGERPRINT pins the portal signing key (see Add agent); without it the key is pinned on first use.

  For servers that cannot reach the portal, the portal can connect to the agent instead: choose it under "Add agent" and run
  the install file from there (-Install -Pull). The agent then listens on one TCP port and never calls the portal.

  Other options:  -Run (send now)   -Poll (what the task runs)   -Print (show the report)   -Uninstall
                  -Actions on|off (let the portal install security updates and restart this machine; off by default)
                  -Web show|block|allow (what is read from the IIS logs; block stops the portal from turning it on)
                  -Tests block|allow (block stops the portal from running ping and traceroute from this machine)
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$Run,
    [switch]$Poll,
    [switch]$Setup,
    [switch]$Print,
    [string]$Url = '',
    [string]$Key = '',
    [switch]$Insecure,
    [string]$CaSha256 = '',
    [string]$SignFp = '',
    [switch]$AllowHttp,
    [switch]$Pull,
    [string]$Id = '',
    [int]$Port = 0,
    [string]$Allow = '',
    [string]$Secret = '',
    [string]$SignKeyFile = '',
    [string]$Actions = '',
    [string]$Web = '',
    [string]$Tests = '',
    [switch]$DoTests,
    [switch]$Wait,
    [string]$DoRun = '',
    [string]$Do = ''
)

$ErrorActionPreference = 'Stop'
$AgentVersion = 19
$Dir      = Join-Path $env:ProgramData 'LinkPortalAgent'
$ConfFile = Join-Path $Dir 'agent.conf'
$Script   = Join-Path $Dir 'linkportal-agent.ps1'
$LogFile  = Join-Path $Dir 'agent.log'
$TaskName = 'Link Portal Agent'
$LastRun  = Join-Path $Dir 'last-run'
$ErrFile  = Join-Path $Dir 'last-error'
$SignXml  = Join-Path $Dir 'signing-pub.xml'   # festet offentlig nøkkel – oppdateringer må være signert med den
$Interval = 3600

function Write-Log([string]$msg) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg
    Write-Host "linkportal-agent: $msg"
    if (Test-Path $Dir) {
        try {
            Add-Content -Path $LogFile -Value $line -Encoding UTF8
            $all = @(Get-Content -Path $LogFile -Encoding UTF8)
            if ($all.Count -gt 300) { $all[-200..-1] | Set-Content -Path $LogFile -Encoding UTF8 }
        } catch { }
    }
}

# ---------------------------------------------------------------------------
#  Signerte oppdateringer (bin/sign-agent.sh): med festet nøkkel godtas bare signerte skript
# ---------------------------------------------------------------------------
function Get-Web([string]$uri, [string]$out) {
    $p = @{ Uri = $uri; OutFile = $out; UseBasicParsing = $true; TimeoutSec = 60 }
    if ($script:InsecureMode -and $PSVersionTable.PSVersion.Major -ge 6) { $p['SkipCertificateCheck'] = $true }
    Invoke-WebRequest @p
}
# Fingeravtrykk = SHA-256 av RSA-modulus som store heks-tegn (samme regel på portalen og i Linux-agenten)
function Get-SignFp([string]$xmlText) {
    $x = [xml]$xmlText
    $b = [Convert]::FromBase64String([string]$x.RSAKeyValue.Modulus)
    $hex = ([BitConverter]::ToString($b) -replace '-', '') -replace '^(00)+', ''
    $h = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($hex))
    return ([BitConverter]::ToString($h) -replace '-', '')
}
# Hent portalens offentlige nøkkel og fest den. Med fingeravtrykk må det stemme; uten festes den ved første bruk.
function Set-SignKey([string]$base, [string]$fp) {
    $tmp = "$SignXml.new"
    try { Get-Web "$base/agent/signing-pub.xml" $tmp } catch {
        Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
        if ($fp) { throw 'the portal has no signing key (agent/signing-pub.xml)' }
        return
    }
    $got = Get-SignFp (Get-Content -Path $tmp -Raw)
    if ($fp -and $got -ne $fp.ToUpper()) { Remove-Item -Path $tmp -Force; throw "the portal signing key does not match -SignFp (got $got) - not installed" }
    Move-Item -Path $tmp -Destination $SignXml -Force
    Write-Log ("signed updates: pinned key $got" + $(if ($fp) { '' } else { ' (first use)' }))
}
# $true = filen er signert med den festede nøkkelen (eller ingen nøkkel er festet)
function Test-Signed([string]$file, [string]$uri) {
    if (-not (Test-Path $SignXml)) { return $true }
    $tmp = "$file.sig"
    try {
        Get-Web "$uri.sig" $tmp
        $sig = [Convert]::FromBase64String((Get-Content -Path $tmp -Raw).Trim())
        $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
        $rsa.FromXmlString((Get-Content -Path $SignXml -Raw))
        return [bool]$rsa.VerifyData([IO.File]::ReadAllBytes($file), 'SHA256', $sig)
    } catch { return $false }
    finally { Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue }
}

function ConvertTo-Cell($s) {
    if ($null -eq $s) { return '' }
    return (([string]$s) -replace '[\t\r\n]+', ' ').Trim()
}
function Row { param([Parameter(ValueFromRemainingArguments = $true)] $Fields)
    return (($Fields | ForEach-Object { ConvertTo-Cell $_ }) -join "`t")
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Must run as administrator (or SYSTEM).' }

# TLS 1.2 i Windows PowerShell 5.1
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

function Set-Insecure {
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    }
}

# SHA-256-fingeravtrykk av et sertifikat (store bokstaver, uten skilletegn)
function Get-CertSha256($cert) {
    return ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData)) -replace '-').ToUpper()
}
function Test-PortalCA([string]$fp) {
    if (-not $fp) { return $false }
    foreach ($c in Get-ChildItem Cert:\LocalMachine\Root) { if ((Get-CertSha256 $c) -eq $fp.ToUpper()) { return $true } }
    return $false
}
# Henter portalens CA, sjekker fingeravtrykket og legger den i maskinens rotlager (CA-en er navnebegrenset til portalen)
function Install-PortalCA([string]$base, [string]$fp) {
    if ($fp -notmatch '^[A-Fa-f0-9]{64}$') { throw '-CaSha256 must be 64 hex characters (from "Add agent")' }
    if (Test-PortalCA $fp) { return }
    $tmp = Join-Path $env:TEMP 'lp-ca.crt'
    $old = [Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        Invoke-WebRequest -Uri "$base/agent/linkportal-ca.crt" -UseBasicParsing -OutFile $tmp -TimeoutSec 30
    } finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $old }
    $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $tmp
    if ((Get-CertSha256 $c) -ne $fp.ToUpper()) { throw 'the portal CA does not match the fingerprint - aborting' }
    Import-Certificate -FilePath $tmp -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Write-Log 'the portal CA was added to Trusted Root Certification Authorities'
}
function Get-Transport($c) {
    if ($c['PULL'] -eq '1') { return 'portal' }
    if ($c['URL'] -notlike 'https://*') { return 'http' }
    if ($c['INSECURE'] -eq '1') { return 'https-unverified' }
    if ($c['CA_SHA256'] -and (Test-PortalCA $c['CA_SHA256'])) { return 'https-pinned' }
    return 'https'
}

function Invoke-Post([string]$uri, [string]$body, [hashtable]$headers) {
    $p = @{
        Uri             = $uri
        Method          = 'Post'
        Body            = [Text.Encoding]::UTF8.GetBytes($body)
        ContentType     = 'text/plain; charset=utf-8'
        Headers         = $headers
        UseBasicParsing = $true
        TimeoutSec      = 180
    }
    if ($script:InsecureMode -and $PSVersionTable.PSVersion.Major -ge 6) { $p['SkipCertificateCheck'] = $true }
    try {
        $r = Invoke-WebRequest @p
        return @{ Code = [int]$r.StatusCode; Body = [string]$r.Content }
    } catch {
        $code = 0; $text = $_.Exception.Message
        if ($_.Exception.Response) {
            try { $code = [int]$_.Exception.Response.StatusCode } catch { }
            try {
                $sr = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())
                $text = $sr.ReadToEnd()
            } catch { }
        }
        return @{ Code = $code; Body = $text }
    }
}

function Read-Conf {
    if (-not (Test-Path $ConfFile)) { throw "Missing $ConfFile - run with -Install." }
    $c = @{}
    foreach ($l in Get-Content -Path $ConfFile -Encoding UTF8) {
        $i = $l.IndexOf('=')
        if ($i -gt 0) { $c[$l.Substring(0, $i)] = $l.Substring($i + 1) }
    }
    if ($c['PULL'] -eq '1') {
        if ($c['SECRET'] -notmatch '^[a-f0-9]{64}$' -or $c['ID'] -notmatch '^[a-f0-9]{12}$' -or -not $c['PORT']) { throw "$ConfFile is incomplete - run the install file from the portal again." }
        return $c
    }
    if (-not $c['URL'] -or -not $c['TOKEN']) { throw "$ConfFile is incomplete - run -Install again." }
    return $c
}

# ---------------------------------------------------------------------------
#  Innsamling
# ---------------------------------------------------------------------------
function Get-Meta {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $disp = if ($cv.DisplayVersion) { $cv.DisplayVersion } elseif ($cv.ReleaseId) { $cv.ReleaseId } else { '' }
    $ips = @()
    try {
        $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
            ForEach-Object { '{0}/{1}' -f $_.IPAddress, $_.PrefixLength }
    } catch { }
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $sys = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $env:SystemDrive)

    $reboot = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reboot += 'Windows Update' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reboot += 'component update' }
    try {
        $pfr = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations
        if ($pfr) { $reboot += 'pending files' }
    } catch { }

    $last = $null
    try { $last = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1 } catch { }

    $lines = @('@meta')
    $lines += 'hostname=' + (ConvertTo-Cell $env:COMPUTERNAME.ToLower())
    $lines += 'fqdn=' + (ConvertTo-Cell ($cs.DNSHostName + $(if ($cs.PartOfDomain) { '.' + $cs.Domain } else { '' }))).ToLower()
    $lines += 'os_family=windows'
    $lines += 'os_id=windows'
    $lines += 'os_name=' + (ConvertTo-Cell ("{0} {1}" -f $os.Caption.Replace('Microsoft ', ''), $disp))
    $lines += 'os_version=' + (ConvertTo-Cell $os.Version)
    $lines += 'os_build=' + (ConvertTo-Cell $os.BuildNumber)
    $lines += 'os_ubr=' + (ConvertTo-Cell $cv.UBR)
    $lines += 'kernel=' + (ConvertTo-Cell ('{0}.{1}' -f $os.BuildNumber, $cv.UBR))
    $lines += 'arch=' + (ConvertTo-Cell $os.OSArchitecture)
    $lines += 'uptime=' + [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
    $lines += 'virt=' + (ConvertTo-Cell ('{0} {1}' -f $cs.Manufacturer, $cs.Model))
    $lines += 'cpu=' + (ConvertTo-Cell ('{0} ({1} cores)' -f $cpu.Name, $cs.NumberOfLogicalProcessors))
    $lines += 'mem_mb=' + [int]($cs.TotalPhysicalMemory / 1MB)
    if ($sys) { $lines += 'disk_root=' + ('{0}% used of {1} GB' -f [int](100 - 100 * $sys.FreeSpace / [math]::Max(1, $sys.Size)), [int]($sys.Size / 1GB)) }
    $lines += 'ips=' + (ConvertTo-Cell ($ips -join ','))
    $lines += 'domain=' + (ConvertTo-Cell $(if ($cs.PartOfDomain) { $cs.Domain } else { 'workgroup ' + $cs.Workgroup }))
    $lines += 'agent_version=' + $AgentVersion
    if ($script:Conf) { $lines += 'transport=' + (Get-Transport $script:Conf) }
    $lines += 'reboot_required=' + $(if ($reboot.Count) { 1 } else { 0 })
    if ($reboot.Count) { $lines += 'reboot_reason=' + ($reboot -join ', ') }
    if ($last) { $lines += 'last_upgrade=' + ([DateTimeOffset][datetime]$last.InstalledOn).ToUnixTimeSeconds() }
    return $lines
}

function Get-Packages {
    $lines = @('@packages')
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
              'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $seen = @{}
    foreach ($k in $keys) {
        foreach ($p in (Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
            if (-not $p.DisplayName -or $p.SystemComponent -eq 1 -or $p.ParentKeyName) { continue }
            $id = "$($p.DisplayName)|$($p.DisplayVersion)"
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            $lines += Row $p.DisplayName $p.DisplayVersion '' '' $p.Publisher
        }
    }
    return $lines
}

function Get-Updates {
    $lines = @('@updates')
    try {
        $session  = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $result   = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        foreach ($u in $result.Updates) {
            $kb = ''
            foreach ($x in $u.KBArticleIDs) { $kb = 'KB' + $x; break }
            if (-not $kb) { $kb = $u.Identity.UpdateID }
            $cves = @(); foreach ($c in $u.CveIDs) { $cves += [string]$c }
            $cats = @(); foreach ($c in $u.Categories) { $cats += [string]$c.Name }
            $sec = if ($u.MsrcSeverity -or ($cats -match 'Security|Critical')) { 1 } else { 0 }
            $lines += Row $kb '' '' $sec $u.MsrcSeverity $u.Title ($cves -join ',')
        }
    } catch {
        Write-Log "Windows Update search failed: $($_.Exception.Message)"
    }
    return $lines
}

function Get-Ports {
    $lines = @('@ports')
    $names = @{}
    foreach ($p in Get-Process -ErrorAction SilentlyContinue) { $names[[int]$p.Id] = $p.ProcessName }
    $seen = @{}
    try {
        foreach ($c in Get-NetTCPConnection -State Listen -ErrorAction Stop) {
            $k = "tcp|$($c.LocalAddress)|$($c.LocalPort)"
            if ($seen.ContainsKey($k)) { continue }; $seen[$k] = $true
            $lines += Row 'tcp' $c.LocalAddress $c.LocalPort $names[[int]$c.OwningProcess]
        }
        foreach ($c in Get-NetUDPEndpoint -ErrorAction Stop) {
            if ($c.LocalPort -ge 49152) { continue }   # dynamiske porter er støy
            $k = "udp|$($c.LocalAddress)|$($c.LocalPort)"
            if ($seen.ContainsKey($k)) { continue }; $seen[$k] = $true
            $lines += Row 'udp' $c.LocalAddress $c.LocalPort $names[[int]$c.OwningProcess]
        }
    } catch { }
    return $lines
}

function Get-Users {
    $lines = @('@users')
    $adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $group = $adminSid.Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $members = @{}
    try {
        $g = [ADSI]("WinNT://$env:COMPUTERNAME/$group,group")
        foreach ($m in $g.psbase.Invoke('Members')) {
            $path = [string]$m.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $m, $null)
            $members[$path.Replace('WinNT://', '').Replace('/', '\')] = $true
        }
    } catch { }
    try {
        foreach ($u in Get-LocalUser -ErrorAction Stop) {
            $full = "$env:COMPUTERNAME\$($u.Name)"
            $isAdm = $members.Keys | Where-Object { $_ -ieq $full -or $_ -like "*\$env:COMPUTERNAME\$($u.Name)" }
            $logon = if ($u.LastLogon) { 'last logon ' + (Get-Date $u.LastLogon -Format 'dd.MM.yyyy') } else { 'never logged on' }
            $lines += Row $u.Name $(if ($isAdm) { 1 } else { 0 }) $(if ($u.Enabled) { 1 } else { 0 }) "local - $logon"
        }
    } catch { }
    # Domenebrukere og -grupper i Administratorer
    foreach ($m in $members.Keys) {
        $parts = $m.Split('\')
        if ($parts.Count -ge 2 -and $parts[-2] -ieq $env:COMPUTERNAME) { continue }   # lokal konto, vist over
        $lines += Row ($parts[-2..-1] -join '\') 1 1 'domain (member of Administrators)'
    }
    return $lines
}

# Agentens egen logg (agent.log, siste 80 linjer), så den kan leses i Security -> Agents
function Get-AgentLog {
    $lines = @('@log')
    if (Test-Path $LogFile) {
        try {
            foreach ($l in @(Get-Content -Path $LogFile -Tail 80 -Encoding UTF8)) {
                if ($l -match '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (.*)$') {
                    $msg = $Matches[2] -replace '(?i)((token|key|secret|pass(word)?)[=:] ?|bearer )[^ &"]+', '$1***'
                    $lines += Row $Matches[1] $msg
                }
            }
        } catch { }
    }
    return $lines
}

# Automatiske oppdateringer: innstillingene Windows Update bruker (policy, MDM, lokalt), siste kjøring og hva som ble installert
function Get-Auto {
    $l = New-Object Collections.Generic.List[string]
    $l.Add('@auto')
    $reg = { param($p, $n) try { return (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { return $null } }
    $put = { param($k, $v) $t = ConvertTo-Cell $v; if ($t -ne '') { if ($t.Length -gt 200) { $t = $t.Substring(0, 200) }; $l.Add("$k`t$t") } }
    $unix = { param($d) if ($d -and ([datetime]$d).Year -gt 2000) { return [DateTimeOffset]::new([DateTime]::SpecifyKind([datetime]$d, 'Utc')).ToUnixTimeSeconds() } }
    & $put 'tool' 'windows-update'
    & $put 'installed' 1
    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; $au = "$wu\AU"
    $ux = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'; $mdm = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update'
    try { & $put 'service' ([string](Get-CimInstance Win32_Service -Filter "Name='wuauserv'" -ErrorAction Stop).StartMode) } catch { }
    try { & $put 'server' ([int]((Get-CimInstance Win32_OperatingSystem).ProductType -ne 1)) } catch { }
    foreach ($n in 'NoAutoUpdate', 'AUOptions', 'ScheduledInstallDay', 'ScheduledInstallTime', 'NoAutoRebootWithLoggedOnUsers', 'AlwaysAutoRebootAtScheduledTime', 'AlwaysAutoRebootAtScheduledTimeMinutes', 'UseWUServer', 'AllowMUUpdateService') { & $put $n (& $reg $au $n) }
    foreach ($n in 'WUServer', 'DisableWindowsUpdateAccess', 'DoNotConnectToWindowsUpdateInternetLocations', 'DeferQualityUpdates', 'DeferQualityUpdatesPeriodInDays', 'DeferFeatureUpdates', 'DeferFeatureUpdatesPeriodInDays', 'TargetReleaseVersionInfo', 'ExcludeWUDriversInQualityUpdate', 'SetComplianceDeadline', 'ConfigureDeadlineForQualityUpdates', 'ConfigureDeadlineGracePeriod', 'SetActiveHours', 'ActiveHoursStart', 'ActiveHoursEnd') { & $put $n (& $reg $wu $n) }
    foreach ($n in 'ActiveHoursStart', 'ActiveHoursEnd', 'AllowMUUpdateService', 'PauseUpdatesExpiryTime', 'IsExpedited') { & $put "UX.$n" (& $reg $ux $n) }
    foreach ($n in 'AllowAutoUpdate', 'ScheduledInstallDay', 'ScheduledInstallTime', 'DeferQualityUpdatesPeriodInDays') { & $put "MDM.$n" (& $reg $mdm $n) }
    try {
        $c = New-Object -ComObject Microsoft.Update.AutoUpdate
        & $put 'level' $c.Settings.NotificationLevel
        & $put 'last_search' (& $unix $c.Results.LastSearchSuccessDate)
        & $put 'last_run' (& $unix $c.Results.LastInstallationSuccessDate)
    } catch { }
    # Omstart Windows har planlagt etter en oppdatering
    try {
        $t = Get-ScheduledTask -TaskPath '\Microsoft\Windows\UpdateOrchestrator\' -ErrorAction Stop | Where-Object { $_.TaskName -like 'Reboot*' -and [string]$_.State -eq 'Ready' } | Get-ScheduledTaskInfo -ErrorAction Stop |
            Where-Object { $_.NextRunTime -and $_.NextRunTime -gt (Get-Date) } | Sort-Object NextRunTime | Select-Object -First 1
        if ($t) { & $put 'reboot_at' ([DateTimeOffset]$t.NextRunTime).ToUnixTimeSeconds() }
    } catch { }
    # Historikken, samlet per dag og hvem som installerte. Antivirusdefinisjoner kommer daglig og tas ikke med.
    try {
        $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $total = $s.GetTotalHistoryCount()
        $days = [ordered]@{}; $fail = @()
        if ($total -gt 0) {
            foreach ($h in $s.QueryHistory(0, [Math]::Min(300, $total))) {
                if ($h.Operation -ne 1 -or -not $h.Title -or $h.Title -match 'KB2267602|KB4052623|Security Intelligence|Definition Update') { continue }
                if ($h.ResultCode -eq 4) { if ($fail.Count -lt 3) { $fail += "failed`t$(& $unix $h.Date)`t1`t$(ConvertTo-Cell $h.ClientApplicationID)`t$(ConvertTo-Cell $h.Title)" }; continue }
                if ($h.ResultCode -ne 2 -and $h.ResultCode -ne 3) { continue }
                $k = '{0:yyyyMMdd}|{1}' -f ([datetime]$h.Date), $h.ClientApplicationID
                if (-not $days.Contains($k)) { if ($days.Count -ge 10) { break }; $days[$k] = @{ t = (& $unix $h.Date); by = (ConvertTo-Cell $h.ClientApplicationID); n = @() } }
                $days[$k].n += ConvertTo-Cell $h.Title
            }
        }
        foreach ($d in $days.Values) {
            $names = $d.n -join ' | '; if ($names.Length -gt 290) { $names = $names.Substring(0, 290) }
            $l.Add(("done`t{0}`t{1}`t{2}`t{3}" -f $d.t, $d.n.Count, $d.by, $names))
        }
        foreach ($f in $fail) { $l.Add($f) }
    } catch { }
    return $l
}

function Get-Checks {
    $lines = @('@checks')
    $chk = { param($id, $st, $detail) $script:checkLines += Row $id $st $detail }
    $script:checkLines = @()

    # Brannmur
    try {
        $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
        if ($off.Count) { & $chk 'firewall' 'fail' ('off for profile: ' + ($off -join ', ')) } else { & $chk 'firewall' 'pass' 'on for all profiles' }
    } catch { & $chk 'firewall' 'na' $_.Exception.Message }

    # SMBv1
    try {
        if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) { & $chk 'smb1' 'fail' 'EnableSMB1Protocol = True' } else { & $chk 'smb1' 'pass' '' }
    } catch { & $chk 'smb1' 'na' '' }

    # Fjernskrivebord og NLA
    try {
        $ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        if ($ts.fDenyTSConnections -eq 1) { & $chk 'rdp_nla' 'pass' 'Remote Desktop is off' }
        else {
            $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
            if ($nla -eq 1) { & $chk 'rdp_nla' 'pass' 'on, with NLA' } else { & $chk 'rdp_nla' 'fail' 'Remote Desktop is on without NLA' }
        }
    } catch { & $chk 'rdp_nla' 'na' '' }

    # BitLocker
    try {
        $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        if ([string]$bl.ProtectionStatus -eq 'On') { & $chk 'bitlocker' 'pass' ('{0}' -f $bl.EncryptionMethod) }
        else { & $chk 'bitlocker' 'fail' ('{0}: {1}' -f $env:SystemDrive, $bl.VolumeStatus) }
    } catch { & $chk 'bitlocker' 'na' 'BitLocker is not available' }

    # Antivirus
    $mp = $null
    try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
    if ($mp -and $mp.AntivirusEnabled) {
        if ($mp.RealTimeProtectionEnabled) { & $chk 'antivirus' 'pass' 'Microsoft Defender with real-time protection' }
        else { & $chk 'antivirus' 'fail' 'Defender is on, but real-time protection is off' }
        if ($mp.AntivirusSignatureAge -gt 7) { & $chk 'av_signatures' 'fail' ('the definitions are {0} days old' -f $mp.AntivirusSignatureAge) }
        else { & $chk 'av_signatures' 'pass' ('{0} dager' -f $mp.AntivirusSignatureAge) }
    } else {
        $other = @()
        try { $other = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop) } catch { }
        $active = @($other | Where-Object { (($_.productState -shr 12) -band 0xF) -eq 1 })
        if ($active.Count) { & $chk 'antivirus' 'pass' (($active | ForEach-Object { $_.displayName }) -join ', ') }
        elseif ($other.Count) { & $chk 'antivirus' 'fail' ((($other | ForEach-Object { $_.displayName }) -join ', ') + ' is not active') }
        elseif ($mp) { & $chk 'antivirus' 'fail' 'Defender is off and no other antivirus was found' }
        else { & $chk 'antivirus' 'info' 'unknown antivirus (Defender is not installed)' }
    }

    # UAC
    try {
        $lua = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
        if ($lua -eq 0) { & $chk 'uac' 'fail' 'EnableLUA = 0' } else { & $chk 'uac' 'pass' '' }
    } catch { & $chk 'uac' 'na' '' }

    # Gjestekonto
    try {
        $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' }
        if ($guest -and $guest.Enabled) { & $chk 'guest' 'fail' $guest.Name } else { & $chk 'guest' 'pass' '' }
    } catch { & $chk 'guest' 'na' '' }

    return $lines + $script:checkLines
}

function Build-Report {
    $out = New-Object Collections.Generic.List[string]
    $out.Add("LPAGENT $AgentVersion")
    foreach ($part in @((Get-Meta), (Get-Packages), (Get-Updates), (Get-Ports), (Get-Users), (Get-Auto), (Get-Checks), (Get-AgentLog))) {
        foreach ($l in $part) { $out.Add([string]$l) }
    }
    return ($out -join "`n") + "`n"
}

# ---------------------------------------------------------------------------
#  Kjøring
# ---------------------------------------------------------------------------
function Invoke-Run {
    $c = Read-Conf
    $script:Conf = $c
    $script:InsecureMode = $c['INSECURE'] -eq '1'
    if ($script:InsecureMode) { Set-Insecure }
    if ($c['PULL'] -ne '1' -and -not (Test-Path $SignXml)) { try { Set-SignKey $c['URL'] '' } catch { } }   # portalen har fått signeringsnøkkel: fest den
    $report = Build-Report
    if ($c['PULL'] -eq '1') {   # portalen henter rapporten selv
        Write-Seal $c 'report' $report
        Write-Log ('report ready for the portal ({0} lines)' -f ($report -split "`n").Count)
        Set-Content -Path $LastRun -Value ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -Encoding ASCII
        Remove-Item -Path $ErrFile -ErrorAction SilentlyContinue
        return
    }
    $r = Invoke-Post ($c['URL'] + '/agent.php?a=report') $report @{ Authorization = 'Bearer ' + $c['TOKEN'] }
    switch ($r.Code) {
        200     { Write-Log ('report sent ({0} lines)' -f ($report -split "`n").Count)
                  Set-Content -Path $LastRun -Value ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -Encoding ASCII
                  Remove-Item -Path $ErrFile -ErrorAction SilentlyContinue
                  Update-Self $c $r.Body }
        401     { Write-Log 'the portal does not know this agent (deleted?) - run -Install again with the enrolment key'; exit 1 }
        default { Write-Log ('sending failed (HTTP {0}): {1}' -f $r.Code, $r.Body); exit 1 }
    }
}

function Get-LastRun {
    $last = [long]0
    if (Test-Path $LastRun) { [void][long]::TryParse((Get-Content -Path $LastRun -Raw).Trim(), [ref]$last) }
    return $last
}
# Livstegn til portalen: versjon, når maskinen startet, siste rapport og siste feil
function Get-Heartbeat($c, $last) {
    $boot = 0
    try { $boot = [DateTimeOffset]::new((Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToUnixTimeSeconds() } catch { }
    $st = @("version=$AgentVersion", "boot=$boot", "last_run=$last", ('transport=' + (Get-Transport $c)))
    try { $st += 'sign=' + $(if (Test-Path $SignXml) { 'pinned ' + (Get-SignFp (Get-Content -Path $SignXml -Raw)) } else { 'none' }) } catch { }
    if (Test-Path $ErrFile) { $st += 'error=' + ((Get-Content -Path $ErrFile -Raw) -replace '[\r\n]', ' ').Trim() }
    $st += Get-Health $c
    return (($st -join "`n") + "`n")
}

# Drift: følger med i livstegnet, så portalen kan varsle uten å vente på neste rapport
function Get-Health($c) {
    $l = @()
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $cpu = (Get-CimInstance Win32_Processor -ErrorAction Stop | Measure-Object -Property LoadPercentage -Average).Average
        $l += 'cpu={0:0}' -f [double]$cpu
        $l += 'mem={0:0},{1:0},0' -f (($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) * 100 / $os.TotalVisibleMemorySize), ($os.TotalVisibleMemorySize / 1024)
    } catch { }
    try {
        foreach ($d in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | Select-Object -First 12) {
            if ($d.Size -gt 0) { $l += 'disk={0}|{1:0}|{2:0}|0' -f $d.DeviceID, ($d.Size / 1024), (($d.Size - $d.FreeSpace) / 1024) }
        }
    } catch { }
    # Tjenester som skal gå, men som stoppet med en feil (1077 = ikke startet siden omstart)
    try {
        $bad = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State='Stopped' AND ExitCode<>0 AND ExitCode<>1077" -ErrorAction Stop | Select-Object -First 15 | ForEach-Object { $_.Name -replace '[,\r\n]', '' })
        $l += 'failed=' + ($bad -join ',')
    } catch { }
    if (Test-Path $RebootFile) {
        $at = [long]0; [void][long]::TryParse((Get-Content -Path $RebootFile -Raw).Trim(), [ref]$at)
        if ($at -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) { $l += "reboot_at=$at" } else { Remove-Item -Path $RebootFile -Force -ErrorAction SilentlyContinue }
    }
    $l += 'web=' + (Get-WebState $c)
    $l += 'diag=' + (Get-DiagState $c)
    $l += 'actions=' + $(if (Test-Actions $c) { 1 } else { 0 })
    if (Test-Path $ActFile) { $l += 'act=' + ((Get-Content -Path $ActFile -Raw -Encoding UTF8) -replace '[\r\n]+', ' ').Trim() }
    return $l
}

# ---------------------------------------------------------------------------
#  Handlinger fra portalen (av som standard)
# ---------------------------------------------------------------------------
# Slås på her på maskinen med -Actions on. Portalen kan ikke slå det på selv. Bare disse faste handlingene finnes,
# og ingenting fra portalen blir noen gang kjørt som en kommando: security, reboot now|TT:MM, cancel.
$ActFile    = Join-Path $Dir 'action'
$ActDone    = Join-Path $Dir 'actions-done'
$RebootFile = Join-Path $Dir 'reboot-at'
$ActTask    = 'Link Portal Agent action'

function Test-Actions($c) { return ($c['ACTIONS'] -eq '1') -and ((Get-Transport $c) -in 'https', 'https-pinned', 'portal') }
function Set-ActState([string]$id, [string]$state, [string]$msg) {
    $m = ConvertTo-Cell $msg; if ($m.Length -gt 280) { $m = $m.Substring(0, 280) }
    Set-Content -Path $ActFile -Encoding UTF8 -Value ('{0} {1} {2} {3}' -f $id, $state, [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $m)
}
function Set-Actions([string]$v) {
    if ($v -notin 'on', 'off') { throw 'use -Actions on or -Actions off' }
    $c = Read-Conf
    if ($v -eq 'on' -and (Get-Transport $c) -notin 'https', 'https-pinned', 'portal') { throw "actions need HTTPS with a verified certificate (now: $(Get-Transport $c)) - reinstall with the command under Add agent" }
    $l = @(Get-Content -Path $ConfFile -Encoding UTF8 | Where-Object { $_ -notlike 'ACTIONS=*' }) + ('ACTIONS=' + $(if ($v -eq 'on') { 1 } else { 0 }))
    Set-Content -Path $ConfFile -Encoding UTF8 -Value $l
    if ($v -eq 'on') { Write-Log 'actions are on: the portal can install security updates and restart this machine. Turn off with -Actions off' }
    else { Write-Log 'actions are off: the portal can only read from this machine' }
}
# Sjekk, husk ID-en (så samme bestilling aldri kjøres to ganger) og start i egen oppgave
function Start-Action($c, [string]$id, [string]$kind, [string]$arg, [long]$exp) {
    if ($id -cnotmatch '^[a-f0-9]{16}$' -or "$kind $arg" -cnotmatch '^(security -|cancel -|reboot (now|([01][0-9]|2[0-3]):[0-5][0-9]))$') { Write-Log 'ignored an unknown action from the portal'; return }
    if (-not (Test-Actions $c)) { Write-Log 'refused an action from the portal: actions are off on this machine'; return }
    $seen = @(); if (Test-Path $ActDone) { $seen = @(Get-Content -Path $ActDone) }
    if ($seen -contains $id) { return }
    try { if ([string](Get-ScheduledTask -TaskName $ActTask -ErrorAction Stop).State -eq 'Running') { return } } catch { }   # én om gangen; portalen spør igjen
    Set-Content -Path $ActDone -Encoding ASCII -Value (@($seen | Select-Object -Last 200) + $id)
    if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -gt $exp) { Set-ActState $id 'failed' 'the request was too old when it reached the machine (is the clock right?)'; return }
    Write-Log "action from the portal: $kind $arg"
    Set-ActState $id 'running' 'started'
    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Do "{1} {2} {3}"' -f $Script, $id, $kind, $arg)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $ActTask -Action $action -Principal $principal -Settings $settings -Description 'Runs one action ordered in Link Portal' -Force | Out-Null
    Start-ScheduledTask -TaskName $ActTask
}
function Install-SecurityUpdates {
    $session = New-Object -ComObject Microsoft.Update.Session
    $found   = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $set     = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $found.Updates) {
        $cats = @(); foreach ($x in $u.Categories) { $cats += [string]$x.Name }
        if (-not ($u.MsrcSeverity -or ($cats -match 'Security|Critical'))) { continue }
        if ($u.InstallationBehavior.CanRequestUserInput) { continue }
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        [void]$set.Add($u)
    }
    if ($set.Count -eq 0) { return @{ State = 'ok'; Msg = 'no security updates were waiting' } }
    $dl = $session.CreateUpdateDownloader(); $dl.Updates = $set; [void]$dl.Download()
    $in = $session.CreateUpdateInstaller(); $in.Updates = $set; $res = $in.Install()
    $ok = 0; $bad = @()
    for ($i = 0; $i -lt $set.Count; $i++) {
        $r = $res.GetUpdateResult($i)
        if ($r.ResultCode -in 2, 3) { $ok++ } else { $bad += ('{0} (0x{1:X8})' -f $set.Item($i).Title, $r.HResult) }
    }
    $m = "$ok of $($set.Count) security updates installed" + $(if ($res.RebootRequired) { ' - restart needed' } else { '' })
    if ($bad.Count) { return @{ State = 'failed'; Msg = "$m. Failed: " + ($bad -join ', ') } }
    return @{ State = 'ok'; Msg = $m }
}
# Kjøres av Start-Action i egen oppgave
function Invoke-Action([string]$spec) {
    $id, $kind, $arg = $spec -split ' ', 3
    try {
        switch ($kind) {
            'security' { $r = Install-SecurityUpdates; Set-ActState $id $r.State $r.Msg }
            'reboot' {
                $at = (Get-Date).AddSeconds(60)
                if ($arg -ne 'now') { $at = (Get-Date).Date.Add([TimeSpan]::Parse($arg)); if ($at -le (Get-Date).AddSeconds(30)) { $at = $at.AddDays(1) } }
                & shutdown.exe /r /t ([int]($at - (Get-Date)).TotalSeconds) /c 'Link Portal: restart ordered in the portal' | Out-Null
                if ($LASTEXITCODE) { throw "shutdown ended with $LASTEXITCODE (is a restart already booked?)" }
                Set-Content -Path $RebootFile -Encoding ASCII -Value ([DateTimeOffset]$at).ToUnixTimeSeconds()
                Set-ActState $id 'ok' $(if ($arg -eq 'now') { 'restarts in one minute' } else { "restart booked for $arg" })
            }
            'cancel' {
                & shutdown.exe /a 2>&1 | Out-Null
                Remove-Item -Path $RebootFile -Force -ErrorAction SilentlyContinue
                Set-ActState $id 'ok' 'the booked restart was cancelled'
            }
        }
    } catch { Set-ActState $id 'failed' $_.Exception.Message }
    Write-Log ("action ${kind}: " + (((Get-Content -Path $ActFile -Raw -Encoding UTF8).Trim() -split ' ', 4)[3]))
    Invoke-Poke   # si fra med en gang hvordan det gikk
    if ($kind -eq 'security') { Start-Report }
}

# ---------------------------------------------------------------------------
#  Webtrafikk (av som standard, slås på per server i portalen)
# ---------------------------------------------------------------------------
# Leser nye linjer i IIS-loggene (W3C) hver gang agenten går, og sender et sammendrag: antall per minutt og de mest aktive
# adressene og sidene. Spørrestrengen sendes aldri, og deler av stien som ligner nøkler eller e-postadresser byttes med *.
# Brukernavn, nettleser og henvisning sendes aldri. -Web block gjør at portalen ikke kan slå det på.
$WebDir   = Join-Path $Dir 'web'
$WebOn    = Join-Path $WebDir 'on'
$WebBatch = Join-Path $WebDir 'batch'
$WebState = Join-Path $WebDir 'state'
$WebMax   = 60000        # høyst så mange linjer og så mange sekunder per gang; resten tas neste gang
$WebSecs  = 25

function Get-WebState($c) {
    if ($c['WEB'] -eq 'block') { return 'block' }
    if ((Get-Transport $c) -notin 'https', 'https-pinned', 'portal') { return 'unsafe' }
    if (Test-Path $WebOn) { return 'on' }
    return 'off'
}
function Set-WebState($c, [string]$v) {
    if ($v -eq 'on') {
        if ((Get-WebState $c) -ne 'off') { return }
        New-Item -ItemType Directory -Path $WebDir -Force | Out-Null
        Set-Content -Path $WebOn -Value '1' -Encoding ASCII; Write-Log 'web traffic was turned on in the portal'
    } elseif (Test-Path $WebDir) { Remove-Item -Path $WebDir -Recurse -Force; Write-Log 'web traffic was turned off in the portal' }
}

# Nettstedene i IIS: @{ Id; Names; Path; Format }
function Get-WebSites {
    $cfg = if ($env:LPA_IIS_CONFIG) { $env:LPA_IIS_CONFIG } else { Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config' }
    if (-not (Test-Path $cfg)) { return }
    $x = New-Object Xml.XmlDocument; $x.Load($cfg)
    $def = $x.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
    foreach ($s in $x.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        $lf = $s.SelectSingleNode('logFile'); $v = @{ directory = '%SystemDrive%\inetpub\logs\LogFiles'; logFormat = 'W3C'; enabled = 'true' }
        foreach ($k in @($v.Keys)) { foreach ($n in $def, $lf) { if ($n -and $n.GetAttribute($k)) { $v[$k] = $n.GetAttribute($k) } } }
        if ($v['enabled'] -eq 'false') { continue }
        $names = @()
        foreach ($b in $s.SelectNodes('bindings/binding')) { if ($b.GetAttribute('protocol') -in 'http', 'https') { $h = ($b.GetAttribute('bindingInformation') -split ':')[-1]; if ($h -and $names -notcontains $h) { $names += $h } } }
        if (-not $names) { $names = @([string]$s.GetAttribute('name')) }
        @{ Id = $s.GetAttribute('id'); Names = ($names | Select-Object -First 40) -join ','; Format = $v['logFormat']
           Path = Join-Path ([Environment]::ExpandEnvironmentVariables($v['directory'])) ('W3SVC' + $s.GetAttribute('id')) }
    }
}

$WebRx = @{}
foreach ($kv in @(
    @('pre',   '[%''"<>()$;|]|\.\.|=http|select|sleep'),
    @('rce',   '\$\{(jndi|env|lower|upper)|/bin/(ba)?sh|cmd\.exe|php://(input|filter)|allow_url_include|(;|\||`|\$\() *(wget|curl|nc|bash|id|cat) |invokefunction|(wget|curl) http'),
    @('sqli',  'union( all)? +select|information_schema|(sleep|benchmark|pg_sleep|extractvalue|updatexml)\(|xp_cmdshell|waitfor delay|'' *(or|and) +[''"0-9]|'' *-- |(or|and) +1 *= *1|order by [0-9]+ *--'),
    @('trav',  '(\.\./){2}|/etc/(passwd|shadow)|win\.ini|/proc/self'),
    @('xss',   '<script|javascript:|onerror *=|<svg|<img '),
    @('leak',  '(^|/)\.(env|git|svn|hg|aws|ssh|htpasswd|npmrc|docker|kube)([./_-]|$)|wp-config\.php[.~_]|\.(sql|sql\.gz|bak)$|(^|/)(id_rsa|credentials|secrets\.(json|ya?ml))$'),
    @('login', '/wp-login\.php|/xmlrpc\.php|/owa/auth\.owa$|/(log-?in|sign-?in|authenticate|logon)(\.[a-z]+)?/?$'),
    @('probe', 'wp-(login|admin|includes|content)|xmlrpc\.php|phpmyadmin|/pma|adminer|phpunit|/actuator|/cgi-bin/|boaform|hnap1|/solr|_ignition|server-status|/manager/html|jmx-console|telescope|\.(php|jsp|cgi)$|\.(zip|tar|gz|rar|7z|old|swp)$|/\.(ds_store|vscode|idea)|/config\.|/setup|/install|/console|/shell|/geoserver|/vendor/'),
    @('scan',  'sqlmap|nikto|nuclei|masscan|zgrab|wpscan|dirbuster|gobuster|ffuf|feroxbuster|nmap|acunetix|nessus|l9explore|leakix'),
    @('bot',   'bot|crawl|spider|curl|wget|python|go-http|monitor|uptime|zabbix|libwww|java/|headless|okhttp|scan'),
    @('token', '^[A-Za-z0-9_=.~+-]+$'),
    @('file',  '\.(js|css|png|jpe?g|svg|gif|ico|webp|avif|woff2?|ttf|map|html?|php|aspx?|ashx|asmx|jsp|pdf|zip|gz|mp4|webm|json|xml|txt)$'),
    @('ip',    '^[0-9a-f.:]*[.:][0-9a-f.:]*$')
)) { $WebRx[$kv[0]] = New-Object Text.RegularExpressions.Regex($kv[1], [Text.RegularExpressions.RegexOptions]'Compiled, CultureInvariant') }

function Get-WebKind([string]$m, [string]$path, [string]$q, [int]$st, [string]$win32, [string]$ua) {
    $u = "$path`?$q".ToLowerInvariant()
    if ($WebRx.pre.IsMatch($u)) {
        try { $u = [Uri]::UnescapeDataString($u) } catch { }
        $u = $u.Replace('+', ' ').Replace('/**/', ' ').Replace('\', '/')
        foreach ($k in 'rce', 'sqli', 'trav', 'xss') { if ($WebRx[$k].IsMatch($u)) { return $k } }
    }
    $l = $path.ToLowerInvariant()
    if ($WebRx.leak.IsMatch($l)) { if ($st -ge 200 -and $st -lt 300 -and $m -ne 'HEAD' -and $m -ne 'OPTIONS') { return 'leak' }; return 'probe' }
    if ($m -eq 'POST' -and $WebRx.login.IsMatch($l)) { return 'login' }
    if ($st -eq 401 -and $win32 -in '1326', '1327', '1331', '1909') { return 'login' }   # feil passord, ikke første steg i Windows-innlogging
    if ($st -ge 400 -and $WebRx.probe.IsMatch($l)) { return 'probe' }
    if ($ua -and $WebRx.scan.IsMatch($ua)) { return 'scan' }
    return ''
}
function Get-WebPath([string]$p) {
    if ($p.Length -gt 20 -or $p.Contains('@')) {
        $a = $p.Split('/')
        for ($i = 1; $i -lt $a.Length; $i++) {
            $s = $a[$i]
            if ($s.Contains('@') -or $s.Contains('%40') -or ($s.Length -ge 20 -and $s -match '[0-9]' -and $WebRx.token.IsMatch($s) -and -not $WebRx.file.IsMatch($s.ToLowerInvariant()))) { $a[$i] = '*' }
        }
        $p = $a -join '/'
    }
    $p = [regex]::Replace($p, '[^\x21-\x7e]', '?')
    if ($p.Length -gt 160) { $p = $p.Substring(0, 160) }
    return $p
}
function Add-Web($h, [string]$k, [double[]]$v) {
    $o = $null
    if ($h.TryGetValue($k, [ref]$o)) { for ($i = 0; $i -lt $v.Length; $i++) { $o[$i] += $v[$i] } } else { $h[$k] = $v }
}
function Select-WebTop($h, [string]$type, [int]$max, $out) {   # de viktigste per nettside og tid; resten i én linje med *
    $grp = @{}
    foreach ($k in $h.Keys) { $p = $k.Split("`t", 4); $g = $p[0] + "`t" + $p[1] + "`t" + $p[2]; if (-not $grp.ContainsKey($g)) { $grp[$g] = New-Object Collections.Generic.List[object] }; $grp[$g].Add(@($k, $p[3])) }
    foreach ($g in $grp.Keys) {
        $imp = @{ I = 4; P = 2; D = -1 }[$type]
        $l = @($grp[$g] | Sort-Object -Descending { $v = $h[$_[0]]; $w = if ($type -eq 'D') { if ($_[1] -match '^\S+\t[45]' -or -not $_[1].EndsWith("`t")) { 1e9 } else { 0 } } elseif ($v[$imp] -gt 0) { 1e9 } else { 0 }; $w + $v[0] })
        $rest = $null
        for ($i = 0; $i -lt $l.Count; $i++) {
            $v = $h[$l[$i][0]]
            if ($i -lt $max) { $out.Add("$type`t$g`t$($l[$i][1])`t" + (($v | ForEach-Object { '{0:0}' -f $_ }) -join "`t")) }
            elseif ($type -ne 'D') { if (-not $rest) { $rest = New-Object double[] $v.Length }; for ($j = 0; $j -lt $v.Length; $j++) { $rest[$j] += $v[$j] } }
        }
        if ($rest) { if ($type -eq 'I') { $rest[5] = 0 }; $out.Add("$type`t$g`t*`t" + (($rest | ForEach-Object { '{0:0}' -f $_ }) -join "`t")) }
    }
}

# Lag neste sammendrag (og posisjonene i state.new). Et sammendrag som ikke er kvittert ut, sendes på nytt.
function Get-WebBatch($c) {
    if ((Get-WebState $c) -ne 'on') { return '' }
    if (Test-Path $WebBatch) { return [IO.File]::ReadAllText($WebBatch) }
    $inv = [Globalization.CultureInfo]::InvariantCulture; $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); $clock = [Diagnostics.Stopwatch]::StartNew()
    $pos = @{}; if (Test-Path $WebState) { foreach ($l in [IO.File]::ReadAllLines($WebState)) { $p = $l.Split("`t"); if ($p.Length -eq 3) { $pos[$p[0]] = @($p[1], [long]$p[2]) } } }
    $new = New-Object Collections.Generic.List[string]; $head = New-Object Collections.Generic.List[string]; $out = New-Object Collections.Generic.List[string]
    $sd = { New-Object 'Collections.Generic.Dictionary[string,double[]]' }; $hMin = & $sd; $hCode = & $sd; $hKind = & $sd; $hIp = & $sd; $hPath = & $sd; $hDet = & $sd
    $n = 0; $lines = 0; $epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    foreach ($s in @(Get-WebSites)) {
        $n++; $id = $s.Path; $head.Add("S`t$n`tiis`t$(ConvertTo-Cell $s.Path)`t$(ConvertTo-Cell $s.Names)")
        if ($s.Format -ne 'W3C') { $head.Add("E`t$n`tformat"); continue }
        $files = @(); if (Test-Path $s.Path) { $files = @(Get-ChildItem -Path $s.Path -Filter '*.log' -File | Sort-Object LastWriteTimeUtc, Name) }
        if (-not $files) { $head.Add("E`t$n`tmissing"); if ($pos[$id]) { $new.Add("$id`t$($pos[$id][0])`t$($pos[$id][1])") }; continue }
        $cur = $files[-1].Name; $off = [long][Math]::Max(0, $files[-1].Length - 16777216)   # første gang
        if ($pos[$id]) {
            $cur = $pos[$id][0]; $off = $pos[$id][1]
            if (-not ($files | Where-Object { $_.Name -eq $cur })) { $cur = $files[-1].Name; $off = 0 }
        }
        $todo = @(); $seen = $false; foreach ($f in $files) { if ($f.Name -eq $cur) { $seen = $true }; if ($seen) { $todo += $f } }
        $uniq = New-Object 'Collections.Generic.Dictionary[string,int]'; $bad = 0; $all = 0; $minKey = ''; $t = [long]0; $stop = $false
        foreach ($f in $todo) {
            if ($f.Name -ne $cur) { $cur = $f.Name; $off = 0 }
            if ($lines -ge $WebMax -or $clock.Elapsed.TotalSeconds -gt $WebSecs) { break }
            $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
            try {
                if ($fs.Length -lt $off) { $off = 0 }
                # Feltene står øverst i filen og hver gang IIS starter på nytt
                $ix = @{}; $setIx = { param($h) $ix.Clear(); $a = $h.Substring(9).Trim().Split(' '); for ($i = 0; $i -lt $a.Length; $i++) { $ix[$a[$i].ToLowerInvariant()] = $i } }
                $rd = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $false, 65536)
                if ($off -gt 0) { while ($null -ne ($h = $rd.ReadLine())) { if ($h.StartsWith('#Fields:')) { & $setIx $h; break }; if (-not $h.StartsWith('#')) { break } } }
                $len = [int][Math]::Min(16777216, $fs.Length - $off); $buf = New-Object byte[] $len; [void]$fs.Seek($off, 'Begin'); $got = 0
                while ($got -lt $len) { $r = $fs.Read($buf, $got, $len - $got); if ($r -le 0) { break }; $got += $r }
                # Bare hele linjer: IIS skriver i biter, og kan ha reservert plass med nullbyte bakerst
                $end = [Array]::LastIndexOf($buf, [byte]10, [Math]::Max(0, $got - 1)); if ($got -eq 0 -or $end -lt 0) { continue }
                $at = 0
                while ($at -le $end) {
                    $nl = [Array]::IndexOf($buf, [byte]10, $at); if ($nl -lt 0) { break }
                    $line = [Text.Encoding]::UTF8.GetString($buf, $at, $nl - $at).TrimEnd("`r"); $at = $nl + 1; $lines++
                    if (($lines % 500) -eq 0 -and ($lines -ge $WebMax -or $clock.Elapsed.TotalSeconds -gt $WebSecs)) { $stop = $true }
                    if ($line.Length -gt 0 -and $line[0] -ne '#') {
                        $all++; $v = $line.Split(' ')
                        if ($ix.Count -eq 0 -or $v.Length -lt $ix.Count -or -not $ix.ContainsKey('sc-status') -or -not $ix.ContainsKey('c-ip') -or -not $ix.ContainsKey('time')) { $bad++ }
                        else {
                            $mk = $(if ($ix.ContainsKey('date')) { $v[$ix['date']] } else { [regex]::Replace($cur, '^\D*(\d\d)(\d\d)(\d\d).*$', '20$1-$2-$3') }) + ' ' + $v[$ix['time']].Substring(0, 5)
                            if ($mk -ne $minKey) { $dt = [DateTime]::MinValue; $minKey = $mk; $t = if ([DateTime]::TryParseExact($mk, 'yyyy-MM-dd HH:mm', $inv, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$dt)) { [long]($dt - $epoch).TotalSeconds } else { 0 } }
                            $get = { param($k) if ($ix.ContainsKey($k)) { $x = $v[$ix[$k]]; if ($x -ne '-') { return $x } }; return '' }
                            $ip = $v[$ix['c-ip']]; $xf = & $get 'x-forwarded-for'; if ($xf) { $ip = ($xf -replace '\+', '').Split(',')[-1] -replace '^(\d+\.\d+\.\d+\.\d+):\d+$', '$1' }   # siste ledd er det proxyen foran selv så
                            $ip = ($ip -replace '^::ffff:', '' -replace '%.*$', '').ToLowerInvariant(); $st = 0
                            if ($t -le 0 -or -not [int]::TryParse($v[$ix['sc-status']], [ref]$st) -or $st -lt 100 -or $st -gt 599 -or -not $WebRx.ip.IsMatch($ip)) { $bad++ }
                            elseif ($t -ge $now - 86400 -and $t -le $now + 3600) {
                                $me = & $get 'cs-method'; if ($me -cnotmatch '^[A-Z]+$') { $me = '-' }
                                $path = & $get 'cs-uri-stem'; if (-not $path) { $path = '/' }; $ua = (& $get 'cs(user-agent)').ToLowerInvariant()
                                $kind = Get-WebKind $me $path (& $get 'cs-uri-query') $st (& $get 'sc-win32-status') $ua
                                $pa = Get-WebPath $path; $by = [double]0; [void][double]::TryParse((& $get 'sc-bytes'), [ref]$by); $ms = [double]0; $hm = 0; $tt = & $get 'time-taken'; if ($tt -and [double]::TryParse($tt, [ref]$ms)) { $hm = 1 }
                                $e4 = [int]($st -ge 400 -and $st -lt 500); $e5 = [int]($st -ge 500); $at_ = [int]($kind -ne ''); $hr = $t - $t % 3600; $b = "$n`t`t"
                                $u = "$t $ip"; $c1 = 0; [void]$uniq.TryGetValue($u, [ref]$c1); $uniq[$u] = $c1 + 1
                                Add-Web $hMin "$b$t" @(1, [int]($c1 -eq 0), $e4, [int]($st -eq 404), $e5, $by, $ms, $hm, $at_, [int](-not $ua -or $WebRx.bot.IsMatch($ua)))
                                Add-Web $hCode "$b$hr`t$st" @(1); if ($at_) { Add-Web $hKind "$b$hr`t$kind" @(1) }
                                $ik = "$b$hr`t$ip"; Add-Web $hIp $ik @(1, $e4, $e5, $by, $at_, 0); if ($c1 + 1 -gt $hIp[$ik][5]) { $hIp[$ik][5] = $c1 + 1 }
                                Add-Web $hPath "$b$hr`t$pa" @(1, $e4, $e5, $by, $ms, $hm)
                                Add-Web $hDet "$b$($t - $t % 600)`t$ip`t$st`t$me`t$pa`t$kind" @(1, $by)
                            }
                        }
                    } elseif ($line.StartsWith('#Fields:')) { & $setIx $line }
                    if ($stop) { break }
                }
                $off += $at
            } finally { $fs.Dispose() }
            if ($stop -or ($len -eq 16777216)) { break }
        }
        $new.Add("$id`t$cur`t$off"); if ($bad) { $head.Add("B`t$n`t$bad`t$all") }
    }
    $fmt = { param($ty, $h) foreach ($k in $h.Keys) { $out.Add("$ty`t$k`t" + (($h[$k] | ForEach-Object { '{0:0}' -f $_ }) -join "`t")) } }
    foreach ($lim in @(@(400, 120, 120), @(60, 30, 20), @(10, 10, 5))) {
        $out.Clear(); & $fmt 'M' $hMin; & $fmt 'K' $hCode; & $fmt 'A' $hKind
        Select-WebTop $hIp 'I' $lim[0] $out; Select-WebTop $hPath 'P' $lim[1] $out; Select-WebTop $hDet 'D' $lim[2] $out
        $sz = 0; foreach ($l in $out) { $sz += $l.Length + 1 }; if ($sz -lt 2000000) { break }
    }
    $txt = (@("@web $now-$(Get-Random -Maximum 32768)") + $head + $out + '@end' -join "`n") + "`n"
    [IO.File]::WriteAllText("$WebState.new", ($new -join "`n") + "`n"); [IO.File]::WriteAllText("$WebBatch.new", $txt); Move-Item -Path "$WebBatch.new" -Destination $WebBatch -Force
    return $txt
}
function Complete-WebBatch { if (Test-Path "$WebState.new") { Move-Item -Path "$WebState.new" -Destination $WebState -Force }; Remove-Item -Path $WebBatch -Force -ErrorAction SilentlyContinue }
# Når portalen kobler til: de ti siste sammendragene ligger klare; portalen hopper over dem den alt har
function Get-WebQueue($c) {
    if ((Get-WebState $c) -ne 'on') { return '' }
    $q = Join-Path $WebDir 'q'; $r = ''
    if (Test-Path $q) { foreach ($f in Get-ChildItem -Path $q -File | Sort-Object Name -Descending) { if ($r.Length + $f.Length -lt 6000000) { $r += [IO.File]::ReadAllText($f.FullName) } } }
    return $r
}
function Add-WebQueue($c) {
    $t = Get-WebBatch $c; if (-not $t) { return }
    $q = Join-Path $WebDir 'q'; New-Item -ItemType Directory -Path $q -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $q ([string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds())), $t); Complete-WebBatch
    Get-ChildItem -Path $q -File | Sort-Object Name -Descending | Select-Object -Skip 10 | Remove-Item -Force
}
function Set-Web([string]$v) {
    $c = Read-Conf
    if ($v -eq 'show') {
        Write-Host "Web traffic  : $(Get-WebState $c)"; $s = @(Get-WebSites)
        foreach ($x in $s) { Write-Host ('iis      {0}  {1}{2}' -f $x.Path, $x.Names, $(if ($x.Format -ne 'W3C') { "  (log format $($x.Format) is not supported)" })) }
        if (-not $s) { Write-Host 'No IIS sites with logging found' }
        return
    }
    if ($v -notin 'block', 'allow') { throw 'use -Web show, -Web block or -Web allow' }
    $l = @(Get-Content -Path $ConfFile -Encoding UTF8 | Where-Object { $_ -notlike 'WEB=*' }); if ($v -eq 'block') { $l += 'WEB=block' }
    Set-Content -Path $ConfFile -Encoding UTF8 -Value $l
    if ($v -eq 'block') { Remove-Item -Path $WebDir -Recurse -Force -ErrorAction SilentlyContinue; Write-Log 'blocked: the portal cannot turn on web traffic for this machine' } else { Write-Log 'allowed: web traffic can be turned on in the portal' }
}

# ---------------------------------------------------------------------------
#  Nettverkstester fra portalen: ping og traceroute herfra
# ---------------------------------------------------------------------------
# Bare disse to testene, mot en adresse eller et navn. Endrer ingenting på maskinen. -Tests block slår dem av for godt herfra.
# Den første testen venter på den vanlige spørringen (hvert 2. minutt). Da starter en økt som henter neste test etter få
# sekunder, til det har vært stille i fem minutter. .NET brukes i stedet for ping.exe, så teksten er lik på alle språk.
$DiagDir   = Join-Path $Dir 'tests'
$DiagOrder = Join-Path $DiagDir 'order'
$DiagDone  = Join-Path $DiagDir 'done'
$DiagPub   = Join-Path $DiagDir 'pub'
$DiagTask  = 'Link Portal Agent tests'
$DiagSecs  = 300
$DiagRx    = '^([a-f0-9]{16}) (ping|trace) ([0-9]{1,2}) ([A-Za-z0-9:][A-Za-z0-9._:-]{0,252}) ([0-9]{10})$'

function Get-DiagState($c) {
    if ($c['DIAG'] -eq 'block') { return 'block' }
    if ((Get-Transport $c) -notin 'https', 'https-pinned', 'portal') { return 'unsafe' }
    return 'on'
}
# Sjekk bestillingen og legg den klar til økten
function Add-DiagOrder($c, [string]$line) {
    if ($line -cnotmatch $DiagRx) { Write-Log 'ignored an unknown test from the portal'; return $false }
    $id = $Matches[1]
    if ((Get-DiagState $c) -ne 'on') { Write-Log 'refused a network test from the portal: tests are blocked on this machine'; return $false }
    if ((Test-Path $DiagDone) -and (@(Get-Content -Path $DiagDone) -contains $id)) { return $false }
    New-Item -ItemType Directory -Path $DiagDir -Force | Out-Null
    Set-Content -Path "$DiagOrder.new" -Value $line -Encoding ASCII; Move-Item -Path "$DiagOrder.new" -Destination $DiagOrder -Force
    return $true
}
function Start-DiagSession {
    try { if ([string](Get-ScheduledTask -TaskName $DiagTask -ErrorAction Stop).State -eq 'Running') { return } } catch { }
    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -DoTests' -f $Script)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $DiagTask -Action $action -Principal $principal -Settings $settings -Description 'Runs ping and traceroute ordered in Link Portal' -Force | Out-Null
    Start-ScheduledTask -TaskName $DiagTask
}
# Send hvordan det går. Tom ID = ingenting nytt, spør bare om neste test
function Send-Diag($c, [string]$id, [string]$state, [string]$text) {
    if ($text.Length -gt 16000) { $text = $text.Substring(0, 16000) }
    if ($c['PULL'] -eq '1') {
        if (-not $id) { return $true }
        [IO.File]::WriteAllText($DiagPub, ("@diag {0} {1} {2}`n{3}`n@enddiag`n" -f $id, $state, ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $DiagSecs), ($text -replace '(?m)^@', ' @')))
        if (-not $script:DiagHb -or $script:DiagHbAt.Elapsed.TotalSeconds -gt 60) { $script:DiagHb = Get-Heartbeat $c (Get-LastRun); $script:DiagHbAt = [Diagnostics.Stopwatch]::StartNew() }
        Write-Seal $c 'status' ($script:DiagHb + (Get-DiagPub))
        return $true
    }
    $r = Invoke-Post ($c['URL'] + '/agent.php?a=diag') $(if ($id) { "$id $state`n$text" } else { "-`n" }) @{ Authorization = 'Bearer ' + $c['TOKEN'] }
    if ($r.Code -ne 200) { return $false }
    if ($r.Body -cmatch '(?m)^diag=([a-f0-9]{16} [A-Za-z0-9._: -]+?)\s*$') { [void](Add-DiagOrder $c $Matches[1]) }
    return $true
}
function Get-DiagPub { if ((Test-Path $DiagPub) -and (Get-Item $DiagPub).LastWriteTimeUtc -gt [DateTime]::UtcNow.AddMinutes(-10)) { return [IO.File]::ReadAllText($DiagPub) }; return '' }

function Format-Ms([double]$v) { return $v.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) }
# Kjør testen. $say får teksten så langt
function Invoke-DiagTest([string]$kind, [int]$n, [string]$target, [scriptblock]$say) {
    $sb = New-Object Text.StringBuilder; $shown = [Diagnostics.Stopwatch]::StartNew(); $all = [Diagnostics.Stopwatch]::StartNew()
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($target, [ref]$ip)) {
        try { $l = @([Net.Dns]::GetHostAddresses($target)) } catch { throw "${target}: the name cannot be looked up from this machine" }
        $ip = @($l | Where-Object { $_.AddressFamily -eq 'InterNetwork' }) + $l | Select-Object -First 1
        if (-not $ip) { throw "${target}: the name has no address" }
    }
    $p = New-Object Net.NetworkInformation.Ping; $buf = New-Object byte[] 32; $sw = New-Object Diagnostics.Stopwatch
    try { [void]$p.Send('127.0.0.1', 500, $buf) } catch { }   # oppvarming, ellers blir den første tiden for høy
    try {
        if ($kind -eq 'ping') {
            [void]$sb.Append("PING $target ($ip) 32 bytes of data.`n"); $ok = 0
            for ($i = 1; $i -le $n; $i++) {
                $st = ''; $r = $null; $sw.Restart()
                try { $r = $p.Send($ip, 2000, $buf); $st = [string]$r.Status } catch { $st = $(if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }) }
                $sw.Stop(); $ms = $sw.Elapsed.TotalMilliseconds
                if ($r -and $st -eq 'Success') { $ok++; [void]$sb.Append(('32 bytes from {0}: icmp_seq={1}{2} time={3} ms' -f $r.Address, $i, $(if ($r.Options) { " ttl=$($r.Options.Ttl)" }), (Format-Ms $ms)) + "`n") }
                else { [void]$sb.Append("no answer to icmp_seq=$i ($st)`n") }
                if ($shown.Elapsed.TotalSeconds -ge 1.5) { & $say $sb.ToString(); $shown.Restart() }
                if ($i -lt $n -and $ms -lt 500) { Start-Sleep -Milliseconds ([int](500 - $ms)) }
            }
            [void]$sb.Append("`n$n packets transmitted, $ok received`n")
        } else {
            [void]$sb.Append("traceroute to $target ($ip), 30 hops max`n"); $quiet = 0
            for ($ttl = 1; $ttl -le 30; $ttl++) {
                $line = ' {0,2} ' -f $ttl; $adr = ''; $end = $false; $note = ''
                $o = New-Object Net.NetworkInformation.PingOptions($ttl, $true)
                for ($k = 0; $k -lt 3; $k++) {
                    $r = $null; $sw.Restart(); try { $r = $p.Send($ip, 1500, $buf, $o) } catch { }; $sw.Stop()
                    $st = $(if ($r) { [string]$r.Status } else { 'Error' })
                    if ($st -in 'TtlExpired', 'TimeExceeded', 'Success') {
                        if ([string]$r.Address -ne $adr) { $adr = [string]$r.Address; $line += " $adr " }
                        $line += " $(Format-Ms $sw.Elapsed.TotalMilliseconds) ms"; if ($st -eq 'Success') { $end = $true }
                    } elseif ($st -like '*Unreachable' -or $st -like '*Prohibited') {
                        if ($r.Address -and [string]$r.Address -ne $adr) { $adr = [string]$r.Address; $line += " $adr " }
                        $note = $(if ($st -like '*Prohibited') { ' !X' } elseif ($st -like '*Network*') { ' !N' } else { ' !H' }); break
                    } else { $line += ' *'; if ($k -eq 1 -and -not $adr -and $quiet -ge 1) { break } }   # raskere forbi en rekke tause ledd
                }
                [void]$sb.Append($line + $note + "`n")
                if ($end -or $note) { break }
                if ($adr) { $quiet = 0 } else { $quiet++ }
                if ($quiet -ge 6) { [void]$sb.Append("(stopped after 6 hops without an answer)`n"); break }
                if ($all.Elapsed.TotalSeconds -gt 90) { [void]$sb.Append("(stopped after 90 seconds)`n"); break }
                if ($shown.Elapsed.TotalSeconds -ge 1.5) { & $say $sb.ToString(); $shown.Restart() }
            }
        }
    } finally { $p.Dispose() }
    return $sb.ToString()
}
function Invoke-DiagSession {
    $c = Read-Conf; $script:InsecureMode = $c['INSECURE'] -eq '1'; if ($script:InsecureMode) { Set-Insecure }
    New-Item -ItemType Directory -Path $DiagDir -Force | Out-Null
    # Med åpen linje kommer neste test derfra, så økten trenger bare å vare litt
    $keep = $DiagSecs; if (Test-WaitUp) { $keep = 20 }
    $end = [DateTime]::UtcNow.AddSeconds($keep); $bad = 0; $spool = Join-Path $PullDir 'spool\update'
    while ([DateTime]::UtcNow -lt $end -or (Test-Path $DiagOrder)) {
        if (-not (Test-Path $DiagOrder)) {
            if ($c['PULL'] -eq '1') {
                try { if ((Test-Path $spool -PathType Leaf) -and (Get-Item $spool).Length -lt 500 -and [IO.File]::ReadAllText($spool) -cmatch '^LPC1 [a-f0-9]{16} (ping|trace) ') { [void](Update-FromPortal $c) } } catch { }
            } elseif (Send-Diag $c '' '' '') { $bad = 0 } elseif (++$bad -gt 5) { break }
        }
        if (-not (Test-Path $DiagOrder)) { Start-Sleep -Seconds $(if ($c['PULL'] -eq '1') { 1 } else { 3 }); continue }
        $o = ([IO.File]::ReadAllText($DiagOrder)).Trim(); Remove-Item -Path $DiagOrder -Force
        $seen = @(); if (Test-Path $DiagDone) { $seen = @(Get-Content -Path $DiagDone) }
        if ($o -cnotmatch $DiagRx -or $seen -contains $Matches[1]) { continue }
        $id = $Matches[1]; $kind = $Matches[2]; $n = [int]$Matches[3]; $target = $Matches[4]; $exp = [long]$Matches[5]
        Set-Content -Path $DiagDone -Encoding ASCII -Value (@($seen | Select-Object -Last 200) + $id)
        $state = 'done'
        try {
            if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -gt $exp) { throw 'The request was too old when it reached the machine. Is its clock right?' }
            Write-Log "network test from the portal: $kind $target"
            [void](Send-Diag $c $id 'running' '')
            $text = Invoke-DiagTest $kind $n $target { param($t) [void](Send-Diag $c $id 'running' $t) }
        } catch { $state = 'failed'; $text = $_.Exception.Message }
        for ($i = 0; $i -lt 3; $i++) { if (Send-Diag $c $id $state $text) { break }; Start-Sleep -Seconds 3 }   # resultatet må fram
        $end = [DateTime]::UtcNow.AddSeconds($keep)
    }
}
function Set-Tests([string]$v) {
    if ($v -notin 'block', 'allow') { throw 'use -Tests block or -Tests allow' }
    $l = @(Get-Content -Path $ConfFile -Encoding UTF8 | Where-Object { $_ -notlike 'DIAG=*' }); if ($v -eq 'block') { $l += 'DIAG=block' }
    Set-Content -Path $ConfFile -Encoding UTF8 -Value $l
    if ($v -eq 'block') { Remove-Item -Path $DiagDir -Recurse -Force -ErrorAction SilentlyContinue; Write-Log 'blocked: the portal cannot run ping and traceroute from this machine' } else { Write-Log 'allowed: the portal can run ping and traceroute from this machine' }
}

# ---------------------------------------------------------------------------
#  Åpen linje til portalen (oppgaven «Link Portal Agent live line», går hele tiden)
# ---------------------------------------------------------------------------
# Agenten kobler til portalen, som venter med å svare til den har noe til oss. Svaret er bare «wake»: da spør vi som ellers
# (Invoke-Poll), så ingen bestillinger går over linjen. Når portalen kobler til i stedet, ser vi etter det den har levert.
# Virker ikke linjen, tar den vanlige oppgaven over hvert 2. minutt som før.
$WaitTask   = 'Link Portal Agent live line'
$ReportTask = 'Link Portal Agent report'
$WaitOk     = Join-Path $Dir 'wait-ok'

function Test-WaitUp { return (Test-Path $WaitOk) -and (Get-Item $WaitOk).LastWriteTimeUtc -gt [DateTime]::UtcNow.AddMinutes(-2) }
function Invoke-Poke { try { Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { } }
function Start-Wait { try { if ([string](Get-ScheduledTask -TaskName $WaitTask -ErrorAction Stop).State -ne 'Running') { Start-ScheduledTask -TaskName $WaitTask } } catch { } }
# Full rapport i egen oppgave, så kontakten med portalen ikke venter på den (søket i Windows Update kan ta minutter)
function Start-Report { try { Start-ScheduledTask -TaskName $ReportTask -ErrorAction Stop } catch { Invoke-Report } }
function Invoke-Report {
    Invoke-Run
    $c = Read-Conf; if ($c['PULL'] -eq '1') { Write-Seal $c 'status' ((Get-Heartbeat $c (Get-LastRun)) + (Get-DiagPub) + (Get-WebQueue $c)) }
}
function Invoke-Wait([int]$rounds = 0) {
    $c = Read-Conf; $script:InsecureMode = $c['INSECURE'] -eq '1'; if ($script:InsecureMode) { Set-Insecure }
    $ProgressPreference = 'SilentlyContinue'
    $me = [IO.File]::GetLastWriteTimeUtc($Script); $back = 2; $told = $false; $n = 0; $last = [DateTime]::MinValue
    $up = Join-Path $PullDir 'spool\update'; $flag = Join-Path $PullDir 'spool\run'
    while ([IO.File]::GetLastWriteTimeUtc($Script) -eq $me) {   # ny versjon: den vanlige oppgaven starter den
        if ($rounds -and $n -ge $rounds) { return }
        if ($c['PULL'] -eq '1') {
            if ($n++ % 60 -eq 0) { [IO.File]::WriteAllText($WaitOk, '1') }
            $age = ([DateTime]::UtcNow - $last).TotalSeconds
            if (([IO.File]::Exists($up) -and $age -ge 4) -or ([IO.File]::Exists($flag) -and $age -ge 20)) { $last = [DateTime]::UtcNow; Invoke-Poke }
            Start-Sleep -Seconds 1; continue
        }
        $n++; $t = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-Post ($c['URL'] + '/agent-wait') '' @{ Authorization = 'Bearer ' + $c['TOKEN'] }
        $b = "$($r.Body)".Trim()
        if ($r.Code -eq 200 -and ($b -ceq 'wake' -or $b -ceq 'idle')) {
            if ($told) { Write-Log 'the live line to the portal is up again'; $told = $false }
            [IO.File]::WriteAllText($WaitOk, '1'); $back = 2
            if ($b -ceq 'wake') { Invoke-Poke; Start-Sleep -Seconds 1 } elseif ($t.Elapsed.TotalSeconds -lt 3) { Start-Sleep -Seconds 3 }
        } else {
            if ($back -eq 60 -and -not $told) { $told = $true; Write-Log "no live line to the portal (HTTP $($r.Code)) - it is asked every 2 minutes instead" }
            Start-Sleep -Seconds ($back + (Get-Random -Maximum 3)); $back = [Math]::Min(60, $back * 2)
        }
    }
}

# Hvert 2. minutt: full rapport hvis det er gått en time, eller hvis noen har trykket «Sjekk nå»
function Invoke-Poll {
    $c = Read-Conf
    if ($c['PULL'] -eq '1') { Invoke-PullPoll $c; return }
    $script:InsecureMode = $c['INSECURE'] -eq '1'
    if ($script:InsecureMode) { Set-Insecure }
    $last = Get-LastRun
    $due = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $last -ge $Interval
    Start-Wait
    $web = ''; try { $web = [string](Get-WebBatch $c) } catch { Write-Log "web traffic: $($_.Exception.Message)" }
    $r = Invoke-Post ($c['URL'] + '/agent.php?a=poll') ((Get-Heartbeat $c $last) + $web) @{ Authorization = 'Bearer ' + $c['TOKEN'] }
    if ($r.Code -ne 200) {
        Set-Content -Path $ErrFile -Encoding UTF8 -Value ('{0} contact with the portal failed (HTTP {1}): {2}' -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $r.Code, "$($r.Body)".Substring(0, [Math]::Min(200, "$($r.Body)".Length)))
        if ($due) { Start-Report }
        return
    }
    # Først når portalen har lagret sammendraget, går vi videre i loggene
    if ($web -and $r.Body -cmatch '(?m)^web_ok=([0-9]+-[0-9]+)\s*$' -and $web.StartsWith("@web $($Matches[1])`n")) { Complete-WebBatch }
    if ($r.Body -cmatch '(?m)^web=([01])\s*$') { Set-WebState $c $(if ($Matches[1] -eq '1') { 'on' } else { 'off' }) }
    if ($r.Body -cmatch '(?m)^action=([a-f0-9]{16}) ([a-z]+) ([a-z0-9:-]+) ([0-9]{10})\s*$') { Start-Action $c $Matches[1] $Matches[2] $Matches[3] ([long]$Matches[4]) }
    if ($r.Body -cmatch '(?m)^diag=([a-f0-9]{16} [A-Za-z0-9._: -]+?)\s*$') { if (Add-DiagOrder $c $Matches[1]) { Start-DiagSession } }
    if ($r.Body -match '(?m)^run=1\s*$') { Write-Log 'the portal asked for a new check'; Start-Report; return }
    # Oppdater først, så rapporten kommer fra den nye versjonen (den sender en ny selv)
    Update-Self $c $r.Body
    if ($due -and (Select-String -Path $Script -Pattern ('^\$AgentVersion = {0}\s*$' -f $AgentVersion) -Quiet)) { Start-Report }
}

# Portalen sier hvilken versjon som er nyest; last ned og bytt ut oss selv
function Update-Self($c, [string]$body) {
    if ($body -notmatch '(?m)^latest=(\d+)') { return }
    $latest = [int]$Matches[1]
    if ($latest -le $AgentVersion) { return }
    $tmp = "$Script.new"
    try {
        $p = @{ Uri = $c['URL'] + '/agent/linkportal-agent.ps1'; OutFile = $tmp; UseBasicParsing = $true; TimeoutSec = 60 }
        if ($script:InsecureMode -and $PSVersionTable.PSVersion.Major -ge 6) { $p['SkipCertificateCheck'] = $true }
        Invoke-WebRequest @p
        $text = Get-Content -Path $tmp -Raw -Encoding UTF8
        $errs = $null
        [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errs)
        if ($errs.Count -gt 0 -or $text -notmatch "(?m)^\`$AgentVersion = $latest\s*$") { throw 'the downloaded file is invalid' }
        if (-not (Test-Signed $tmp ($c['URL'] + '/agent/linkportal-agent.ps1'))) {
            try { Set-Content -Path $ErrFile -Encoding UTF8 -Value ('{0} update refused: the signature of linkportal-agent.ps1 is missing or invalid' -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) } catch { }
            throw 'the signature is missing or invalid'
        }
        Move-Item -Path $tmp -Destination $Script -Force
        Write-Log "updated from v$AgentVersion to v$latest"
        Remove-Item -Path $LastRun -Force -ErrorAction SilentlyContinue   # neste kjøring sender full rapport med ny versjon
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Script -Setup | Out-Null
    } catch {
        Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
        Write-Log "found a new version (v$latest), but the update failed: $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------------
#  Portalen kobler til agenten (-Pull)
# ---------------------------------------------------------------------------
# Samme protokoll som i Linux-agenten (se kommentarene der). Lytteren er en egen liten fil som kjører som LOCAL SERVICE.
# Den har bare nøklene til forespørsel og svar, og kan verken lese rapporten, lage en falsk en eller få noe installert.
$PullDir  = Join-Path $env:ProgramData 'LinkPortalAgentPull'
$PullTask = 'Link Portal Agent listener'
$PullRule = 'LinkPortalAgent'

function Get-Hex([byte[]]$b) { return ([BitConverter]::ToString($b) -replace '-', '').ToLower() }
function Get-Sha([byte[]]$b) { $h = [Security.Cryptography.SHA256]::Create(); try { return Get-Hex $h.ComputeHash($b) } finally { $h.Dispose() } }
function Get-PullKey($c, [string]$use) { return Get-Sha ([Text.Encoding]::ASCII.GetBytes(('linkportal-agent:{0}:{1}' -f $use, $c['SECRET']))) }
function Get-Mac([string]$key, [byte[]]$data) {
    $h = New-Object Security.Cryptography.HMACSHA256 (, [Text.Encoding]::ASCII.GetBytes($key))
    try { return , $h.ComputeHash($data) } finally { $h.Dispose() }
}

# Krypter teksten til filen portalen henter (report|status). Samme format som «openssl enc -pbkdf2 -iter 1»
function Write-Seal($c, [string]$name, [string]$text) {
    $ms = New-Object IO.MemoryStream
    $gz = New-Object IO.Compression.GZipStream $ms, ([IO.Compression.CompressionMode]::Compress), $true
    $raw = [Text.Encoding]::UTF8.GetBytes($text); $gz.Write($raw, 0, $raw.Length); $gz.Dispose()
    $plain = $ms.ToArray()
    $salt = New-Object byte[] 8
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($salt); $rng.Dispose()
    $pass = Get-PullKey $c 'enc'   # tilfeldig 256-bits nøkkel, så én runde PBKDF2 (= HMAC per blokk) holder
    [byte[]]$dk = (Get-Mac $pass ([byte[]]($salt + (0, 0, 0, 1)))) + (Get-Mac $pass ([byte[]]($salt + (0, 0, 0, 2))))
    $aes = [Security.Cryptography.Aes]::Create()
    $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'; $aes.Key = [byte[]]$dk[0..31]; $aes.IV = [byte[]]$dk[32..47]
    $enc = $aes.CreateEncryptor(); $ct = $enc.TransformFinalBlock($plain, 0, $plain.Length); $enc.Dispose(); $aes.Dispose()
    $b = New-Object IO.MemoryStream
    $m = [Text.Encoding]::ASCII.GetBytes('Salted__'); $b.Write($m, 0, 8); $b.Write($salt, 0, 8); $b.Write($ct, 0, $ct.Length)
    [byte[]]$blob = $b.ToArray()
    $head = 'LPB1 {0} {1}' -f $name, [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $mac = Get-Hex (Get-Mac (Get-PullKey $c 'blob') ([Text.Encoding]::ASCII.GetBytes("$head $(Get-Sha $blob)")))
    $o = New-Object IO.MemoryStream
    $hb = [Text.Encoding]::ASCII.GetBytes("$head $mac`n"); $o.Write($hb, 0, $hb.Length); $o.Write($blob, 0, $blob.Length)
    $to = Join-Path $PullDir "out\$name"
    [IO.File]::WriteAllBytes("$to.$PID", $o.ToArray())   # en nettverkstest kan skrive samtidig
    Move-Item -Path "$to.$PID" -Destination $to -Force
}

function Invoke-PullPoll($c) {
    if (Update-FromPortal $c) { return }   # ny versjon er lagt inn; den tar over ved neste kjøring
    try {
        if ((Get-ScheduledTask -TaskName $PullTask -ErrorAction Stop).State -ne 'Running') { Start-ScheduledTask -TaskName $PullTask; Write-Log 'started the listener again' }
    } catch { Set-Content -Path $ErrFile -Encoding UTF8 -Value ('{0} the listener could not be started: {1}' -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $_.Exception.Message) }
    Start-Wait
    $last = Get-LastRun
    try { Add-WebQueue $c } catch { Write-Log "web traffic: $($_.Exception.Message)" }
    Write-Seal $c 'status' ((Get-Heartbeat $c $last) + (Get-DiagPub) + (Get-WebQueue $c))
    $age = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $last
    $go = $age -ge $Interval
    $flag = Join-Path $PullDir 'spool\run'
    # Minst to minutter mellom: en gammel forespørsel sendt på nytt av andre skal ikke kunne belaste maskinen
    if ((Test-Path $flag) -and $age -ge 120) {
        Remove-Item -Path $flag -Force -ErrorAction SilentlyContinue
        Write-Log 'the portal asked for a new check'; $go = $true
    }
    if ($go) { Start-Report }
}

# Oppdatering portalen har levert til lytteren. Alt sjekkes på nytt her, med en nøkkel lytteren ikke har. $true = installert
function Update-FromPortal($c) {
    $in = Join-Path $PullDir 'spool\update'
    if (-not (Test-Path $in -PathType Leaf)) { return $false }
    $tmp = "$Script.new"
    try {
        if ((Get-Item $in).Length -gt 2097152) { throw 'unknown format' }
        [byte[]]$all = [IO.File]::ReadAllBytes($in)
        $nl = [Array]::IndexOf($all, [byte]10)
        if ($nl -lt 1 -or $nl -gt 400) { throw 'unknown format' }
        $line = [Text.Encoding]::ASCII.GetString($all, 0, $nl)
        # En handling i stedet for en oppdatering: LPC1 id handling verdi utløper mac
        if ($line -cmatch '^LPC1 ([a-f0-9]{16}) ([a-z]+) ([a-z0-9:-]+) ([0-9]{10}) ([a-f0-9]{64})$') {
            $a = @($Matches[1], $Matches[2], $Matches[3], $Matches[4], $Matches[5])
            if ((Get-Hex (Get-Mac (Get-PullKey $c 'act') ([Text.Encoding]::ASCII.GetBytes($line.Substring(0, $line.LastIndexOf(' ')))))) -cne $a[4]) { Write-Log 'refused an action: wrong key'; return $false }
            if ("$($a[1]) $($a[2])" -cmatch '^web (on|off)$') { if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -le [long]$a[3]) { Set-WebState $c $a[2] }; return $false }
            Start-Action $c $a[0] $a[1] $a[2] ([long]$a[3])
            return $false
        }
        # En nettverkstest: LPC1 id ping|trace antall mål utløper mac
        if ($line -cmatch '^LPC1 ([a-f0-9]{16} (ping|trace) [0-9]{1,2} [A-Za-z0-9._:-]{1,253} [0-9]{10}) ([a-f0-9]{64})$') {
            $q = $Matches[1]; $m = $Matches[3]
            if ((Get-Hex (Get-Mac (Get-PullKey $c 'act') ([Text.Encoding]::ASCII.GetBytes("LPC1 $q")))) -cne $m) { Write-Log 'refused a network test: wrong key'; return $false }
            if (Add-DiagOrder $c $q) { Start-DiagSession }
            return $false
        }
        if ($line -cnotmatch '^LPU1 ([0-9]{1,6}) windows ([0-9]{1,7}) ([0-9]{1,5}) ([0-9]{1,5}) ([a-f0-9]{64})$') { throw 'unknown format' }
        $v = [int]$Matches[1]; $ls = [int]$Matches[2]; $lg = [int]$Matches[3]; $lp = [int]$Matches[4]; $mac = $Matches[5]
        if ($all.Length - $nl - 1 -ne $ls + $lg + $lp) { throw 'unknown format' }
        $body = New-Object byte[] ($ls + $lg + $lp); [Array]::Copy($all, $nl + 1, $body, 0, $body.Length)
        $head = $line.Substring(0, $line.LastIndexOf(' '))
        if ((Get-Hex (Get-Mac (Get-PullKey $c 'upd') ([Text.Encoding]::ASCII.GetBytes("$head $(Get-Sha $body)")))) -cne $mac) { throw 'wrong key' }
        if ($v -le $AgentVersion) { return $false }
        $code = New-Object byte[] $ls; [Array]::Copy($body, 0, $code, 0, $ls)
        $sig = [Text.Encoding]::ASCII.GetString($body, $ls, $lg).Trim(); $xml = [Text.Encoding]::UTF8.GetString($body, $ls + $lg, $lp)
        [IO.File]::WriteAllBytes($tmp, $code)
        $text = Get-Content -Path $tmp -Raw -Encoding UTF8; $errs = $null
        [void][Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errs)
        if ($errs.Count -gt 0 -or $text -notmatch "(?m)^\`$AgentVersion = $v\s*$") { throw 'the script is invalid' }
        # Portalen har fått signeringsnøkkel etter installasjonen: fest den (første bruk), som ellers
        if (-not (Test-Path $SignXml) -and $xml -match '<RSAKeyValue>') { Set-Content -Path $SignXml -Value $xml -Encoding UTF8; Write-Log ('signed updates: pinned key ' + (Get-SignFp $xml) + ' (first use)') }
        if (Test-Path $SignXml) {
            $ok = $false
            try {
                $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
                $rsa.FromXmlString((Get-Content -Path $SignXml -Raw))
                $ok = [bool]$rsa.VerifyData($code, 'SHA256', [Convert]::FromBase64String($sig))
            } catch { }
            if (-not $ok) { throw 'the signature is missing or invalid' }
        }
        Move-Item -Path $tmp -Destination $Script -Force
        Write-Log "updated from v$AgentVersion to v$v"
        Remove-Item -Path $LastRun -Force -ErrorAction SilentlyContinue
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Script -Setup | Out-Null
        return $true
    } catch {
        Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
        Write-Log "update refused: $($_.Exception.Message)"
        Set-Content -Path $ErrFile -Encoding UTF8 -Value ('{0} update refused: {1}' -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $_.Exception.Message)
        return $false
    } finally { Remove-Item -Path $in -Force -ErrorAction SilentlyContinue }
}

function Set-Listener($c) {
    foreach ($d in @($PullDir, (Join-Path $PullDir 'out'), (Join-Path $PullDir 'spool'))) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    # SYSTEM og administratorer: alt. LOCAL SERVICE: lese her, skrive bare i spool.
    & icacls.exe $PullDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' | Out-Null
    & icacls.exe (Join-Path $PullDir 'spool') /grant:r '*S-1-5-19:(OI)(CI)M' | Out-Null
    Set-Content -Path (Join-Path $PullDir 'keys.conf') -Encoding ASCII -Value @(('ID=' + $c['ID']), ('PORT=' + $c['PORT']), ('ALLOW=' + $c['ALLOW']), ('REQ=' + (Get-PullKey $c 'req')), ('RES=' + (Get-PullKey $c 'res')))
    Set-Content -Path (Join-Path $PullDir 'serve.ps1') -Encoding UTF8 -Value $ServeScript

    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f (Join-Path $PullDir 'serve.ps1'))
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-19' -LogonType ServiceAccount -RunLevel Limited
    $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Stop-ScheduledTask -TaskName $PullTask -ErrorAction SilentlyContinue
    Register-ScheduledTask -TaskName $PullTask -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $principal -Settings $settings -Description 'Link Portal connects to this port to read the security status' -Force | Out-Null
    Start-ScheduledTask -TaskName $PullTask

    # Åpning i Windows-brannmuren, bare for denne porten (og bare fra portalen når adressen er oppgitt)
    Remove-NetFirewallRule -Name $PullRule -ErrorAction SilentlyContinue
    $from = @($c['ALLOW'] -split '[,\s]+' | Where-Object { $_ }); if (-not $from.Count) { $from = @('Any') }
    New-NetFirewallRule -Name $PullRule -DisplayName 'Link Portal Agent' -Direction Inbound -Protocol TCP -LocalPort ([int]$c['PORT']) -RemoteAddress $from -Action Allow -Profile Any | Out-Null
}
function Remove-Listener {
    if (-not (Test-Path $PullDir)) { return }
    Stop-ScheduledTask -TaskName $PullTask -ErrorAction SilentlyContinue
    try { Unregister-ScheduledTask -TaskName $PullTask -Confirm:$false -ErrorAction Stop } catch { }
    Remove-NetFirewallRule -Name $PullRule -ErrorAction SilentlyContinue
    Remove-Item -Path $PullDir -Recurse -Force -ErrorAction SilentlyContinue
}

function Invoke-InstallPull {
    $c = @{ PULL = '1'; ID = $Id; PORT = "$Port"; ALLOW = (($Allow -split '[,\s]+' | Where-Object { $_ }) -join ','); SECRET = $Secret; URL = ''; TOKEN = '' }
    if ($Id -cnotmatch '^[a-f0-9]{12}$' -or $Secret -cnotmatch '^[a-f0-9]{64}$') { throw 'use the install file from the portal (Security -> Agents -> Add agent)' }
    if ($Port -lt 1 -or $Port -gt 65535) { throw '-Port must be 1-65535' }
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    & icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ((Test-Path $ConfFile) -and -not (Select-String -Path $ConfFile -Pattern '^PULL=1' -Quiet)) { Write-Log 'the agent that contacted the portal from this machine is replaced (delete the old one in Security -> Agents)' }
    if ($SignKeyFile) { $xml = Get-Content -Path $SignKeyFile -Raw; [void](Get-SignFp $xml); Set-Content -Path $SignXml -Value $xml -Encoding UTF8 }
    if ($PSCommandPath -and ((Resolve-Path $PSCommandPath).Path -ne $Script)) { Copy-Item -Path $PSCommandPath -Destination $Script -Force }
    $c['ACTIONS'] = Get-OldActions; $c['WEB'] = Get-OldWeb; $c['DIAG'] = Get-OldTests
    Set-Content -Path $ConfFile -Encoding UTF8 -Value @('PULL', 'ID', 'PORT', 'ALLOW', 'SECRET', 'ACTIONS', 'WEB', 'DIAG' | ForEach-Object { "$_=" + $c[$_] })
    Remove-Item -Path $LastRun, $ErrFile -Force -ErrorAction SilentlyContinue
    Set-Listener $c
    Write-Seal $c 'status' (Get-Heartbeat $c 0)
    Register-AgentTask
    Start-ScheduledTask -TaskName $TaskName
    Write-Log "installed in $Dir - listening on TCP port $Port (opened in Windows Firewall)"
    Write-Log 'the first report is being made now (the Windows Update search may take a few minutes). Forward the port to this machine, then press "Test connection" in the portal'
}

# Lytteren (skrives til LinkPortalAgentPull\serve.ps1)
$ServeScript = @'
# Link Portal agent - answers the portal (runs as LOCAL SERVICE; written by linkportal-agent.ps1, do not edit).
# Says nothing at all unless the request is signed with the shared key.
$ErrorActionPreference = 'Stop'
$D = $PSScriptRoot
$K = @{}
foreach ($l in [IO.File]::ReadAllLines((Join-Path $D 'keys.conf'))) { $i = $l.IndexOf('='); if ($i -gt 0) { $K[$l.Substring(0, $i)] = $l.Substring($i + 1).Trim() } }
$Ascii = [Text.Encoding]::ASCII
$Allow = @($K['ALLOW'] -split '[,\s]+' | Where-Object { $_ })
$LogFile = Join-Path $D 'spool\refused.log'
$Sha = [Security.Cryptography.SHA256]::Create()

function Hex([byte[]]$b) { return ([BitConverter]::ToString($b) -replace '-', '').ToLower() }
function Mac([string]$key, [string]$text) {
    $h = New-Object Security.Cryptography.HMACSHA256 (, $Ascii.GetBytes($key))
    try { return Hex $h.ComputeHash($Ascii.GetBytes($text)) } finally { $h.Dispose() }
}
function Same([string]$a, [string]$b) {
    if ($a.Length -ne $b.Length) { return $false }
    $x = 0; for ($i = 0; $i -lt $a.Length; $i++) { $x = $x -bor ([int]$a[$i] -bxor [int]$b[$i]) }
    return $x -eq 0
}
function Refuse([string]$m) {
    try {
        $f = New-Object IO.FileInfo $LogFile
        if ($f.Exists -and $f.Length -gt 100000) { $f.Delete() }
        [IO.File]::AppendAllText($LogFile, ('{0:yyyy-MM-dd HH:mm:ss} refused: {1}' -f (Get-Date), $m) + "`r`n")
    } catch { }
}
function Test-Allowed([Net.IPAddress]$ip) {
    if (-not $Allow.Count) { return $true }
    $a = $ip.GetAddressBytes()
    foreach ($n in $Allow) {
        $p = $n -split '/'; $net = $null
        if (-not [Net.IPAddress]::TryParse($p[0], [ref]$net)) { continue }
        $b = $net.GetAddressBytes()
        if ($a.Length -ne $b.Length) { continue }
        $bits = $a.Length * 8; if ($p.Count -gt 1) { $bits = [int]$p[1] }
        $ok = $true
        for ($i = 0; $i -lt $a.Length -and $bits -gt 0; $i++) {
            $m = 255; if ($bits -lt 8) { $m = (0xFF -shl (8 - $bits)) -band 0xFF }
            if (($a[$i] -band $m) -ne ($b[$i] -band $m)) { $ok = $false; break }
            $bits -= 8
        }
        if ($ok) { return $true }
    }
    return $false
}
function Read-Out([string]$name) {
    $f = Join-Path $D "out\$name"
    if (-not (Test-Path $f)) { return , (New-Object byte[] 0) }
    $s = New-Object IO.FileStream $f, 'Open', 'Read', 'ReadWrite, Delete'
    try { $m = New-Object IO.MemoryStream; $s.CopyTo($m); return , $m.ToArray() } finally { $s.Dispose() }
}
function Get-Stamp([byte[]]$b) {
    $h = $Ascii.GetString($b, 0, [Math]::Min(100, $b.Length))
    if ($h -match '^LPB1 [a-z]+ (\d{1,12}) ') { return [long]$Matches[1] }
    return [long]0
}
# Les nøyaktig N byte innen fristen
function Read-Exact($st, [int]$n, $clock, [int]$ms) {
    $buf = New-Object byte[] $n; $have = 0
    while ($have -lt $n) {
        $left = $ms - $clock.ElapsedMilliseconds
        if ($left -le 0) { return $null }
        $st.ReadTimeout = [int]$left
        $r = $st.Read($buf, $have, $n - $have)
        if ($r -le 0) { return $null }
        $have += $r
    }
    return , $buf
}
function Answer($client) {
    $ip = $client.Client.RemoteEndPoint.Address
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if (-not (Test-Allowed $ip)) { Refuse "$ip is not allowed"; return }
    $st = $client.GetStream(); $st.WriteTimeout = 30000
    $clock = [Diagnostics.Stopwatch]::StartNew()
    # Forespørselen er én linje: LPA1 id nonce run have bodylen bodysha mac
    $sb = New-Object Text.StringBuilder
    while ($true) {
        $b = Read-Exact $st 1 $clock 10000
        if ($null -eq $b) { return }
        if ($b[0] -eq 10) { break }
        if ($sb.Length -ge 400) { return }
        [void]$sb.Append([char]$b[0])
    }
    $q = $sb.ToString()
    if ($q -cnotmatch '^LPA1 ([a-f0-9]{12}) ([a-f0-9]{32}) ([01]) ([0-9]{1,12}) ([0-9]{1,7}) ([a-f0-9]{64}) ([a-f0-9]{64})$') { return }
    $id = $Matches[1]; $nonce = $Matches[2]; $run = $Matches[3]; $have = [long]$Matches[4]; $len = [int]$Matches[5]; $bsha = $Matches[6]; $mac = $Matches[7]
    if (-not (Same (Mac $K['REQ'] $q.Substring(0, $q.LastIndexOf(' '))) $mac) -or $id -cne $K['ID']) { Refuse "wrong key from $ip"; return }
    $spool = Join-Path $D 'spool'
    if ($len -gt 0 -and $len -le 2097152) {
        $body = Read-Exact $st $len $clock 45000
        if ($null -eq $body -or (Hex $Sha.ComputeHash($body)) -cne $bsha) { return }
        [IO.File]::WriteAllBytes((Join-Path $spool 'update.new'), $body)
        Move-Item -Path (Join-Path $spool 'update.new') -Destination (Join-Path $spool 'update') -Force
    }
    if ($run -eq '1') { [IO.File]::WriteAllText((Join-Path $spool 'run'), '1') }
    [byte[]]$s = Read-Out 'status'; [byte[]]$r = Read-Out 'report'
    # Rapporten sendes bare når portalen har en annen enn den som ligger klar
    if ($r.Length -and (Get-Stamp $r) -eq $have) { $r = New-Object byte[] 0 }
    $h = 'LPA1 {0} {1} {2} {3} {4}' -f $nonce, $s.Length, $r.Length, (Hex $Sha.ComputeHash($s)), (Hex $Sha.ComputeHash($r))
    $o = $Ascii.GetBytes("$h $(Mac $K['RES'] $h)`n")
    $st.Write($o, 0, $o.Length)
    if ($s.Length) { $st.Write($s, 0, $s.Length) }
    if ($r.Length) { $st.Write($r, 0, $r.Length) }
    $st.Flush()
    $client.Client.Shutdown('Send')
}

$srv = [Net.Sockets.TcpListener]::Create([int]$K['PORT'])   # IPv4 og IPv6
$srv.Start(16)
while ($true) {
    $c = $srv.AcceptTcpClient()
    try { Answer $c } catch { } finally { $c.Close() }
}
'@

# Planlagt oppgave som SYSTEM: -Poll hvert 2. minutt og ved oppstart
function Register-AgentTask {
    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Poll' -f $Script)
    $every     = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2) -RepetitionDuration (New-TimeSpan -Days 3650)
    $boot      = New-ScheduledTaskTrigger -AtStartup
    $boot.Delay = 'PT5M'
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($every, $boot) -Principal $principal -Settings $settings -Description 'Sends security status to Link Portal (full report every hour)' -Force | Out-Null

    # Rapporten i egen oppgave uten utløser (startes av den over), og linjen som går hele tiden
    $ps = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" {1}'
    Register-ScheduledTask -TaskName $ReportTask -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ($ps -f $Script, '-DoRun now')) -Principal $principal -Settings $settings -Description 'Makes the full report for Link Portal' -Force | Out-Null
    $live = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Stop-ScheduledTask -TaskName $WaitTask -ErrorAction SilentlyContinue
    Register-ScheduledTask -TaskName $WaitTask -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ($ps -f $Script, '-Wait')) -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $principal -Settings $live -Description 'Keeps a connection to Link Portal open, so this machine answers at once' -Force | Out-Null
    Start-ScheduledTask -TaskName $WaitTask
}

function Get-OldTests { if ((Test-Path $ConfFile) -and (Select-String -Path $ConfFile -Pattern '^DIAG=block' -Quiet)) { return 'block' }; return '' }
function Get-OldWeb { if ((Test-Path $ConfFile) -and (Select-String -Path $ConfFile -Pattern '^WEB=block' -Quiet)) { return 'block' }; return '' }
# Valget om handlinger beholdes ved reinstallasjon
function Get-OldActions { if ((Test-Path $ConfFile) -and (Select-String -Path $ConfFile -Pattern '^ACTIONS=1' -Quiet)) { return '1' }; return '0' }

function Invoke-Install {
    if ($Pull) { Invoke-InstallPull; return }
    if ($Url -notmatch '^https?://') { throw '-Url https://portal is missing' }
    if (-not $Key) { throw '-Key is missing (see Security -> Agents)' }
    $base = $Url.TrimEnd('/')
    if ($base -like 'http://*' -and -not $AllowHttp) {
        throw "$base is unencrypted HTTP - the token and reports would travel in clear text. Use https:// (the portal can get its own certificate with install.sh --tls selfsigned), or add -AllowHttp."
    }
    if ($CaSha256) { Install-PortalCA $base $CaSha256 }
    $script:InsecureMode = [bool]$Insecure
    if ($script:InsecureMode) { Set-Insecure }

    # Egen mappe som bare SYSTEM og administratorer kan lese (token ligger her)
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    & icacls.exe $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($SignFp -and $SignFp -notmatch '^[A-Fa-f0-9]{64}$') { throw '-SignFp must be 64 hex characters (from "Add agent")' }
    Set-SignKey $base $SignFp

    Write-Log "enrolling with $base ..."
    $meta = "LPAGENT $AgentVersion`n" + ((Get-Meta) -join "`n") + "`n"
    $r = Invoke-Post "$base/agent.php?a=enroll" $meta @{ 'X-Enroll-Key' = $Key }
    if ($r.Code -ne 200) { throw "enrolment failed (HTTP $($r.Code)): $($r.Body)" }
    $token = ''
    foreach ($l in ($r.Body -split "`n")) { if ($l -like 'token=*') { $token = $l.Substring(6).Trim() } }
    if ($token -notmatch '^[a-f0-9]{64}$') { throw 'got no token from the portal' }

    if ($PSCommandPath -and ((Resolve-Path $PSCommandPath).Path -ne $Script)) { Copy-Item -Path $PSCommandPath -Destination $Script -Force }
    Set-Content -Path $ConfFile -Encoding UTF8 -Value @("URL=$base", "TOKEN=$token", ('INSECURE=' + $(if ($Insecure) { 1 } else { 0 })), ('CA_SHA256=' + $CaSha256.ToUpper()), ('ACTIONS=' + (Get-OldActions)), ('WEB=' + (Get-OldWeb)), ('DIAG=' + (Get-OldTests)))

    Remove-Listener   # hvis portalen koblet til agenten før
    Register-AgentTask
    Write-Log "installed in $Dir with scheduled task '$TaskName' (every 2 minutes, full report every hour)"
    Start-ScheduledTask -TaskName $TaskName
    Write-Log 'the first report is being sent now (the Windows Update search may take a few minutes) - see agent.log'
}

function Invoke-Uninstall {
    Stop-ScheduledTask -TaskName $WaitTask -ErrorAction SilentlyContinue
    foreach ($n in $WaitTask, $ReportTask) { try { Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction Stop } catch { } }
    try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop } catch { }
    try { Unregister-ScheduledTask -TaskName $ActTask -Confirm:$false -ErrorAction Stop } catch { }
    try { Unregister-ScheduledTask -TaskName $DiagTask -Confirm:$false -ErrorAction Stop } catch { }
    Remove-Listener
    if (Test-Path $Dir) { Remove-Item -Path $Dir -Recurse -Force }
    Write-Host 'linkportal-agent: removed (delete it in Security -> Agents too)'
}

try {
    if ($Install)       { Invoke-Install }
    elseif ($Uninstall) { Invoke-Uninstall }
    elseif ($Print)     { Build-Report }
    elseif ($Poll)      { Invoke-Poll }
    elseif ($Actions)   { Set-Actions $Actions }
    elseif ($Web)       { Set-Web $Web }
    elseif ($Tests)     { Set-Tests $Tests }
    elseif ($DoTests)   { Invoke-DiagSession }
    elseif ($Wait)      { Invoke-Wait }
    elseif ($DoRun)     { Invoke-Report }
    elseif ($Do)        { Invoke-Action $Do }
    elseif ($Setup)     { $c = Read-Conf; if ($c['PULL'] -eq '1') { Set-Listener $c }; Register-AgentTask; Write-Log 'scheduled task updated' }
    else                { Invoke-Run }
} catch {
    Write-Log ('error: ' + $_.Exception.Message)
    if (Test-Path $Dir) { try { Set-Content -Path $ErrFile -Encoding UTF8 -Value ('{0} {1}' -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $_.Exception.Message) } catch { } }
    exit 1
}
