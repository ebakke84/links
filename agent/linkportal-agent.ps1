<#
  Link Portal agent for Windows (Windows 10/11, Windows Server 2016 and newer, PowerShell 5.1+)

  Collects: OS and build, installed software, missing Windows updates (with CVEs),
  hardening (firewall, SMBv1, RDP/NLA, BitLocker, Defender, UAC, guest account), local
  administrators and listening ports - and sends them to the portal every hour.
  Asks the portal every 2 minutes whether "Check now" was pressed, and updates itself when the portal
  has a newer version.
  No passwords or file contents are sent.

  Install (PowerShell as administrator):
    iwr https://PORTAL/agent/linkportal-agent.ps1 -UseBasicParsing -OutFile $env:TEMP\lpa.ps1
    powershell -ExecutionPolicy Bypass -File $env:TEMP\lpa.ps1 -Install -Url https://PORTAL -Key KEY
  Self-signed portal: use the commands in "Add agent" - they check the CA fingerprint (-CaSha256).
  Plain http:// requires -AllowHttp.
  Signed updates: -SignFp FINGERPRINT pins the portal signing key (see Add agent); without it the key is pinned on first use.

  Other options:  -Run (send now)   -Poll (what the task runs)   -Print (show the report)   -Uninstall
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
    [switch]$AllowHttp
)

$ErrorActionPreference = 'Stop'
$AgentVersion = 12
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

function Clean($s) {
    if ($null -eq $s) { return '' }
    return (([string]$s) -replace '[\t\r\n]+', ' ').Trim()
}
function Row { param([Parameter(ValueFromRemainingArguments = $true)] $Fields)
    return (($Fields | ForEach-Object { Clean $_ }) -join "`t")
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
    $lines += 'hostname=' + (Clean $env:COMPUTERNAME.ToLower())
    $lines += 'fqdn=' + (Clean ($cs.DNSHostName + $(if ($cs.PartOfDomain) { '.' + $cs.Domain } else { '' }))).ToLower()
    $lines += 'os_family=windows'
    $lines += 'os_id=windows'
    $lines += 'os_name=' + (Clean ("{0} {1}" -f $os.Caption.Replace('Microsoft ', ''), $disp))
    $lines += 'os_version=' + (Clean $os.Version)
    $lines += 'os_build=' + (Clean $os.BuildNumber)
    $lines += 'os_ubr=' + (Clean $cv.UBR)
    $lines += 'kernel=' + (Clean ('{0}.{1}' -f $os.BuildNumber, $cv.UBR))
    $lines += 'arch=' + (Clean $os.OSArchitecture)
    $lines += 'uptime=' + [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
    $lines += 'virt=' + (Clean ('{0} {1}' -f $cs.Manufacturer, $cs.Model))
    $lines += 'cpu=' + (Clean ('{0} ({1} cores)' -f $cpu.Name, $cs.NumberOfLogicalProcessors))
    $lines += 'mem_mb=' + [int]($cs.TotalPhysicalMemory / 1MB)
    if ($sys) { $lines += 'disk_root=' + ('{0}% used of {1} GB' -f [int](100 - 100 * $sys.FreeSpace / [math]::Max(1, $sys.Size)), [int]($sys.Size / 1GB)) }
    $lines += 'ips=' + (Clean ($ips -join ','))
    $lines += 'domain=' + (Clean $(if ($cs.PartOfDomain) { $cs.Domain } else { 'workgroup ' + $cs.Workgroup }))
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
    foreach ($part in @((Get-Meta), (Get-Packages), (Get-Updates), (Get-Ports), (Get-Users), (Get-Checks), (Get-AgentLog))) {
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
    if (-not (Test-Path $SignXml)) { try { Set-SignKey $c['URL'] '' } catch { } }   # portalen har fått signeringsnøkkel: fest den
    $report = Build-Report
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

# Hvert 2. minutt: full rapport hvis det er gått en time, eller hvis noen har trykket «Sjekk nå»
function Invoke-Poll {
    $c = Read-Conf
    $script:InsecureMode = $c['INSECURE'] -eq '1'
    if ($script:InsecureMode) { Set-Insecure }
    $last = 0
    if (Test-Path $LastRun) { [void][long]::TryParse((Get-Content -Path $LastRun -Raw).Trim(), [ref]$last) }
    if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $last -ge $Interval) { Invoke-Run; return }
    # Livstegn til portalen: versjon, når maskinen startet, siste rapport og siste feil
    $boot = 0
    try { $boot = [DateTimeOffset]::new((Get-CimInstance Win32_OperatingSystem).LastBootUpTime).ToUnixTimeSeconds() } catch { }
    $st = @("version=$AgentVersion", "boot=$boot", "last_run=$last", ('transport=' + (Get-Transport $c)))
    try { $st += 'sign=' + $(if (Test-Path $SignXml) { 'pinned ' + (Get-SignFp (Get-Content -Path $SignXml -Raw)) } else { 'none' }) } catch { }
    if (Test-Path $ErrFile) { $st += 'error=' + ((Get-Content -Path $ErrFile -Raw) -replace '[\r\n]', ' ').Trim() }
    $r = Invoke-Post ($c['URL'] + '/agent.php?a=poll') (($st -join "`n") + "`n") @{ Authorization = 'Bearer ' + $c['TOKEN'] }
    if ($r.Code -ne 200) {
        Set-Content -Path $ErrFile -Encoding UTF8 -Value ('{0} contact with the portal failed (HTTP {1}): {2}' -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $r.Code, "$($r.Body)".Substring(0, [Math]::Min(200, "$($r.Body)".Length)))
        return
    }
    if ($r.Body -match '(?m)^run=1\s*$') { Write-Log 'the portal asked for a new check'; Invoke-Run; return }
    Update-Self $c $r.Body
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

# Planlagt oppgave som SYSTEM: -Poll hvert 2. minutt og ved oppstart
function Register-AgentTask {
    $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Poll' -f $Script)
    $every     = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2) -RepetitionDuration (New-TimeSpan -Days 3650)
    $boot      = New-ScheduledTaskTrigger -AtStartup
    $boot.Delay = 'PT5M'
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($every, $boot) -Principal $principal -Settings $settings -Description 'Sends security status to Link Portal (full report every hour, "Check now" within 2 min)' -Force | Out-Null
}

function Invoke-Install {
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
    Set-Content -Path $ConfFile -Encoding UTF8 -Value @("URL=$base", "TOKEN=$token", ('INSECURE=' + $(if ($Insecure) { 1 } else { 0 })), ('CA_SHA256=' + $CaSha256.ToUpper()))

    Register-AgentTask
    Write-Log "installed in $Dir with scheduled task '$TaskName' (every 2 minutes, full report every hour)"
    Start-ScheduledTask -TaskName $TaskName
    Write-Log 'the first report is being sent now (the Windows Update search may take a few minutes) - see agent.log'
}

function Invoke-Uninstall {
    try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop } catch { }
    if (Test-Path $Dir) { Remove-Item -Path $Dir -Recurse -Force }
    Write-Host 'linkportal-agent: removed (delete it in Security -> Agents too)'
}

try {
    if ($Install)       { Invoke-Install }
    elseif ($Uninstall) { Invoke-Uninstall }
    elseif ($Print)     { Build-Report }
    elseif ($Poll)      { Invoke-Poll }
    elseif ($Setup)     { Register-AgentTask; Write-Log 'scheduled task updated' }
    else                { Invoke-Run }
} catch {
    Write-Log ('error: ' + $_.Exception.Message)
    if (Test-Path $Dir) { try { Set-Content -Path $ErrFile -Encoding UTF8 -Value ('{0} {1}' -f [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), $_.Exception.Message) } catch { } }
    exit 1
}
