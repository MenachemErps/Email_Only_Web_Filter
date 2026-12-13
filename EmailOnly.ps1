<#
EmailOnly.ps1 v6.1 - Email + cloud-storage-only workstation (Chrome only)

  .\EmailOnly.ps1 on                   turn the filter on (run it again after editing the allowlist)
  .\EmailOnly.ps1 on -TestMinutes 10   turn on, and auto-turn-off after 10 minutes (use this for first tests)
  .\EmailOnly.ps1 off                  UNDO EVERYTHING: removes all rules and restores prior settings
  .\EmailOnly.ps1 status               show what is currently applied
  .\EmailOnly.ps1 learn                start logging every DNS name this PC asks for
  .\EmailOnly.ps1 report               list names asked for that are NOT on the allowlist
  .\EmailOnly.ps1 removeapps           OPTIONAL, one-time: uninstall M365 Copilot / Copilot / new Outlook / Teams apps
                                       (NOT undone by 'off' - reinstall from Microsoft Store if needed)

  -NoAppLock    don't switch Windows Firewall to "block outbound by default" (DNS + browser filtering only)
  -NoFirewall   skip the DoH/DoT resolver block rules

Double-click EmailOnly-OFF.cmd (same folder) for a one-click undo.

What 'on' does (all of it is reversed by 'off'):
  1. DNS (NRPT): every name goes to a dead end except the allowlist, which resolves through $RealDns.
  2. Firewall app lock: outbound traffic is blocked by default; only Chrome, the Google updater and
     the Windows services needed for DNS/updates/Defender/time/printing are allowed out. Local network is allowed.
  3. Chrome: DNS already limits Chrome to the allowlisted names (same model as the Pi-hole).
     Chrome then blocks only the few allowlisted places that are NOT email/storage (Google Search,
     Play Store, Copilot/apps inside Outlook). Sign-in redirects are never broken by a URL allowlist.
     No sign-in to Chrome, no sync, no extensions, no incognito, no Gemini. Work bookmarks on the bar.
     NOTE: HomepageLocation, RestoreOnStartup(URLs) and DefaultSearchProviderEnabled are ignored by Chrome
     unless the PC is AD/Entra-joined or enrolled in Chrome Enterprise Core. They are set anyway (harmless).
  4. Edge: same rules as Chrome (DNS allowlist + short blocklist), no sign-in/sync/extensions/InPrivate,
     no sidebar/Copilot icon. Firefox: all websites blocked.
  4b. A local start page (C:\ProgramData\EmailOnly\start.html) and a desktop shortcut "Email & Files".
     Browser block/error pages themselves cannot be customized (HTTPS + browser restriction).
  5. Browser DNS-over-HTTPS off; firewall blocks DoH/DoT to well-known public resolvers.
  6. Windows search web results turned off (best effort).
  Prior registry values and firewall defaults are saved in C:\ProgramData\EmailOnly and restored by 'off'.

Per-PC additions without editing this script: EmailOnly.allow.txt next to this script, one name per line:
  mail.example.com        allow that host
  *.example.com           allow it and everything under it
  # starts a comment

Run from an elevated PowerShell. If scripts are blocked:
  powershell -ExecutionPolicy Bypass -File .\EmailOnly.ps1 on

EMERGENCY OFF if the script is missing (elevated PowerShell):
  Set-NetFirewallProfile -All -DefaultOutboundAction NotConfigured
  Get-NetFirewallRule -Group EmailOnlyFilter | Remove-NetFirewallRule
  Get-DnsClientNrptRule | Where-Object Comment -eq EmailOnlyFilter | Remove-DnsClientNrptRule -Force
  Remove-Item HKLM:\SOFTWARE\Policies\Google\Chrome -Recurse    # removes ALL Chrome policies on this PC
  Remove-Item HKLM:\SOFTWARE\Policies\Microsoft\Edge -Recurse   # removes ALL Edge policies on this PC
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [Parameter(Mandatory, Position = 0)]
  [ValidateSet('on', 'off', 'status', 'learn', 'report', 'removeapps')]
  [string]$Mode,
  [int]$TestMinutes = 0,
  [switch]$NoFirewall,
  [switch]$NoAppLock
)

$ErrorActionPreference = 'Stop'

# ==== CONFIG =================================================================================
$Tag       = 'EmailOnlyFilter'
$RealDns   = @('9.9.9.9', '149.112.112.112')   # where allowed names get resolved (Quad9)
$Sinkhole  = '127.0.0.1'                        # dead end for everything else
$AllowFile = Join-Path $PSScriptRoot 'EmailOnly.allow.txt'

# Gmail sign-in page that lands in the inbox. (Plain mail.google.com redirects signed-out users
# to the workspace.google.com marketing page.)
$GmailUrl  = 'https://accounts.google.com/ServiceLogin?service=mail&continue=https://mail.google.com/mail/'
$StartPage = $GmailUrl

# Local-network names (router, NAS, printers) are blocked by DNS unless listed here, e.g. @('lan', 'home.arpa').
# They are sent to the DNS servers this PC already uses (DHCP / router).
$LanSuffixes = @()

$ClientsN = 0..9 | ForEach-Object { "clients$_.google.com" }
$LhN      = 0..9 | ForEach-Object { "lh$_.google.com" }

# Allowlist groups.
#   Hosts    = DNS for that exact name
#   Suffixes = DNS for the name and everything under it
#   Chrome   = what users can actually open in Chrome (Chrome format: 'x.com' includes subdomains,
#              '.x.com' is that host only, 'x.com/path' limits to a path). Empty = DNS only.
$Groups = [ordered]@{

  GoogleSignIn = @{
    Enabled  = $true
    Hosts    = @('accounts.google.com', 'accounts.youtube.com', 'gds.google.com', 'myaccount.google.com',
                 'consent.google.com', 'ogs.google.com', 'apis.google.com', 'play.google.com', 'www.google.com')
    Suffixes = @('gstatic.com', 'googleapis.com', 'googleusercontent.com') + $ClientsN
    Chrome   = @('accounts.google.com', 'accounts.youtube.com', 'gds.google.com', 'myaccount.google.com',
                 'consent.google.com', 'ogs.google.com', 'apis.google.com', 'www.google.com/recaptcha',
                 'gstatic.com', 'googleapis.com', 'googleusercontent.com') + $ClientsN
    # play.google.com is DNS-only on purpose (Gmail uses it in the background; the Play Store itself stays blocked).
  }

  Gmail = @{
    Enabled  = $true
    Hosts    = @('mail.google.com', 'mail-attachment.google.com', 'gmail.com', 'www.gmail.com', 'contacts.google.com',
                 'workspace.google.com')
    Suffixes = @('client-channel.google.com')
    # workspace.google.com = where signed-out Gmail redirects (its Sign in button leads to the inbox).
    Chrome   = @()
  }

  GoogleDrive = @{
    Enabled  = $true
    Hosts    = @('sheets.google.com', 'slides.google.com') + $LhN
    Suffixes = @('drive.google.com', 'docs.google.com', 'googledrive.com', 'usercontent.google.com', 'gvt1.com')
    Chrome   = @('drive.google.com', 'docs.google.com', 'sheets.google.com', 'slides.google.com', 'googledrive.com',
                 'usercontent.google.com', 'gvt1.com') + $LhN
  }

  # Were allowed on the Pi-hole. Off because they are not email/storage. Set Enabled = $true if wanted.
  GoogleExtras = @{
    Enabled  = $true
    Hosts    = @('calendar.google.com', 'keep.google.com', 'one.google.com', 'tasks.google.com', 'chat.google.com')
    Suffixes = @()
    Chrome   = @('calendar.google.com', 'keep.google.com', 'one.google.com')
  }

  # Chrome's own background services (Safe Browsing, push notifications, updates). DNS only.
  ChromeBrowser = @{
    Enabled  = $true
    Hosts    = @('safebrowsing.google.com', 'mtalk.google.com', 'dl.google.com')
    Suffixes = @()
    Chrome   = @()
  }

  # Outlook on the web (work/school) ONLY. No M365 home, Copilot, Office web apps, OneDrive, SharePoint, Bing.
  Outlook365 = @{
    Enabled  = $true
    Hosts    = @('outlook.office.com', 'outlook.office365.com', 'outlook.cloud.microsoft',
                 'substrate.office.com', 'attachments.office.net',
                 'login.microsoftonline.com', 'login.microsoft.com', 'login.windows.net',
                 'device.login.microsoftonline.com', 'autologon.microsoftazuread-sso.com',
                 'mysignins.microsoft.com', 'account.activedirectory.windowsazure.com', 'graph.microsoft.com')
    Suffixes = @('cdn.office.net', 'msauth.net', 'msftauth.net', 'msauthimages.net', 'msftauthimages.net',
                 'static.microsoft', 'usercontent.microsoft', 'msecnd.net', 'phonefactor.net')
    Chrome   = @('outlook.office.com', 'outlook.office365.com', 'outlook.cloud.microsoft',
                 'login.microsoftonline.com', 'login.microsoft.com', 'login.windows.net', 'mysignins.microsoft.com')
  }

  # Personal Outlook.com / Hotmail. Exact hosts only, so onedrive.live.com / office.live.com stay blocked.
  OutlookConsumer = @{
    Enabled  = $true
    Hosts    = @('outlook.live.com', 'login.live.com', 'account.live.com', 'outlook.com', 'www.outlook.com')
    Suffixes = @()
    Chrome   = @('outlook.live.com', 'login.live.com', 'account.live.com', 'outlook.com')
  }

  # View/edit Word/Excel/PowerPoint attachments in Outlook on the web (Office for the web viewers).
  # Set to $false if users should only download attachments.
  OfficePreviews = @{
    Enabled  = $true
    Hosts    = @()
    Suffixes = @('officeapps.live.com')
    Chrome   = @('officeapps.live.com')
  }

  WindowsUpdate = @{
    Enabled  = $true
    Hosts    = @('tsfe.trafficshaping.dsp.mp.microsoft.com', 'adl.windows.com', 'definitionupdates.microsoft.com',
                 'go.microsoft.com', 'login.live.com')
    Suffixes = @('update.microsoft.com', 'windowsupdate.com', 'windowsupdate.microsoft.com', 'delivery.mp.microsoft.com',
                 'do.dsp.mp.microsoft.com', 'api.cdp.microsoft.com', 'download.microsoft.com')
    Chrome   = @()
  }

  WindowsSecurity = @{
    Enabled  = $true
    Hosts    = @('vortex-win.data.microsoft.com', 'settings-win.data.microsoft.com', 'checkappexec.microsoft.com',
                 'www.microsoft.com', 'crl.microsoft.com', 'edge.microsoft.com', 'iecvlist.microsoft.com')
    Suffixes = @('wdcp.microsoft.com', 'wdcpalt.microsoft.com', 'wd.microsoft.com',
                 'smartscreen.microsoft.com', 'smartscreen-prod.microsoft.com')
    Chrome   = @()
  }

  Certificates = @{
    Enabled  = $true
    Hosts    = @('mscrl.microsoft.com', 'oneocsp.microsoft.com', 'ocsp.digicert.com', 'ocspx.digicert.com',
                 'crl3.digicert.com', 'crl4.digicert.com', 'cacerts.digicert.com', 'www.digicert.com',
                 'ocsp.globalsign.com', 'ocsp2.globalsign.com', 'crl.globalsign.com', 'crl.globalsign.net',
                 'secure.globalsign.com', 'crl.identrust.com')
    Suffixes = @('pki.goog', 'entrust.net', 'geotrust.com', 'omniroot.com', 'public-trust.com', 'symcb.com',
                 'symcd.com', 'verisign.com', 'verisign.net')
    Chrome   = @()
  }

  # Edge's own background services (config, updates come via WindowsUpdate/delivery groups). DNS only.
  # Google Meet (meeting links from Calendar/Gmail). Media goes straight to Google IPs (browser is allowed out).
  GoogleMeet = @{
    Enabled  = $true
    Hosts    = @()
    Suffixes = @('meet.google.com')
    Chrome   = @()
  }

  # Teams meetings in the browser (work: teams.microsoft.com / teams.cloud.microsoft, personal: teams.live.com).
  # Source: Microsoft 365 URLs and IP ranges, Teams section. Join with "Continue on this browser".
  Teams = @{
    Enabled  = $true
    Hosts    = @('teams.microsoft.com', 'teams.cloud.microsoft', 'teams.live.com', 'aka.ms',
                 'join.secure.skypeassets.com', 'statics.teams.cdn.live.net', 'mlccdnprod.azureedge.net')
    Suffixes = @('teams.microsoft.com', 'teams.cloud.microsoft', 'teams.live.com', 'teams.office.com',
                 'skype.com', 'lync.com', 'skypeassets.com',
                 'keydelivery.mediaservices.windows.net', 'streaming.mediaservices.windows.net')
    Chrome   = @()
  }

  # Zoom: browser join and the Zoom desktop app (allowed through the firewall if installed; run 'on' again after installing).
  Zoom = @{
    Enabled  = $true
    Hosts    = @()
    Suffixes = @('zoom.us', 'zoom.com', 'zoomgov.com')
    Chrome   = @()
  }

  # Microsoft Defender for Office "Safe Links" wraps every link in work email. Without this, links to
  # allowed sites (incl. Teams/Zoom invites) fail from Outlook.
  SafeLinks = @{
    Enabled  = $true
    Hosts    = @()
    Suffixes = @('safelinks.protection.outlook.com')
    Chrome   = @()
  }

  EdgeBrowser = @{
    Enabled  = $true
    Hosts    = @('config.edge.skype.com', 'msedge.api.cdp.microsoft.com')
    Suffixes = @()
    Chrome   = @()
  }

  # Desktop Word/Excel/PowerPoint/Outlook (Microsoft 365 Apps) licensing + updates. Off by default.
  # When enabled, the Office programs are also allowed through the firewall app lock.
  # Run 'learn' + 'report' after enabling to catch anything else your Office build asks for.
  OfficeDesktop = @{
    Enabled  = $true
    Hosts    = @('officeclient.microsoft.com', 'config.office.com', 'ecs.office.com', 'activation.sls.microsoft.com',
                 'clientconfig.microsoftonline-p.net', 'autodiscover-s.outlook.com', 'enterpriseregistration.windows.net',
                 'office15client.microsoft.com', 'officeredir.microsoft.com')
    Suffixes = @('officeapps.live.com', 'officecdn.microsoft.com', 'officecdn.microsoft.com.edgesuite.net')
    Chrome   = @()
  }

  System = @{
    Enabled  = $true
    Hosts    = @('time.windows.com', 'www.msftconnecttest.com', 'ipv6.msftconnecttest.com', 'dns.msftncsi.com',
                 'www.msftncsi.com',
                 'activation-v2.sls.microsoft.com', 'validation-v2.sls.microsoft.com',   # Windows activation
                 'licensing.mp.microsoft.com')
    Suffixes = @()
    Chrome   = @()
  }

  Dropbox = @{
    Enabled  = $true
    Hosts    = @('cdn.arkoselabs.com', 'c.evidon.com', 'l.evidon.com')
    Suffixes = @('dropbox.com', 'dropboxapi.com', 'dropboxusercontent.com', 'dropboxstatic.com',
                 'dropboxcaptcha.com', 'dropbox-dns.com')
    Chrome   = @('dropbox.com', 'dropboxapi.com', 'dropboxusercontent.com', 'dropboxstatic.com',
                 'dropboxcaptcha.com', 'dropbox-dns.com', 'cdn.arkoselabs.com', 'c.evidon.com', 'l.evidon.com')
  }

  # Intune management. Turn on if this PC is Intune-managed; add RMM/EDR agent names via EmailOnly.allow.txt (dns:).
  Management = @{
    Enabled  = $false
    Hosts    = @('enterpriseregistration.windows.net')
    Suffixes = @('manage.microsoft.com', 'dm.microsoft.com')
    Chrome   = @()
  }

  MicrosoftStore = @{
    Enabled  = $false
    Hosts    = @('licensing.mp.microsoft.com', 'storeedgefd.dsx.mp.microsoft.com', 'livetileedge.dsx.mp.microsoft.com',
                 'storecatalogrevocation.storequality.microsoft.com', 'img-prod-cms-rt-microsoft-com.akamaized.net')
    Suffixes = @('displaycatalog.mp.microsoft.com', 'wns.windows.com')
    Chrome   = @()
  }

  GoogleMailApps = @{
    Enabled  = $true    # Gmail in desktop Outlook (IMAP/SMTP)
    Hosts    = @('imap.gmail.com', 'smtp.gmail.com', 'pop.gmail.com')
    Suffixes = @()
    Chrome   = @()
  }
}

# Chrome blocklist: names that must resolve (sign-in / background use) but that users should not browse.
# Everything not in DNS is already unreachable, so this list stays short.
# FORMAT WARNING: in Chrome, 'google.com' means google.com AND every subdomain (mail., drive., accounts. ...).
# A leading dot means "this exact host only". Always use the leading dot for hosts here.
$ChromeBlocked = @(
  '.www.google.com', '.google.com',        # Google Search / homepage only (NOT mail./drive./accounts.)
  '.play.google.com',                      # Play Store (Gmail only uses it in the background)
  'outlook.office.com/host', 'outlook.office365.com/host',   # Copilot / apps inside Outlook
  'outlook.cloud.microsoft/host', 'outlook.live.com/host',
  '.www.bing.com', '.bing.com', '.www.msn.com', '.ntp.msn.com',  # Edge search/news (also not in DNS)
  '.youtube.com', '.www.youtube.com', '.m.youtube.com', '.music.youtube.com'   # YouTube (accounts.youtube.com stays usable)
)
# Exceptions inside blocked hosts. They MUST use the same leading-dot (exact host) form as the block entry:
# Chrome/Edge rank an exact-host filter above a subdomain filter before comparing paths, so
# 'www.google.com/url' would LOSE to '.www.google.com'. With the dot, the longer path wins.
#   /url        = Gmail's link redirector (attachments/Drive links clicked in Gmail)
#   /recaptcha  = captcha on sign-in pages
#   /accounts   = older Google sign-in paths
$ChromeExceptions = @('.www.google.com/url', '.www.google.com/recaptcha', '.www.google.com/accounts')

$Bookmarks = @(
  [ordered]@{ toplevel_name = 'Work' },
  [ordered]@{ name = 'Start'; url = 'file:///C:/ProgramData/EmailOnly/start.html' },
  [ordered]@{ name = 'Gmail';   url = $GmailUrl },
  [ordered]@{ name = 'Outlook'; url = 'https://outlook.office.com' },
  [ordered]@{ name = 'Outlook.com (personal)'; url = 'https://outlook.live.com' },
  [ordered]@{ name = 'Google Drive'; url = 'https://drive.google.com' },
  [ordered]@{ name = 'Dropbox'; url = 'https://www.dropbox.com/home' }
)

# DoH/DoT resolvers blocked at the firewall (ports 443/853 only; normal DNS on 53 to $RealDns is unaffected)
$DohResolverIPs = @(
  '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112',
  '208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15',
  '2606:4700:4700::1111', '2606:4700:4700::1001', '2001:4860:4860::8888', '2001:4860:4860::8844',
  '2620:fe::fe', '2620:fe::9'
)

# Windows services allowed out when the app lock is on
$AllowedServices = @('sppsvc', 'ClipSVC', 'LicenseManager', 'TokenBroker', 'wlidsvc',
                     'Dnscache', 'Dhcp', 'NlaSvc', 'W32Time', 'wuauserv', 'BITS', 'DoSvc', 'UsoSvc',
                     'WaaSMedicSvc', 'CryptSvc', 'WinDefend', 'MDCoreSvc', 'Spooler')

$StateDir  = Join-Path $env:ProgramData 'EmailOnly'
$StartFile = Join-Path $StateDir 'start.html'
$StartFileUrl = 'file:///' + $StartFile.Replace([string][char]92, '/')
$ShortcutPath = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Email & Files.lnk'
$FilterContact = 'your IT administrator'   # shown on the start page, e.g. 'Menachem - 555-1234'
$StateFile = Join-Path $StateDir 'state.json'
$FwState   = Join-Path $StateDir 'fwprofiles.json'
$TaskName  = 'EmailOnlyFilter-AutoOff'
$RefreshTaskName = 'EmailOnlyFilter-Refresh'   # re-applies 'on' at startup + daily (picks up Chrome/Zoom/Office updates)
$DnsLog    = 'Microsoft-Windows-DNS-Client/Operational'

# ==== HELPERS ================================================================================
function Invoke-Step([string]$Name, [scriptblock]$Action) {
  # Used by 'off' so one failing step never stops the rest of the undo.
  try { & $Action } catch { Write-Warning "$Name failed: $($_.Exception.Message)" }
}

function Read-JsonArray([string]$Path) {
  # PowerShell 5.1's ConvertFrom-Json does not unroll arrays; this does.
  $data = Get-Content -Path $Path -Raw | ConvertFrom-Json
  return @($data | ForEach-Object { $_ })
}

function Get-Allowlist {
  $hosts    = New-Object System.Collections.Generic.List[string]
  $suffixes = New-Object System.Collections.Generic.List[string]
  $chrome   = New-Object System.Collections.Generic.List[string]
  $active   = @()
  foreach ($g in $Groups.GetEnumerator()) {
    if (-not $g.Value.Enabled) { continue }
    $active += $g.Key
    foreach ($h in $g.Value.Hosts)    { if ($h) { $hosts.Add($h.ToLower()) } }
    foreach ($s in $g.Value.Suffixes) { if ($s) { $suffixes.Add($s.ToLower()) } }
    # (Chrome field kept for reference only; Chrome is limited by DNS + $ChromeBlocked.)
  }
  if (Test-Path $AllowFile) {
    foreach ($line in (Get-Content -Path $AllowFile)) {
      $l = ($line -replace '#.*$', '').Trim().ToLower()
      if (-not $l) { continue }
      $dnsOnly = $l.StartsWith('dns:')
      if ($dnsOnly) { $l = $l.Substring(4).Trim() }
      if ($l.StartsWith('*.'))    { $l = $l.Substring(2); $suffixes.Add($l) }
      elseif ($l.StartsWith('.')) { $l = $l.Substring(1); $suffixes.Add($l) }
      else                        { $hosts.Add($l) }
      # dns: prefix accepted for compatibility; all entries are DNS entries now.
    }
  }
  [pscustomobject]@{
    Hosts      = @($hosts | Sort-Object -Unique)
    Suffixes   = @($suffixes | Sort-Object -Unique)
    ChromeUrls = @($ChromeExceptions)
    Groups     = $active
  }
}

function Test-Allowed([string]$Name) {
  $n = $Name.TrimEnd('.').ToLower()
  if ($Allow.Hosts -contains $n) { return $true }
  foreach ($s in (@($Allow.Suffixes) + @($LanSuffixes))) {
    if ($n -eq $s -or $n.EndsWith('.' + $s)) { return $true }
  }
  return $false
}

function Test-Resolve([string]$Name) {
  try { Resolve-DnsName -Name $Name -Type A -DnsOnly -ErrorAction Stop | Out-Null; return 'resolves' }
  catch { return 'blocked' }
}

function Get-LanDns {
  @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    ForEach-Object { $_.ServerAddresses } |
    Where-Object { $_ -and $_ -ne '127.0.0.1' -and ($RealDns -notcontains $_) } |
    Select-Object -Unique)
}

function Get-UserProfilePaths {
  $profiles = @()
  try {
    $profiles = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
      Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path $_.LocalPath) } |
      ForEach-Object { $_.LocalPath })
  } catch { }
  if ($env:USERPROFILE) { $profiles += $env:USERPROFILE }
  return @($profiles | Sort-Object -Unique)
}

function Remove-NrptRules {
  Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $Tag } | Remove-DnsClientNrptRule -Force
}

function Remove-FirewallRules {
  Get-NetFirewallRule -Group $Tag -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

function Remove-AutoOff {
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
}

$TaskDir = Join-Path $env:ProgramFiles 'EmailOnly'   # admin-only folder the SYSTEM task runs from

function Remove-RefreshTask {
  Unregister-ScheduledTask -TaskName $RefreshTaskName -Confirm:$false -ErrorAction SilentlyContinue
  if (Test-Path $TaskDir) { Remove-Item $TaskDir -Recurse -Force -ErrorAction SilentlyContinue }
}

function Register-RefreshTask {
  # Program paths change when Chrome/Edge/Zoom/Office update (versioned folders). Re-running 'on'
  # rebuilds the firewall allow rules.
  # SECURITY: the task runs as SYSTEM, so it must NOT run a file standard users can edit
  # (folders created under C:\ give normal users Modify rights by default). Copy the script and
  # allow file into C:\Program Files\EmailOnly (admin-only) and run it from there.
  New-Item -ItemType Directory -Path $TaskDir -Force | Out-Null
  $taskScript = Join-Path $TaskDir 'EmailOnly.ps1'
  if ($PSCommandPath -ne $taskScript) {
    Copy-Item -Path $PSCommandPath -Destination $taskScript -Force
    $taskAllow = Join-Path $TaskDir 'EmailOnly.allow.txt'
    if (Test-Path $AllowFile) { Copy-Item -Path $AllowFile -Destination $taskAllow -Force }
    elseif (Test-Path $taskAllow) { Remove-Item $taskAllow -Force }
  }
  $arg      = '-NoProfile -ExecutionPolicy Bypass -File "{0}" on' -f $taskScript
  $action   = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
  $triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -Daily -At '12:00'))
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName $RefreshTaskName -Action $action -Trigger $triggers -Settings $settings `
    -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
}

function Remove-EmptyKey([string]$Path) {
  if (Test-Path $Path) {
    $item = Get-Item $Path
    if (($item.GetValueNames().Count -eq 0) -and ($item.GetSubKeyNames().Count -eq 0)) {
      Remove-Item $Path
    }
  }
}

function Get-RegistrySubKeyPath([string]$ProviderPath) {
  if ($ProviderPath -notmatch '^HKLM:\\') { throw "Unsupported registry path: $ProviderPath" }
  return $ProviderPath.Substring(6).Replace('/', '\')
}

# ---- Browser / Windows policies -------------------------------------------------------------
$Allow = Get-Allowlist
$ManagedBookmarksJson = ConvertTo-Json -InputObject $Bookmarks -Compress

$ChromeKey = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$EdgeKey   = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$Policies = @(
  # Chrome: DNS through Windows, website allowlist, no browser sign-in/sync/extensions/search/incognito/Gemini
  @{ Path = $ChromeKey; Name = 'DnsOverHttpsMode';             Value = 'off'; Type = 'String' },
  @{ Path = $ChromeKey; Name = 'BuiltInDnsClientEnabled';      Value = 0;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'URLBlocklist';                 Value = $ChromeBlocked;     Type = 'StringList' },
  @{ Path = $ChromeKey; Name = 'URLAllowlist';                 Value = $ChromeExceptions;  Type = 'StringList' },
  @{ Path = $ChromeKey; Name = 'IncognitoModeAvailability';    Value = 1;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'BrowserSignin';                Value = 0;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'SyncDisabled';                 Value = 1;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'ExtensionInstallBlocklist';    Value = @('*'); Type = 'StringList' },
  @{ Path = $ChromeKey; Name = 'GeminiSettings';               Value = 1;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'BookmarkBarEnabled';           Value = 1;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'BackgroundModeEnabled';        Value = 0;     Type = 'DWord' },   # closing Chrome really closes it
  @{ Path = $ChromeKey; Name = 'DownloadRestrictions';         Value = 1;     Type = 'DWord' },   # block dangerous downloads
  @{ Path = $ChromeKey; Name = 'LensRegionSearchEnabled';      Value = 0;     Type = 'DWord' },   # no "Search with Google Lens"
  @{ Path = $ChromeKey; Name = 'TranslateEnabled';             Value = 0;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'SearchSuggestEnabled';         Value = 0;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'ManagedBookmarks';             Value = $ManagedBookmarksJson; Type = 'String' },
  # These four only apply on AD/Entra-joined or Chrome Enterprise Core PCs (shown as "Error, Ignored" otherwise).
  @{ Path = $ChromeKey; Name = 'DefaultSearchProviderEnabled'; Value = 0;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'RestoreOnStartup';             Value = 4;     Type = 'DWord' },
  @{ Path = $ChromeKey; Name = 'RestoreOnStartupURLs';         Value = @($StartFileUrl); Type = 'StringList' },
  @{ Path = $ChromeKey; Name = 'HomepageLocation';             Value = $StartFileUrl; Type = 'String' },

  # Edge: same model as Chrome
  @{ Path = $EdgeKey; Name = 'DnsOverHttpsMode';                  Value = 'off'; Type = 'String' },
  @{ Path = $EdgeKey; Name = 'BuiltInDnsClientEnabled';           Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'URLBlocklist';                      Value = $ChromeBlocked;    Type = 'StringList' },
  @{ Path = $EdgeKey; Name = 'URLAllowlist';                      Value = $ChromeExceptions; Type = 'StringList' },
  @{ Path = $EdgeKey; Name = 'InPrivateModeAvailability';         Value = 1;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'BrowserSignin';                     Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'SyncDisabled';                      Value = 1;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'ExtensionInstallBlocklist';         Value = @('*'); Type = 'StringList' },
  @{ Path = $EdgeKey; Name = 'HubsSidebarEnabled';                Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'Microsoft365CopilotChatIconEnabled'; Value = 0;    Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'EdgeShoppingAssistantEnabled';      Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'ShowMicrosoftRewards';              Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'NewTabPageContentEnabled';          Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'HideFirstRunExperience';            Value = 1;     Type = 'DWord' },
  # Startup boost / background mode keep msedge.exe running after the window closes, so new policies
  # are never picked up. Turning them off makes "close and reopen Edge" actually reload policy.
  @{ Path = $EdgeKey; Name = 'StartupBoostEnabled';               Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'BackgroundModeEnabled';             Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'DownloadRestrictions';              Value = 1;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'SearchSuggestEnabled';              Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'VisualSearchEnabled';               Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'TranslateEnabled';                  Value = 0;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'FavoritesBarEnabled';               Value = 1;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'ManagedFavorites';                  Value = $ManagedBookmarksJson; Type = 'String' },
  # Ignored by Edge unless the PC is AD/Entra-joined or MDM-enrolled (harmless otherwise).
  @{ Path = $EdgeKey; Name = 'HomepageLocation';                  Value = $StartFileUrl; Type = 'String' },
  @{ Path = $EdgeKey; Name = 'NewTabPageLocation';                Value = $StartFileUrl; Type = 'String' },
  @{ Path = $EdgeKey; Name = 'RestoreOnStartup';                  Value = 4;     Type = 'DWord' },
  @{ Path = $EdgeKey; Name = 'RestoreOnStartupURLs';              Value = @($StartFileUrl); Type = 'StringList' },

  # Firefox: no websites, no DoH
  @{ Path = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS';  Name = 'Enabled';    Value = 0; Type = 'DWord' },
  @{ Path = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS';  Name = 'Locked';     Value = 1; Type = 'DWord' },
  @{ Path = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter'; Name = 'Block';      Value = @('<all_urls>'); Type = 'StringList' },
  @{ Path = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter'; Name = 'Exceptions'; Value = @(); Type = 'StringList' },

  # Windows search: no web/Bing results in Start (best effort; honored differently across Windows builds)
  @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'; Name = 'DisableWebSearch';      Value = 1; Type = 'DWord' },
  @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'; Name = 'ConnectedSearchUseWeb'; Value = 0; Type = 'DWord' },
  @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer';       Name = 'DisableSearchBoxSuggestions'; Value = 1; Type = 'DWord' }
)

# Policy keys deleted on 'off' only if they end up empty (children first)
$PolicyKeys = @(
  'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter',
  'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS',
  'HKLM:\SOFTWARE\Policies\Mozilla\Firefox',
  'HKLM:\SOFTWARE\Policies\Mozilla',
  'HKLM:\SOFTWARE\Policies\Google\Chrome',
  'HKLM:\SOFTWARE\Policies\Google',
  'HKLM:\SOFTWARE\Policies\Microsoft\Edge',
  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search',
  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
)

function Save-PolicyState {
  # Snapshots each managed value once (before the first 'on'). Re-running 'on' never overwrites the snapshot.
  $saved = @()
  if (Test-Path $StateFile) { $saved = Read-JsonArray $StateFile }
  $savedIds = @($saved | ForEach-Object { "$($_.Path)|$($_.Name)" })

  foreach ($p in $Policies) {
    $identity = "$($p.Path)|$($p.Name)"
    if ($savedIds -contains $identity) { continue }

    if ($p.Type -eq 'StringList') {
      # List policies are subkeys containing numbered REG_SZ values.
      $listSubKeyPath = Get-RegistrySubKeyPath (Join-Path $p.Path $p.Name)
      $listKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($listSubKeyPath, $false)
      $existed = ($null -ne $listKey)
      $oldList = @()
      if ($listKey) {
        try {
          foreach ($valueName in $listKey.GetValueNames()) {
            $kind  = $listKey.GetValueKind($valueName).ToString()
            $value = $listKey.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $oldList += [pscustomobject]@{ Name = $valueName; Type = $kind; Value = $value }
          }
        }
        finally { $listKey.Dispose() }
      }
      $saved += [pscustomobject]@{ Path = $p.Path; Name = $p.Name; Type = 'StringList'; Existed = $existed; Old = @($oldList) }
      $savedIds += $identity
      continue
    }

    $old = $null; $existed = $false; $actualType = $p.Type
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey((Get-RegistrySubKeyPath $p.Path), $false)
    if ($null -ne $key) {
      try {
        if ($key.GetValueNames() -contains $p.Name) {
          $existed = $true
          $actualType = $key.GetValueKind($p.Name).ToString()
          $old = $key.GetValue($p.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
      }
      finally { $key.Dispose() }
    }
    $saved += [pscustomobject]@{ Path = $p.Path; Name = $p.Name; Type = $actualType; Existed = $existed; Old = $old }
    $savedIds += $identity
  }

  New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
  ConvertTo-Json -InputObject @($saved) -Depth 10 | Set-Content -Path $StateFile -Encoding UTF8
}

function Set-Policies {
  Save-PolicyState
  foreach ($p in $Policies) {
    if (-not (Test-Path $p.Path)) { New-Item -Path $p.Path -Force | Out-Null }
    if ($p.Type -eq 'StringList') {
      $listPath = Join-Path $p.Path $p.Name
      if (Test-Path $listPath) { Remove-Item $listPath -Recurse -Force }
      New-Item -Path $listPath -Force | Out-Null
      $entries = @($p.Value)
      for ($i = 0; $i -lt $entries.Count; $i++) {
        New-ItemProperty -Path $listPath -Name ([string]($i + 1)) -Value ([string]$entries[$i]) -PropertyType String -Force | Out-Null
      }
      continue
    }
    New-ItemProperty -Path $p.Path -Name $p.Name -Value $p.Value -PropertyType $p.Type -Force | Out-Null
  }
}

function Restore-Policies {
  if (Test-Path $StateFile) {
    foreach ($s in (Read-JsonArray $StateFile)) {
      try {
        if ($s.Type -eq 'StringList') {
          $listPath = Join-Path $s.Path $s.Name
          if (Test-Path $listPath) { Remove-Item $listPath -Recurse -Force }
          if ($s.Existed) {
            New-Item -Path $listPath -Force | Out-Null
            foreach ($entry in @($s.Old)) {
              if ($null -eq $entry) { continue }
              New-ItemProperty -Path $listPath -Name ([string]$entry.Name) -Value $entry.Value -PropertyType $entry.Type -Force | Out-Null
            }
          }
          continue
        }
        if ($s.Existed) {
          if (-not (Test-Path $s.Path)) { New-Item -Path $s.Path -Force | Out-Null }
          $old = $s.Old
          if ($s.Type -eq 'MultiString') { $old = [string[]]@($old) }
          elseif ($s.Type -eq 'Binary') { $old = [byte[]]@($old) }
          New-ItemProperty -Path $s.Path -Name $s.Name -Value $old -PropertyType $s.Type -Force | Out-Null
        }
        elseif (Test-Path $s.Path) {
          Remove-ItemProperty -Path $s.Path -Name $s.Name -ErrorAction SilentlyContinue
        }
      } catch { Write-Warning "Could not restore $($s.Path)\$($s.Name): $($_.Exception.Message)" }
    }
    Remove-Item $StateFile -Force
  }
  else {
    # No snapshot (state folder deleted): remove only the values this script sets.
    foreach ($p in $Policies) {
      if ($p.Type -eq 'StringList') {
        $listPath = Join-Path $p.Path $p.Name
        if (Test-Path $listPath) { Remove-Item $listPath -Recurse -Force }
      }
      elseif (Test-Path $p.Path) {
        Remove-ItemProperty -Path $p.Path -Name $p.Name -ErrorAction SilentlyContinue
      }
    }
  }
  foreach ($k in $PolicyKeys) { Remove-EmptyKey $k }
}

# ---- Firewall --------------------------------------------------------------------------------
function Get-AllowedPrograms {
  $list  = New-Object System.Collections.Generic.List[string]
  $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
  foreach ($r in $roots) {
    $list.Add((Join-Path $r 'Google\Chrome\Application\chrome.exe'))
    $list.Add((Join-Path $r 'Google\Update\GoogleUpdate.exe'))
    $list.Add((Join-Path $r 'Microsoft\Edge\Application\msedge.exe'))
    $list.Add((Join-Path $r 'Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe'))
    if ($Groups.OfficeDesktop.Enabled) {
      foreach ($exe in 'WINWORD.EXE', 'EXCEL.EXE', 'POWERPNT.EXE', 'OUTLOOK.EXE') {
        $list.Add((Join-Path $r "Microsoft Office\root\Office16\$exe"))
      }
      foreach ($exe in 'ONENOTE.EXE', 'MSACCESS.EXE', 'MSPUB.EXE', 'msoia.exe', 'OfficeC2RClient.exe') {
        $list.Add((Join-Path $r "Microsoft Office\root\Office16\$exe"))
      }
      $list.Add((Join-Path $r 'Common Files\microsoft shared\ClickToRun\OfficeClickToRun.exe'))
      $list.Add((Join-Path $r 'Common Files\microsoft shared\ClickToRun\OfficeC2RClient.exe'))
    }
    if ($Groups.Zoom.Enabled) {
      foreach ($exe in 'Zoom.exe', 'CptHost.exe', 'aomhost64.exe', 'Installer.exe') { $list.Add((Join-Path $r "Zoom\bin\$exe")) }
    }
    $gu = Join-Path $r 'Google\GoogleUpdater'
    if (Test-Path $gu) {
      Get-ChildItem -Path $gu -Filter 'updater.exe' -File -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object { $list.Add($_.FullName) }
    }
  }
  foreach ($p in (Get-UserProfilePaths)) {
    $list.Add((Join-Path $p 'AppData\Local\Google\Chrome\Application\chrome.exe'))
  }
  if ($Groups.Zoom.Enabled) {
    foreach ($p in (Get-UserProfilePaths)) {
      foreach ($exe in 'Zoom.exe', 'CptHost.exe', 'aomhost64.exe', 'Installer.exe') {
        $list.Add((Join-Path $p "AppData\Roaming\Zoom\bin\$exe"))
      }
    }
  }
  # Work/school + Microsoft account sign-in broker (used by Office desktop sign-in)
  $list.Add("$env:SystemRoot\SystemApps\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\Microsoft.AAD.BrokerPlugin.exe")
  $list.Add("$env:SystemRoot\System32\smartscreen.exe")
  $list.Add("$env:SystemRoot\System32\MoUsoCoreWorker.exe")
  $list.Add("$env:SystemRoot\System32\usoclient.exe")
  $defender = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
  if (Test-Path $defender) {
    Get-ChildItem -Path $defender -Filter 'MsMpEng.exe' -File -Recurse -ErrorAction SilentlyContinue |
      ForEach-Object { $list.Add($_.FullName) }
  }
  return @($list | Where-Object { Test-Path $_ } | Sort-Object -Unique)
}

function Enable-AppLock {
  # Save the original default outbound action once; 'off' restores it.
  if (-not (Test-Path $FwState)) {
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
    $profiles = @(Get-NetFirewallProfile | ForEach-Object {
      [pscustomobject]@{ Name = "$($_.Name)"; Out = "$($_.DefaultOutboundAction)" } })
    ConvertTo-Json -InputObject $profiles | Set-Content -Path $FwState -Encoding UTF8
  }

  $programs = Get-AllowedPrograms
  if (-not ($programs | Where-Object { $_ -like '*chrome.exe' })) {
    Write-Warning 'chrome.exe was not found. Install Chrome first, then run "on" again, or Chrome will have no internet.'
  }
  foreach ($a in $programs) {
    New-NetFirewallRule -DisplayName "EmailOnly: allow $([IO.Path]::GetFileName($a)) ($a)" -Group $Tag `
      -Direction Outbound -Action Allow -Program $a -Profile Any | Out-Null
  }
  foreach ($s in $AllowedServices) {
    if (Get-Service -Name $s -ErrorAction SilentlyContinue) {
      New-NetFirewallRule -DisplayName "EmailOnly: allow service $s" -Group $Tag `
        -Direction Outbound -Action Allow -Service $s -Profile Any | Out-Null
    }
  }
  # Local network (printers, NAS, router) for any program; this is not internet access.
  New-NetFirewallRule -DisplayName 'EmailOnly: allow local subnet' -Group $Tag -Direction Outbound `
    -Action Allow -RemoteAddress LocalSubnet -Profile Any | Out-Null
  New-NetFirewallRule -DisplayName 'EmailOnly: allow multicast/broadcast' -Group $Tag -Direction Outbound `
    -Action Allow -RemoteAddress '224.0.0.0/4', '255.255.255.255' -Profile Any | Out-Null

  Set-NetFirewallProfile -All -DefaultOutboundAction Block

  foreach ($p in (Get-NetFirewallProfile -PolicyStore ActiveStore)) {
    if ("$($p.Enabled)" -eq 'False') {
      Write-Warning "Firewall profile $($p.Name) is turned OFF, so the app lock does nothing on that network type."
    }
    if ("$($p.DefaultOutboundAction)" -ne 'Block') {
      Write-Warning "Firewall profile $($p.Name): a Group Policy/Intune setting overrides the outbound default; the app lock is not active there."
    }
  }
  Write-Host "App lock ON: outbound blocked by default; $($programs.Count) program(s) and local network allowed."
}

function Disable-AppLock {
  if (Test-Path $FwState) {
    foreach ($p in (Read-JsonArray $FwState)) {
      Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction $p.Out
    }
    Remove-Item $FwState -Force
  }
  else {
    # No saved state: only reset if it is currently Block (the Windows default is NotConfigured = allow).
    foreach ($p in (Get-NetFirewallProfile)) {
      if ("$($p.DefaultOutboundAction)" -eq 'Block') {
        Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction NotConfigured
      }
    }
  }
}

function Get-CloudSyncClientExecutables {
  # Only used with -NoAppLock (the app lock already blocks these).
  $paths = New-Object System.Collections.Generic.List[string]
  foreach ($root in (@($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ })) {
    $db = Join-Path $root 'Dropbox\Client\Dropbox.exe'
    if (Test-Path $db) { $paths.Add($db) }
    $gd = Join-Path $root 'Google\Drive File Stream'
    if (Test-Path $gd) {
      Get-ChildItem -Path $gd -Filter 'GoogleDriveFS.exe' -File -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object { $paths.Add($_.FullName) }
    }
  }
  foreach ($profile in (Get-UserProfilePaths)) {
    foreach ($c in @('AppData\Local\Dropbox\Dropbox.exe', 'AppData\Local\Dropbox\Client\Dropbox.exe',
                     'AppData\Roaming\Dropbox\bin\Dropbox.exe')) {
      $full = Join-Path $profile $c
      if (Test-Path $full) { $paths.Add($full) }
    }
    $driveRoot = Join-Path $profile 'AppData\Local\Google\DriveFS'
    if (Test-Path $driveRoot) {
      Get-ChildItem -Path $driveRoot -Filter 'GoogleDriveFS.exe' -File -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object { $paths.Add($_.FullName) }
    }
  }
  return @($paths | Sort-Object -Unique)
}

function Add-CloudSyncClientBlockRules {
  foreach ($exe in (Get-CloudSyncClientExecutables)) {
    New-NetFirewallRule -DisplayName "EmailOnly: block desktop sync - $([IO.Path]::GetFileName($exe))" -Group $Tag `
      -Direction Outbound -Action Block -Program $exe -Profile Any | Out-Null
    Write-Host "Blocked desktop sync client: $exe"
  }
}

function Add-DohBlockRules {
  New-NetFirewallRule -DisplayName 'EmailOnly: block DoH/DoT resolvers (TCP)' -Group $Tag -Direction Outbound `
    -Action Block -Protocol TCP -RemotePort 443, 853 -RemoteAddress $DohResolverIPs | Out-Null
  New-NetFirewallRule -DisplayName 'EmailOnly: block DoH3/DoQ resolvers (UDP)' -Group $Tag -Direction Outbound `
    -Action Block -Protocol UDP -RemotePort 443, 853 -RemoteAddress $DohResolverIPs | Out-Null
  New-NetFirewallRule -DisplayName 'EmailOnly: block DoT anywhere (TCP 853)' -Group $Tag -Direction Outbound `
    -Action Block -Protocol TCP -RemotePort 853 | Out-Null
  New-NetFirewallRule -DisplayName 'EmailOnly: block DoQ anywhere (UDP 853)' -Group $Tag -Direction Outbound `
    -Action Block -Protocol UDP -RemotePort 853 | Out-Null
}

function New-StartPage {
  New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
  $tiles = @(
    @{ Name = 'Gmail';                  Url = $GmailUrl;                          Color = '#ea4335' },
    @{ Name = 'Outlook (work)';         Url = 'https://outlook.office.com';       Color = '#0f6cbd' },
    @{ Name = 'Outlook.com (personal)'; Url = 'https://outlook.live.com';         Color = '#0f6cbd' },
    @{ Name = 'Google Drive';           Url = 'https://drive.google.com';         Color = '#1e8e3e' },
    @{ Name = 'Dropbox';                Url = 'https://www.dropbox.com/home';     Color = '#0061fe' }
  )
  $links = ($tiles | ForEach-Object {
    '<a class="tile" href="{0}" style="--c:{1}"><span class="dot"></span>{2}</a>' -f $_.Url, $_.Color, $_.Name
  }) -join "`n      "
  $html = @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Email &amp; Files</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  :root { color-scheme: light dark; --bg:#f4f6f8; --card:#fff; --fg:#1b1f23; --muted:#5f6b76; --line:#dde3e8; }
  @media (prefers-color-scheme: dark) { :root { --bg:#14181c; --card:#1d2329; --fg:#e8edf1; --muted:#9aa7b2; --line:#2c343c; } }
  * { box-sizing:border-box } body { margin:0; font:16px/1.5 "Segoe UI",system-ui,sans-serif; background:var(--bg); color:var(--fg); }
  main { max-width:760px; margin:8vh auto; padding:0 20px; }
  .badge { display:inline-flex; gap:8px; align-items:center; font-size:13px; color:var(--muted); border:1px solid var(--line);
           border-radius:999px; padding:4px 12px; background:var(--card); }
  .badge::before { content:""; width:8px; height:8px; border-radius:50%; background:#1e8e3e; }
  h1 { font-size:28px; margin:16px 0 4px; } p { color:var(--muted); margin:0 0 28px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(200px,1fr)); gap:14px; }
  .tile { display:flex; align-items:center; gap:12px; padding:18px; border-radius:12px; background:var(--card);
          border:1px solid var(--line); color:var(--fg); text-decoration:none; font-weight:600; }
  .tile:hover, .tile:focus-visible { border-color:var(--c); outline:none; box-shadow:0 0 0 3px color-mix(in srgb, var(--c) 25%, transparent); }
  .dot { width:12px; height:12px; border-radius:50%; background:var(--c); flex:none; }
  footer { margin-top:36px; padding-top:16px; border-top:1px solid var(--line); font-size:14px; color:var(--muted); }
</style></head>
<body><main>
  <span class="badge">Filtered PC &middot; email and files only</span>
  <h1>Email &amp; Files</h1>
  <p>This computer is set up for email and file storage only. General internet browsing is turned off.</p>
  <div class="grid">
      $links
  </div>
  <footer>If a page shows <b>"blocked by your organization"</b> or <b>"This site can't be reached"</b>,
  it isn't part of this filter. Need something added? Contact $FilterContact.</footer>
</main></body></html>
"@
  Set-Content -Path $StartFile -Value $html -Encoding UTF8

  # Desktop shortcut for all users, opening the start page in Chrome (Edge if Chrome is missing).
  $browser = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  if ($browser) {
    $ws = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut($ShortcutPath)
    $lnk.TargetPath = $browser
    $lnk.Arguments  = '"' + $StartFileUrl + '"'
    $lnk.IconLocation = "$browser,0"
    $lnk.Description = 'Email and file storage'
    $lnk.Save()
  }
}

function Remove-StartPage {
  if (Test-Path $ShortcutPath) { Remove-Item $ShortcutPath -Force }
  if (Test-Path $StartFile)    { Remove-Item $StartFile -Force }
}

function Invoke-Off {
  Invoke-Step 'Remove auto-off task'      { Remove-AutoOff }
  Invoke-Step 'Remove refresh task'       { Remove-RefreshTask }
  Invoke-Step 'Restore firewall defaults' { Disable-AppLock }       # first, so nothing is stuck blocked
  Invoke-Step 'Remove firewall rules'     { Remove-FirewallRules }
  Invoke-Step 'Remove DNS (NRPT) rules'   { Remove-NrptRules }
  Invoke-Step 'Restore browser policies'  { Restore-Policies }
  Invoke-Step 'Remove start page/shortcut' { Remove-StartPage }
  Invoke-Step 'Clear DNS cache'           { Clear-DnsClientCache }
}

# ==== MODES ==================================================================================
switch ($Mode) {

  'on' {
    try {
      if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) {
        Write-Warning 'Domain-joined PC: if Group Policy sets any NRPT rules, local NRPT rules are ignored and DNS filtering will not work.'
      }
    } catch { }
    $listener = @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue |
      Where-Object { $_.LocalAddress -in @('127.0.0.1', '0.0.0.0', '::') })
    if ($listener.Count -gt 0) {
      Write-Warning "Something on this PC listens on port 53; blocked names may still resolve. Change `$Sinkhole to an unused loopback address."
    }
    if ($TestMinutes -gt 0 -and -not $PSCommandPath) { throw '-TestMinutes needs the script to be run from a file.' }

    try {
      Remove-AutoOff
      Remove-FirewallRules
      Remove-NrptRules
      Set-Policies

      # DNS allow rules: exact hosts, plus apex + subdomain forms for suffixes. 20 names per rule.
      $namespaces = @(@($Allow.Hosts) + @($Allow.Suffixes) + @($Allow.Suffixes | ForEach-Object { '.' + $_ })) |
        Sort-Object -Unique
      for ($i = 0; $i -lt $namespaces.Count; $i += 20) {
        $last = [Math]::Min($i + 19, $namespaces.Count - 1)
        Add-DnsClientNrptRule -Namespace @($namespaces[$i..$last]) -NameServers $RealDns -Comment $Tag -DisplayName $Tag
      }
      if ($LanSuffixes.Count -gt 0) {
        $lanDns = Get-LanDns
        if ($lanDns.Count -gt 0) {
          $lanNs = @(@($LanSuffixes) + @($LanSuffixes | ForEach-Object { '.' + $_ }))
          Add-DnsClientNrptRule -Namespace $lanNs -NameServers $lanDns -Comment $Tag -DisplayName $Tag
        } else {
          Write-Warning 'LanSuffixes is set but no local DNS server was found; those names stay blocked.'
        }
      }
      # Catch-all: everything else goes to a dead end
      Add-DnsClientNrptRule -Namespace '.' -NameServers $Sinkhole -Comment $Tag -DisplayName $Tag

      if ($NoAppLock) { Disable-AppLock; Add-CloudSyncClientBlockRules }
      else            { Enable-AppLock }
      if (-not $NoFirewall) { Add-DohBlockRules }
      New-StartPage
    }
    catch {
      Write-Warning "Turning on failed: $($_.Exception.Message)"
      Write-Warning 'Rolling back everything...'
      Invoke-Off
      throw
    }

    # Permanent mode: keep rules current after app updates. Test mode: no refresh (so auto-off sticks).
    if ($TestMinutes -gt 0) { Remove-RefreshTask }
    elseif ($PSCommandPath) { Register-RefreshTask; Write-Host 'Refresh task: re-applies the filter at startup and daily.' }

    # When run by hand, close browsers so they reload policy (Edge startup boost hides in the background).
    # Never when the SYSTEM refresh task runs, so users don't lose what they were typing.
    if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
      Write-Host 'Closing Chrome and Edge so they reload the policies...'
      Get-Process msedge, chrome -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }

    if ($TestMinutes -gt 0) {
      $arg     = '-NoProfile -ExecutionPolicy Bypass -File "{0}" off' -f $PSCommandPath
      $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
      $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($TestMinutes)
      Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
      Write-Host "Auto-off scheduled in $TestMinutes minute(s)."
    }

    Clear-DnsClientCache
    Write-Host ('Filter: ON  ({0} hosts, {1} suffixes, {2} Chrome blocks; groups: {3})' -f `
      $Allow.Hosts.Count, $Allow.Suffixes.Count, $ChromeBlocked.Count, ($Allow.Groups -join ', '))
    foreach ($t in 'mail.google.com', 'drive.google.com', 'outlook.office.com', 'login.microsoftonline.com',
                   'www.dropbox.com', 'download.windowsupdate.com', 'time.windows.com') {
      Write-Host ('  {0,-28} (should resolve): {1}' -f $t, (Test-Resolve $t))
    }
    foreach ($t in 'example.com', 'm365.cloud.microsoft', 'www.office.com', 'www.bing.com', 'onedrive.live.com') {
      Write-Host ('  {0,-28} (should be blocked): {1}' -f $t, (Test-Resolve $t))
    }
    Write-Host 'Close ALL Chrome and Edge windows (check Task Manager) and reopen so the policies take effect'
    Write-Host '  (check chrome://policy and edge://policy). Desktop shortcut "Email & Files" opens the start page.'
    Write-Host 'Test DNS with Resolve-DnsName, not nslookup (nslookup ignores NRPT).'
    Write-Host 'To undo: .\EmailOnly.ps1 off   (or double-click EmailOnly-OFF.cmd)'
  }

  'off' {
    Invoke-Off
    Write-Host 'Filter: OFF (DNS rules, firewall rules and firewall default removed/restored; browser policies restored)'
    Write-Host ('  example.com (should resolve now): ' + (Test-Resolve 'example.com'))
    Write-Host 'Close and reopen Chrome/Edge/Firefox to drop the policies.'
  }

  'status' {
    $rules    = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $Tag })
    $catchAll = @($rules | Where-Object { $_.Namespace -contains '.' }).Count -gt 0
    Write-Host ('NRPT rules from this script : {0}  (catch-all present: {1})' -f $rules.Count, $catchAll)
    $fw = @(Get-NetFirewallRule -Group $Tag -ErrorAction SilentlyContinue)
    Write-Host ('Firewall rules from script  : {0}' -f $fw.Count)
    foreach ($p in (Get-NetFirewallProfile -PolicyStore ActiveStore)) {
      Write-Host ('Firewall {0,-8} outbound    : {1}  (firewall enabled: {2})' -f $p.Name, $p.DefaultOutboundAction, $p.Enabled)
    }
    Write-Host ('Saved firewall defaults     : {0}' -f (Test-Path $FwState))
    Write-Host ('Browser policy snapshot     : {0}' -f (Test-Path $StateFile))
    $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Write-Host ('Auto-off task pending       : {0}' -f ($null -ne $t))
    $r = Get-ScheduledTask -TaskName $RefreshTaskName -ErrorAction SilentlyContinue
    Write-Host ('Refresh task registered     : {0}' -f ($null -ne $r))
    Write-Host ('Allowlist                   : {0} hosts, {1} suffixes, {2} Chrome blocks' -f $Allow.Hosts.Count, $Allow.Suffixes.Count, $ChromeBlocked.Count)
    Write-Host ('Groups enabled              : {0}' -f ($Allow.Groups -join ', '))
    Write-Host ('Allow file present          : {0}' -f (Test-Path $AllowFile))
    $other = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -ne $Tag })
    if ($other.Count -gt 0) { Write-Host ('Other NRPT rules on this PC : {0} (not touched by this script)' -f $other.Count) }
  }

  'learn' {
    & wevtutil.exe sl $DnsLog /e:true /ms:10485760
    if ($LASTEXITCODE -ne 0) { throw 'Could not enable the DNS Client log.' }
    Write-Host 'DNS query logging is ON. Use the PC normally (sign in, open mail, print, run Windows Update), then run:  .\EmailOnly.ps1 report'
  }

  'report' {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = $DnsLog; Id = 3006 } -ErrorAction SilentlyContinue)
    if ($events.Count -eq 0) {
      Write-Host 'No DNS query events found. Run  .\EmailOnly.ps1 learn  first, then use the PC.'
      break
    }
    $names = foreach ($e in $events) {
      $x = [xml]$e.ToXml()
      $q = ($x.Event.EventData.Data | Where-Object { $_.Name -eq 'QueryName' }).'#text'
      if ($q) { $q.TrimEnd('.').ToLower() }
    }
    $rows = $names | Group-Object | Sort-Object Count -Descending |
      ForEach-Object { [pscustomobject]@{ Count = $_.Count; Name = $_.Name; Allowed = (Test-Allowed $_.Name) } }
    Write-Host 'Names NOT on the allowlist. Add needed background ones as "dns:name" in EmailOnly.allow.txt, then run "on" again:'
    $rows | Where-Object { -not $_.Allowed } | Format-Table Count, Name -AutoSize
    Write-Host 'Names already allowed:'
    $rows | Where-Object { $_.Allowed } | Format-Table Count, Name -AutoSize
  }

  'removeapps' {
    # One-time cleanup. NOT reversed by 'off'. Remove a name from this list to keep that app.
    $apps = @(
      'Microsoft.MicrosoftOfficeHub',   # Microsoft 365 Copilot app
      'Microsoft.Copilot',              # Copilot app
      'Microsoft.OutlookForWindows'     # new Outlook app (use classic Outlook or Outlook in the browser)
      # 'MSTeams'                       # Teams app - kept; meetings join in the browser
    )
    foreach ($a in $apps) {
      try {
        Get-AppxPackage -AllUsers -Name $a | Remove-AppxPackage -AllUsers -ErrorAction Stop
        Get-AppxProvisionedPackage -Online | Where-Object DisplayName -eq $a |
          Remove-AppxProvisionedPackage -Online -ErrorAction Stop | Out-Null
        Write-Host "Removed (or not installed): $a"
      } catch { Write-Warning "Could not remove $a : $($_.Exception.Message)" }
    }
    Write-Host 'To get an app back later: run "off", then reinstall it from the Microsoft Store.'
  }
}
