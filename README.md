# EmailOnly – Email & Files Filter for Windows

EmailOnly turns a Windows PC into an **email, documents and meetings machine with no general internet access**.
It replaces a Pi-hole "block everything, allow a list" setup with filtering that runs entirely on the PC.

Users can use Gmail, Outlook, Google Drive/Docs, Dropbox, Office, Teams/Zoom/Meet meetings and Google Calendar/Keep.
Web search, YouTube, news, the Microsoft 365 home page, Copilot and every other website are blocked.

> **Goal:** stop users from wandering onto the internet by accident (searching, clicking links, opening random apps).
> It is **not** a tamper-proof kiosk. Anyone with admin rights can turn it off.

---

## Files

| File | What it does |
|---|---|
| `EmailOnly.ps1` | The main script. Everything happens here. |
| `EmailOnly-TEST.cmd` | Double-click: turns the filter **on for 10 minutes**, then off automatically. Use this for testing. |
| `EmailOnly-ON.cmd` | Double-click: turns the filter **on** and leaves it on. |
| `EmailOnly-OFF.cmd` | Double-click: **undoes everything**. |
| `EmailOnly.allow.txt` | *(Optional, you create it)* Extra names to allow on this PC without editing the script. |

Keep all files in the same folder, for example `C:\EmailOnly\`.
Each `.cmd` file asks for admin permission (click **Yes**) and leaves a PowerShell window open so you can read the results.

---

## Quick start

1. Install **Google Chrome** first. Chrome only gets through the firewall if it's installed when the filter is turned on.
2. Install any other allowed apps (Office, Zoom) before turning the filter on.
3. Copy the files to `C:\EmailOnly\`.
4. Double-click **`EmailOnly-TEST.cmd`**.
5. Close **all** Chrome and Edge windows (check Task Manager for leftover processes), then reopen them.
6. Open the **Email & Files** shortcut on the desktop and test everything you need.
7. When you're happy, double-click **`EmailOnly-ON.cmd`** to make it permanent.

**To undo:** double-click **`EmailOnly-OFF.cmd`**.

---

## Commands

Run these from an **admin** PowerShell window in the script's folder:

```powershell
cd C:\EmailOnly
.\EmailOnly.ps1 on                   # turn on (run again after any change)
.\EmailOnly.ps1 on -TestMinutes 10   # turn on, auto-off after 10 minutes
.\EmailOnly.ps1 off                  # undo everything
.\EmailOnly.ps1 status               # show what's applied
.\EmailOnly.ps1 learn                # start logging every name the PC looks up
.\EmailOnly.ps1 report               # list looked-up names that are NOT allowed
.\EmailOnly.ps1 removeapps           # optional, one-time: uninstall M365 Copilot, Copilot and new Outlook apps
```

If scripts are blocked, start with:

```powershell
powershell -ExecutionPolicy Bypass -File .\EmailOnly.ps1 on
```

| Option | Effect |
|---|---|
| `-TestMinutes N` | Turns the filter off automatically after N minutes. |
| `-NoAppLock` | Skips the firewall app lock (only DNS and browser filtering are applied). |
| `-NoFirewall` | Skips the rules that block DNS-over-HTTPS/TLS to public resolvers. |

---

## How it works

The filter has three layers.

### 1. DNS allowlist (like the Pi-hole)
Windows' Name Resolution Policy Table (NRPT) sends every name lookup to a dead end (`127.0.0.1`).
Only names on the allowlist get resolved, through Quad9 (`9.9.9.9`).
If a name isn't on the list, the site simply can't be reached.

### 2. Firewall app lock
Windows Firewall blocks **all outgoing traffic by default**. Only these are allowed out:
- Chrome, Edge and their updaters
- Office desktop apps (Word, Excel, PowerPoint, Outlook, OneNote and others) and the Office updater
- Zoom, if installed
- The Windows sign-in broker, Windows Update, Defender, SmartScreen, time sync, licensing/activation and printing
- Anything on the **local network** (printers, NAS, router)

So other programs and apps can't reach the internet, even for allowed names.

### 3. Browser policies (Chrome and Edge)
- DNS-over-HTTPS is turned off, so the browsers use the filtered Windows DNS.
- A short blocklist covers names that must resolve for sign-in but shouldn't be browsed:
  **Google Search, YouTube, the Play Store, Bing, MSN and Copilot/apps inside Outlook**.
- No signing into the browser, no sync, no extensions, no incognito/InPrivate and no Gemini/Copilot sidebar.
- A **Work** bookmark bar with Gmail, Outlook, Drive and Dropbox.

**Firefox** is blocked from loading any website.

---

## What's allowed

| Group | Covers | Default |
|---|---|---|
| `GoogleSignIn` | Google account sign-in, 2-Step Verification, captcha | On |
| `Gmail` | Gmail in the browser | On |
| `GoogleDrive` | Drive, Docs, Sheets, Slides | On |
| `GoogleExtras` | Calendar, Keep, Tasks, Chat, Google One | On |
| `GoogleMeet` | Google Meet meetings | On |
| `GoogleMailApps` | Gmail in desktop Outlook (IMAP/SMTP) | On |
| `Outlook365` | Outlook on the web (work/school) and Microsoft sign-in | On |
| `OutlookConsumer` | Outlook.com / Hotmail | On |
| `OfficePreviews` | View/edit Office attachments in Outlook on the web | On |
| `OfficeDesktop` | Word, Excel, PowerPoint, Outlook desktop apps: licensing, sign-in, updates | On |
| `Teams` | Teams meetings in the browser (work and personal) | On |
| `Zoom` | Zoom in the browser and the desktop app | On |
| `SafeLinks` | Defender for Office link wrapping in work email | On |
| `Dropbox` | Dropbox in the browser | On |
| `ChromeBrowser` / `EdgeBrowser` | The browsers' own background services | On |
| `WindowsUpdate` | Windows Update and Defender definitions | On |
| `WindowsSecurity` | Defender cloud protection, SmartScreen | On |
| `Certificates` | Certificate revocation checks | On |
| `System` | Time sync, network status check, Windows activation | On |
| `Management` | Intune device management | **Off** |
| `MicrosoftStore` | Microsoft Store | **Off** |

To turn a group on or off, change `Enabled = $true` / `$false` in the script, then run `on` again.

---

## What's blocked (on purpose)

- Web search (Google, Bing), YouTube, news, social media and every other website
- Microsoft 365 home page, Copilot, OneDrive and SharePoint
- Links inside emails that point to other websites (shipping, unsubscribe, articles)
- Apps that aren't on the firewall allow list (including the Teams desktop app and the new Outlook app)
- Hotel or airport Wi-Fi sign-in pages. Run `off`, sign in to the Wi-Fi, then run `on` again.

---

## Adding a site or service

Create `EmailOnly.allow.txt` next to the script, one name per line:

```
# example entries
portal.example.com      # that host only
*.example.com           # that name and everything under it
```

Then run `.\EmailOnly.ps1 on` again.

**To find what's missing:**
1. Turn the filter on.
2. Run `.\EmailOnly.ps1 learn`.
3. Use the thing that's broken.
4. Run `.\EmailOnly.ps1 report`. It lists every name that was looked up and blocked.
5. Add the ones you need to `EmailOnly.allow.txt` and run `on` again.

A program (not a website) that needs internet also has to be allowed through the firewall. Add its path in `Get-AllowedPrograms` in the script.

---

## Start page

`on` creates:
- `C:\ProgramData\EmailOnly\start.html`: a page with buttons for Gmail, Outlook, Drive and Dropbox, and a note explaining the filter
- An **Email & Files** shortcut on the public desktop that opens it

Set `$FilterContact` near the top of the script to show your name or phone number on the page.

Browsers don't let you customize their own "blocked" page. Users will see Chrome's or Edge's built-in message.

---

## Refresh task

When you run `on` without `-TestMinutes`, it registers a scheduled task, **EmailOnlyFilter-Refresh**.
The task re-applies the filter at startup and daily at noon, so firewall rules keep up when Chrome, Zoom
or Office update into new folders. It runs silently and never closes the user's browser.

The task runs a **copy** of the script (and `EmailOnly.allow.txt`) in `C:\Program Files\EmailOnly`,
which only admins can change. This matters because the task runs as SYSTEM: if it ran the file in
`C:\EmailOnly`, a standard user could edit that file and get full control of the PC.
Each manual `on` refreshes the copy, so after editing the script or allow file, just run `on` again.
`off` deletes the copy.

## Undo

`off` (or `EmailOnly-OFF.cmd`):
- Puts back the original firewall outbound setting
- Removes all firewall rules and DNS rules the script created
- Restores every browser and Windows policy value that existed before the first `on`
- Removes the start page and desktop shortcut
- Cancels any pending auto-off task and removes the refresh task

Every step runs on its own, so one failure doesn't stop the rest. If turning on fails partway, the script rolls itself back automatically.

`removeapps` is the only thing **not** undone by `off`. Reinstall those apps from the Microsoft Store if needed.

Saved settings are kept in `C:\ProgramData\EmailOnly\`. Don't delete this folder while the filter is on.

### Emergency off (script missing)

In an admin PowerShell window:

```powershell
Set-NetFirewallProfile -All -DefaultOutboundAction NotConfigured
Get-NetFirewallRule -Group EmailOnlyFilter | Remove-NetFirewallRule
Get-DnsClientNrptRule | Where-Object Comment -eq EmailOnlyFilter | Remove-DnsClientNrptRule -Force
Remove-Item HKLM:\SOFTWARE\Policies\Google\Chrome -Recurse   # removes ALL Chrome policies on this PC
Remove-Item HKLM:\SOFTWARE\Policies\Microsoft\Edge -Recurse  # removes ALL Edge policies on this PC
```

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| **"Your organization doesn't allow you to view this site"** | Chrome/Edge blocklist. Check the address bar URL. If a needed site matches a blocklist entry, adjust `$ChromeBlocked`. |
| **"This site can't be reached" / `DNS_PROBE_FINISHED_NXDOMAIN`** | The name isn't on the DNS allowlist. Use `learn` + `report`. |
| **`ERR_NETWORK_ACCESS_DENIED` or a program has no internet** | The firewall app lock. Add the program to `Get-AllowedPrograms`, or run `on` again after installing/updating it. |
| **Policies don't seem to change** | `on` now closes Chrome and Edge for you. Otherwise check Task Manager for leftover processes, then click **Reload policies** at `chrome://policy` / `edge://policy`. |
| **Some policies show "Error, Ignored"** | Normal on PCs that aren't joined to Entra ID/AD. Homepage, startup page and search-engine policies only apply on joined/enrolled PCs. Use the desktop shortcut instead. |
| **Testing with `nslookup` shows everything resolves** | `nslookup` ignores NRPT. Use `Resolve-DnsName name -DnsOnly`. |
| **`ping` / `Test-NetConnection` fail for allowed sites** | Expected. PowerShell isn't allowed through the firewall. Test in the browser. |
| **Allowed names don't resolve at all** | The network may block outbound DNS (port 53) to Quad9. Change `$RealDns` to the router's or network's DNS server. |
| **Teams meeting won't join** | Choose **Continue on this browser** on the join page. |

### Chrome blocklist format

In Chrome and Edge policies, `google.com` means google.com **and every subdomain** (mail, drive, accounts...).
A leading dot, `.google.com`, means **only that exact host**. Always use the leading dot in `$ChromeBlocked`
unless you really mean "this domain and everything under it".

Exceptions in `$ChromeExceptions` must use the **same leading-dot form** as the block entry they override.
Chrome and Edge rank an exact-host filter (`.www.google.com`) above a subdomain filter (`www.google.com/url`)
*before* comparing paths, so an exception without the dot loses. With the dot, the longer path wins.
Example: `.www.google.com/url` lets Gmail's link redirector work while Google Search stays blocked.

---

## Limitations

- **Not tamper-proof.** Anyone with admin rights can run `off` or change settings. Give users standard (non-admin) accounts.
- **Domain-joined PCs:** if Group Policy pushes NRPT rules, local NRPT rules are ignored and the DNS layer won't work.
- **Intune/GPO firewall policies** can override the outbound default. `on` warns you if that happens.
- **Store apps** may ship with their own firewall allow rules. DNS still limits where they can go.
- **Copilot inside Office/Outlook/Teams** can't be separated from those apps by the filter. Control it with licensing and admin settings.
- **Shared Google/Microsoft infrastructure:** some allowed names (like `googleapis.com` or `googleusercontent.com`) are also used by other services, so DNS can't separate every product.
- **Endpoints change over time.** If something that worked stops working after an update, use `learn` + `report`.
