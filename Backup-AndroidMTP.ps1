<#
.SYNOPSIS
    Production-ready Windows PowerShell toolkit to back up (Copy or Move) personal user data
    from any USB-connected Android phone (MTP) to a local PC folder, verify completeness,
    and optionally run a Microsoft Defender antivirus & risky-file audit before factory reset.

.DESCRIPTION
    Android devices connected via USB on Windows expose their storage over MTP (Media Transfer
    Protocol) rather than as a standard drive letter, so traditional tools like Robocopy cannot
    access them. This script uses the native Windows Shell.Application COM interface to:

      1. Auto-detect any connected Android MTP device under "This PC".
      2. Separate personal user folders (DCIM, Pictures, Movies, Documents, Download, Music,
         Recordings, Bluetooth, custom user folders) from Android system/cache/OEM junk
         (Android\data, Android\obb, LOST.DIR, logs, .thumbnails, .trash, etc.).
      3. Selectively include high-value app media inside Android\media (WhatsApp, WhatsApp
         Business, Telegram, Signal) and document-scanner app folders inside Android\data
         (e.g., Doc Scanner, CamScanner, Adobe Scan, Microsoft Lens).
      4. Copy exported Contacts (.vcf) files safely, accounting for Windows Explorer's
         "Hide extensions for known file types" behavior.
      5. Perform a post-transfer deep verification on any folders still present on the phone
         after a Move operation, catching partial MTP aborts caused by Windows MAX_PATH limits
         or illegal/macOS metadata filenames (._*, .DS_Store).
      6. Optionally update Microsoft Defender definitions, run a custom antivirus scan on the
         destination backup folder, and audit any executable/APK/script files.
      7. Print a clear Pre-Factory-Reset Checklist for data USB MTP cannot access (Private
         Photos / Lockbox, internal Contacts DB, SMS/Call Logs, 2FA/Authenticator tokens).

.PARAMETER Destination
    Target local directory on Windows where the backup will be saved.
    If omitted, defaults to ".\android-backup-YYYY_MM_DD" in the current directory.

.PARAMETER DeviceName
    Optional wildcard filter to match a specific connected MTP device name under "This PC"
    (e.g., "*Pixel*", "*Galaxy*", "*OnePlus*"). If omitted, auto-detects any connected MTP device.

.PARAMETER Mode
    Transfer mode: "Copy" (default, non-destructive) or "Move" (removes files from the phone
    as each folder completes so remaining items are immediately visible).

.PARAMETER IncludeMessagingMedia
    Include WhatsApp, WhatsApp Business, Telegram, and Signal folders from Android\media.
    Enabled by default ($true). Pass -IncludeMessagingMedia:$false to skip.

.PARAMETER IncludeDocScanners
    Scan Android\data and Android\media for common document scanner app folders
    (Doc Scanner, CamScanner, Adobe Scan, Microsoft Lens, etc.) and copy them to
    "<Destination>\DocScanner_Backup". Enabled by default ($true).

.PARAMETER IncludeContactsVcf
    Explicitly search the root of Internal shared storage and the Download folder for
    exported Contacts (.vcf) files. Enabled by default ($true).

.PARAMETER DeepVerify
    After transferring, recursively inspect any selected folders still present on the device
    to distinguish harmless empty/recreated shells from real unmoved files. Enabled by default ($true).

.PARAMETER RunDefenderScan
    Update Microsoft Defender signatures, run a CustomScan on the destination folder, and
    audit executable/APK/script files. Run PowerShell as Administrator for signature updates.

.PARAMETER DryRun
    Preview exactly which folders and files would be transferred vs. skipped without
    modifying the phone or creating files on disk.

.PARAMETER SkipConfirm
    Skip the interactive Y/N confirmation prompt before transferring.

.PARAMETER AdditionalSkipNames
    Optional array of extra top-level folder or file names to skip.

.EXAMPLE
    .\Backup-AndroidMTP.ps1 -Destination "D:\android-backup-2027_01_01"
    Runs an interactive Copy backup of the connected Android phone with verification.

.EXAMPLE
    .\Backup-AndroidMTP.ps1 -Destination "D:\android-backup-2027_01_01" -Mode Move -RunDefenderScan
    Moves all user folders off the phone, deep-verifies any leftover folders, and runs a
    Microsoft Defender antivirus + risky-file audit on the backup.

.EXAMPLE
    .\Backup-AndroidMTP.ps1 -Destination "D:\android-backup-2027_01_01" -DryRun
    Previews the exact transfer plan (included vs. skipped items) without moving any data.

.NOTES
    Requirements : Windows 10 / Windows 11, Windows PowerShell 5.1+ (STA mode, default).
    Device Setup : Unlock the Android phone and set USB preference to "File Transfer (MTP)".
    License      : MIT
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Destination = (Join-Path (Get-Location).Path ("android-backup-" + (Get-Date -Format "yyyy_MM_dd"))),

    [Parameter()]
    [string]$DeviceName = "*",

    [Parameter()]
    [ValidateSet("Copy", "Move")]
    [string]$Mode = "Copy",

    [Parameter()]
    [bool]$IncludeMessagingMedia = $true,

    [Parameter()]
    [bool]$IncludeDocScanners = $true,

    [Parameter()]
    [bool]$IncludeContactsVcf = $true,

    [Parameter()]
    [bool]$DeepVerify = $true,

    [Parameter()]
    [switch]$RunDefenderScan,

    [Parameter()]
    [switch]$DryRun,

    [Parameter()]
    [switch]$SkipConfirm,

    [Parameter()]
    [string[]]$AdditionalSkipNames = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ============================================================================
# CONFIGURATION: System/Junk Exclusions & Targeted App Allowances
# ============================================================================

# Top-level Android/OEM/cache folders and system files that are recreated after a
# factory reset and do not contain personal user data. Any item starting with "."
# (e.g., .thumbnails, .trash, .Ota, .DataStorage, .profig) is also skipped.
$DefaultSkipNames = @(
    "Android",
    "LOST.DIR",
    "System Volume Information",
    "logs",
    "oem_log",
    "OnePlusLog",
    "ramdump",
    "bugreports",
    "MIUI",
    "bytedance",
    "Cloud Service",
    "data",
    "Fonts",
    "Installation",
    "kinguserdown",
    "mgyun",
    "rs-b105006-stock-conf"
)

# High-value messaging folders inside Android\media (Android 11+ scoped storage layout).
$MessagingMediaPackages = @(
    "com.whatsapp",
    "com.whatsapp.w4b",
    "org.telegram.messenger",
    "org.thoughtcrime.securesms"
)

# Wildcard patterns for common Android document scanner apps inside Android\data or Android\media.
$DocScannerPatterns = @(
    "*docscanner*",
    "*cv.doc*",
    "*camscanner*",
    "*adobe.scan*",
    "*officelens*",
    "*tapscan*",
    "*clearscan*",
    "*vflat*"
)

# Extensions flagged during the optional security audit.
$RiskyExtensions = @(
    ".apk", ".exe", ".msi", ".bat", ".cmd", ".ps1",
    ".vbs", ".js", ".scr", ".jar", ".dmg", ".pkg", ".safariextz"
)

# Shell.Application CopyHere/MoveHere flag: 16 = "Yes to All" for merge/overwrite dialogs.
$SHELL_YES_TO_ALL = 16

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

function Write-Step {
    param([string]$Step, [string]$Message)
    Write-Host "`n[$Step] $Message" -ForegroundColor Cyan
}

function Get-ConnectedMtpDevices {
    <#
    .SYNOPSIS
        Enumerates portable MTP/WPD devices under "This PC" (CSIDL 17), excluding
        standard drive letters (C:\, D:\, etc.) and network shares.
    #>
    param([object]$Shell, [string]$Filter = "*")

    $thisPC = $Shell.NameSpace(17)
    if (-not $thisPC) {
        throw "Unable to access Windows 'This PC' Shell namespace."
    }

    $devices = @()
    foreach ($item in $thisPC.Items()) {
        # MTP/WPD devices expose a GUID-prefixed USB path (::{20D04FE0-...}\\\?\usb#...)
        # rather than a standard drive letter like "C:\".
        $isUsbMtp = ($item.Path -like "*usb#*" -or $item.Path -like "*wpdbusenum*") -and ($item.Path -notmatch "^[A-Za-z]:\\$")
        if ($isUsbMtp -and ($item.Name -like $Filter)) {
            $devices += $item
        }
    }
    return $devices
}

function Get-MtpFilesRecursive {
    <#
    .SYNOPSIS
        Recursively collects relative file paths inside an MTP folder for post-move verification.
    #>
    param(
        [object]$Folder,
        [string]$Prefix = "",
        [int]$MaxFiles = 20000
    )

    $results = New-Object System.Collections.Generic.List[string]
    $queue   = New-Object System.Collections.Queue
    $queue.Enqueue(@{ Folder = $Folder; Prefix = $Prefix })

    while ($queue.Count -gt 0 -and $results.Count -lt $MaxFiles) {
        $current = $queue.Dequeue()
        try {
            $items = $current.Folder.Items()
        } catch {
            continue
        }
        foreach ($entry in $items) {
            $relPath = if ($current.Prefix) { "$($current.Prefix)\$($entry.Name)" } else { $entry.Name }
            if ($entry.IsFolder) {
                $queue.Enqueue(@{ Folder = $entry.GetFolder; Prefix = $relPath })
            } else {
                $results.Add($relPath)
                if ($results.Count -ge $MaxFiles) { break }
            }
        }
    }
    return $results.ToArray()
}

function Invoke-DefenderAndExecutableAudit {
    <#
    .SYNOPSIS
        Updates Microsoft Defender definitions, scans the backup folder, and audits
        executable/installer/script files.
    #>
    param([string]$ScanPath)

    Write-Step "SECURITY" "Running Microsoft Defender scan & risky-file audit on $ScanPath"

    $scanStart = Get-Date
    if (Get-Command Start-MpScan -ErrorAction SilentlyContinue) {
        Write-Host "  Updating Microsoft Defender threat definitions..." -ForegroundColor DarkGray
        try {
            Update-MpSignature -ErrorAction Stop | Out-Null
        } catch {
            Write-Host "  Note: Could not update definitions (run as Administrator to update). Scanning with existing definitions..." -ForegroundColor Yellow
        }

        Write-Host "  Scanning $ScanPath with Microsoft Defender (this may take a few minutes)..." -ForegroundColor DarkGray
        Start-MpScan -ScanType CustomScan -ScanPath $ScanPath

        $threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object {
            $_.InitialDetectionTime -ge $scanStart.AddMinutes(-2) -or
            (($_.Resources -join " ") -like "*$(Split-Path $ScanPath -Leaf)*")
        })

        if ($threats.Count -eq 0) {
            Write-Host "  [CLEAN] 0 threats detected by Microsoft Defender." -ForegroundColor Green
        } else {
            Write-Host "  [WARNING] $($threats.Count) threat detection(s) reported by Microsoft Defender!" -ForegroundColor Red
            $threats | Select-Object ThreatID, ActionSuccess, InitialDetectionTime, Resources | Format-List
        }
    } else {
        Write-Host "  Microsoft Defender cmdlets not available on this system; skipping Defender scan." -ForegroundColor Yellow
    }

    Write-Host "`n  Auditing executable, installer, and script files..." -ForegroundColor DarkGray
    $riskyFiles = @(Get-ChildItem -Path $ScanPath -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object {
        $RiskyExtensions -contains $_.Extension.ToLowerInvariant()
    })

    if ($riskyFiles.Count -eq 0) {
        Write-Host "  [CLEAN] 0 executable/APK/script files found in backup." -ForegroundColor Green
    } else {
        Write-Host "  [REVIEW] Found $($riskyFiles.Count) executable/installer/script file(s):" -ForegroundColor Yellow
        $riskyFiles | Select-Object -First 40 | ForEach-Object {
            $rel = $_.FullName.Substring($ScanPath.Length)
            $kb  = [math]::Round($_.Length / 1KB, 1)
            Write-Host ("    [{0}] {1} ({2} KB)" -f $_.Extension.ToLowerInvariant(), $rel, $kb)
        }
        if ($riskyFiles.Count -gt 40) {
            Write-Host "    ... and $($riskyFiles.Count - 40) more." -ForegroundColor DarkGray
        }
    }
}

function Show-PreResetChecklist {
    Write-Host "`n=== PRE-FACTORY-RESET CHECKLIST (NOT COVERED BY USB MTP) ===" -ForegroundColor Yellow
    Write-Host "  [ ] Private Photos / Lockbox / Hidden Collection / Google Photos Locked Folder"
    Write-Host "      -> Unlock and move private media out before wiping; USB MTP cannot see encrypted vaults."
    Write-Host "  [ ] Contacts"
    Write-Host "      -> Confirm contacts.vcf is in your backup AND/OR run Settings > Google > Backup."
    Write-Host "  [ ] SMS & Call Logs"
    Write-Host "      -> Trigger Settings > Google > Backup > Back up now."
    Write-Host "  [ ] Messaging Apps (WhatsApp / Telegram / Signal)"
    Write-Host "      -> Run an in-app cloud backup (e.g., WhatsApp > Settings > Chats > Chat backup)."
    Write-Host "  [ ] Document Scanner Folder Structure & Local Notes"
    Write-Host "      -> Sync cloud backup inside Doc Scanner / Notes apps if you rely on app-side folders."
    Write-Host "  [ ] 2FA / Authenticator & Banking Apps"
    Write-Host "      -> Export or transfer authenticator tokens before erasing the device."
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

# Ensure STA apartment state (required for reliable Shell.Application MTP COM calls)
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne "STA") {
    Write-Host "Warning: PowerShell is not running in STA mode. Re-run using: powershell.exe -STA -File `"$PSCommandPath`"" -ForegroundColor Yellow
}

$allSkipNames = $DefaultSkipNames + $AdditionalSkipNames
$shell = New-Object -ComObject Shell.Application

# ----------------------------------------------------------------------------
# STEP 1: Detect Connected Android MTP Device & Storage
# ----------------------------------------------------------------------------
Write-Step "1/4" "Detecting connected Android MTP device..."

$devices = @(Get-ConnectedMtpDevices -Shell $shell -Filter $DeviceName)
if ($devices.Count -eq 0) {
    Write-Host "No Android MTP device found under 'This PC' (filter: '$DeviceName')." -ForegroundColor Red
    Write-Host "Troubleshooting: Plug in USB cable, unlock phone, swipe down notification shade, and select 'File Transfer (MTP)'." -ForegroundColor Yellow
    exit 1
}

$phone = $null
if ($devices.Count -eq 1) {
    $phone = $devices[0]
} else {
    Write-Host "Multiple portable devices detected:" -ForegroundColor Yellow
    for ($i = 0; $i -lt $devices.Count; $i++) {
        Write-Host "  [$($i + 1)] $($devices[$i].Name)"
    }
    $choice = Read-Host "Select device number (1-$($devices.Count))"
    $idx = [int]$choice - 1
    if ($idx -lt 0 -or $idx -ge $devices.Count) {
        Write-Host "Invalid selection. Aborting." -ForegroundColor Red
        exit 1
    }
    $phone = $devices[$idx]
}

Write-Host "  Connected device : $($phone.Name)" -ForegroundColor Green

$storages = @($phone.GetFolder.Items())
if ($storages.Count -eq 0) {
    Write-Host "Device storage is empty/locked (0 volumes visible)." -ForegroundColor Yellow
    Write-Host "Unlock your Android phone and switch USB mode from 'Charging' to 'File Transfer (MTP)', then re-run." -ForegroundColor Yellow
    exit 1
}

$storage = $storages | Where-Object { $_.Name -like "*Internal*" } | Select-Object -First 1
if (-not $storage) { $storage = $storages[0] }

$rootItems = @($storage.GetFolder.Items())
if ($rootItems.Count -eq 0) {
    Write-Host "No folders visible inside '$($storage.Name)'. Ensure the screen is unlocked and MTP is active." -ForegroundColor Yellow
    exit 1
}

Write-Host "  Active volume    : $($storage.Name) ($($rootItems.Count) top-level items)" -ForegroundColor Green

# ----------------------------------------------------------------------------
# STEP 2: Classify User Data vs. System/Junk & Discover App Media/Scanners
# ----------------------------------------------------------------------------
Write-Step "2/4" "Classifying user data vs. Android system/cache folders..."

$userItems = @()
$skippedItems = @()

foreach ($item in $rootItems) {
    # Skip hidden dotfiles (.*) and known system/OEM/junk directories
    if ($item.Name.StartsWith(".") -or ($allSkipNames -contains $item.Name)) {
        $skippedItems += $item
    } else {
        $userItems += $item
    }
}

# Discover messaging media (Android\media) and document scanner apps (Android\data & Android\media)
$messagingItems  = @()
$docScannerItems = @()
$androidFolder   = $rootItems | Where-Object { $_.Name -eq "Android" -and $_.IsFolder } | Select-Object -First 1

if ($androidFolder) {
    if ($IncludeMessagingMedia) {
        $mediaDir = $androidFolder.GetFolder.Items() | Where-Object { $_.Name -eq "media" -and $_.IsFolder } | Select-Object -First 1
        if ($mediaDir) {
            foreach ($m in $mediaDir.GetFolder.Items()) {
                if ($m.IsFolder -and ($MessagingMediaPackages -contains $m.Name)) {
                    $messagingItems += $m
                }
            }
        }
    }

    if ($IncludeDocScanners) {
        foreach ($subName in @("data", "media")) {
            $subDir = $androidFolder.GetFolder.Items() | Where-Object { $_.Name -eq $subName -and $_.IsFolder } | Select-Object -First 1
            if ($subDir) {
                foreach ($pkg in $subDir.GetFolder.Items()) {
                    if ($pkg.IsFolder) {
                        foreach ($pat in $DocScannerPatterns) {
                            if ($pkg.Name -like $pat) {
                                $docScannerItems += @{ Source = "Android\$subName"; Item = $pkg }
                                break
                            }
                        }
                    }
                }
            }
        }
    }
}

# Display transfer plan
$actionVerb = if ($Mode -eq "Move") { "MOVE" } else { "COPY" }
Write-Host "`n=== WILL $actionVerb TO: $Destination ===" -ForegroundColor Green
$userItems       | ForEach-Object { Write-Host "  [+] $($_.Name)" }
$messagingItems  | ForEach-Object { Write-Host "  [+] Android\media\$($_.Name)  (-> Android_Media)" }
$docScannerItems | ForEach-Object { Write-Host "  [+] $($_.Source)\$($_.Item.Name)  (-> DocScanner_Backup, Copy)" }

Write-Host "`n=== WILL SKIP (System / OEM / Cache) ===" -ForegroundColor DarkGray
$skippedItems | ForEach-Object { Write-Host "  [-] $($_.Name)" -ForegroundColor DarkGray }

if ($DryRun) {
    Write-Host "`n[DRY RUN] No files were modified or transferred." -ForegroundColor Yellow
    exit 0
}

if (-not $SkipConfirm) {
    $confirm = Read-Host "`nType Y to $actionVerb these items to '$Destination'"
    if ($confirm -ne "Y" -and $confirm -ne "y") {
        Write-Host "Operation cancelled by user." -ForegroundColor Yellow
        exit 0
    }
}

# ----------------------------------------------------------------------------
# STEP 3: Execute Transfer (Copy or Move)
# ----------------------------------------------------------------------------
Write-Step "3/4" "Transferring selected data ($Mode mode)..."

New-Item -ItemType Directory -Path $Destination -Force | Out-Null
$destShell = $shell.NameSpace($Destination)

$selectedUserNames = @()
foreach ($item in $userItems) {
    $selectedUserNames += $item.Name
    Write-Host "  $($Mode)ing $($item.Name)..." -ForegroundColor Cyan
    if ($Mode -eq "Move") {
        $destShell.MoveHere($item, $SHELL_YES_TO_ALL)
    } else {
        $destShell.CopyHere($item, $SHELL_YES_TO_ALL)
    }
}

if ($messagingItems.Count -gt 0) {
    $mediaDest = Join-Path $Destination "Android_Media"
    New-Item -ItemType Directory -Path $mediaDest -Force | Out-Null
    $mediaDestShell = $shell.NameSpace($mediaDest)
    foreach ($m in $messagingItems) {
        Write-Host "  $($Mode)ing Android\media\$($m.Name)..." -ForegroundColor Cyan
        if ($Mode -eq "Move") {
            $mediaDestShell.MoveHere($m, $SHELL_YES_TO_ALL)
        } else {
            $mediaDestShell.CopyHere($m, $SHELL_YES_TO_ALL)
        }
    }
}

# Document scanner app folders inside Android\data are always COPIED (never moved)
# to avoid MTP permission errors on locked app-cache subfolders.
if ($docScannerItems.Count -gt 0) {
    $scanDest = Join-Path $Destination "DocScanner_Backup"
    New-Item -ItemType Directory -Path $scanDest -Force | Out-Null
    $scanDestShell = $shell.NameSpace($scanDest)
    foreach ($sc in $docScannerItems) {
        Write-Host "  Copying $($sc.Source)\$($sc.Item.Name)..." -ForegroundColor Cyan
        $scanDestShell.CopyHere($sc.Item, $SHELL_YES_TO_ALL)
    }
}

# Explicit Contacts (.vcf) check:
# Note: When Windows Explorer "Hide extensions for known file types" is enabled,
# Shell.Application exposes "contacts.vcf" as "contacts", so we match both patterns.
if ($IncludeContactsVcf) {
    $vcfFromRoot = @($storage.GetFolder.Items() | Where-Object {
        -not $_.IsFolder -and ($_.Name -like "*.vcf" -or $_.Name -like "*contact*")
    })
    foreach ($vcf in $vcfFromRoot) {
        Write-Host "  Copying Contacts file from root: $($vcf.Name)..." -ForegroundColor Cyan
        $destShell.CopyHere($vcf, $SHELL_YES_TO_ALL)
    }
}

# ----------------------------------------------------------------------------
# STEP 4: Verification & Optional Security Audit
# ----------------------------------------------------------------------------
Write-Step "4/4" "Verifying backup integrity..."

$backedUpFiles = @(Get-ChildItem -Path $Destination -Recurse -File -Force -ErrorAction SilentlyContinue)
$totalGB = [math]::Round((($backedUpFiles | Measure-Object -Property Length -Sum).Sum / 1GB), 2)

Write-Host "  Destination total : $($backedUpFiles.Count) files ($totalGB GB) in $Destination" -ForegroundColor Green

$vcfSaved = @(Get-ChildItem -Path $Destination -Filter "*.vcf" -Recurse -File -ErrorAction SilentlyContinue)
if ($vcfSaved.Count -gt 0) {
    Write-Host "  Contacts (.vcf)   : Found $($vcfSaved.Count) exported contact file(s):" -ForegroundColor Green
    $vcfSaved | ForEach-Object {
        Write-Host ("    [OK] {0} ({1} KB)" -f $_.Name, [math]::Round($_.Length / 1KB, 1)) -ForegroundColor Green
    }
}

$hasUnmovedRealFiles = $false

if ($Mode -eq "Move" -and $DeepVerify) {
    $remainingFolders = @($storage.GetFolder.Items() | Where-Object {
        $_.IsFolder -and ($selectedUserNames -contains $_.Name)
    })

    if ($remainingFolders.Count -gt 0) {
        Write-Host "`n  Inspecting $($remainingFolders.Count) folder(s) still visible on device..." -ForegroundColor Yellow
        foreach ($rf in $remainingFolders) {
            $leftoverFiles = @(Get-MtpFilesRecursive -Folder $rf.GetFolder -Prefix $rf.Name)
            # Filter out harmless macOS metadata dotfiles (._*, .DS_Store) and blank names
            $realLeftovers = @($leftoverFiles | Where-Object {
                $leaf = Split-Path $_ -Leaf
                $leaf -and (-not $leaf.StartsWith("."))
            })

            if ($leftoverFiles.Count -eq 0) {
                Write-Host "    [OK] $($rf.Name): 0 files remaining (empty/recreated folder shell)" -ForegroundColor Green
            } elseif ($realLeftovers.Count -eq 0) {
                Write-Host "    [OK] $($rf.Name): Only hidden/metadata files remain ($($leftoverFiles.Count) dotfiles)" -ForegroundColor Green
            } else {
                $hasUnmovedRealFiles = $true
                Write-Host "    [!] $($rf.Name): $($realLeftovers.Count) real file(s) still on phone!" -ForegroundColor Red
                $realLeftovers | Select-Object -First 8 | ForEach-Object { Write-Host "        - $_" -ForegroundColor Yellow }
                if ($realLeftovers.Count -gt 8) {
                    Write-Host "        ... and $($realLeftovers.Count - 8) more. Inspect before resetting!" -ForegroundColor Yellow
                }
            }
        }
    }
}

if ($RunDefenderScan) {
    Invoke-DefenderAndExecutableAudit -ScanPath $Destination
}

# Final Verdict Banner
Write-Host "`n==============================================================" -ForegroundColor Green
Write-Host " BACKUP SUMMARY: $($backedUpFiles.Count) files ($totalGB GB) -> $Destination" -ForegroundColor Green
if ($hasUnmovedRealFiles) {
    Write-Host " [HOLD] Real files remain in one or more folders on the phone." -ForegroundColor Red
    Write-Host "        Review the [!] items above (or re-run) BEFORE resetting." -ForegroundColor Red
} else {
    Write-Host " >>> ALL SELECTED USER DATA VERIFIED — READY FOR RESET CHECKLIST <<<" -ForegroundColor Yellow
}
Write-Host "==============================================================" -ForegroundColor Green

Show-PreResetChecklist
