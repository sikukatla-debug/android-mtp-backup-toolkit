# Android MTP Backup Toolkit (Windows PowerShell)

A single-script, zero-dependency Windows PowerShell utility to **back up (Copy or Move) personal user data from any USB-connected Android phone (MTP)** to a local Windows folder, verify transfer completeness, and optionally run a **Microsoft Defender antivirus & risky-file audit** before factory resetting the device.

> **Why this exists:** Windows mounts Android phones over **MTP (Media Transfer Protocol)** rather than as a standard drive letter, so tools like `robocopy` and `xcopy` cannot access them. Manual drag-and-drop often copies gigabytes of useless Android cache/system folders or silently aborts mid-folder on long paths and hidden metadata files. This toolkit automates clean, repeatable, verified backups for any Android phone.

---

## Features

- **Universal Android Auto-Detection** — Works with any Android phone (Pixel, Samsung Galaxy, OnePlus, Xiaomi, Motorola, etc.) connected via USB File Transfer (MTP).
- **Smart User-Data Filtering** — Automatically transfers personal folders (`DCIM`, `Pictures`, `Movies`, `Documents`, `Download`, `Music`, `Recordings`, `bluetooth`, custom user folders) while skipping Android/OEM system & cache junk (`Android\data`, `Android\obb`, `LOST.DIR`, `logs`, `.thumbnails`, `.trash`, etc.).
- **Targeted App Data Recovery** — Selectively captures:
  - Messaging media inside `Android\media` (WhatsApp, WhatsApp Business, Telegram, Signal).
  - Document scanner app data inside `Android\data` / `Android\media` (Doc Scanner, CamScanner, Adobe Scan, Microsoft Lens, etc.).
  - Exported Contacts (`.vcf`) files—safely handling Windows Explorer's *"Hide extensions for known file types"* quirk.
- **Copy or Move Mode + Dry Run** — Preview your exact transfer plan (`-DryRun`), copy non-destructively (`-Mode Copy`), or move files off the phone as they complete (`-Mode Move`).
- **Deep Post-Transfer Verification** — Recursively inspects any folders still visible on the phone after a `Move`, distinguishing harmless empty/recreated shells and macOS dotfiles (`._*`) from real unmoved files caused by MTP mid-folder aborts.
- **Built-in Antivirus & Executable Audit** — Optionally updates Microsoft Defender definitions, runs `Start-MpScan` on the destination backup folder, and lists any `.apk`, `.exe`, `.bat`, `.ps1`, or script files for review.
- **Pre-Factory-Reset Safety Checklist** — Reminds you of app-private/encrypted data that USB MTP cannot read (Private Photos / Lockbox, internal Contacts DB, SMS/Call Logs, 2FA/Authenticator apps).

---

## Sample Source, Target & Workflow

### 1. Source — Android Internal Shared Storage (MTP)
User folders are automatically selected for backup while system, log, and thumbnail folders are skipped:

![Sample Android Source Storage](docs/images/source-android-storage.png)

### 2. Target — Clean PC Backup Folder
Only personal data, messaging media, scanner backups, and exported contacts land in the destination folder:

![Sample Target PC Backup Folder](docs/images/target-pc-backup.png)

### 3. End-to-End Terminal Execution & Verification
Auto-detection, transfer, deep verification, Microsoft Defender scan, and the all-clear reset banner:

![Sample PowerShell Output](docs/images/powershell-workflow-output.png)

---

## Prerequisites

1. **Windows 10 or Windows 11** with **Windows PowerShell 5.1+** (built-in, no third-party installs required).
2. **USB Data Cable** connected between your Android phone and PC.
3. **On your Android phone:**
   - Unlock the screen.
   - Swipe down the notification shade → tap **Charging this device via USB** → select **File Transfer (MTP)**.
   - Confirm `Internal shared storage` is visible under `This PC\<Your Android Device>` in File Explorer.

---

## Quick Start

Open **Windows Terminal** or **Windows PowerShell** (`Win + X` → **Terminal**; run as Administrator if using `-RunDefenderScan`):

### 1. Preview What Will Be Backed Up (Dry Run)
```powershell
.\Backup-AndroidMTP.ps1 -Destination "D:\android-backup-2027_01_01" -DryRun
```

### 2. Standard Safe Backup (Copy Mode)
```powershell
.\Backup-AndroidMTP.ps1 -Destination "D:\android-backup-2027_01_01"
```

### 3. Fast Pre-Reset Backup (Move Mode + Deep Verification + Antivirus Scan)
```powershell
.\Backup-AndroidMTP.ps1 -Destination "D:\android-backup-2027_01_01" -Mode Move -RunDefenderScan
```

### 4. Target a Specific Device (When Multiple Phones Are Plugged In)
```powershell
.\Backup-AndroidMTP.ps1 -DeviceName "*Pixel*" -Destination "D:\pixel-backup" -Mode Move
```

> **Execution Policy Note:** If Windows blocks running local `.ps1` scripts, launch with:
> ```powershell
> powershell.exe -ExecutionPolicy Bypass -File .\Backup-AndroidMTP.ps1 -Destination "D:\android-backup-2027_01_01"
> ```

---

## Parameters Reference

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-Destination` | `string` | `.\android-backup-YYYY_MM_DD` | Target local Windows directory for the backup. |
| `-DeviceName` | `string` | `*` | Wildcard filter to match a connected MTP device name under `This PC`. |
| `-Mode` | `Copy` \| `Move` | `Copy` | `Copy` leaves phone untouched; `Move` removes transferred files from the phone. |
| `-IncludeMessagingMedia` | `bool` | `$true` | Includes WhatsApp, WhatsApp Business, Telegram, and Signal from `Android\media`. |
| `-IncludeDocScanners` | `bool` | `$true` | Copies common scanner app folders from `Android\data` & `Android\media` to `DocScanner_Backup`. |
| `-IncludeContactsVcf` | `bool` | `$true` | Copies exported `.vcf` contact files from root storage. |
| `-DeepVerify` | `bool` | `$true` | Recursively checks folders still visible on the phone after a `Move` to catch partial MTP aborts. |
| `-RunDefenderScan` | `switch` | `$false` | Updates Microsoft Defender definitions, scans the backup folder, and audits executables/APKs. |
| `-DryRun` | `switch` | `$false` | Prints the included/skipped plan without transferring any files. |
| `-SkipConfirm` | `switch` | `$false` | Skips the interactive `Y/N` confirmation prompt. |
| `-AdditionalSkipNames` | `string[]` | `@()` | Extra top-level folder/file names to exclude. |

---

## Pre-Factory-Reset Checklist (Critical)

A USB MTP transfer backs up **Internal shared storage**, **not** Android's encrypted or app-private databases. Before tapping **Erase all data (factory reset)** on your phone, verify:

- [ ] **Private Photos / Lockbox / Hidden Collection / Locked Folder:** Unlock and move any private files out of File Manager Lockbox, Gallery Hidden Collection, or Google Photos Locked Folder before wiping.
- [ ] **Contacts:** Export a `.vcf` file (**Contacts → Settings → Export**) and/or confirm **Settings → Google → Backup → Back up now**.
- [ ] **SMS & Call Logs:** Run **Settings → Google → Backup → Back up now**.
- [ ] **WhatsApp / Messaging Chats:** Trigger an in-app cloud backup (*Settings → Chats → Chat backup*).
- [ ] **Document Scanner Folders & Local Notes:** Sync cloud backup inside Doc Scanner / Notes apps if you rely on app-side folder organization.
- [ ] **2FA / Authenticator & Banking Apps:** Export or transfer Google Authenticator / Authy / banking tokens before wiping.

---

## Troubleshooting

- **"Device storage is empty/locked (0 volumes visible)"**
  Android resets USB mode to *Charging only* whenever the cable is replugged or the screen locks. Unlock the phone and re-select **File Transfer (MTP)** from the notification shade.
- **Folders still appear on the phone after `-Mode Move`**
  Two common causes:
  1. Android immediately recreates empty default folders (`DCIM`, `Download`, `Ringtones`) — `-DeepVerify` confirms `0 files remaining`.
  2. A subfolder contained a path longer than 260 characters (`MAX_PATH`) or macOS metadata files (`._*`, `.DS_Store`) that caused Windows MTP to abort mid-folder — `-DeepVerify` flags the exact remaining files so nothing is lost before a reset.
- **"Confirm Folder Replace" popup during a re-run**
  Check **Do this for all current items** and click **Yes** to merge remaining files into the existing backup folder.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
