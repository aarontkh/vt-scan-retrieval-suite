# VirusTotal Scanner Suite — README

A three-part suite for daily automated VirusTotal scanning, Google Drive storage, and a unified browser dashboard. The suite consists of two PowerShell scripts (one for file hashes, one for URLs), a shared Google Apps Script backend, and a single combined HTML dashboard.

---

## Table of Contents

1. [Overview](#overview)
2. [Prerequisites](#prerequisites)
3. [File Structure](#file-structure)
4. [Script 1 — VT_CheckDetections.ps1 (File/Hash Scanner)](#script-1--vt_checkdetectionsps1)
5. [Script 2 — VT_CheckURLs.ps1 (URL Scanner)](#script-2--vt_checkurlsps1)
6. [Google Apps Script](#google-apps-script)
7. [Dashboard — VT_Combined_Dashboard.html](#dashboard--vt_combined_dashboardhtml)
8. [Google Drive Folder Layout](#google-drive-folder-layout)
9. [Rate Limits & Scheduling](#rate-limits--scheduling)
10. [Troubleshooting](#troubleshooting)

---

## Overview

| Component | Purpose |
|---|---|
| `VT_CheckDetections.ps1` | Reads a CSV of filenames + SHA256 hashes, queries VirusTotal, saves results locally and uploads to Google Drive |
| `VT_CheckURLs.ps1` | Reads a CSV of labelled URLs, queries VirusTotal, saves results locally and uploads to Google Drive |
| Apps Script (embedded below) | Google Apps Script web app — receives uploads from PowerShell and serves data to the dashboard |
| `VT_Combined_Dashboard.html` | Single-file browser dashboard for viewing both file scan and URL scan results |

---

## Prerequisites

- **PowerShell 5.1+** (Windows — both scripts use `Invoke-RestMethod`)
- **VirusTotal API key** — free tier works; note the 4 requests/minute limit
- **Google Account** with Google Drive and Google Apps Script access
- A browser to open the dashboard (no server needed — it's a local HTML file)

---

## File Structure

### File Scanner (`VT_CheckDetections.ps1`)

All paths derive from `$baseDir` at the top of the script.

```
%USERPROFILE%\Downloads\VT_PS_Scanner\
├── VT_SHA256.csv                  ← your input file (you create this)
├── VTLog.txt                      ← run log (auto-created)
├── VT_MasterTracking.csv          ← cumulative results (auto-created)
└── VT Raw Data\
    └── ddMMyyyy_FileName_VirusTotalResult.txt   ← one per file per run
```

### URL Scanner (`VT_CheckURLs.ps1`)

```
%USERPROFILE%\Downloads\VT_PS_Scanner\
├── VT_URLs.csv                    ← your input file (you create this)
├── VTURLLog.txt                   ← run log (auto-created)
├── VT_URL_MasterTracking.csv      ← cumulative results (auto-created)
└── VT URL Raw Data\
    └── ddMMyyyy_Label_VTURLResult.txt           ← one per label per run
```

> Both scripts share the same `$baseDir`. Only the input CSV names, output filenames, and raw data subfolder differ.

---

## Script 1 — VT_CheckDetections.ps1

### What it does

1. Reads `VT_SHA256.csv` for a list of files and their SHA256 hashes
2. Queries the VirusTotal API (`GET /api/v3/files/{sha256}`) for each
3. Saves the full JSON response as a `.txt` file in `VT Raw Data\`
4. Appends/updates `VT_MasterTracking.csv` with detection counts and per-engine results
5. Uploads the CSV, log, and raw `.txt` files to Google Drive via Apps Script

### Input CSV format

Save as `VT_SHA256.csv` in `$baseDir`:

```csv
FileName,Version,SHA256
MyApp.exe,1.0.0,abc123def456...
Installer.msi,2.1.3,789xyz...
```

| Column | Description |
|---|---|
| `FileName` | Human-readable name (used in filenames and tracking) |
| `Version` | Version string — used to group files in the dashboard |
| `SHA256` | Full 64-character SHA256 hash |

### Configuration

Open the script and fill in the top section:

```powershell
$baseDir             = "$env:USERPROFILE\Downloads\VT_PS_Scanner"
$appsScriptWebAppUrl = "https://script.google.com/macros/s/YOUR_DEPLOYMENT_ID/exec"
$apiKey              = "YOUR_VIRUSTOTAL_API_KEY"
$driveFolderMain     = "YOUR_MAIN_DRIVE_FOLDER_ID"    # for CSV + log
$driveFolderRawData  = "YOUR_RAW_DATA_FOLDER_ID"      # for .txt files
```

### Running the script

```powershell
# In PowerShell (run as normal user, no elevation needed)
cd "$env:USERPROFILE\Downloads\VT_PS_Scanner"
.\VT_CheckDetections.ps1
```

If Windows blocks execution, run once:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### Output — MasterTracking CSV columns

| Column | Description |
|---|---|
| `FileName` | From input CSV |
| `Version` | From input CSV |
| `SHA256` | From input CSV |
| `Date` | Scan date (`yyyy-MM-dd`) |
| `TotalDetections` | Number of engines that flagged the file, or `NOT_FOUND` / `SKIPPED` |
| `RawDataFile` | Filename of the saved raw JSON `.txt` |
| *(engine columns)* | One column per engine — value is detection name, `OK`, or `N/A` |

---

## Script 2 — VT_CheckURLs.ps1

### What it does

1. Reads `VT_URLs.csv` for a list of labelled URLs
2. Base64url-encodes each URL to form the VT identifier, then queries (`GET /api/v3/urls/{id}`)
3. Saves the full JSON response as a `.txt` file in `VT URL Raw Data\`
4. Appends/updates `VT_URL_MasterTracking.csv` with detection counts and per-engine results
5. Uploads the CSV, log, and raw `.txt` files to Google Drive via Apps Script

### Input CSV format

Save as `VT_URLs.csv` in `$baseDir`:

```csv
Label,URL
Google,https://www.google.com
CompanyPortal,https://portal.company.com
SuspiciousPage,https://example-bad-site.com/payload
```

| Column | Description |
|---|---|
| `Label` | Friendly name used in filenames and the dashboard sidebar. Use the domain (e.g. `google.com`) for the dashboard to group it under **Domains**; use a name without a TLD (e.g. `CompanyPortal`) to group it under **Subdomains** |
| `URL` | Full URL including scheme (`https://`) |

### Configuration

Open the script and fill in the top section:

```powershell
$baseDir             = "$env:USERPROFILE\Downloads\VT_PS_Scanner"
$appsScriptWebAppUrl = "https://script.google.com/macros/s/YOUR_DEPLOYMENT_ID/exec"
$apiKey              = "YOUR_VIRUSTOTAL_API_KEY"
$driveFolderMain     = "YOUR_MAIN_DRIVE_FOLDER_ID"   # CSV + log
$driveFolderRawData  = "YOUR_RAW_DATA_FOLDER_ID"   # raw .txt files
```

### Running the script

```powershell
cd "$env:USERPROFILE\Downloads\VT_PS_Scanner"
.\VT_CheckURLs.ps1
```

### Output — MasterTracking CSV columns

| Column | Description |
|---|---|
| `Label` | From input CSV |
| `URL` | From input CSV |
| `Date` | Scan date (`yyyy-MM-dd`) |
| `TotalDetections` | Number of engines that flagged the URL, or `NOT_FOUND` / `SKIPPED` |
| `RawDataFile` | Filename of the saved raw JSON `.txt` |
| *(engine columns)* | One column per engine — detection name, `OK`, or `N/A` |

### Both scripts — retry & rate-limit behaviour

- Each entry is skipped on re-run if it was successfully scanned **today** already
- On HTTP 429 (rate limited): waits 6 minutes on first hit, 10+ minutes on second
- Other failures retry up to 3 times with a short backoff
- After the main loop, any entries that failed all 3 attempts are retried once more after a 10-minute wait
- A 2-second pause between requests keeps the free tier (4 req/min) safe; every 10 entries adds a 30-second checkpoint pause

---

## Google Apps Script

One Apps Script serves **both** PowerShell scripts and **both** dashboard views.

### Initial setup

1. Go to [script.google.com](https://script.google.com) and create a new project
2. Delete any existing code and paste the full script below
3. Click **Save** (💾)
4. Click **Deploy → New deployment**
   - Type: **Web app**
   - Execute as: **Me**
   - Who has access: **Anyone**
5. Click **Deploy**, authorise when prompted
6. Copy the web app URL — you will need it in both PS scripts and the dashboard

### Redeploying after changes

After editing, always create a **new version**:
Deploy → Manage deployments → pencil icon → change version to **New version** → Deploy.
The URL stays the same; the old version is replaced.

### How it works

**POST** (from PowerShell):
- `VT_MasterTracking.csv` → upserted into a Google Sheet named `VT_MasterTracking` in the main folder. New engine columns are added automatically; existing rows matched on `FileName + SHA256 + Date` are updated in place.
- `VT_URL_MasterTracking.csv` → upserted into `VT_URL_MasterTracking`, matched on `Label + URL + Date`.
- All other files (raw `.txt`, logs) → uploaded to whichever folder ID is in the `folderId` payload field; existing file of the same name is trashed first.

**GET** (from dashboard):
- No `?sheet=` param → returns `VT_MasterTracking` (file scan view)
- `?sheet=VT_URL_MasterTracking` → returns the URL scan sheet (URL scan view)

### Full script

```javascript
// ── Folder & sheet name constants ─────────────────────────────────────────────
const DRIVE_FOLDER_ID     = "YOUR_MAIN_DRIVE_FOLDER_ID";  // main folder: CSVs, logs, both sheets
const DRIVE_FOLDER_URL_ID = "YOUR_RAW_DATA_FOLDER_ID";  // URL raw .txt files
const SHEET_NAME          = 'VT_MasterTracking';       // file-scan sheet
const SHEET_NAME_URL      = 'VT_URL_MasterTracking';   // url-scan sheet

// ── GET: dashboard requests data ──────────────────────────────────────────────
// File dashboard calls with no params              → serves VT_MasterTracking
// URL  dashboard calls ?sheet=VT_URL_MasterTracking → serves that sheet
function doGet(e) {
  try {
    const sheetName = (e && e.parameter && e.parameter.sheet) || SHEET_NAME;
    const folder    = DriveApp.getFolderById(DRIVE_FOLDER_ID);
    const iter      = folder.getFilesByName(sheetName);
    if (!iter.hasNext()) {
      return jsonOut({ status: 'error', message: 'Sheet not found: ' + sheetName });
    }
    const sheet = SpreadsheetApp.openById(iter.next().getId()).getSheets()[0];
    const data  = sheet.getDataRange().getValues();
    if (data.length < 2) {
      return jsonOut({ status: 'error', message: 'Sheet is empty: ' + sheetName });
    }
    return jsonOut({ status: 'ok', values: data });
  } catch(err) {
    return jsonOut({ status: 'error', message: err.message });
  }
}

// ── POST: PowerShell uploads files ────────────────────────────────────────────
function doPost(e) {
  try {
    const payload        = JSON.parse(e.postData.contents);
    const fileName       = payload.fileName;
    const mimeType       = payload.mimeType || 'application/octet-stream';
    const decoded        = Utilities.base64Decode(payload.base64Data);
    const targetFolderId = payload.folderId || DRIVE_FOLDER_ID;
    const folder         = DriveApp.getFolderById(targetFolderId);

    // ── VT_MasterTracking.csv → upsert into file-scan sheet ───────────────
    if (fileName === 'VT_MasterTracking.csv') {
      return upsertSheet({
        decoded:    decoded,
        sheetName:  SHEET_NAME,
        folderId:   DRIVE_FOLDER_ID,
        keyColumns: ['FileName', 'SHA256', 'Date'],
        fixedFirst: 'FileName'
      });
    }

    // ── VT_URL_MasterTracking.csv → upsert into url-scan sheet ────────────
    if (fileName === 'VT_URL_MasterTracking.csv') {
      return upsertSheet({
        decoded:    decoded,
        sheetName:  SHEET_NAME_URL,
        folderId:   DRIVE_FOLDER_ID,
        keyColumns: ['Label', 'URL', 'Date'],
        fixedFirst: 'Label'
      });
    }

    // ── All other files (raw .txt, logs) — overwrite if exists ────────────
    const blob     = Utilities.newBlob(decoded, mimeType, fileName);
    const existing = folder.getFilesByName(fileName);
    while (existing.hasNext()) { existing.next().setTrashed(true); }
    const file = folder.createFile(blob);
    return jsonOut({ status: 'ok', fileId: file.getId() });

  } catch(err) {
    return jsonOut({ status: 'error', message: err.message });
  }
}

// ── Shared upsert logic for any master-tracking CSV ───────────────────────────
function upsertSheet({ decoded, sheetName, folderId, keyColumns, fixedFirst }) {
  const csvText      = Utilities.newBlob(decoded).getDataAsString();
  const incomingRows = Utilities.parseCsv(csvText);
  if (incomingRows.length < 2) {
    return jsonOut({ status: 'error', message: 'Incoming CSV is empty' });
  }

  // Open or create the Google Sheet in the target folder
  let sheetFile = null;
  const mainFolder = DriveApp.getFolderById(folderId);
  const iter = mainFolder.getFilesByName(sheetName);
  if (iter.hasNext()) {
    sheetFile = SpreadsheetApp.openById(iter.next().getId());
  } else {
    const newSS  = SpreadsheetApp.create(sheetName);
    const ssFile = DriveApp.getFileById(newSS.getId());
    mainFolder.addFile(ssFile);
    DriveApp.getRootFolder().removeFile(ssFile);
    sheetFile = newSS;
  }

  const ws      = sheetFile.getSheets()[0];
  const newHdrs = incomingRows[0];
  const newData = incomingRows.slice(1);

  // Read existing sheet data
  const existing  = ws.getDataRange().getValues();
  const rawExHdrs = existing.length > 0 ? existing[0].map(h => String(h).trim()) : [];
  const exData    = existing.length > 1 ? existing.slice(1) : [];

  // If header row is blank, use incoming headers to repair it
  const exHdrs = (rawExHdrs.length > 0 && rawExHdrs[0] === '')
    ? newHdrs
    : rawExHdrs;

  // Merge column headers — existing first, then any new columns from incoming
  const mergedHdrs = [...exHdrs];
  newHdrs.forEach(h => { if (h && !mergedHdrs.includes(h)) mergedHdrs.push(h); });

  // Ensure fixedFirst column is always first
  const fixedIdx = mergedHdrs.indexOf(fixedFirst);
  if (fixedIdx > 0) {
    mergedHdrs.splice(fixedIdx, 1);
    mergedHdrs.unshift(fixedFirst);
  } else if (fixedIdx === -1) {
    mergedHdrs.unshift(fixedFirst);
  }

  const exIdx  = h => exHdrs.indexOf(h);
  const newIdx = h => newHdrs.indexOf(h);
  const KEY    = row => keyColumns.map(k => row[newIdx(k)]).join('||');

  // Build map of existing rows, skipping blank rows
  const rowMap = {};
  exData.forEach(row => {
    const keyVals = keyColumns.map(k => String(row[exIdx(k)] || '').trim());
    if (keyVals.every(v => v === '')) return;
    const key = keyVals.join('||');
    rowMap[key] = mergedHdrs.map(h => { const i = exIdx(h); return i >= 0 ? row[i] : ''; });
    rowMap[key][mergedHdrs.indexOf(fixedFirst)] = keyVals[keyColumns.indexOf(fixedFirst)];
  });

  // Upsert incoming rows
  newData.forEach(row => {
    const key    = KEY(row);
    const mapped = mergedHdrs.map(h => { const i = newIdx(h); return i >= 0 ? (row[i] || '') : ''; });
    if (rowMap[key]) {
      mergedHdrs.forEach((h, i) => {
        const ni = newIdx(h);
        if (ni >= 0 && row[ni] !== '') rowMap[key][i] = row[ni];
      });
    } else {
      rowMap[key] = mapped;
    }
  });

  const output = [mergedHdrs, ...Object.values(rowMap)];
  ws.clearContents();
  ws.getRange(1, 1, output.length, output[0].length).setValues(output);
  return jsonOut({ status: 'ok', fileId: sheetFile.getId(), rows: output.length - 1 });
}

function jsonOut(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
```

---

## Dashboard — VT_Combined_Dashboard.html

A single self-contained HTML file. Open it in any browser — no server or installation needed.

### First-time setup

Open the file in a text editor and set your Apps Script URL near the top of the `<script>` block:

```javascript
const APPS_SCRIPT_URL = 'https://script.google.com/macros/s/YOUR_DEPLOYMENT_ID/exec';
```

Save and reopen in your browser. The dashboard will load automatically on open.

Alternatively, paste the URL into the input field in the top-right corner at runtime without editing the file.

### Switching modes

The **📄 File Scan** and **🔗 URL Scan** buttons in the header switch between the two datasets. Each mode loads its own sheet independently — you can refresh one without affecting the other. The **↺ Refresh** button always fetches data for the currently active mode.

### File Scan view

The sidebar lists versions on top and files within the selected version below. Each file shows its latest detection badge (colour-coded by severity).

| Tab | Description |
|---|---|
| **Trend** | Line chart of detection counts over time. Filter by version and/or individual file. |
| **Engines** | Heatmap of every engine's result for a selected file on a selected date. Red = flagged, greyed = N/A. |
| **Table** | All scan records for the selected version, filterable by engine. Click a row for the full engine breakdown. |
| **Finder** | Search across all versions, engines, and a custom date range simultaneously. |
| **History** | All detection jumps of ±5 or more across all versions — sorted newest first. ▲ red = increase, ▼ green = decrease. Click a row to inspect that date's engine results. |

### URL Scan view

The sidebar lists labels split into two groups:

- **Domains** — labels that contain a recognised TLD (`.com`, `.net`, `.org`, `.sg`, `.io`, etc.)
- **Subdomains** — labels without a TLD (internal names, aliases, descriptive labels)

Both groups are scrollable. The URLs for the selected label are listed below.

| Tab | Description |
|---|---|
| **Trend** | Line chart of detection counts over time per URL/label series. |
| **Engines** | Heatmap per URL and date. URLs display without the `https://` prefix for readability. |
| **Table** | All scan records for the selected label, filterable by engine. |
| **Finder** | Cross-label, cross-engine search with date range. |
| **History** | Detection jumps of ±5 or more across all labels. Same colour-coded jump badges as file scan. |

### Detection badge colours (both views)

| Badge | Meaning |
|---|---|
| 🟥 Red number | Detections > 5 |
| 🟨 Amber number | Detections 1–5 |
| 🟩 Green `0` | Clean — zero detections |
| 🟦 Blue `NOT FOUND` | URL/file not yet indexed on VirusTotal |
| Grey `SKIPPED` | All API attempts failed during the run |

---

## Google Drive Folder Layout

```
My Drive/
└── VT Results/                          
    ├── VT_MasterTracking        ← Google Sheet (file scan, auto-created)
    ├── VT_URL_MasterTracking    ← Google Sheet (URL scan, auto-created)
    ├── VTLog.txt                ← file scan run log
    └── VTURLLog.txt             ← URL scan run log

└── VT URL Raw Data/                     
    └── ddMMyyyy_Label_VTURLResult.txt   ← raw JSON per URL per run

(separate folder configured in VT_CheckDetections.ps1)
└── VT Raw Data/
    └── ddMMyyyy_FileName_VirusTotalResult.txt
```

---

## Rate Limits & Scheduling

The free VirusTotal API allows **4 requests per minute** and **500 requests per day**.

Both scripts are built with this in mind:
- 2-second pause between every request (~30 req/min ceiling, well under the limit)
- 30-second pause every 10 requests as an additional checkpoint
- 429 responses trigger a 6–10 minute backoff automatically

**Recommended scheduling** — run each script once daily using Windows Task Scheduler:

1. Open Task Scheduler → Create Basic Task
2. Trigger: Daily at your preferred time
3. Action: Start a program
   - Program: `powershell.exe`
   - Arguments: `-NonInteractive -ExecutionPolicy Bypass -File "C:\Users\YOU\Downloads\VT_PS_Scanner\VT_CheckDetections.ps1"`
4. Repeat for `VT_CheckURLs.ps1`, staggered by at least 30 minutes if your combined CSV is large

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `ERROR: Input CSV not found` | CSV missing or wrong path | Check `$baseDir` and confirm the CSV filename matches exactly |
| `Upload FAILED` | Apps Script URL not set or wrong | Confirm `$appsScriptWebAppUrl` is the deployed web app URL, not the editor URL |
| `NOT FOUND` for all entries | Wrong API key | Double-check `$apiKey` in the script |
| Dashboard shows "Load failed" | Apps Script access not set to Anyone | Redeploy with **Who has access: Anyone** |
| Dashboard shows "Sheet not found" | Sheet hasn't been created yet | Run the PS script at least once to create it |
| All detections show `SKIPPED` | Rate limited during run | Re-run the script; already-processed entries are skipped automatically |
| URL scan returns 404 for valid URLs | URL not yet submitted to VT | The free API only returns results for URLs already in VT's database; a 404 means it hasn't been scanned before |
| History tab shows no jumps | Fewer than 2 scan dates per file/URL | The jump comparison needs at least two data points per entry — run the script on a second day |
