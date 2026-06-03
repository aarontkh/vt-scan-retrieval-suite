# VT_CheckURLs.ps1 -- VirusTotal URL Scanner
# Reads URLs from a CSV and retrieves VirusTotal scan results,
# saving raw JSON responses as .txt files in "VT URL Raw Data".
#
# Expected CSV columns:
#   Label  - friendly name / identifier (used in filenames & tracking)
#   URL    - the full URL to look up  (e.g. https://example.com/path)
#
# ── Configuration ─────────────────────────────────────────────────────────────
$baseDir             = "$env:USERPROFILE\Downloads\VT_PS_Scanner"
$csvFilePath         = "$baseDir\VT_URLs.csv"
$logFilePath         = "$baseDir\VTURLLog.txt"
$masterCsvPath       = "$baseDir\VT_URL_MasterTracking.csv"
$rawDataDir          = "$baseDir\VT URL Raw Data"
$appsScriptWebAppUrl = "https://script.google.com/macros/s/AKfycbw-QN6_UygJWDjLri5HaYOkqBPd3FARiN6iPrhh4CApBq5jb3CDa6DZpen2bjNGBkVOrw/exec"
$apiKey              = "REPLACE_WITH_YOUR_VIRUSTOTAL_API_KEY"
$headers             = @{ "x-apikey" = $apiKey }
$driveFolderMain     = "YOUR_MAIN_DRIVE_FOLDER_ID"   # CSV + log
$driveFolderRawData  = "YOUR_RAW_DATA_FOLDER_ID"   # raw .txt files
# ── End configuration ─────────────────────────────────────────────────────────

$skippedEntries = @()
$fixedColumns   = @("Label","URL","Date","TotalDetections","RawDataFile")

foreach ($dir in @($baseDir, $rawDataDir)) {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
}

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

function Log-Message {
    param([string]$message)
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $message"
    Write-Host $entry
    Add-Content -Path $logFilePath -Value $entry -Force
}

# VirusTotal URL lookup uses a base64url-encoded URL (no padding) as the ID.
function Get-VTUrlId {
    param([string]$url)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($url)
    $b64   = [Convert]::ToBase64String($bytes)
    return $b64.Replace('+', '-').Replace('/', '_').TrimEnd('=')
}

function Save-RawJson {
    param([string]$label, [object]$responseObject)
    $safeLabel = $label -replace '[\\/:*?"<>|]', '_'
    $txtName   = "$(Get-Date -Format 'ddMMyyyy')_${safeLabel}_VTURLResult.txt"
    $responseObject | ConvertTo-Json -Depth 20 |
        Out-File -FilePath (Join-Path $rawDataDir $txtName) -Encoding UTF8 -Force
    Log-Message "Raw JSON saved: $txtName"
    return $txtName
}

function Get-AllEngineColumns {
    $list = New-Object 'System.Collections.Generic.List[string]'
    if (Test-Path $masterCsvPath) {
        $hdrs = (Get-Content $masterCsvPath -First 1) -split ',' |
                ForEach-Object { $_ -replace '^"', '' -replace '"$', '' }
        foreach ($h in $hdrs) {
            if ($h -and ($h -notin $fixedColumns)) { $list.Add($h) }
        }
    }
    return ,$list
}

function Update-MasterCSV {
    param(
        [string]$label, [string]$url,
        [string]$date,  [string]$totalDetections,
        [hashtable]$engineResults, [string]$rawDataFile
    )

    $rows            = New-Object 'System.Collections.Generic.List[hashtable]'
    $knownEngineCols = Get-AllEngineColumns

    if (Test-Path $masterCsvPath) {
        Import-Csv -Path $masterCsvPath | ForEach-Object {
            $ht = @{}
            $_.PSObject.Properties | ForEach-Object { $ht[$_.Name] = $_.Value }
            $rows.Add($ht)
        }
    }

    foreach ($eng in $engineResults.Keys) {
        if ($eng -notin $knownEngineCols) { $knownEngineCols.Add($eng) }
    }

    $targetRow = $rows | Where-Object {
        $_["Label"] -eq $label -and $_["URL"] -eq $url -and $_["Date"] -eq $date
    } | Select-Object -First 1

    if (-not $targetRow) {
        $targetRow = @{}
        $rows.Add($targetRow)
    }

    $targetRow["Label"]           = $label
    $targetRow["URL"]             = $url
    $targetRow["Date"]            = $date
    $targetRow["TotalDetections"] = $totalDetections
    $targetRow["RawDataFile"]     = $rawDataFile
    foreach ($eng in $engineResults.Keys) { $targetRow[$eng] = $engineResults[$eng] }

    $allCols = New-Object 'System.Collections.Generic.List[string]'
    $fixedColumns | ForEach-Object { $allCols.Add($_) }
    $knownEngineCols | Sort-Object | ForEach-Object { if ($_ -notin $allCols) { $allCols.Add($_) } }

    $outputRows = foreach ($r in $rows) {
        $obj = [ordered]@{}
        foreach ($col in $allCols) { $obj[$col] = if ($r.ContainsKey($col)) { $r[$col] } else { "" } }
        [PSCustomObject]$obj
    }

    $outputRows | Sort-Object Label, Date |
        Export-Csv -Path $masterCsvPath -NoTypeInformation -Force
}

function Is-URLProcessedToday {
    param([string]$label, [string]$url, [string]$dateOnly)
    if (Test-Path $masterCsvPath) {
        $hit = Import-Csv -Path $masterCsvPath | Where-Object {
            $_.Label           -eq $label    -and
            $_.URL             -eq $url      -and
            $_.Date            -eq $dateOnly -and
            $_.TotalDetections -notin @("SKIPPED", "", "NOT_FOUND") -and
            $null -ne $_.TotalDetections
        }
        if ($hit) { return $true }
    }
    return $false
}

# ─────────────────────────────────────────────────────────────────────────────
# Core processing function
# ─────────────────────────────────────────────────────────────────────────────

function Process-SingleURL {
    param([PSCustomObject]$entry, [string]$dateOnly, [bool]$isRetry = $false)

    $label = $entry.Label
    $url   = $entry.URL
    $pfx   = if ($isRetry) { "[RETRY] " } else { "" }

    if (-not $isRetry -and (Is-URLProcessedToday -label $label -url $url -dateOnly $dateOnly)) {
        Log-Message "${pfx}$label already processed today - skipping."
        return $true
    }

    $urlId  = Get-VTUrlId -url $url
    $apiUri = "https://www.virustotal.com/api/v3/urls/$urlId"

    Log-Message "${pfx}Querying VT: $label  [$url]"
    $attempt = 0
    $success = $false

    while (-not $success -and $attempt -lt 3) {

        $resp = $null
        try {
            $attempt++
            $resp = Invoke-RestMethod -Uri $apiUri -Method Get -Headers $headers
            Log-Message "${pfx}Response received for $label (attempt $attempt)"
        } catch {
            $statusCode = $_.Exception.Response.StatusCode.Value__
            $bodyText   = try {
                (New-Object System.IO.StreamReader(
                    $_.Exception.Response.GetResponseStream())).ReadToEnd()
            } catch { "(no body)" }

            if ($statusCode -eq 404) {
                Log-Message "${pfx}NOT FOUND in VT: $label"
                Update-MasterCSV -label $label -url $url -date $dateOnly `
                    -totalDetections "NOT_FOUND" -engineResults @{} -rawDataFile ""
                return $false
            }

            Log-Message "${pfx}Attempt $attempt failed - HTTP $statusCode : $bodyText"

            if ($attempt -lt 3) {
                $wait = if ($statusCode -eq 429) {
                    if ($attempt -eq 1) { 360 } else { 600 + (Get-Random -Minimum 0 -Maximum 120) }
                } else { 15 * $attempt + (Get-Random -Minimum 0 -Maximum 5) }
                Log-Message "${pfx}Waiting ${wait}s before retry..."
                Start-Sleep -Seconds $wait
            } else {
                Log-Message "${pfx}Max retries reached for $label."
                if (-not $isRetry) { $script:skippedEntries += $entry }
                Update-MasterCSV -label $label -url $url -date $dateOnly `
                    -totalDetections "SKIPPED" -engineResults @{} -rawDataFile ""
                return $false
            }
            continue
        }

        try {
            $rawFile  = Save-RawJson -label $label -responseObject $resp
            $stats    = $resp.data.attributes.last_analysis_stats
            $totalDet = if ($null -ne $stats.malicious) { [string]$stats.malicious } else { "0" }

            $engineResults = @{}
            $allResults    = $resp.data.attributes.last_analysis_results
            if ($null -ne $allResults) {
                $allResults.PSObject.Properties | ForEach-Object {
                    if ($null -eq $_.Value) { return }
                    $cat = if ($_.Value.PSObject.Properties["category"]) { $_.Value.category } else { "" }
                    $res = if ($_.Value.PSObject.Properties["result"])   { $_.Value.result   } else { $null }
                    $engineResults[$_.Name] = if ($cat -eq "malicious") {
                        if ([string]::IsNullOrWhiteSpace($res)) { "DETECTED" } else { [string]$res }
                    } elseif ($cat -eq "type-unsupported") { "N/A" } else { "OK" }
                }
            }

            Update-MasterCSV -label $label -url $url -date $dateOnly `
                -totalDetections $totalDet -engineResults $engineResults -rawDataFile $rawFile

            $success = $true
            Log-Message "${pfx}Done: $label (Detections: $totalDet)"
            return $true

        } catch {
            Log-Message "${pfx}ERROR processing response for $label : $_"
            Log-Message "${pfx}Stack: $($_.ScriptStackTrace)"
            Update-MasterCSV -label $label -url $url -date $dateOnly `
                -totalDetections "SKIPPED" -engineResults @{} -rawDataFile ""
            return $false
        }
    }
    return $false
}

# ─────────────────────────────────────────────────────────────────────────────
# Google Drive upload
# ─────────────────────────────────────────────────────────────────────────────

function Upload-ViaAppsScript {
    param(
        [string]$localPath,
        [string]$folderId = $driveFolderMain
    )
    if ($appsScriptWebAppUrl -like "REPLACE*") {
        Log-Message "Apps Script URL not set - skipping upload: $(Split-Path $localPath -Leaf)"
        return
    }
    if (-not (Test-Path $localPath)) {
        Log-Message "Upload skipped - file not found: $localPath"
        return
    }
    $leafName = Split-Path $localPath -Leaf
    $mime     = if ($localPath -match '\.csv$') { "text/csv" }
               elseif ($localPath -match '\.txt$') { "text/plain" }
               else { "application/octet-stream" }
    $payload  = @{
        fileName   = $leafName
        mimeType   = $mime
        folderId   = $folderId
        base64Data = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($localPath))
    } | ConvertTo-Json -Compress
    try {
        $resp = Invoke-RestMethod -Uri $appsScriptWebAppUrl -Method Post `
                    -ContentType "application/json" -Body $payload
        if ($resp.status -eq "ok") {
            Log-Message "Uploaded: $leafName -> folder $folderId (id=$($resp.fileId))"
        } else {
            Log-Message "Upload error for $leafName : $($resp.message)"
        }
    } catch {
        Log-Message "Upload FAILED: $leafName - $_"
    }
}

# =============================================================================
# MAIN
# =============================================================================
if (-not (Test-Path $csvFilePath)) {
    Log-Message "ERROR: Input CSV not found - $csvFilePath"
    exit 1
}

$urlEntries   = Import-Csv -Path $csvFilePath
$dateOnly     = Get-Date -Format "yyyy-MM-dd"
$totalCount   = $urlEntries.Count
Log-Message "=== VT_CheckURLs started - $totalCount entries | $dateOnly ==="

$processedCount = 0
foreach ($entry in $urlEntries) {
    $processedCount++
    Log-Message "--- [$processedCount/$totalCount] $($entry.Label) ---"
    Process-SingleURL -entry $entry -dateOnly $dateOnly
    if ($processedCount % 10 -eq 0) {
        Log-Message "Checkpoint - pausing 30s..."
        Start-Sleep -Seconds 30
    } else {
        Start-Sleep -Seconds 2
    }
}

if ($skippedEntries.Count -gt 0) {
    Log-Message "=== Retry Phase - $($skippedEntries.Count) URL(s) - waiting 10 min... ==="
    Start-Sleep -Seconds 600
    $retryCount = 0
    $retryOk    = 0
    foreach ($entry in $skippedEntries) {
        $retryCount++
        Log-Message "[RETRY] $retryCount/$($skippedEntries.Count)"
        if (Process-SingleURL -entry $entry -dateOnly $dateOnly -isRetry $true) { $retryOk++ }
        if ($retryCount % 5 -eq 0) { Start-Sleep -Seconds 60 } else { Start-Sleep -Seconds 5 }
    }
    Log-Message "=== Retry done - $retryOk/$($skippedEntries.Count) succeeded ==="
} else {
    Log-Message "No retries needed."
}

Log-Message "=== Uploading to Google Drive ==="
Upload-ViaAppsScript -localPath $masterCsvPath -folderId $driveFolderMain
Get-ChildItem -Path $rawDataDir -Filter "$(Get-Date -Format 'ddMMyyyy')_*_VTURLResult.txt" |
    ForEach-Object { Upload-ViaAppsScript -localPath $_.FullName -folderId $driveFolderRawData }
Upload-ViaAppsScript -localPath $logFilePath -folderId $driveFolderMain
Log-Message "=== VT_CheckURLs Completed ==="
