# VT_CheckDetections.ps1 -- VirusTotal Daily Hash Checker
# See README.txt for setup instructions.

# -- Configuration -----------------------------------------------------------
$baseDir             = "$env:USERPROFILE\Downloads\VT_PS_Scanner"
$csvFilePath         = "$baseDir\VT_SHA256.csv"
$logFilePath         = "$baseDir\VTLog.txt"
$masterCsvPath       = "$baseDir\VT_MasterTracking.csv"
$rawDataDir          = "$baseDir\VT Raw Data"
$appsScriptWebAppUrl = "https://script.google.com/macros/s/AKfycbw-QN6_UygJWDjLri5HaYOkqBPd3FARiN6iPrhh4CApBq5jb3CDa6DZpen2bjNGBkVOrw/exec"
$apiKey              = "REPLACE_WITH_YOUR_VIRUSTOTAL_API_KEY"
$headers             = @{ "x-apikey" = $apiKey }

# Google Drive folder IDs
$driveFolderMain     = "1QymMin9R790dgiux3IAx0HXvSuqkWQ0Y"   # VT Results  (CSV, log)
$driveFolderRawData  = "1Vw8wXZjuoIkccIWFXMUGMPhjlxanV9cG"   # VT Raw Data (VirusTotalResult.txt files)
# -- End configuration -------------------------------------------------------

$skippedFiles = @()
$fixedColumns = @("FileName","Version","SHA256","Date","TotalDetections","RawDataFile")

foreach ($dir in @($baseDir, $rawDataDir)) {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
}

function Log-Message {
    param([string]$message)
    $entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $message"
    Write-Host $entry
    Add-Content -Path $logFilePath -Value $entry -Force
}

function Save-RawJson {
    param([string]$fileName, [object]$responseObject)
    $safeFileName = $fileName -replace '[\\/:*?"<>|]', '_'
    $txtName      = "$(Get-Date -Format 'ddMMyyyy')_${safeFileName}_VirusTotalResult.txt"
    $responseObject | ConvertTo-Json -Depth 20 |
        Out-File -FilePath (Join-Path $rawDataDir $txtName) -Encoding UTF8 -Force
    Log-Message "Raw JSON saved: $txtName"
    return $txtName
}

function Get-AllEngineColumns {
    $list = New-Object 'System.Collections.Generic.List[string]'
    if (Test-Path $masterCsvPath) {
        $hdrs = (Get-Content $masterCsvPath -First 1) -split ',' |
                ForEach-Object { $_ -replace '^"','' -replace '"$','' }
        foreach ($h in $hdrs) {
            if ($h -and ($h -notin $fixedColumns)) { $list.Add($h) }
        }
    }
    return ,$list
}

function Update-MasterCSV {
    param(
        [string]$fileName, [string]$version, [string]$hash,
        [string]$date,     [string]$totalDetections,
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
        $_["FileName"] -eq $fileName -and $_["SHA256"] -eq $hash -and $_["Date"] -eq $date
    } | Select-Object -First 1

    if (-not $targetRow) {
        $targetRow = @{}
        $rows.Add($targetRow)
    }

    $targetRow["FileName"]        = $fileName
    $targetRow["Version"]         = $version
    $targetRow["SHA256"]          = $hash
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

    $outputRows | Sort-Object Version, FileName, Date |
        Export-Csv -Path $masterCsvPath -NoTypeInformation -Force
}

function Is-FileProcessedToday {
    param([string]$fileName, [string]$hash, [string]$dateOnly)
    if (Test-Path $masterCsvPath) {
        $hit = Import-Csv -Path $masterCsvPath | Where-Object {
            $_.FileName        -eq $fileName -and
            $_.SHA256          -eq $hash     -and
            $_.Date            -eq $dateOnly -and
            $_.TotalDetections -notin @("SKIPPED","","NOT_FOUND") -and
            $null -ne $_.TotalDetections
        }
        if ($hit) { return $true }
    }
    return $false
}

function Process-SingleFile {
    param([PSCustomObject]$entry, [string]$dateOnly, [bool]$isRetry = $false)

    $fileName = $entry.FileName
    $version  = if ($entry.PSObject.Properties["Version"]) { $entry.Version } else { "" }
    $hash     = $entry.SHA256
    $pfx      = if ($isRetry) { "[RETRY] " } else { "" }

    if (-not $isRetry -and (Is-FileProcessedToday -fileName $fileName -hash $hash -dateOnly $dateOnly)) {
        Log-Message "${pfx}$fileName already processed today - skipping."
        return $true
    }

    Log-Message "${pfx}Querying VT: $fileName ($hash)"
    $attempt = 0
    $success = $false

    while (-not $success -and $attempt -lt 3) {
        # ── Step 1: API call only ─────────────────────────────────────────────
        $resp = $null
        try {
            $attempt++
            $resp = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$hash" `
                        -Method Get -Headers $headers
            Log-Message "${pfx}Response received for $fileName (attempt $attempt)"
        } catch {
            $statusCode = $_.Exception.Response.StatusCode.Value__
            $bodyText   = try {
                (New-Object System.IO.StreamReader(
                    $_.Exception.Response.GetResponseStream())).ReadToEnd()
            } catch { "(no body)" }

            if ($statusCode -eq 404) {
                Log-Message "${pfx}NOT FOUND in VT: $fileName $version"
                Update-MasterCSV -fileName $fileName -version $version -hash $hash `
                    -date $dateOnly -totalDetections "NOT_FOUND" -engineResults @{} -rawDataFile ""
                return $false
            }

            Log-Message "${pfx}Attempt $attempt failed - HTTP $statusCode : $bodyText"

            if ($attempt -lt 3) {
                $wait = if ($statusCode -eq 429) {
                    if ($attempt -eq 1) { 360 } else { 600 + (Get-Random -Minimum 0 -Maximum 120) }
                } else { 15 * $attempt + (Get-Random -Minimum 0 -Maximum 5) }
                Log-Message "${pfx}Waiting ${wait}s..."
                Start-Sleep -Seconds $wait
            } else {
                Log-Message "${pfx}Max retries reached for $fileName."
                if (-not $isRetry) { $script:skippedFiles += $entry }
                Update-MasterCSV -fileName $fileName -version $version -hash $hash `
                    -date $dateOnly -totalDetections "SKIPPED" -engineResults @{} -rawDataFile ""
                return $false
            }
            continue
        }

        # ── Step 2: Process response and write CSV ────────────────────────────
        try {
            $rawFile  = Save-RawJson -fileName $fileName -responseObject $resp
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

            Update-MasterCSV -fileName $fileName -version $version -hash $hash `
                -date $dateOnly -totalDetections $totalDet `
                -engineResults $engineResults -rawDataFile $rawFile

            $success = $true
            Log-Message "${pfx}Done: $fileName $version (Detections: $totalDet)"
            return $true

        } catch {
            Log-Message "${pfx}ERROR processing response for $fileName : $_"
            Log-Message "${pfx}Stack: $($_.ScriptStackTrace)"
            # Do not retry on processing errors - the API call succeeded
            Update-MasterCSV -fileName $fileName -version $version -hash $hash `
                -date $dateOnly -totalDetections "SKIPPED" -engineResults @{} -rawDataFile ""
            return $false
        }
    }
    return $false
}

function Upload-ViaAppsScript {
    param(
        [string]$localPath,
        [string]$folderId = $driveFolderMain
    )
    if ($appsScriptWebAppUrl -like "REPLACE*") {
        Log-Message "Apps Script URL not set - skipping: $(Split-Path $localPath -Leaf)"
        return
    }
    if (-not (Test-Path $localPath)) {
        Log-Message "Upload skipped - not found: $localPath"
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

$hashes     = Import-Csv -Path $csvFilePath
$dateOnly   = Get-Date -Format "yyyy-MM-dd"
$totalCount = $hashes.Count
Log-Message "=== VT_CheckDetections started - $totalCount entries | $dateOnly ==="

$processedCount = 0
foreach ($entry in $hashes) {
    $processedCount++
    Log-Message "--- [$processedCount/$totalCount] $($entry.FileName) ---"
    Process-SingleFile -entry $entry -dateOnly $dateOnly
    if ($processedCount % 10 -eq 0) {
        Log-Message "Checkpoint - pausing 30s..."
        Start-Sleep -Seconds 30
    } else {
        Start-Sleep -Seconds 2
    }
}

if ($skippedFiles.Count -gt 0) {
    Log-Message "=== Retry Phase - $($skippedFiles.Count) file(s) - waiting 10 min... ==="
    Start-Sleep -Seconds 600
    $retryCount = 0
    $retryOk    = 0
    foreach ($entry in $skippedFiles) {
        $retryCount++
        Log-Message "[RETRY] $retryCount/$($skippedFiles.Count)"
        if (Process-SingleFile -entry $entry -dateOnly $dateOnly -isRetry $true) { $retryOk++ }
        if ($retryCount % 5 -eq 0) { Start-Sleep -Seconds 60 } else { Start-Sleep -Seconds 5 }
    }
    Log-Message "=== Retry done - $retryOk/$($skippedFiles.Count) succeeded ==="
} else {
    Log-Message "No retries needed."
}

Log-Message "=== Uploading to Google Drive ==="
Upload-ViaAppsScript -localPath $masterCsvPath  -folderId $driveFolderMain
Get-ChildItem -Path $rawDataDir -Filter "$(Get-Date -Format 'ddMMyyyy')_*_VirusTotalResult.txt" |
    ForEach-Object { Upload-ViaAppsScript -localPath $_.FullName -folderId $driveFolderRawData }
Upload-ViaAppsScript -localPath $logFilePath    -folderId $driveFolderMain
Log-Message "=== VT_CheckDetections Completed ==="