# run_full_load.ps1  -  lance: (reprise du chargement) -> verification du nombre -> index
# usage (dans D:\projet_bigdata, venv active):
#   powershell -ExecutionPolicy Bypass -File .\run_full_load.ps1
$ErrorActionPreference = "Continue"
$expected = 325309946
$log = "reports\full_load_log.txt"
New-Item -ItemType Directory -Force -Path reports | Out-Null
function Log($msg, $color = "White") {
    $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $msg
    Write-Host $line -ForegroundColor $color
    Add-Content -Path $log -Value $line
}

# 0. pas de veille pendant l'execution
powercfg /change standby-timeout-ac 0 | Out-Null
powercfg /change hibernate-timeout-ac 0 | Out-Null

# 1. mongo doit tourner
docker compose up -d mongodb
Start-Sleep -Seconds 10

# 2. on retire la marque "fini" des 4 captures incompletes (sans effet si deja retiree)

# 3. chargement (sans index, avec reprise)
Log "step 1/3: loading (no indexes)"
python -u src/MongoDB/03_mongo_load.py --no-indexes --skip-done
if ($LASTEXITCODE -ne 0) { Log "LOAD FAILED (exit code $LASTEXITCODE). Relance ce script pour reprendre." "Red"; exit 1 }

# 4. verification du nombre de documents
Log "step 2/3: checking document count"
$out = docker exec iot23_mongo mongosh iot23 --quiet --eval "print(db.flows.estimatedDocumentCount())"
$count = [int64](($out | Select-Object -Last 1).ToString().Trim())
Log "documents in flows: $count (expected $expected)"
if ([math]::Abs($count - $expected) -gt 5000) {
    Log "COUNT MISMATCH - indexes NOT built. Verifie, puis relance le script." "Red"
    exit 2
}

# 5. index
Log "step 3/3: building indexes (long)"
python -u src/MongoDB/03_mongo_load.py --indexes-only
if ($LASTEXITCODE -ne 0) { Log "INDEX BUILD FAILED (exit code $LASTEXITCODE)" "Red"; exit 3 }

Log "Task completed successfully." "Green"
