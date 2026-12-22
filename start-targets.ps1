# Starts Juice Shop (port 3000) and DVWA (port 8080), both on this computer only.
$tools = Join-Path $PSScriptRoot 'tools'
$data = "$env:LOCALAPPDATA\attacktree-db"   # outside OneDrive: syncing a live database can corrupt it
$maria = (Get-ChildItem "$tools\mariadb\*\bin" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
if (-not $maria) { $maria = (Resolve-Path "$tools\mariadb\*\bin").Path }

if (-not (Test-Path "$data\mysql")) { & "$maria\mariadb-install-db.exe" "--datadir=$data" | Out-Null }
Start-Process "$maria\mariadbd.exe" -WindowStyle Hidden -ArgumentList "--datadir=`"$data`"", '--bind-address=127.0.0.1', '--port=3306'
Start-Sleep -Seconds 6
$sql = "CREATE DATABASE IF NOT EXISTS dvwa; CREATE USER IF NOT EXISTS 'dvwa'@'localhost' IDENTIFIED BY 'p@ssw0rd'; CREATE USER IF NOT EXISTS 'dvwa'@'127.0.0.1' IDENTIFIED BY 'p@ssw0rd'; GRANT ALL ON dvwa.* TO 'dvwa'@'localhost'; GRANT ALL ON dvwa.* TO 'dvwa'@'127.0.0.1';"
& "$maria\mariadb.exe" -u root -e $sql

$config = "$tools\dvwa\config\config.inc.php"
if (-not (Test-Path $config)) { Copy-Item "$config.dist" $config }

$php = "$tools\php"
$phpArgs = '-n', '-d', "extension_dir=`"$php\ext`"", '-d', 'extension=mysqli', '-d', 'extension=pdo_mysql',
    '-d', 'extension=gd', '-d', 'extension=mbstring', '-S', '127.0.0.1:8080', '-t', "`"$tools\dvwa`""
Start-Process "$php\php.exe" -WindowStyle Hidden -ArgumentList $phpArgs

$juice = (Resolve-Path "$tools\juice-shop\juice-shop_*").Path
$preload = "$tools\localhost-only.js" -replace '\\', '/'
$env:NODE_OPTIONS = "--require `"$preload`""
Start-Process node -WindowStyle Hidden -WorkingDirectory $juice -ArgumentList 'build/app'
$env:NODE_OPTIONS = $null

Write-Host 'Juice Shop: http://127.0.0.1:3000'
Write-Host 'DVWA:       http://127.0.0.1:8080/setup.php  (click Create / Reset Database once; login admin / password)'
