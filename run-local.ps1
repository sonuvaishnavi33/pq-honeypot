# Runs the honeypot on this PC without Docker, against a locally installed MySQL 8.x.
# First run mysql-setup.sql once in MySQL Workbench. Then, from this folder:
#   powershell -ExecutionPolicy Bypass -File .\run-local.ps1
param(
  [string]$DbUser = "honeypot_app",
  [string]$DbHost = "localhost",
  [int]$DbPort = 3305,   # your MySQL 8.0 install listens on 3305
  [int]$Port = 8080
)

if (-not $env:DB_PASS) {
  $secure = Read-Host "MySQL password for '$DbUser'" -AsSecureString
  $env:DB_PASS = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
}
$env:DB_USER = $DbUser
$env:DB_URL = "jdbc:mysql://${DbHost}:${DbPort}/honeypot_db?createDatabaseIfNotExist=true"
$env:PORT = "$Port"
if (-not $env:APP_PSK) { $env:APP_PSK = "local-demo-psk-" + [guid]::NewGuid().ToString("N") }
$env:PQH_INTEGRITY_MODE = "CHAIN"   # FULL mode needs an ML-DSA key pair; CHAIN needs none
$env:DEMO_MODE = "true"

Write-Host ""
Write-Host "Starting honeypot on http://localhost:$Port  (MySQL ${DbHost}:${DbPort}/honeypot_db)" -ForegroundColor Cyan
Write-Host "  Employee portal : http://localhost:$Port/portal.html"
Write-Host "  Attack monitor  : http://localhost:$Port/soc.html"
Write-Host "  Evidence view   : http://localhost:$Port/"
Write-Host ""
mvn -q spring-boot:run "-Dspring-boot.run.profiles=honeypot"
