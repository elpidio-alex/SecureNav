<#
.SYNOPSIS
    Installe SecureNav comme service Windows (PowerShell en administrateur).

.DESCRIPTION
    Prérequis : Python 3.11+ installé « pour tous les utilisateurs », et le
    dossier Server copié à son emplacement définitif avec son fichier .env.
    Le script est relançable : il ne remplace ni les clés, ni la configuration.

.EXAMPLE
    .\deploy\install.ps1 -AllowFrom 10.0.0.0/8
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$Python = 'python',
    # Adresses autorisées par le pare-feu. Sans ce paramètre, aucune règle n'est créée.
    [string[]]$AllowFrom
)

$ErrorActionPreference = 'Stop'
# Lancé avec « powershell -File », une liste arrive en un seul texte.
$AllowFrom = @($AllowFrom -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$root = Split-Path -Parent $PSScriptRoot
$service = 'SecureNavMiddleware'
$account = "NT SERVICE\$service"
$venvPython = Join-Path $root 'venv\Scripts\python.exe'

function Invoke-Native {
    param([string]$File, [string[]]$Arguments)
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Échec ($LASTEXITCODE) : $File $($Arguments -join ' ')" }
}

Set-Location $root
if (-not (Test-Path '.env')) { throw 'Copiez .env.example vers .env et complétez-le.' }

if (-not (Test-Path $venvPython)) { Invoke-Native $Python @('-m', 'venv', 'venv') }
$base = & $venvPython -c 'import sys; print(sys.base_prefix)'
if ($base -like "$env:SystemDrive\Users\*") {
    throw "Python est installé pour un seul utilisateur ($base) : le service n'y aurait pas accès. Réinstallez-le pour tous les utilisateurs, puis supprimez le dossier venv."
}
Invoke-Native $venvPython @('-m', 'pip', 'install', '--quiet', '-r', 'requirements.txt')

# Valide la configuration avant de toucher au système.
# Pas de guillemets doubles dans ce code : PowerShell 5.1 les supprimerait.
$check = 'from middleware.config.settings import Settings; s = Settings.load(); print(s.port, s.kms_mode, s.private_key_path.is_file(), s.log_dir, sep=chr(124))'
$values = & $venvPython -c $check
if ($LASTEXITCODE -ne 0) { throw 'Le fichier .env est refusé (détail ci-dessus).' }
$port, $kmsMode, $hasKey, $logDir = $values -split '\|'
if ($kmsMode -eq 'local' -and $hasKey -ne 'True') {
    throw 'Clé RSA absente : lancez venv\Scripts\python.exe generate_keys.py'
}

if (Get-Service $service -ErrorAction SilentlyContinue) { Stop-Service $service }

# pythonservice.exe est lancé depuis venv\ et doit y trouver les DLL de Python,
# absentes d'un environnement virtuel.
Copy-Item (Join-Path $base 'python3*.dll'), (Join-Path $base 'vcruntime140*.dll') 'venv' -Force
Copy-Item 'venv\Lib\site-packages\pywin32_system32\pywintypes*.dll' 'venv' -Force

if (Get-Service $service -ErrorAction SilentlyContinue) {
    Invoke-Native $venvPython @('middleware_service.py', '--startup', 'auto', 'update')
} else {
    Invoke-Native $venvPython @('middleware_service.py', '--startup', 'auto', 'install')
}

# Compte virtuel sans privilège, au lieu de LocalSystem.
Invoke-Native 'sc.exe' @('config', $service, 'obj=', $account)
# Relance aussi quand le service s'arrête de lui-même sur une erreur.
Invoke-Native 'sc.exe' @('failureflag', $service, '1')
Invoke-Native 'sc.exe' @('failure', $service, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000')

# Lecture seule sur le code et les clés, écriture sur les seuls journaux.
# S-1-5-18 = SYSTEM, S-1-5-32-544 = Administrateurs (indépendant de la langue).
New-Item -ItemType Directory -Force $logDir | Out-Null
Invoke-Native 'icacls.exe' @($root, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "${account}:(OI)(CI)RX", '/Q')
Invoke-Native 'icacls.exe' @($logDir, '/grant:r', "${account}:(OI)(CI)M", '/Q')

if ($AllowFrom) {
    Get-NetFirewallRule -Name $service -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -Name $service -DisplayName 'SecureNav Middleware' -Direction Inbound `
        -Protocol TCP -LocalPort $port -RemoteAddress $AllowFrom -Action Allow | Out-Null
}

Start-Service $service
Start-Sleep -Seconds 3
if ((Get-Service $service).Status -ne 'Running') {
    throw "Le service s'est arrêté : consultez le journal d'événements Application."
}
Write-Host "SecureNav fonctionne sur le port $port."
