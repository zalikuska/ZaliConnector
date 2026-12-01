# ZaliConnector: включить OpenSSH Server. Сначала штатный пакет Windows, при неудаче -
# офлайн-установщик с сервера zc. Коды выхода: 0 готово, 2 нужны права администратора, 1 ошибка.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
function Say($m) { Write-Host "[zc ssh] $m" }

function Get-Sshd { Get-Service -Name sshd -ErrorAction SilentlyContinue }

function Enable-Sshd {
    Set-Service -Name sshd -StartupType Automatic
    if ((Get-Sshd).Status -ne 'Running') { Start-Service sshd }
    try {
        if (-not (Get-NetFirewallRule -Name 'zc-sshd-in' -ErrorAction SilentlyContinue)) {
            $any = Get-NetFirewallRule -DisplayName 'OpenSSH*' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' }
            if (-not $any) {
                New-NetFirewallRule -Name 'zc-sshd-in' -DisplayName 'OpenSSH Server (zc)' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow | Out-Null
                Say 'firewall rule added: TCP 22'
            }
        }
    } catch { Say "firewall: $($_.Exception.Message)" }
}

$svc = Get-Sshd
if ($svc -and $svc.Status -eq 'Running') { Say 'sshd is already running'; exit 0 }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Say 'administrator rights are required to enable sshd'; exit 2 }

try {
    if (-not $svc) {
        Say 'step 1: enabling the OpenSSH Server package (Windows capability)...'
        try { Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null }
        catch { Say "package install failed: $($_.Exception.Message)" }
        $svc = Get-Sshd
    }
    if (-not $svc) {
        $base = $env:ZC_OPENSSH_URL
        Say "step 2: offline installer from $base"
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('zc-ssh-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp | Out-Null
        try {
            $zip = Join-Path $tmp 'openssh.zip'
            Invoke-WebRequest -UseBasicParsing -Uri "$base/OpenSSH-Win64.zip" -OutFile $zip
            $sha = (Invoke-WebRequest -UseBasicParsing -Uri "$base/OpenSSH-Win64.zip.sha256").Content
            if ($sha -is [byte[]]) { $sha = [Text.Encoding]::ASCII.GetString($sha) }
            $want = ($sha.Trim() -split '\s+')[0].ToLower()
            $got = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLower()
            if ($got -ne $want) { throw 'checksum mismatch' }
            Expand-Archive -Path $zip -DestinationPath $tmp -Force
            $src = Get-ChildItem -Path $tmp -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'install-sshd.ps1') } | Select-Object -First 1
            if (-not $src) { throw 'install-sshd.ps1 not found in archive' }
            $dest = Join-Path $env:ProgramFiles 'OpenSSH'
            if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
            Copy-Item -Recurse -Path $src.FullName -Destination $dest
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dest 'install-sshd.ps1') | Out-Host
        } finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
        $svc = Get-Sshd
    }
    if (-not $svc) { throw 'sshd service was not installed' }
    Enable-Sshd
    Say 'sshd is running (port 22)'
    exit 0
} catch {
    Say "failed: $($_.Exception.Message)"
    exit 1
}
