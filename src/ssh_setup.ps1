# ZaliConnector: enable OpenSSH Server. First the built-in Windows package, if that fails -
# the offline installer from the zc server. Exit codes: 0 ok, 2 administrator rights needed, 1 error.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
function Say($m) { Write-Host "[zc ssh] $m" }

function Get-Sshd { Get-Service -Name sshd -ErrorAction SilentlyContinue }

function Enable-Sshd {
    Set-Service -Name sshd -StartupType Automatic
    if ((Get-Sshd).Status -ne 'Running') { Start-Service sshd }   # first start creates sshd_config
    # sshd listens on localhost only: it is reachable through the zc tunnel (zc connect CODE -L 2222:22),
    # and not from the network, so no brute-force on port 22.
    $cfg = Join-Path $env:ProgramData 'ssh\sshd_config'
    if (Test-Path $cfg) {
        $text = [IO.File]::ReadAllText($cfg)
        if ($text -notmatch '(?im)^\s*ListenAddress\s') {
            $text = "# zc: reachable only through the zc tunnel (remove this line for LAN access)`r`nListenAddress 127.0.0.1`r`n" + $text
            [IO.File]::WriteAllText($cfg, $text, (New-Object Text.UTF8Encoding $false))
            Restart-Service sshd
            Say 'sshd listens on 127.0.0.1 only (use: zc connect CODE -L 2222:22)'
        }
    } else { Say 'sshd_config not found, left default (listens on all addresses)' }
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
    Say 'sshd is running'
    exit 0
} catch {
    Say "failed: $($_.Exception.Message)"
    exit 1
}
