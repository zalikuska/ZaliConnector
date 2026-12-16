# ZaliConnector (zc): one-line install for Windows PowerShell, no compilation.
#
#   irm https://zc.zalikus.org/install.ps1 | iex
#   $env:ZC_RELAY_TOKEN = 'your-token'; irm https://zc.zalikus.org/install.ps1 | iex
#
# Variables:
#   ZC_SSH_KEY       your public ssh key (one line): added to authorized_keys (admins: run PowerShell as Administrator)
#   ZC_RELAY_TOKEN   relay token: saved to %APPDATA%\zc\config (then no flags are needed)
#   ZC_REPO          owner/repo: download from GitHub Releases instead of zc.zalikus.org
#   ZC_BASE_URL      any directory with zc-x86_64-pc-windows-msvc.zip (own mirror)
#   ZC_VERSION       version, e.g. v0.1.3 (default: latest)
#   ZC_INSTALL_DIR   where to install (default: %LOCALAPPDATA%\zc\bin)
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    # Windows PowerShell 5.1 needs TLS 1.2 enabled explicitly
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

    $target = 'x86_64-pc-windows-msvc'   # ARM64 Windows runs this build via emulation
    $version = $env:ZC_VERSION

    if ($env:ZC_BASE_URL) {
        $base = $env:ZC_BASE_URL
    } elseif ($env:ZC_REPO) {
        if ($version) { $base = "https://github.com/$($env:ZC_REPO)/releases/download/$version" }
        else { $base = "https://github.com/$($env:ZC_REPO)/releases/latest/download" }
    } else {
        if (-not $version) { $version = 'latest' }
        $base = "https://zc.zalikus.org/$version"
    }

    if ($env:ZC_INSTALL_DIR) { $dir = $env:ZC_INSTALL_DIR }
    else { $dir = Join-Path $env:LOCALAPPDATA 'zc\bin' }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("zc-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        Write-Host "-> ZaliConnector: downloading zc-$target"
        $zip = Join-Path $tmp 'zc.zip'
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/zc-$target.zip" -OutFile $zip
        } catch {
            throw "download failed: $base/zc-$target.zip ($($_.Exception.Message))"
        }

        # checksum, if published next to the archive
        $want = $null
        try {
            $sha = (Invoke-WebRequest -UseBasicParsing -Uri "$base/zc-$target.zip.sha256").Content
            if ($sha -is [byte[]]) { $sha = [Text.Encoding]::ASCII.GetString($sha) }
            $want = ($sha.Trim() -split '\s+')[0].ToLower()
        } catch {}
        if ($want) {
            $got = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLower()
            if ($got -ne $want) { throw 'checksum mismatch' }
        }

        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $exe = Join-Path $dir 'zc.exe'
        # A running zc.exe / zcw.exe cannot be overwritten, but it can be renamed: move it aside first.
        foreach ($name in 'zc.exe', 'zcw.exe') {
            $src = Join-Path $tmp $name
            if (-not (Test-Path $src)) { continue }   # zcw.exe: not in older releases
            $dst = Join-Path $dir $name
            Remove-Item -Path "$dst.old*" -Force -ErrorAction SilentlyContinue   # leftovers of earlier updates
            $old = $null
            if (Test-Path $dst) {
                $old = "$dst.old-" + [guid]::NewGuid().ToString('N')
                Move-Item -Path $dst -Destination $old
            }
            try {
                Copy-Item -Path $src -Destination $dst -Force
            } catch {
                if ($old) { Move-Item -Path $old -Destination $dst -Force }
                throw
            }
        }
        $service = Test-Path (Join-Path $env:LOCALAPPDATA 'zc\service.args')
        if (-not $service -and (Get-Process -Name zc -ErrorAction SilentlyContinue)) {
            Write-Host '! zc is still running the previous version: restart it (e.g. zc host) to use the new one'
        }

        $ver = & $exe --version
        Write-Host "OK installed: $exe ($ver)"

        # add to the user's PATH (persistent) and to this session
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $parts = @(); if ($userPath) { $parts = $userPath -split ';' | Where-Object { $_ } }
        if ($parts -notcontains $dir) {
            [Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'User')
            Write-Host "OK added to PATH: $dir (new terminals will see zc)"
        }
        if (($env:Path -split ';') -notcontains $dir) { $env:Path = "$env:Path;$dir" }

        if ($env:ZC_RELAY_TOKEN) {
            & $exe config --token $env:ZC_RELAY_TOKEN | Out-Null
            Write-Host 'OK relay token saved'
        }

        if ($env:ZC_SSH_KEY) {
            try { & $exe authorize $env:ZC_SSH_KEY } catch { Write-Host "! ssh key not added: $($_.Exception.Message)" }
        }

        Write-Host ''
        Write-Host 'Next:  zc host           - on the machine you want to open'
        Write-Host '       zc connect zc1-.. - on the client'

        # last: if this runs inside a session of the service itself, the restart ends that session
        if ($service) {
            Write-Host '-> restarting the background service on the new version'
            & $exe service restart
        }
    }
    finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}
