# aig installer for Windows (PowerShell, normal user, not as administrator).
#
#   irm https://raw.githubusercontent.com/jonibekk/aig/main/install.ps1 | iex
#
# Downloads the prebuilt aig.exe from the GitHub release, checks its SHA-256,
# then runs `aig install` (which copies it to %USERPROFILE%\.aiguard\bin, puts it
# on your PATH and sets everything up). Run it again to update.
#
# Options (environment variables):
#   $env:AIG_VERSION = 'v0.4.0'     a specific release instead of the latest
#   $env:AIG_DOWNLOAD_URL = '...'   another place that hosts the same files (an internal mirror)

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'   # makes Invoke-WebRequest much faster on PowerShell 5
    $repo = 'jonibekk/aig'

    if (-not [Environment]::Is64BitOperatingSystem) { throw 'aig needs 64-bit Windows' }
    $asset = 'aig-windows-x86_64.exe'   # also runs on Windows on ARM, through x64 emulation

    $version = if ($env:AIG_VERSION) { $env:AIG_VERSION } else { 'latest' }
    $base = if ($env:AIG_DOWNLOAD_URL) { $env:AIG_DOWNLOAD_URL.TrimEnd('/') }
            elseif ($version -eq 'latest') { "https://github.com/$repo/releases/latest/download" }
            else { "https://github.com/$repo/releases/download/$version" }

    # An earlier aig install whose daemon is stopped would break the download.
    if ($env:HTTPS_PROXY -like '*127.0.0.1:8788*') { Remove-Item Env:HTTPS_PROXY -ErrorAction SilentlyContinue }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('aig-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $exe = Join-Path $tmp 'aig.exe'
        $sums = Join-Path $tmp 'SHA256SUMS'
        Write-Host "aig: downloading $asset ($version)"
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $exe
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums

        $expected = Get-Content $sums | ForEach-Object {
            $p = $_ -split '\s+'
            if ($p.Count -ge 2 -and $p[1].TrimStart('*') -eq $asset) { $p[0].ToLower() }
        } | Select-Object -First 1
        if (-not $expected) { throw "no checksum for $asset in SHA256SUMS" }
        $actual = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLower()
        if ($expected -ne $actual) { throw "checksum mismatch for ${asset}: the download is corrupt or was tampered with" }
        Write-Host 'aig: checksum ok'

        & $exe install
        if ($LASTEXITCODE -ne 0) { throw "aig install failed (exit code $LASTEXITCODE)" }
        Write-Host ''
        Write-Host 'aig is installed. Close this window, open a new PowerShell and run: aig status' -ForegroundColor Green
    }
    finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}
