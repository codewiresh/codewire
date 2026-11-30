# Install cw for Windows from releases.codewire.sh with only stock Windows
# tools: PowerShell 5.1 or later. This first download trusts HTTPS to
# releases.codewire.sh: the archive must match the SHA-256 that the release's
# SHA256SUMS.windows lists for cw-<version>-windows-amd64.zip, the same check
# apps/cli/install.sh makes on macOS and Linux.
#
# Usage:
#   irm https://codewire.sh/install.ps1 | iex
#   & ([scriptblock]::Create((irm https://codewire.sh/install.ps1))) -Version v1.2.3
#
# With `irm | iex` no parameters can be passed; CW_INSTALL_VERSION and
# CW_INSTALL_DIR set them instead.
#
# Native cw.exe runs every --cloud command. --local commands run Linux cw
# inside WSL2, which cw.exe delegates to; see the note printed at the end.
#
# Everything runs from Install-Cw, called on the last line, so a truncated
# download of this script does nothing.

[CmdletBinding()]
param(
    [string]$Version = $env:CW_INSTALL_VERSION,
    [string]$InstallDir = $env:CW_INSTALL_DIR,
    [switch]$NoModifyPath
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# Empty under `irm | iex`, where an `exit` would close the user's shell.
$script:CwRunAsFile = -not [string]::IsNullOrEmpty($PSCommandPath)

$script:CwOrigin = 'https://releases.codewire.sh/'
$script:CwMaxDocument = 65536
$script:CwMaxArchive = 268435456
$script:CwMinExecutable = 64
$script:CwTagPattern = '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'

function Stop-CwInstall([string]$Reason) {
    throw "cw install: REJECT $Reason"
}

function Test-CwTag([string]$Tag) {
    return ($null -ne $Tag) -and ($Tag.Length -le 64) -and ($Tag -cmatch $script:CwTagPattern)
}

# The release target for this Windows machine. Windows on Arm runs the x64
# build under emulation until a native arm64 build ships.
function Get-CwTarget {
    $arch = $env:PROCESSOR_ARCHITEW6432
    if ([string]::IsNullOrEmpty($arch)) { $arch = $env:PROCESSOR_ARCHITECTURE }
    switch ($arch) {
        'AMD64' { return 'windows-amd64' }
        'ARM64' { return 'windows-amd64' }
        default { Stop-CwInstall "no cw release for Windows on $arch" }
    }
}

function Get-CwAssetName([string]$Tag, [string]$Target) {
    return "cw-$Tag-$Target.zip"
}

# The one digest SHA256SUMS lists for $Asset, or a refusal.
function Get-CwListedDigest([string]$Sums, [string]$Asset) {
    $digests = @()
    foreach ($line in ($Sums -split "`n")) {
        $fields = @($line.Trim() -split '\s+' | Where-Object { $_ -ne '' })
        if ($fields.Count -eq 2 -and $fields[1] -ceq $Asset) {
            $digests += $fields[0]
        }
    }
    if ($digests.Count -ne 1 -or $digests[0] -cnotmatch '^[0-9a-f]{64}$') {
        Stop-CwInstall "SHA256SUMS does not list exactly one $Asset"
    }
    return $digests[0]
}

# The release tag the stable channel names.
function Get-CwChannelTag([string]$Channel) {
    $tags = @([regex]::Matches($Channel, '"release_tag"\s*:\s*"([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
    if ($tags.Count -ne 1 -or -not (Test-CwTag $tags[0])) {
        Stop-CwInstall 'the stable channel does not name one release tag'
    }
    return $tags[0]
}

# Exactly one 200 answer from the release origin, no redirect, at most $Cap
# bytes, written to $OutFile.
function Invoke-CwFetch([string]$Key, [string]$OutFile, [long]$Cap, [int]$TimeoutSec) {
    $uri = "$($script:CwOrigin)$Key"
    try {
        $response = Invoke-WebRequest -Uri $uri -OutFile $OutFile -PassThru -UseBasicParsing `
            -MaximumRedirection 0 -TimeoutSec $TimeoutSec -Headers @{ 'Accept-Encoding' = 'identity' }
    } catch {
        Stop-CwInstall "could not download ${uri}: $($_.Exception.Message)"
    }
    if ([int]$response.StatusCode -ne 200) {
        Stop-CwInstall "$uri answered HTTP $($response.StatusCode)"
    }
    $size = (Get-Item -LiteralPath $OutFile).Length
    if ($size -le 0 -or $size -gt $Cap) {
        Stop-CwInstall "$Key is empty or exceeds its bound"
    }
}

function Get-CwSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# The archive holds cw.exe and nothing executable besides it; return its path.
function Expand-CwArchive([string]$Archive, [string]$Destination) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $names = @($zip.Entries | ForEach-Object { $_.FullName })
    } finally {
        $zip.Dispose()
    }
    foreach ($name in $names) {
        if ($name -match '(^|[\\/])\.\.([\\/]|$)' -or $name.StartsWith('/') -or $name.StartsWith('\') -or $name -match '^[A-Za-z]:') {
            Stop-CwInstall "the archive holds an unsafe path $name"
        }
    }
    if (@($names | Where-Object { $_ -ceq 'cw.exe' }).Count -ne 1) {
        Stop-CwInstall 'the archive does not hold exactly one cw.exe at its root'
    }
    Expand-Archive -LiteralPath $Archive -DestinationPath $Destination -Force
    $exe = Join-Path $Destination 'cw.exe'
    $bytes = [System.IO.File]::ReadAllBytes($exe)
    if ($bytes.Length -lt $script:CwMinExecutable -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        Stop-CwInstall 'cw.exe in the archive is not a Windows executable'
    }
    return $exe
}

function Get-CwDefaultInstallDir {
    if ([string]::IsNullOrEmpty($env:LOCALAPPDATA)) {
        Stop-CwInstall 'LOCALAPPDATA is not set; pass -InstallDir'
    }
    return (Join-Path $env:LOCALAPPDATA 'Programs\Codewire\bin')
}

# Replace $Destination\cw.exe with $Source. A running cw.exe cannot be
# overwritten on Windows but can be renamed, so the old one is set aside and
# removed when nothing holds it any more.
function Install-CwExecutable([string]$Source, [string]$Directory) {
    New-Item -ItemType Directory -Force -Path $Directory | Out-Null
    $target = Join-Path $Directory 'cw.exe'
    $stage = Join-Path $Directory ".cw-install-$([guid]::NewGuid().ToString('N')).exe"
    Copy-Item -LiteralPath $Source -Destination $stage -Force
    $previous = $null
    try {
        if (Test-Path -LiteralPath $target) {
            $previous = Join-Path $Directory ".cw-previous-$([guid]::NewGuid().ToString('N')).exe"
            Move-Item -LiteralPath $target -Destination $previous -Force
        }
        Move-Item -LiteralPath $stage -Destination $target -Force
    } catch {
        if ($previous -and -not (Test-Path -LiteralPath $target)) {
            Move-Item -LiteralPath $previous -Destination $target -Force
            $previous = $null
        }
        Remove-Item -LiteralPath $stage -Force -ErrorAction SilentlyContinue
        Stop-CwInstall "could not install $target`: $($_.Exception.Message)"
    }
    if ($previous) {
        # A running cw.exe keeps its file; it is removed on a later install.
        Remove-Item -LiteralPath $previous -Force -ErrorAction SilentlyContinue
    }
    Get-ChildItem -LiteralPath $Directory -Filter '.cw-previous-*.exe' -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    return $target
}

# Whether $Directory is already one entry of the PATH list $PathValue.
function Test-CwPathContains([string]$PathValue, [string]$Directory) {
    $wanted = $Directory.TrimEnd('\')
    foreach ($entry in ($PathValue -split ';')) {
        if ($entry.TrimEnd('\') -ieq $wanted) { return $true }
    }
    return $false
}

function Add-CwUserPath([string]$Directory) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($null -eq $userPath) { $userPath = '' }
    if (Test-CwPathContains $userPath $Directory) { return $false }
    $updated = if ($userPath.Trim() -eq '') { $Directory } else { "$($userPath.TrimEnd(';'));$Directory" }
    [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
    if (-not (Test-CwPathContains $env:Path $Directory)) {
        $env:Path = if ([string]::IsNullOrWhiteSpace($env:Path)) { $Directory } else { "$($env:Path.TrimEnd(';'));$Directory" }
    }
    return $true
}

function Install-Cw {
    [CmdletBinding()]
    param(
        [string]$Version,
        [string]$InstallDir,
        [switch]$NoModifyPath
    )
    if ($PSVersionTable.PSVersion.Major -lt 5) {
        Stop-CwInstall 'PowerShell 5.1 or later is required'
    }
    # Windows PowerShell 5.1 may default to TLS 1.0; the origin needs 1.2+.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    $ProgressPreference = 'SilentlyContinue'

    $target = Get-CwTarget
    if (-not [string]::IsNullOrEmpty($Version) -and -not (Test-CwTag $Version)) {
        Stop-CwInstall 'version must be an exact release tag such as v1.2.3'
    }
    if ([string]::IsNullOrEmpty($InstallDir)) {
        $InstallDir = Get-CwDefaultInstallDir
    }
    $InstallDir = [System.IO.Path]::GetFullPath($InstallDir)

    $work = Join-Path ([System.IO.Path]::GetTempPath()) "cw-install-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        if ([string]::IsNullOrEmpty($Version)) {
            $channel = Join-Path $work 'stable.json'
            Invoke-CwFetch 'cw/v1/channels/stable.json' $channel $script:CwMaxDocument 60
            $Version = Get-CwChannelTag ([System.IO.File]::ReadAllText($channel))
        }

        $sumsPath = Join-Path $work 'SHA256SUMS.windows'
        Invoke-CwFetch "cw/v1/releases/$Version/SHA256SUMS.windows" $sumsPath $script:CwMaxDocument 60
        $asset = Get-CwAssetName $Version $target
        $digest = Get-CwListedDigest ([System.IO.File]::ReadAllText($sumsPath)) $asset

        $archive = Join-Path $work $asset
        Invoke-CwFetch "cw/v1/blobs/sha256/$digest" $archive $script:CwMaxArchive 900
        $actual = Get-CwSha256 $archive
        if ($actual -cne $digest) {
            Stop-CwInstall "the downloaded archive does not match SHA256SUMS for $asset"
        }

        $exe = Expand-CwArchive $archive (Join-Path $work 'expanded')
        $installed = Install-CwExecutable $exe $InstallDir
        Write-Host "==> Installed cw $Version to $installed"
        Write-Verbose "target=$target sha256=$actual archive=$asset"

        if (-not $NoModifyPath) {
            if (Add-CwUserPath $InstallDir) {
                Write-Host "    Added $InstallDir to your user PATH; open a new terminal to use cw by name."
            }
        } elseif (-not (Test-CwPathContains $env:Path $InstallDir)) {
            Write-Host "NOTE: add $InstallDir to your PATH"
        }
        Write-Host '    Next: cw login'
        Write-Host '    Local VMs (--local) run Linux cw in WSL2; cw.exe hands --local commands to it.'
        Write-Host '    Set it up once: wsl --install, then in WSL2: curl -fsSL https://codewire.sh/install.sh | sh'
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Install-Cw with its refusal as one plain line on stderr, not PowerShell's
# error record, and a failing exit status when run as a file.
function Invoke-CwInstaller {
    param([string]$Version, [string]$InstallDir, [switch]$NoModifyPath)
    try {
        Install-Cw -Version $Version -InstallDir $InstallDir -NoModifyPath:$NoModifyPath
    } catch {
        [Console]::Error.WriteLine($_.Exception.Message)
        if ($script:CwRunAsFile) { exit 1 }
        $global:LASTEXITCODE = 1
    }
}

if ($env:CW_INSTALL_NO_RUN -ne '1') {
    Invoke-CwInstaller -Version $Version -InstallDir $InstallDir -NoModifyPath:$NoModifyPath
}
