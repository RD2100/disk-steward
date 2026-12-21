param(
    [Parameter(Mandatory = $true)]
    [string]$LiteralPath,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Fail([string]$Message) {
    $obj = [ordered]@{ path = $LiteralPath; status = 'error'; message = $Message }
    Write-Output ($obj | ConvertTo-Json -Compress)
    exit 1
}

function Get-CanonicalFullPath {
    param([string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.Length -le $root.Length) {
        return $full
    }
    $trimmed = $full.TrimEnd('\')
    try {
        $item = Get-Item -LiteralPath $trimmed -Force -ErrorAction Stop
        if ($item.FullName.Length -le $root.Length) { return $item.FullName }
        return $item.FullName.TrimEnd('\')
    } catch {
    }
    # Path does not exist yet: expand its nearest existing ancestor (which may
    # contain 8.3 short-name components), then append the missing suffix.
    $relative = $trimmed.Substring($root.Length)
    $parts = @($relative -split '\\' | Where-Object { $_ -ne '' })
    for ($count = $parts.Count - 1; $count -ge 1; $count--) {
        $ancestor = $root + (($parts[0..($count - 1)]) -join '\')
        try {
            $item = Get-Item -LiteralPath $ancestor -Force -ErrorAction Stop
            $base = if ($item.FullName.Length -le $root.Length) { $item.FullName } else { $item.FullName.TrimEnd('\') }
            $suffix = ($parts[$count..($parts.Count - 1)]) -join '\'
            if ($base.EndsWith('\')) { return $base + $suffix }
            return $base + '\' + $suffix
        } catch {
        }
    }
    return $trimmed
}

function Get-PathKey {
    param([string]$Path)
    $canon = Get-CanonicalFullPath $Path
    $key = $canon.Replace('/', '\').ToLowerInvariant()
    $root = [System.IO.Path]::GetPathRoot($key)
    if ($key.Length -gt $root.Length) {
        return $key.TrimEnd('\')
    }
    return $root.TrimEnd('\')
}

function Test-PathOverlap {
    param([string]$A, [string]$B)
    if ($A -eq $B) { return $true }
    return ($A.StartsWith($B + '\') -or $B.StartsWith($A + '\'))
}

function Get-ProtectedKey {
    param([string]$Path, [string]$Source)
    $p = $Path.Trim()
    if ([string]::IsNullOrWhiteSpace($p)) { return $null }
    if ($p -match '[*?]') { Fail "invalid protected path in ${Source}: wildcard is refused" }
    if ($p.StartsWith('\\?\') -or $p.StartsWith('\\.\') -or
        $p.StartsWith('//?/') -or $p.StartsWith('//./')) {
        Fail "invalid protected path in ${Source}: device path is refused"
    }
    if ($p.StartsWith('\\') -or $p.StartsWith('//')) {
        Fail "invalid protected path in ${Source}: UNC path is refused"
    }
    if ($p -notmatch '^[A-Za-z]:[\\/]') {
        Fail "invalid protected path in ${Source}: drive-absolute path required"
    }
    if ($p -match '(^|[\\/])\.\.([\\/]|$)') {
        Fail "invalid protected path in ${Source}: parent traversal '..' is refused"
    }
    return (Get-PathKey $p)
}

try {
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) { Fail 'path is empty' }
    if ($LiteralPath -match '[*?]') { Fail 'wildcard is refused' }
    if ($LiteralPath.StartsWith('\\?\') -or $LiteralPath.StartsWith('\\.\') -or
        $LiteralPath.StartsWith('//?/') -or $LiteralPath.StartsWith('//./')) {
        Fail 'device path is refused'
    }
    if ($LiteralPath.StartsWith('\\') -or $LiteralPath.StartsWith('//')) { Fail 'UNC path is refused' }
    if ($LiteralPath -notmatch '^[A-Za-z]:[\\/]') { Fail 'drive-absolute path required' }
    if ($LiteralPath -match '(^|[\\/])\.\.([\\/]|$)') { Fail "parent traversal '..' is refused" }

    $full = Get-CanonicalFullPath $LiteralPath
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.TrimEnd('\') -ieq $root.TrimEnd('\')) { Fail 'drive root is refused' }

    $norm = Get-PathKey $full

    $subtree = @(
        'C:\Windows',
        'C:\Program Files',
        'C:\Program Files (x86)',
        'C:\ProgramData',
        $env:SystemRoot,
        $env:ProgramFiles,
        [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'),
        $env:ProgramData
    )
    $skillDir = Split-Path -Parent $PSScriptRoot
    if ($skillDir) { $subtree += $skillDir }

    $subtreeKeys = @()
    foreach ($p in $subtree) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        $subtreeKeys += (Get-PathKey $p)
    }

    $extra = $env:DISK_STEWARD_EXTRA_PROTECTED
    if (-not [string]::IsNullOrWhiteSpace($extra)) {
        foreach ($p in ($extra -split ';')) {
            if ([string]::IsNullOrWhiteSpace($p)) { continue }
            $subtreeKeys += (Get-ProtectedKey -Path $p -Source 'DISK_STEWARD_EXTRA_PROTECTED')
        }
    }

    foreach ($pk in $subtreeKeys) {
        if (Test-PathOverlap $norm $pk) { Fail "protected path overlap: $pk" }
    }

    $userProfile = $env:USERPROFILE
    if (-not [string]::IsNullOrWhiteSpace($userProfile)) {
        $uk = Get-PathKey $userProfile
        if ($norm -eq $uk -or $uk.StartsWith($norm + '\')) { Fail 'protected user profile root' }
    }

    if ($full -match '(?i)(^|\\)(\$Recycle\.Bin|System Volume Information)(\\|$)') {
        Fail 'protected system directory'
    }

    $driveRoot = [System.IO.Path]::GetPathRoot($full)
    $relative = $full.Substring($driveRoot.Length).Trim('\')
    $parts = @($relative -split '\\' | Where-Object { $_ -ne '' })
    if ($parts.Count -eq 0) { Fail 'drive root is refused' }

    $cur = $driveRoot
    $attrs = $null
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $cur = Join-Path $cur $parts[$i]
        try {
            $attrs = [System.IO.File]::GetAttributes($cur)
        } catch {
            Fail "path missing: $cur"
        }
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Fail "reparse point in path/ancestor: $cur"
        }
        if ($i -lt ($parts.Count - 1) -and (($attrs -band [System.IO.FileAttributes]::Directory) -eq 0)) {
            Fail "ancestor is not a directory: $cur"
        }
    }

    $isDir = (($attrs -band [System.IO.FileAttributes]::Directory) -ne 0)

    if ($CheckOnly) {
        $obj = [ordered]@{ path = $full; status = 'checked'; message = 'passed safety checks (check-only)' }
        Write-Output ($obj | ConvertTo-Json -Compress)
        exit 0
    }

    Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop

    if ($isDir) {
        [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory(
            $full,
            [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,
            [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin
        )
    } else {
        [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile(
            $full,
            [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,
            [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin
        )
    }

    $obj = [ordered]@{ path = $full; status = 'recycled'; message = 'sent to recycle bin' }
    Write-Output ($obj | ConvertTo-Json -Compress)
    exit 0
}
catch {
    Fail $_.Exception.Message
}