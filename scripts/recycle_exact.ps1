param(
    [Parameter(Mandatory = $true)]
    [string]$LiteralPath
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Fail([string]$Message) {
    $obj = [ordered]@{ path = $LiteralPath; status = 'error'; message = $Message }
    Write-Output ($obj | ConvertTo-Json -Compress)
    exit 1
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

    $full = [System.IO.Path]::GetFullPath($LiteralPath)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.TrimEnd('\') -ieq $root.TrimEnd('\')) { Fail 'drive root is refused' }

    $norm = $full.ToLowerInvariant().TrimEnd('\')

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

    $extra = $env:DISK_STEWARD_EXTRA_PROTECTED
    if (-not [string]::IsNullOrWhiteSpace($extra)) {
        foreach ($p in ($extra -split ';')) {
            if (-not [string]::IsNullOrWhiteSpace($p)) { $subtree += $p.Trim() }
        }
    }

    foreach ($p in $subtree) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        $pk = $p.ToLowerInvariant().TrimEnd('\')
        if ($norm -eq $pk -or $norm.StartsWith($pk + '\') -or $pk.StartsWith($norm + '\')) {
            Fail "protected path overlap: $p"
        }
    }

    $userProfile = $env:USERPROFILE
    if (-not [string]::IsNullOrWhiteSpace($userProfile)) {
        $uk = $userProfile.ToLowerInvariant().TrimEnd('\')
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