# Windows PowerShell, no elevation or Service Control Manager operations.
param([string]$Bundle,[string]$Expected)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$functions = @{}
foreach ($source in @('update-service.ps1','diagnose-update.ps1')) {
    $file = Join-Path $root "scripts\$source"
    $errors = $null
    $tokens = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
    if ($errors) {throw $errors[0]}
    foreach ($f in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) {
        if ($source -eq 'update-service.ps1') {
            $functions[$f.Name] = $f.Extent.Text
            . ([scriptblock]::Create($f.Extent.Text))
        } elseif ($functions[$f.Name] -cne $f.Extent.Text) {throw "Preflight diverges from worker at $($f.Name)"}
    }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$base = Join-Path $root ('target\preflight-' + [guid]::NewGuid().ToString('N'))
$files = @('guard-core.exe','RustGuard.exe','install-online.ps1','uninstall.ps1')
if ($Bundle) {
    $work = Join-Path $base 'release'
    [void][IO.Directory]::CreateDirectory($work)
    $target = $Expected
    foreach ($n in @('RustGuard-win-x64.zip','SHA256SUMS.txt')) {
        Copy-Item -LiteralPath (Join-Path $Bundle $n) -Destination (Join-Path $work $n)
    }
    Assert-Checksum 'RustGuard-win-x64.zip'
    Expand-Release 'RustGuard-win-x64.zip' $files
    if ($actual -cne $target) {throw 'Mismatched package'}
    Write-Output "Verified bundle $actual"
}
$target = '99.8.7'
foreach ($stage in @('zip_open','zip_entry','zip_extract','zip_launch','zip_version')) {
    $work = Join-Path $base $stage
    $data = Join-Path $work 'files'
    [void][IO.Directory]::CreateDirectory($data)
    $zip = Join-Path $work 'payload.zip'
    foreach ($name in $files) {
        if ($stage -eq 'zip_entry' -and $name -eq 'RustGuard.exe') {continue}
        [IO.File]::WriteAllText((Join-Path $data $name),'placeholder')
    }
    if ($stage -eq 'zip_open') {
        [IO.File]::WriteAllText($zip,'broken')
    } else {
        [IO.Compression.ZipFile]::CreateFromDirectory($data,$zip)
    }
    if ($stage -eq 'zip_extract') { [IO.File]::WriteAllText((Join-Path $work 'RustGuard.exe'),'existing') }
    if ($stage -eq 'zip_version') {function Get-GuardBuild {return 'guard-core 99.8.6'}}
    $caught = $false
    try {Expand-Release 'payload.zip' $files} catch {
        $caught = $true
        if (!$winCode) { $winCode = Get-WindowsFailure $_ }
    }
    if (!$caught -or $step -ne $stage) {throw "Expected $stage, got $step"}
    if ($stage -eq 'zip_version' -and $actual -ne '99.8.6') {throw 'Actual build not reported'}
    Write-Output "$step OK | $archiveFile | $winCode | $actual"
}
