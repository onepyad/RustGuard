# Run in Windows PowerShell. No administrator privileges or network required.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$path = Join-Path $root 'scripts\update-service.ps1'
$errors = $null
$tokens = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0] }
foreach ($f in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$false)) {
    . ([scriptblock]::Create($f.Extent.Text))
}
# Only simulate SCM operations and installation metadata. Use real file operations.
function Get-WmiObject { return @{ProcessId=123;State='Running'} }
function Get-Service { return @{Status='Stopped'} }
function Wait-Process {}
function Stop-Guard { $script:running = $false }
function Start-Guard { $script:running = $true }
function Test-GuardVersion { return $script:healthy }
function Set-ItemProperty { throw 'No registry changes in test' }
function Test-Path { return $false }
$ServicePid = 123
$serviceName = 'GuardObserver'
$target = '1.0.0'
$base = Join-Path $root ('target\install-test-'+[guid]::NewGuid().ToString('N'))
$files = @('guard-core.exe','RustGuard.exe','install-online.ps1','uninstall.ps1')
foreach ($scenario in @('ok','rollback','partial')) {
    $install = Join-Path $base $scenario
    $work = Join-Path $install 'stage'
    [void][IO.Directory]::CreateDirectory($work)
    $script:running = $true
    $script:healthy = $scenario -ne 'rollback'
    foreach ($name in $files) {
        [IO.File]::WriteAllText((Join-Path $install $name),'old')
        if ($scenario -ne 'partial' -or $name -ne 'RustGuard.exe') {
            [IO.File]::WriteAllText((Join-Path $work $name),'new')
        }
    }
    $failed = $false
    try { Install-Release $files } catch { $failed = $true }
    if (!$script:running -or ($failed -ne ($scenario -ne 'ok'))) { throw "SCM $scenario" }
    $expected = if ($scenario -eq 'ok') { 'new' } else { 'old' }
    foreach ($name in $files) {
        if ([IO.File]::ReadAllText((Join-Path $install $name)) -ne $expected) { throw "$scenario $name" }
    }
    Write-Output "File replacement $scenario OK"
}
$release = @{draft=$false;prerelease=$false;tag_name='v0.4.11'}
if ((Get-StableVersion $release) -le [version]'0.4.9') { throw 'wrong comparison' }
foreach ($tag in @('v0.4.11-beta','v0.5.0/bad','0.4.11','v1.2.3.4')) {
    $release.tag_name = $tag
    $ok = $true
    try { Get-StableVersion $release } catch { $ok = $false }
    if ($ok) { throw 'invalid tag accepted' }
}
$release.tag_name = 'v1.2.3'
$release.prerelease = $true
$ok = $true
try { Get-StableVersion $release } catch { $ok = $false }
if ($ok) { throw 'unstable accepted' }
[IO.File]::WriteAllText((Join-Path $work 'test.zip'),'abc')
[IO.File]::WriteAllText((Join-Path $work 'SHA256SUMS.txt'),'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  test.zip')
Assert-Checksum 'test.zip'
[IO.File]::WriteAllText((Join-Path $work 'test.zip'),'modified')
$ok = $true
try { Assert-Checksum 'test.zip' } catch { $ok = $false }
if ($ok) { throw 'corrupt file accepted' }
Write-Output 'Version and SHA-256 checks OK'
