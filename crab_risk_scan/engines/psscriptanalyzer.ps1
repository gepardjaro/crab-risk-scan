# CRAB runs this exporter with a trusted PSScriptAnalyzer installation:
#   pwsh -NoProfile -NonInteractive -File psscriptanalyzer.ps1 SOURCE_DIRECTORY REPORT_FILE [RULE,RULE,...] -ModuleManifest ABSOLUTE_MANIFEST
# The report has no script text or diagnostic messages.
param(
    [Parameter(Mandatory)][string] $SourceDirectory,
    [Parameter(Mandatory)][string] $ReportFile,
    [string] $Rules = 'PSAvoidUsingPlainTextForPassword',
    [string] $ModuleManifest
)
$ErrorActionPreference = 'Stop'
if (!$ModuleManifest -and $env:CRAB_ENGINE_DIR -and [IO.Path]::IsPathFullyQualified($env:CRAB_ENGINE_DIR)) {
    $lock = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../engines.lock.json') -Raw | ConvertFrom-Json
    $version = $lock.engines.psscriptanalyzer.version
    $ModuleManifest = Join-Path (Split-Path -Parent $env:CRAB_ENGINE_DIR) "modules/PSScriptAnalyzer/$version/PSScriptAnalyzer.psd1"
}
if (!$ModuleManifest -or ![IO.Path]::IsPathFullyQualified($ModuleManifest)) {
    throw 'Supply the absolute path to the installed PSScriptAnalyzer manifest with -ModuleManifest.'
}
Import-Module -Name $ModuleManifest -ErrorAction Stop

# Walk one directory at a time. PSScriptAnalyzer's own recursive walk follows links.
function Get-ScriptPath {
    if (!$IsWindows -and $SourceDirectory.Contains('\')) {
        throw 'PowerShell treats backslashes as path separators.'
    }
    $root = Get-Item -LiteralPath $SourceDirectory -Force
    if ($root -isnot [IO.DirectoryInfo] -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Supply the real directory path.'
    }
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($root.FullName)
    while ($pending.Count) {
        foreach ($item in Get-ChildItem -LiteralPath $pending.Pop() -Force) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($item.PSIsContainer) {
                if ($item.Name -cin @('.git', '.hg', '.svn')) { continue }
            } elseif ($item.Extension -notin @('.ps1', '.psm1', '.psd1')) {
                continue
            }
            # A literal backslash in a Unix name would select a different path in the FileSystem provider.
            if (!$IsWindows -and $item.Name.Contains('\')) {
                throw 'PowerShell treats backslashes as path separators.'
            }
            if ($item.PSIsContainer) {
                $pending.Push($item.FullName)
            } elseif (!$IsWindows -and $null -eq $item.UnixStat) {
                throw 'Cannot determine the PowerShell input file type.'
            } elseif ($IsWindows -or $item.UnixStat.ItemType -eq 'File') {
                $item.FullName
            }
        }
    }
}

# Explicit settings stop Invoke-ScriptAnalyzer from loading a PSScriptAnalyzerSettings.psd1 found in the target.
$settings = @{ IncludeRules = [string[]]@($Rules -split ',' | Where-Object { $_ }) }
# Bind -Path for each input file. PSScriptAnalyzer interprets it as a wildcard pattern.
$records = @(
    Get-ScriptPath |
    Invoke-ScriptAnalyzer -Path { [WildcardPattern]::Escape($_) } -Settings $settings -IncludeSuppressed |
    ForEach-Object {
        [ordered]@{
            RuleName = $_.RuleName
            ScriptPath = $_.ScriptPath
            Severity = $_.Severity.ToString()
            Extent = [ordered]@{
                StartLineNumber = $_.Extent.StartLineNumber
                EndLineNumber = $_.Extent.EndLineNumber
                StartColumnNumber = $_.Extent.StartColumnNumber
                EndColumnNumber = $_.Extent.EndColumnNumber
            }
        }
    }
)
$json = ConvertTo-Json -InputObject $records -Depth 4
[IO.File]::WriteAllText($ReportFile, $json, [Text.UTF8Encoding]::new($false))
