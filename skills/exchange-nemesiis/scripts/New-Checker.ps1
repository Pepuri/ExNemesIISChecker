#requires -Version 5.1
[CmdletBinding()]
param(
 [string]$Destination = '.\Invoke-ExNemesIIS.ps1',
 [ValidateRange(1,3650)][int]$Days = 30,
 [ValidateRange(1,600)][int]$WindowSeconds = 60
)
$ErrorActionPreference = 'Stop'
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../assets/checker.ps1.in') -Raw -Encoding UTF8
$source = $source.Replace('[int]$Days=30',('[int]$Days='+$Days)).Replace('[int]$WindowSeconds=60',('[int]$WindowSeconds='+$WindowSeconds)).Replace('last 30 days',"last $Days days")
$errors = $null
[void][Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$errors)
if($errors.Count){throw ($errors -join ' ')}
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if([IO.Path]::GetExtension($path) -ne '.ps1'){throw 'Choose a .ps1 destination.'}
$file = [IO.File]::Open($path,'CreateNew','Write','None')
try {
 $writer = [IO.StreamWriter]::new($file,[Text.UTF8Encoding]::new($true))
 try {$writer.Write($source)} finally {$writer.Dispose()}
} finally {$file.Dispose()}
Get-FileHash -LiteralPath $path -Algorithm SHA256
