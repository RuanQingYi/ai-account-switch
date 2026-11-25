[CmdletBinding()]
param(
  [string]$Repo = $(if ($env:ACCSW_REPO) { $env:ACCSW_REPO } else { "RuanQingYi/ai-account-switch" }),
  [string]$Ref = $(if ($env:ACCSW_REF) { $env:ACCSW_REF } else { "main" }),
  [ValidateSet("auto", "https", "ssh", "release")]
  [string]$Method = $(if ($env:ACCSW_METHOD) { $env:ACCSW_METHOD } else { "auto" })
)

$ErrorActionPreference = "Stop"

function Require-Command([string]$Name, [string]$Hint) {
  if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
    throw "Missing required command '$Name'. $Hint"
  }
}

Require-Command "node" "Install Node.js >= 22 from https://nodejs.org or via: winget install OpenJS.NodeJS.LTS"
Require-Command "npm.cmd" "npm must be installed alongside Node.js >= 22."

$nodeVerRaw = (& node -p "process.versions.node").Trim()
$nodeMajor = [int]($nodeVerRaw.Split('.')[0])
if ($nodeMajor -lt 22) {
  throw "Node.js >= 22.0.0 is required (detected v$nodeVerRaw)."
}

$installedViaRelease = $false
if ($Method -eq "release" -or $Method -eq "auto") {
  $ghCmd = Get-Command "gh" -ErrorAction SilentlyContinue
  if ($ghCmd) {
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("accsw-rel-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
      & gh release download --repo $Repo --pattern "accsw-*.tgz" --dir $tmpDir 2>$null | Out-Null
      if ($LASTEXITCODE -eq 0) {
        $tgz = Get-ChildItem -Path $tmpDir -Filter "accsw-*.tgz" | Select-Object -First 1
        if ($tgz) {
          Write-Host "Installing accsw from GitHub Release tarball ($($tgz.Name))..." -ForegroundColor Cyan
          & npm.cmd install -g $tgz.FullName
          if ($LASTEXITCODE -ne 0) { throw "npm install -g $($tgz.FullName) failed." }
          $installedViaRelease = $true
        }
      }
    } finally {
      Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  } elseif ($Method -eq "release") {
    throw "Method 'release' requires GitHub CLI ('gh') authenticated against $Repo."
  }
}

if (-not $installedViaRelease) {
  Require-Command "git" "Install Git from https://git-scm.com or via: winget install Git.Git"
  $gitUrl = if ($Method -eq "ssh") {
    "git+ssh://git@github.com/$Repo.git#$Ref"
  } else {
    "git+https://github.com/$Repo.git#$Ref"
  }
  Write-Host "Installing accsw from $gitUrl..." -ForegroundColor Cyan
  $prevAllowGit = $env:npm_config_allow_git
  $prevAllowScripts = $env:npm_config_allow_scripts
  $env:npm_config_allow_git = "all"
  $env:npm_config_allow_scripts = "accsw,koffi"
  try {
    & npm.cmd install -g $gitUrl
  } finally {
    if ($null -eq $prevAllowGit) { Remove-Item Env:npm_config_allow_git -ErrorAction SilentlyContinue }
    else { $env:npm_config_allow_git = $prevAllowGit }
    if ($null -eq $prevAllowScripts) { Remove-Item Env:npm_config_allow_scripts -ErrorAction SilentlyContinue }
    else { $env:npm_config_allow_scripts = $prevAllowScripts }
  }
  if ($LASTEXITCODE -ne 0) { throw "npm install -g $gitUrl failed." }
}

$ver = (& accsw --version).Trim()
Write-Host "Installed AI Account Switch (accsw v$ver). Run 'accsw doctor' to verify." -ForegroundColor Green
