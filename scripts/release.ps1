# Build, sign and publish a Hostrix release from this PC.
#
#   One time:      powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Init
#   Each release:  powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 0.3.0 -Notes "What changed"
#   Automatic releases (GitHub builds and signs every push to main), one time:
#                  powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -InitCI
#   Without Docker, building on a Linux server over SSH:
#                  ... -Version 0.3.0 -Notes "What changed" -BuildServer ubuntu@192.0.2.10
#
# Needs: OpenSSH (ssh, scp, ssh-keygen), GitHub CLI (gh, logged in), and either Docker Desktop (running)
# or a Linux x86_64 build server with git, make, Go and Node.js. The build server needs no root and
# never sees the signing key.
# The private key stays on this PC. Anyone holding it can run code as root on every server that
# trusts it: protect it with a passphrase, back it up, and never commit it.
param(
  [switch]$Init,
  [switch]$InitCI,
  [string]$Version = "",
  [string]$Notes = "",
  [string]$Repo = "rony53/hostrix",
  [string]$Key = "$HOME\.ssh\hostrix_release",
  [string]$BuildServer = "",
  [switch]$NoPublish
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$signers = Join-Path $root "internal\selfupdate\release_signers"
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Assert-Ok($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed" } }

$ciMarker = "# GitHub Actions release key"
function Get-CiSigner {
  if (-not (Test-Path $signers)) { return $null }
  $lines = @(Get-Content $signers)
  for ($i = 0; $i -lt $lines.Count - 1; $i++) { if ($lines[$i] -eq $ciMarker) { return $lines[$i + 1] } }
  return $null
}

if ($InitCI) {
  # a separate key, so that it can be withdrawn without touching the one on this PC
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
  New-Item -ItemType Directory -Force $tmp | Out-Null
  try {
    $ciKey = Join-Path $tmp "ci"
    ssh-keygen -q -t ed25519 -C "hostrix GitHub release key" -N '""' -f $ciKey   # no passphrase: nobody could type it in CI
    Assert-Ok "key generation"
    Write-Host "== creating the 'release' environment on $Repo (main branch only)"
    $body = Join-Path $tmp "env.json"
    [IO.File]::WriteAllText($body, '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}', $utf8)
    gh api -X PUT "repos/$Repo/environments/release" --input $body --silent
    Assert-Ok "creating the environment"
    $have = gh api "repos/$Repo/environments/release/deployment-branch-policies" --jq ".branch_policies[].name"
    Assert-Ok "reading the branch rules"
    if (@($have) -notcontains "main") {
      gh api -X POST "repos/$Repo/environments/release/deployment-branch-policies" -f name=main --silent
      Assert-Ok "limiting the environment to main"
    }
    Write-Host "== storing the private key as the secret HOSTRIX_RELEASE_KEY"
    cmd /c "gh secret set HOSTRIX_RELEASE_KEY --env release --repo $Repo < `"$ciKey`""
    Assert-Ok "storing the secret"
    $pub = ((Get-Content "$ciKey.pub" -Raw).Trim() -split "\s+")
    $line = "releases@hostrix namespaces=`"hostrix-release`" $($pub[0]) $($pub[1])"
    $old = Get-CiSigner
    $keep = @(Get-Content $signers | Where-Object { $_ -ne $ciMarker -and $_ -ne $old -and $_.Trim() -ne "" })
    [IO.File]::WriteAllText($signers, (($keep + $ciMarker + $line) -join "`n") + "`n", $utf8)
  } finally {
    Remove-Item -Recurse -Force $tmp   # the only copy of the private key is now GitHub's secret
  }
  Write-Host "Done. Commit and push internal\selfupdate\release_signers, then upgrade each server once by hand"
  Write-Host "so that it trusts the new key. Afterwards every push to main appears under Update Hostrix."
  return
}

if ($Init) {
  if (-not (Test-Path $Key)) {
    New-Item -ItemType Directory -Force (Split-Path -Parent $Key) | Out-Null
    Write-Host "Creating the release signing key. Choose a passphrase when asked."
    ssh-keygen -t ed25519 -C "hostrix release key" -f $Key
    Assert-Ok "key generation"
  }
  $pub = ((Get-Content "$Key.pub" -Raw).Trim() -split "\s+")
  $line = "releases@hostrix namespaces=`"hostrix-release`" $($pub[0]) $($pub[1])"
  $text = "# Public key(s) allowed to sign Hostrix releases (OpenSSH allowed_signers format).`n$line`n"
  $ci = Get-CiSigner
  if ($ci) { $text += "$ciMarker`n$ci`n" }
  [IO.File]::WriteAllText($signers, $text, $utf8)
  Write-Host "Public key written to internal\selfupdate\release_signers. Commit and push it,"
  Write-Host "then install that build on your server once by hand. After that the Update button works."
  return
}

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "give -Version as X.Y.Z" }
if (-not (Test-Path $Key)) { throw "no signing key at $Key; run with -Init first" }
if (-not (Select-String -Path $signers -Pattern "ssh-ed25519 " -Quiet)) { throw "release_signers has no key; run with -Init first" }
if ($BuildServer -and $BuildServer -notmatch '^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$') { throw "give -BuildServer as user@host" }

# the release is tagged on exactly the commit that gets built
$commit = (git rev-parse HEAD).Trim()
Assert-Ok "reading the current commit"
git fetch -q origin
Assert-Ok "fetching from GitHub"
git merge-base --is-ancestor $commit origin/main
if ($LASTEXITCODE -ne 0) { throw "commit $commit is not on GitHub: push it first" }

$out = Join-Path $root "dist\release"
New-Item -ItemType Directory -Force $out | Out-Null
$tar = Join-Path $out "hostrix-linux-amd64.tar.gz"
$manifest = Join-Path $out "release.json"
if (Test-Path $tar) { Remove-Item $tar } # never sign a package left over from an earlier run

if ($BuildServer) {
  Write-Host "== building and testing $Version on $BuildServer (enter that server's password when asked)"
  # one line without double quotes: Windows PowerShell mangles both when passing arguments to ssh
  $remote = "set -e; export PATH=`$PATH:/snap/bin:/usr/local/go/bin; test -d hostrix-release/.git || git clone -q https://github.com/$Repo.git hostrix-release; cd hostrix-release; git fetch -q origin; git checkout -q -f --detach $commit; make web; go test ./...; make tarball VERSION=$Version"
  ssh $BuildServer $remote
  Assert-Ok "build or tests on $BuildServer"
  Write-Host "== copying the package back (password again)"
  scp "${BuildServer}:hostrix-release/dist/hostrix-linux-amd64.tar.gz" $tar
  Assert-Ok "copying the package"
} else {
  docker info --format "{{.ServerVersion}}" | Out-Null
  Assert-Ok "Docker (start Docker Desktop, or build on a server with -BuildServer user@host)"
  Write-Host "== building the web UI"
  # node_modules lives in a Docker volume so the Linux install does not replace the Windows one
  docker run --rm -v "${root}:/src" -v hostrix-nodemod:/src/web/node_modules -w /src/web node:22 sh -c "npm ci && npm run build"
  Assert-Ok "web build"
  Write-Host "== building and testing the programs ($Version)"
  docker run --rm -v "${root}:/src" -v hostrix-gomod:/go/pkg/mod -w /src golang:latest sh -c "git config --global --add safe.directory /src && go test ./... && make build VERSION=$Version && tar -C dist -czf dist/release/hostrix-linux-amd64.tar.gz hostrix-api hostrix-agent hostrixctl"
  Assert-Ok "build or tests"
}

$data = [ordered]@{
  version = $Version
  sha256  = (Get-FileHash $tar -Algorithm SHA256).Hash.ToLower()
  size    = (Get-Item $tar).Length
  notes   = $Notes
}
[IO.File]::WriteAllText($manifest, ($data | ConvertTo-Json -Compress), $utf8)

Write-Host "== signing"
if (Test-Path "$manifest.sig") { Remove-Item "$manifest.sig" }
ssh-keygen -Y sign -f $Key -n hostrix-release $manifest
Assert-Ok "signing"
cmd /c "ssh-keygen -Y verify -f `"$signers`" -I releases@hostrix -n hostrix-release -s `"$manifest.sig`" < `"$manifest`""
Assert-Ok "signature check against release_signers"

if ($NoPublish) { Write-Host "Built and signed in $out (not published)."; return }
Write-Host "== publishing v$Version to $Repo"
gh release create "v$Version" $tar $manifest "$manifest.sig" --repo $Repo --target $commit --title "Hostrix $Version" --notes "$Notes" --latest
Assert-Ok "publishing"
Write-Host "Done. Open the panel, go to Update Hostrix and press Update."
