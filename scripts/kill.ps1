# Emergency kill switch without Python. Prefer `riskreport kill`; use this if the
# Python environment is broken. Stops every sandbox session immediately.
$ErrorActionPreference = "Continue"
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force "output/.sessions" | Out-Null
(Get-Date).ToUniversalTime().ToString("o") | Set-Content -Encoding utf8 "output/.sessions/KILL"
$ids = docker ps -aq --filter label=riskreport.session
if ($ids) { docker rm --force --volumes $ids }
$nets = docker network ls -q --filter label=riskreport.session
if ($nets) { docker network rm $nets }
Get-ChildItem -Directory "workspaces" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
$stamp = (Get-Date).ToUniversalTime().ToString("o")
Add-Content -Encoding utf8 "output/audit.log.jsonl" "{`"timestamp`":`"$stamp`",`"event`":`"session_killed`",`"via`":`"scripts/kill.ps1`"}"
Write-Output "KILL SWITCH ENGAGED. Reset with: riskreport kill --reset --operator NAME"
