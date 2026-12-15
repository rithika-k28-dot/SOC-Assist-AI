<#
.SYNOPSIS
  One-click launcher for SOCAssist AI on a Windows laptop.

.DESCRIPTION
  start     Ensure .env, Docker Desktop and Ollama are running, pull missing models,
            start the containers, wait until healthy and open the browser.
  stop      Stop the containers (data is kept).
  status    Show container, model and health status.
  logs      Follow backend logs.
  shortcut  Create "SOCAssist AI" start/stop shortcuts on the Desktop.
  lab       Start the real SSH lab server that feeds genuine logs to SOCAssist.
  wazuh     Deploy the official Wazuh 4.9 manager and indexer in Docker and connect SOCAssist.
  reset     Stop and DELETE all SOCAssist data volumes (asks for confirmation).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\SOCAssist.ps1 start
#>
param(
    [ValidateSet("start", "stop", "status", "logs", "shortcut", "lab", "wazuh", "reset")][string]$Command = "start",
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
$AppUrl = "http://localhost:8080"
$OllamaUrl = "http://localhost:11434"

# Model tiers (benchmarked on an RTX 3050 6 GB laptop; see README "Laptop profile").
$SmallModel = "qwen2.5:3b"      # fits entirely in 6 GB VRAM together with the embedding model
$LargeModel = "llama3.1"        # 8B: better prose, partly CPU-offloaded on 6 GB GPUs
$EmbedModel = "nomic-embed-text"

function Say($msg, $color = "Cyan") { Write-Host "[SOCAssist] $msg" -ForegroundColor $color }

function Get-EnvValue($name) {
    if (-not (Test-Path .env)) { return $null }
    $line = Get-Content .env | Where-Object { $_ -match "^\s*$name\s*=" } | Select-Object -First 1
    if ($line) { return ($line -split "=", 2)[1].Trim() } else { return $null }
}

function Set-EnvValue($name, $value) {
    $lines = @(Get-Content .env)
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^\s*$name\s*=") { $lines[$i] = "$name=$value"; $found = $true }
    }
    if (-not $found) { $lines += "$name=$value" }
    Set-Content -Path .env -Value $lines -Encoding ascii
}

function Get-GpuVramGB {
    try {
        $mb = & nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>$null | Select-Object -First 1
        if ($mb) { return [math]::Round([double]$mb / 1024, 1) }
    } catch {}
    return 0
}

function Initialize-Env {
    if (Test-Path .env) { return }
    Say "Creating .env from .env.example"
    Copy-Item .env.example .env
    $bytes = New-Object byte[] 48
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $secret = [Convert]::ToBase64String($bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")
    Set-EnvValue "SECRET_KEY" $secret

    # Hardware profile: pick models that fit this machine.
    $vram = Get-GpuVramGB
    $ramGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
    if ($vram -ge 10) {
        $primary = $LargeModel; $fallback = ""
    } elseif ($vram -ge 4) {
        $primary = $SmallModel; $fallback = $(if ($ramGB -ge 16) { $LargeModel } else { "" })
    } else {
        # No usable NVIDIA GPU: CPU inference. Small model only.
        $primary = $SmallModel; $fallback = ""
    }
    Set-EnvValue "OLLAMA_MODEL" $primary
    Set-EnvValue "OLLAMA_FALLBACK_MODEL" $fallback
    Say "Hardware profile: GPU VRAM ${vram} GB, RAM ${ramGB} GB -> model '$primary'$(if ($fallback) { ", fallback '$fallback'" })" "Green"
}

function Test-Docker { try { docker info *> $null; return $LASTEXITCODE -eq 0 } catch { return $false } }

function Start-DockerDesktop {
    if (Test-Docker) { return }
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\DockerDesktop\Docker Desktop.exe",
        "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe"
    )
    $exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $exe) { throw "Docker Desktop is not installed. Install it with: winget install -e --id Docker.DockerDesktop" }
    Say "Starting Docker Desktop (first start can take a minute)..."
    Start-Process $exe | Out-Null
    for ($i = 0; $i -lt 90; $i++) {
        Start-Sleep -Seconds 2
        if (Test-Docker) { Say "Docker is ready" "Green"; return }
    }
    throw "Docker Desktop did not become ready within 3 minutes."
}

function Test-Ollama { try { Invoke-RestMethod "$OllamaUrl/api/tags" -TimeoutSec 3 | Out-Null; return $true } catch { return $false } }

function Start-Ollama {
    if (Test-Ollama) { return }
    $app = "$env:LOCALAPPDATA\Programs\Ollama\ollama app.exe"
    Say "Starting Ollama..."
    if (Test-Path $app) { Start-Process $app | Out-Null }
    elseif (Get-Command ollama -ErrorAction SilentlyContinue) { Start-Process ollama -ArgumentList "serve" -WindowStyle Hidden | Out-Null }
    else { throw "Ollama is not installed. Install it with: winget install -e --id Ollama.Ollama" }
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Seconds 1
        if (Test-Ollama) { Say "Ollama is ready" "Green"; return }
    }
    throw "Ollama did not start. Run 'ollama serve' manually and retry."
}

function Install-Models {
    $installed = (Invoke-RestMethod "$OllamaUrl/api/tags").models | ForEach-Object { $_.name }
    $wanted = @((Get-EnvValue "OLLAMA_MODEL"), (Get-EnvValue "OLLAMA_FALLBACK_MODEL"), (Get-EnvValue "OLLAMA_EMBED_MODEL")) |
        Where-Object { $_ } | Select-Object -Unique
    foreach ($m in $wanted) {
        $present = $installed | Where-Object { $_ -eq $m -or $_ -eq "$m`:latest" }
        if (-not $present) {
            Say "Downloading model '$m' (one-time)..."
            & ollama pull $m
            if ($LASTEXITCODE -ne 0) { throw "Failed to pull model $m" }
        }
    }
}

function Wait-Healthy {
    Say "Waiting for SOCAssist to become healthy..."
    for ($i = 0; $i -lt 90; $i++) {
        try {
            $h = Invoke-RestMethod "$AppUrl/api/health" -TimeoutSec 5
            if ($h.database.status -eq "connected") { return $h }
        } catch {}
        Start-Sleep -Seconds 2
    }
    throw "SOCAssist did not become healthy. Check logs with: .\SOCAssist.ps1 logs"
}

switch ($Command) {
    "start" {
        Initialize-Env
        Start-DockerDesktop
        Start-Ollama
        Install-Models
        Say "Starting containers..."
        # The lab SSH server comes back too once 'lab' has been set up (it has a password in .env).
        $profiles = @("--profile", "app")
        if (Get-EnvValue "LAB_DEPLOY_PASSWORD") { $profiles += @("--profile", "lab") }
        & docker compose @profiles up -d --build
        if ($LASTEXITCODE -ne 0) { throw "docker compose failed" }
        $h = Wait-Healthy
        Say ("Ready. Database: {0} | Cache: {1} | Ollama: {2} ({3})" -f $h.database.status, $h.cache.status, $h.ollama.status, $h.ollama.model) "Green"
        Say "Sign in with tier1@socassist.local / Analyst@12345 (see README for all demo accounts)" "Green"
        if (-not $NoBrowser) { Start-Process $AppUrl }
    }
    "stop" {
        & docker compose --profile app --profile lab stop
        Say "Stopped. Your data is kept; run '.\SOCAssist.ps1 start' to continue." "Green"
    }
    "status" {
        & docker compose --profile app ps
        & ollama ps
        try { Invoke-RestMethod "$AppUrl/api/health" -TimeoutSec 5 | ConvertTo-Json -Depth 4 } catch { Say "App not reachable at $AppUrl" "Yellow" }
    }
    "logs" { & docker compose --profile app logs -f backend }
    "shortcut" {
        $desktop = [Environment]::GetFolderPath("Desktop")
        $shell = New-Object -ComObject WScript.Shell
        foreach ($pair in @(@("SOCAssist AI", "start"), @("Stop SOCAssist AI", "stop"))) {
            $lnk = $shell.CreateShortcut((Join-Path $desktop "$($pair[0]).lnk"))
            $lnk.TargetPath = "powershell.exe"
            $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$Root\SOCAssist.ps1`" $($pair[1])"
            $lnk.WorkingDirectory = $Root
            $lnk.IconLocation = "$env:SystemRoot\System32\shell32.dll,77"
            $lnk.Save()
        }
        Say "Desktop shortcuts created: 'SOCAssist AI' and 'Stop SOCAssist AI'" "Green"
    }
    "lab" {
        Initialize-Env
        Start-DockerDesktop
        if (-not (Get-EnvValue "LAB_DEPLOY_PASSWORD")) {
            $bytes = New-Object byte[] 18
            [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
            Set-EnvValue "LAB_DEPLOY_PASSWORD" ([Convert]::ToBase64String($bytes).Replace("+", "x").Replace("/", "y").TrimEnd("="))
        }
        & docker compose --profile app --profile lab up -d --build
        if ($LASTEXITCODE -ne 0) { throw "docker compose failed" }
        Say "Lab SSH server is on localhost:2222 and sends its real auth logs to SOCAssist." "Green"
    }
    "wazuh" {
        Initialize-Env
        Start-DockerDesktop
        $wazuhDir = Join-Path $Root "tools\wazuh-docker"
        if (-not (Test-Path $wazuhDir)) {
            & git clone --depth 1 -b v4.9.2 https://github.com/wazuh/wazuh-docker.git $wazuhDir
            if ($LASTEXITCODE -ne 0) { throw "Could not download wazuh-docker" }
        }
        $node = Join-Path $wazuhDir "single-node"
        # Keep every Wazuh port on this laptop only: the lab uses Wazuh's default passwords.
        $compose = Join-Path $node "docker-compose.yml"
        $text = Get-Content $compose -Raw
        foreach ($port in @("1514:1514", "1515:1515", "514:514/udp", "55000:55000", "9200:9200")) {
            $text = $text.Replace("- `"$port`"", "- `"127.0.0.1:$port`"")
        }
        Set-Content -Path $compose -Value $text -Encoding ascii
        # Accept syslog so the lab server's logs pass through Wazuh's real rule engine.
        $conf = Join-Path $node "config\wazuh_cluster\wazuh_manager.conf"
        $xml = Get-Content $conf -Raw
        if ($xml -notmatch "<connection>syslog</connection>") {
            $remote = "<remote>`n    <connection>syslog</connection>`n    <port>514</port>`n    <protocol>udp</protocol>`n    <allowed-ips>0.0.0.0/0</allowed-ips>`n  </remote>`n`n  <remote>"
            $regex = [regex]"<remote>"
            Set-Content -Path $conf -Value $regex.Replace($xml, $remote, 1) -Encoding ascii
        }
        & wsl -d docker-desktop sysctl -w vm.max_map_count=262144
        Push-Location $node
        try {
            if (-not (Test-Path "config\wazuh_indexer_ssl_certs\root-ca.pem")) {
                & docker compose -f generate-indexer-certs.yml run --rm generator
                if ($LASTEXITCODE -ne 0) { throw "Certificate generation failed" }
            }
            & docker compose up -d wazuh.manager wazuh.indexer
            if ($LASTEXITCODE -ne 0) { throw "Wazuh failed to start" }
        } finally { Pop-Location }
        Set-EnvValue "WAZUH_API_URL" "https://host.docker.internal:55000"
        Set-EnvValue "WAZUH_API_USER" "wazuh-wui"
        Set-EnvValue "WAZUH_API_PASSWORD" "MyS3cr37P450r.*-"
        Set-EnvValue "WAZUH_INDEXER_URL" "https://host.docker.internal:9200"
        Set-EnvValue "WAZUH_INDEXER_USER" "admin"
        Set-EnvValue "WAZUH_INDEXER_PASSWORD" "SecretPassword"
        Set-EnvValue "WAZUH_SYSLOG_TARGET" "host.docker.internal"
        & docker compose --profile app up -d --force-recreate backend
        Say "Wazuh is starting. It needs about 2 minutes; then Live Operations shows it as connected." "Green"
        Say "These are Wazuh's default passwords. Change them before using this outside your laptop." "Yellow"
    }
    "reset" {
        $answer = Read-Host "This deletes ALL SOCAssist cases, alerts, reports and knowledge vectors. Type DELETE to continue"
        if ($answer -eq "DELETE") { & docker compose --profile app down -v; Say "All data removed." "Yellow" }
        else { Say "Cancelled." }
    }
}
