param(
    [string]$BotToken,
    [string]$ChatId,
    [string]$BaseUrl = "https://localhost:7263",
    [switch]$SelectChat,
    [switch]$ResetConfig
)

$ErrorActionPreference = "Stop"
$scriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$configPath = Join-Path ([Environment]::GetFolderPath("Desktop")) "devsecops-telegram-remote.json"
$utf8NoBom  = New-Object System.Text.UTF8Encoding($false)

if ($ResetConfig -and (Test-Path -LiteralPath $configPath)) {
    Remove-Item -LiteralPath $configPath -Force
}

if (Test-Path -LiteralPath $configPath) {
    $saved = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
    if (-not $BotToken) { $BotToken = $saved.BotToken }
    if (-not $ChatId -and -not $SelectChat) { $ChatId = $saved.ChatId }
}

if (-not $BotToken) {
    $BotToken = (Read-Host "Entrez le token du Bot Telegram (@BotFather, ex: 123456:ABC...)").Trim()
}

if (-not $BotToken) {
    Write-Host "[ECHEC] Token Telegram requis." -ForegroundColor Red
    exit 1
}

function Find-TelegramChats([string]$token) {
    $uri = "https://api.telegram.org/bot$token/getUpdates?allowed_updates=%5B%22message%22,%22my_chat_member%22,%22channel_post%22%5D"
    $resp = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 15
    if (-not $resp.ok) { return @() }

    $map = @{}
    foreach ($u in $resp.result) {
        $chat = $null
        if ($u.message -and $u.message.migrate_to_chat_id) {
            $id = [string]$u.message.migrate_to_chat_id
            $map[$id] = [pscustomobject]@{ Id = $id; Type = "supergroup"; Name = $(if ($u.message.chat.title) { $u.message.chat.title } else { "Supergroupe" }) }
            continue
        }
        if ($u.message -and $u.message.chat)           { $chat = $u.message.chat }
        elseif ($u.my_chat_member -and $u.my_chat_member.chat) { $chat = $u.my_chat_member.chat }
        elseif ($u.channel_post -and $u.channel_post.chat)     { $chat = $u.channel_post.chat }

        if ($chat) {
            $id = [string]$chat.id
            $name = if ($chat.title) { $chat.title } elseif ($chat.username) { "@$($chat.username)" } else { "$($chat.first_name) $($chat.last_name)".Trim() }
            $map[$id] = [pscustomobject]@{ Id = $id; Type = $chat.type; Name = $name }
        }
    }
    return @($map.Values)
}

if (-not $ChatId -or $SelectChat) {
    Write-Host "`nRecherche automatique de votre nouveau groupe Telegram..." -ForegroundColor Cyan
    $chats = Find-TelegramChats $BotToken

    if ($chats.Count -eq 0) {
        Write-Host "Aucun chat recent detecte. Envoyez '/demo' dans votre nouveau groupe Telegram puis appuyez sur Entree..." -ForegroundColor Yellow
        [void](Read-Host)
        $chats = Find-TelegramChats $BotToken
    }

    if ($chats.Count -gt 0) {
        Write-Host "`nChats / Groupes detectes :" -ForegroundColor Green
        for ($i = 0; $i -lt $chats.Count; $i++) {
            Write-Host ("  [{0}] {1} ({2}) -> ID: {3}" -f ($i + 1), $chats[$i].Name, $chats[$i].Type, $chats[$i].Id)
        }
        $pick = (Read-Host "`nChoisissez le numero du groupe (ou collez directement un Chat ID)").Trim()
        if ($pick -match '^\d+$' -and [int]$pick -ge 1 -and [int]$pick -le $chats.Count) {
            $ChatId = $chats[[int]$pick - 1].Id
        } elseif ($pick) {
            $ChatId = $pick
        }
    } else {
        $ChatId = (Read-Host "Entrez manuellement le Chat ID du nouveau groupe (ex: -100...)").Trim()
    }
}

if (-not $ChatId) {
    Write-Host "[ECHEC] Chat ID requis." -ForegroundColor Red
    exit 1
}

$cfgJson = ([ordered]@{ BotToken = $BotToken; ChatId = $ChatId } | ConvertTo-Json)
[System.IO.File]::WriteAllText($configPath, $cfgJson, $utf8NoBom)
Write-Host "[OK] Configuration enregistree dans $configPath (Chat ID: $ChatId)" -ForegroundColor DarkGray

$env:DSO_TG_BOT_TOKEN = $BotToken
$env:DSO_TG_CHAT_ID   = $ChatId
$env:DSO_BASE_URL     = $BaseUrl.TrimEnd('/')

Push-Location $scriptDir
try {
    node ".\telegram-remote.mjs"
} finally {
    Pop-Location
}