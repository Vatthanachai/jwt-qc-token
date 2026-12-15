param([string]$BaseUrl = "http://localhost:5073")

$ErrorActionPreference = "Stop"
$credentials = '{"username":"demo","password":"P@ssw0rd!"}'

function Refresh([string]$token) {
    $body = @{ refreshToken = $token } | ConvertTo-Json -Compress
    Invoke-WebRequest "$BaseUrl/api/auth/refresh" -Method Post `
        -ContentType "application/json" -Body $body -SkipHttpErrorCheck
}

foreach ($suffix in @("", "/jwe", "/pqc")) {
    $loginResponse = Invoke-WebRequest "$BaseUrl/api/auth/token$suffix" -Method Post `
        -ContentType "application/json" -Body $credentials
    if ($loginResponse.Headers.'Cache-Control' -notcontains "no-store") { throw "$suffix login response may be cached" }
    $issued = $loginResponse.Content | ConvertFrom-Json
    if ($issued.refreshToken.Length -ne 43) { throw "$suffix refresh token missing" }

    $firstResponse = Refresh $issued.refreshToken
    if ($firstResponse.StatusCode -ne 200) { throw "$suffix refresh failed" }
    if ($firstResponse.Headers.'Cache-Control' -notcontains "no-store") { throw "$suffix refresh response may be cached" }
    $first = $firstResponse.Content | ConvertFrom-Json
    if ($first.refreshToken -eq $issued.refreshToken -or $first.tokenType -ne $issued.tokenType -or
        $first.refreshExpiresAt -ne $issued.refreshExpiresAt -or $first.accessToken -eq $issued.accessToken) {
        throw "$suffix rotation did not retain format and absolute expiry"
    }

    $mePath = if ($suffix -eq "") { "/api/auth/me" } else { "/api/auth/me/encrypted" }
    $me = Invoke-RestMethod "$BaseUrl$mePath" -Headers @{ Authorization = "Bearer $($first.accessToken)" }
    if ($me.name -ne "demo") { throw "$suffix refreshed access token was rejected" }

    $secondResponse = Refresh $first.refreshToken
    if ($secondResponse.StatusCode -ne 200) { throw "$suffix second rotation failed" }
    $second = $secondResponse.Content | ConvertFrom-Json
    if ((Refresh $issued.refreshToken).StatusCode -ne 401) { throw "$suffix accepted replay" }
    if ((Refresh $second.refreshToken).StatusCode -ne 401) { throw "$suffix replay did not revoke the session" }
    $me = Invoke-RestMethod "$BaseUrl$mePath" -Headers @{ Authorization = "Bearer $($first.accessToken)" }
    if ($me.name -ne "demo") { throw "$suffix revoked an already issued access token" }
    Write-Output "$suffix rotation, format and replay checks passed"
}

$other = Invoke-RestMethod "$BaseUrl/api/auth/token" -Method Post `
    -ContentType "application/json" -Body $credentials
$race = Invoke-RestMethod "$BaseUrl/api/auth/token" -Method Post `
    -ContentType "application/json" -Body $credentials
$json = @{ refreshToken = $race.refreshToken } | ConvertTo-Json -Compress
$client = [System.Net.Http.HttpClient]::new()
try {
    $body1 = [System.Net.Http.StringContent]::new($json, [Text.Encoding]::UTF8, "application/json")
    $body2 = [System.Net.Http.StringContent]::new($json, [Text.Encoding]::UTF8, "application/json")
    $task1 = $client.PostAsync("$BaseUrl/api/auth/refresh", $body1)
    $task2 = $client.PostAsync("$BaseUrl/api/auth/refresh", $body2)
    $responses = @($task1.GetAwaiter().GetResult(), $task2.GetAwaiter().GetResult())
    $statuses = @($responses | ForEach-Object { [int]$_.StatusCode } | Sort-Object)
    if (($statuses -join ",") -ne "200,401") { throw "Concurrent rotation returned $statuses" }
    $winner = $responses | Where-Object { [int]$_.StatusCode -eq 200 }
    $winnerToken = ($winner.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json).refreshToken
    if ((Refresh $winnerToken).StatusCode -ne 401) { throw "Concurrent replay did not revoke the session" }
}
finally {
    $client.Dispose()
}
if ((Refresh $other.refreshToken).StatusCode -ne 200) { throw "Replay revoked an unrelated session" }
if ((Refresh "invalid").StatusCode -ne 401) { throw "Invalid refresh token accepted" }
Write-Output "Concurrent replay and session isolation checks passed"
