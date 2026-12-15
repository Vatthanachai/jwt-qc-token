param([string]$BaseUrl = "http://localhost:5073")

$ErrorActionPreference = "Stop"
$credentials = '{"username":"demo","password":"P@ssw0rd!"}'

foreach ($kind in @("jwe", "pqc")) {
    $issued = Invoke-RestMethod "$BaseUrl/api/auth/token/$kind" -Method Post `
        -ContentType "application/json" -Body $credentials
    $verifyUrl = "$BaseUrl/api/tokens/verify/$kind"
    $body = @{ token = $issued.accessToken } | ConvertTo-Json -Compress
    $valid = Invoke-RestMethod $verifyUrl -Method Post -ContentType "application/json" -Body $body
    if (-not $valid.isValid -or -not ($valid.claims | Where-Object { $_.type -eq "unique_name" -and $_.value -eq "demo" })) {
        throw "$kind round-trip failed"
    }

    foreach ($index in 0..4) {
        $parts = $issued.accessToken.Split(".")
        $segment = $parts[$index]
        $replacement = if ($segment[0] -eq "A") { "B" } else { "A" }
        $parts[$index] = $replacement + $segment.Substring(1)
        $body = @{ token = ($parts -join ".") } | ConvertTo-Json -Compress
        $tampered = Invoke-RestMethod $verifyUrl -Method Post -ContentType "application/json" -Body $body
        if ($tampered.isValid -or $null -ne $tampered.claims) {
            throw "$kind accepted modified segment $index"
        }
    }

    $malformed = Invoke-RestMethod $verifyUrl -Method Post -ContentType "application/json" -Body '{"token":"bad"}'
    if ($malformed.isValid) { throw "$kind accepted malformed input" }
    Write-Output "$kind round-trip and rejection checks passed"
}

$plain = Invoke-RestMethod "$BaseUrl/api/auth/token" -Method Post -ContentType "application/json" -Body $credentials
$me = Invoke-RestMethod "$BaseUrl/api/auth/me" -Headers @{ Authorization = "Bearer $($plain.accessToken)" }
if ($me.name -ne "demo") { throw "Existing signed bearer token failed" }
Write-Output "Existing bearer authentication passed"
