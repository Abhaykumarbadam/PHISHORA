# Phishora AI live test - PowerShell fallback used only when Python is not installed.
# Same rules as live_fetch.py: GET only, no cookies, no scripts, manual redirects (max 8),
# private/loopback addresses refused, at most 2 MB per page, 8 s timeout.
param([string]$UrlFile = "urls.txt", [string]$OutDir = "result")
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Net.Http
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13 }
catch { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }

$UA = "Mozilla/5.0 (X11; Linux x86_64) PhishoraAI/1.0 (+passive security scanner; no credentials submitted)"
$handler = New-Object System.Net.Http.HttpClientHandler
$handler.AllowAutoRedirect = $false
$handler.UseCookies = $false
$handler.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
$client = New-Object System.Net.Http.HttpClient($handler)
$client.Timeout = [TimeSpan]::FromSeconds(8)
$client.DefaultRequestHeaders.UserAgent.ParseAdd($UA)
$client.DefaultRequestHeaders.Accept.ParseAdd("text/html,application/xhtml+xml")

function Test-PublicHost([string]$h) {
    try { $addrs = [System.Net.Dns]::GetHostAddresses($h) } catch { return $false }
    if ($addrs.Count -eq 0) { return $false }
    foreach ($a in $addrs) {
        $b = $a.GetAddressBytes()
        if ($a.AddressFamily -eq "InterNetwork") {
            if ($b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -eq 0 -or $b[0] -ge 224 -or
                ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
                ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)) { return $false }
        } else {
            if ($a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or $a.IsIPv6Multicast -or
                [System.Net.IPAddress]::IsLoopback($a) -or (($b[0] -band 0xFE) -eq 0xFC)) { return $false }
        }
    }
    return $true
}

$urls = Get-Content $UrlFile | Where-Object { $_.Trim() -ne "" }
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "html") | Out-Null
$meta = New-Object System.Collections.ArrayList
for ($i = 0; $i -lt $urls.Count; $i++) {
    $url = $urls[$i].Trim()
    $rec = [ordered]@{ idx = $i; requested_url = $url; chain = @(); status = $null; final_url = $url; tls_error = $false;
                       error = ""; content_type = ""; bytes = 0; charset = "utf-8"; elapsed_ms = 0 }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $current = $url
    try {
        $done = $false
        for ($hop = 0; $hop -le 8 -and -not $done; $hop++) {
            $uri = [Uri]$current
            if (-not (Test-PublicHost $uri.Host)) { throw "DNS failure or non-public address" }
            $rec.chain += $current
            $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, $uri)
            try {
                $resp = $client.SendAsync($req, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            } catch {
                if ($_.Exception.ToString() -match "SSL|TLS|certificate|trust relationship") { $rec.tls_error = $true }
                throw
            }
            $code = [int]$resp.StatusCode
            if (@(301, 302, 303, 307, 308) -contains $code) {
                $loc = $resp.Headers.Location
                $resp.Dispose()
                if ($null -eq $loc) { throw "redirect without Location" }
                if (-not $loc.IsAbsoluteUri) { $loc = New-Object Uri($uri, $loc) }
                $current = $loc.AbsoluteUri
                continue
            }
            $rec.status = $code
            $ct = ""
            if ($resp.Content.Headers.ContentType) { $ct = $resp.Content.Headers.ContentType.ToString()
                if ($resp.Content.Headers.ContentType.CharSet) { $rec.charset = $resp.Content.Headers.ContentType.CharSet } }
            $rec.content_type = $ct
            if ($ct -and ($ct.ToLower() -notmatch "html|text")) { $resp.Dispose(); throw "non-HTML content type $ct" }
            $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
            $ms = New-Object System.IO.MemoryStream
            $buf = New-Object byte[] 65536
            while ($ms.Length -lt 2000000) {
                $n = $stream.Read($buf, 0, $buf.Length)
                if ($n -le 0) { break }
                $ms.Write($buf, 0, $n)
            }
            $resp.Dispose()
            $bytes = $ms.ToArray()
            $rec.final_url = $current
            $rec.bytes = $bytes.Length
            $path = Join-Path (Join-Path $OutDir "html") ("{0:D5}.html.gz" -f $i)
            $fs = [System.IO.File]::Create((Resolve-Path (Join-Path $OutDir "html")).Path + "\" + ("{0:D5}.html.gz" -f $i))
            $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Compress)
            $gz.Write($bytes, 0, $bytes.Length); $gz.Close(); $fs.Close()
            $done = $true
        }
        if (-not $done) { throw "too many redirects" }
    } catch {
        $msg = $_.Exception.Message
        if ($_.Exception.InnerException) { $msg += " | " + $_.Exception.InnerException.Message }
        $rec.error = ("Error: " + $msg).Substring(0, [Math]::Min(300, ("Error: " + $msg).Length))
        $rec.final_url = $current
    }
    $rec.elapsed_ms = [Math]::Round($sw.Elapsed.TotalMilliseconds, 1)
    [void]$meta.Add($rec)
    Write-Host ("{0,4} {1} {2} {3}" -f $i, $rec.status, $url.Substring(0, [Math]::Min(70, $url.Length)), $rec.error.Substring(0, [Math]::Min(60, $rec.error.Length)))
}
$meta | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 (Join-Path $OutDir "meta.json")
$ok = ($meta | Where-Object { $_.error -eq "" }).Count
Write-Host "done: $ok/$($urls.Count) fetched"
