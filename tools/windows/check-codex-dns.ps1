<#
.SYNOPSIS
  Codex DNS 污染只读检测（Windows Server 2019 / PowerShell 5.1+，无需管理员）

.DESCRIPTION
  多源交叉比对：系统解析、网关 UDP DNS、公共 UDP DNS、DoH JSON。
  附加检查：Fake-IP 网段、hosts 覆盖、代理环境、TCP/TLS 链路。
  只读；不修改 DNS / hosts / 路由 / 代理 / TUN。判定遵循 Codex-LinkGuard 证据规则。
  Server 2019 兼容：显式 TLS 1.2（DoH 必需）；DNS 服务获取失败回退 netsh；
  无交互桌面（Server Core）用 -NoPause，可用于计划任务。

.EXAMPLE
  .\check-codex-dns.ps1                        # 双击运行，结束前暂停，窗口不消失
  .\check-codex-dns.ps1 -NoPause               # 命令行/自动化运行，不暂停
  .\check-codex-dns.ps1 -Samples 3 -Direct -OutJson .\dns-evidence.json
#>
[CmdletBinding()]
param(
    [string[]]$Domains = @('chatgpt.com', 'api.openai.com'),
    [int]$Samples = 3,
    [int]$TimeoutSec = 3,
    [switch]$Direct,
    [switch]$SkipLink,
    [string]$OutJson,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
}

# Server 2019 / .NET Framework 4.x 默认可能未启用 TLS 1.2，DoH 请求需要显式指定
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Enum]::Parse([Net.SecurityProtocolType], 'Tls12')
    } catch {
    }
}

function Read-U16 {
    param([byte[]]$Bytes, [int]$Offset)
    return (([int]$Bytes[$Offset] -shl 8) -bor [int]$Bytes[$Offset + 1])
}

function Read-DnsName {
    param([byte[]]$Bytes, [int]$Offset)
    $labels = New-Object 'System.Collections.Generic.List[string]'
    $pos = $Offset
    $jumped = $false
    $end = $Offset
    $seen = @{}
    while ($true) {
        if ($pos -ge $Bytes.Length) { throw 'truncated_dns_name' }
        if ($seen.ContainsKey($pos)) { throw 'dns_name_loop' }
        $seen[$pos] = $true
        $len = [int]$Bytes[$pos]
        if ($len -eq 0) {
            if (-not $jumped) { $end = $pos + 1 }
            break
        }
        if (($len -band 0xC0) -eq 0xC0) {
            if ($pos + 1 -ge $Bytes.Length) { throw 'truncated_dns_pointer' }
            $ptr = (($len -band 0x3F) -shl 8) -bor [int]$Bytes[$pos + 1]
            if (-not $jumped) { $end = $pos + 2 }
            $pos = $ptr
            $jumped = $true
            continue
        }
        $pos++
        if ($pos + $len -gt $Bytes.Length) { throw 'truncated_dns_label' }
        $labels.Add([System.Text.Encoding]::ASCII.GetString($Bytes, $pos, $len)) | Out-Null
        $pos += $len
    }
    return @{ Name = ($labels -join '.'); End = $end }
}

function Resolve-UdpA {
    param([string]$Server, [string]$Name, [int]$Timeout)
    $id = (Get-Random -Maximum 65535)
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([byte]($id -shr 8)); $bw.Write([byte]($id -band 0xFF))
    $bw.Write([byte]0x01); $bw.Write([byte]0x00)
    $bw.Write([byte]0); $bw.Write([byte]1)
    $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([byte]0); $bw.Write([byte]0)
    foreach ($label in $Name.TrimEnd('.').Split('.')) {
        $lb = [System.Text.Encoding]::ASCII.GetBytes($label)
        $bw.Write([byte]$lb.Length); $bw.Write($lb)
    }
    $bw.Write([byte]0)
    $bw.Write([byte]0); $bw.Write([byte]1)
    $bw.Write([byte]0); $bw.Write([byte]1)
    $bw.Flush()
    $query = $ms.ToArray()
    $bw.Dispose(); $ms.Dispose()
    Write-Verbose ("query({0}): {1}" -f $query.Length, (($query | ForEach-Object { $_.ToString('X2') }) -join ' '))

    $family = [System.Net.Sockets.AddressFamily]::InterNetwork
    if ($Server.Contains(':')) { $family = [System.Net.Sockets.AddressFamily]::InterNetworkV6 }
    $sock = New-Object System.Net.Sockets.Socket -ArgumentList @($family, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
    try {
        $sock.ReceiveTimeout = $Timeout * 1000
        $sock.SendTimeout = $Timeout * 1000
        $endpoint = New-Object System.Net.IPEndPoint -ArgumentList @([System.Net.IPAddress]::Parse($Server), 53)
        $sock.SendTo($query, $endpoint) | Out-Null
        $buf = [byte[]]::new(4096)
        $received = $sock.Receive($buf)
        $bytes = [byte[]]::new($received)
        [Array]::Copy($buf, 0, $bytes, 0, $received)
    } finally {
        $sock.Dispose()
    }

    $responseId = Read-U16 $bytes 0
    $flags = Read-U16 $bytes 2
    if ($responseId -ne $id) { throw 'dns_id_mismatch' }
    $qd = Read-U16 $bytes 4
    $an = Read-U16 $bytes 6
    $ns = Read-U16 $bytes 8
    $ar = Read-U16 $bytes 10
    $rcode = $flags -band 0x0F
    $off = 12
    for ($i = 0; $i -lt $qd; $i++) {
        $q = Read-DnsName $bytes $off
        $off = $q.End + 4
    }
    $ips = @()
    $ttls = @()
    $cnames = @()
    $total = $an + $ns + $ar
    for ($i = 0; $i -lt $total; $i++) {
        $n = Read-DnsName $bytes $off
        $off = $n.End
        $type = Read-U16 $bytes $off
        $class = Read-U16 $bytes ($off + 2)
        $ttl = ([long]$bytes[$off + 4] -shl 24) -bor ([long]$bytes[$off + 5] -shl 16) -bor ([long]$bytes[$off + 6] -shl 8) -bor [long]$bytes[$off + 7]
        $rdlen = Read-U16 $bytes ($off + 8)
        $off += 10
        if ($class -eq 1 -and $type -eq 1 -and $rdlen -eq 4) {
            $ips += ('{0}.{1}.{2}.{3}' -f $bytes[$off], $bytes[$off + 1], $bytes[$off + 2], $bytes[$off + 3])
            $ttls += [long]$ttl
        } elseif ($type -eq 5) {
            $c = Read-DnsName $bytes $off
            $cnames += $c.Name
        }
        $off += $rdlen
    }
    $status = 'resolver_error'
    if ($rcode -eq 0 -and $ips.Count -gt 0) { $status = 'success' }
    elseif ($rcode -eq 0) { $status = 'empty_answer' }
    $rcodeName = switch ($rcode) {
        0 { 'NOERROR' }
        2 { 'SERVFAIL' }
        3 { 'NXDOMAIN' }
        default { "RCODE_$rcode" }
    }
    $minTtl = $null
    if ($ttls.Count -gt 0) { $minTtl = ($ttls | Measure-Object -Minimum).Minimum }
    return @{ Status = $status; Rcode = $rcodeName; Ips = @($ips); Ttl = $minTtl; Cnames = @($cnames) }
}

function Resolve-SystemA {
    param([string]$Name)
    try {
        $addrs = @([System.Net.Dns]::GetHostAddresses($Name) |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
            ForEach-Object { $_.ToString() })
        return @{ Status = 'success'; Rcode = 'NOERROR'; Ips = $addrs; Ttl = $null; Cnames = @() }
    } catch {
        return @{ Status = 'resolver_error'; Rcode = $null; Ips = @(); Ttl = $null; Cnames = @() }
    }
}

function Resolve-DohA {
    param($Endpoint, [string]$Name, [int]$Timeout)
    try {
        $url = '{0}?name={1}&type=A' -f $Endpoint.Url, $Name
        $r = Invoke-RestMethod -Uri $url -Headers @{ 'accept' = 'application/dns-json' } -TimeoutSec $Timeout
        $ips = @($r.Answer | Where-Object { $_.type -eq 1 } | ForEach-Object { $_.data })
        $status = 'resolver_error'
        if ($r.Status -eq 0 -and $ips.Count -gt 0) { $status = 'success' }
        return @{ Status = $status; Rcode = ("RCODE_{0}" -f $r.Status); Ips = $ips; Ttl = $null; Cnames = @() }
    } catch {
        return @{ Status = 'resolver_error'; Rcode = $null; Ips = @(); Ttl = $null; Cnames = @() }
    }
}

if ($Direct) { [System.Net.WebRequest]::DefaultWebProxy = $null }

$gatewayServers = @()
try {
    $gatewayServers = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop |
        ForEach-Object { $_.ServerAddresses } |
        Where-Object { $_ -and $_ -ne '127.0.0.1' } |
        Sort-Object -Unique)
} catch {
    # Server Core / 精简角色可能无 Get-DnsClientServerAddress，回退解析 netsh 输出
    try {
        $lines = @(netsh interface ip show dnsservers 2>$null)
        $found = @()
        foreach ($line in $lines) {
            foreach ($m in [regex]::Matches([string]$line, '\b(?:\d{1,3}\.){3}\d{1,3}\b')) {
                $candidate = $m.Value
                if ($candidate -ne '127.0.0.1' -and $candidate -notin $found) { $found += $candidate }
            }
        }
        $gatewayServers = @($found | Sort-Object -Unique)
    } catch { }
}

$publicServers = @('223.5.5.5', '119.29.29.29', '114.114.114.114', '8.8.8.8', '1.1.1.1', '1.2.4.8')
$udpServers = @($gatewayServers + $publicServers | Where-Object { $_ } | Sort-Object -Unique)
$dohEndpoints = @(
    @{ Id = 'tencent'; Url = 'https://doh.pub/dns-query' },
    @{ Id = 'alidns'; Url = 'https://dns.alidns.com/resolve' },
    @{ Id = 'cloudflare'; Url = 'https://cloudflare-dns.com/dns-query' },
    @{ Id = 'google'; Url = 'https://dns.google/resolve' }
)

Write-Host "采样: $Samples 次 | 域名: $($Domains -join ', ') | UDP源: $($udpServers.Count) | DoH源: $($dohEndpoints.Count) | 直连DoH: $([bool]$Direct)"

$records = New-Object System.Collections.Generic.List[object]
foreach ($sample in 1..$Samples) {
    foreach ($domain in $Domains) {
        $r = Resolve-SystemA $domain
        $records.Add([pscustomobject]@{
            Sample = $sample; Domain = $domain; Source = 'system'; Group = 'system'
            Transport = 'system'; Status = $r.Status; Ips = ($r.Ips -join ','); TTL = $r.Ttl
        })
        foreach ($server in $udpServers) {
            $r = $null
            try { $r = Resolve-UdpA $server $domain $TimeoutSec } catch { Write-Verbose "UDP $server $domain : $($_.Exception.Message)" }
            if (-not $r) { $r = @{ Status = 'resolver_error'; Ips = @(); Ttl = $null } }
            $records.Add([pscustomobject]@{
                Sample = $sample; Domain = $domain; Source = "udp-$server"; Group = "udp:$server"
                Transport = 'udp53'; Status = $r.Status; Ips = ($r.Ips -join ','); TTL = $r.Ttl
            })
        }
        foreach ($ep in $dohEndpoints) {
            $r = Resolve-DohA $ep $domain $TimeoutSec
            $records.Add([pscustomobject]@{
                Sample = $sample; Domain = $domain; Source = "doh-$($ep.Id)"; Group = "doh:$($ep.Id)"
                Transport = 'doh'; Status = $r.Status; Ips = ($r.Ips -join ','); TTL = $r.Ttl
            })
        }
    }
}

$summary = foreach ($domain in $Domains) {
    $sampleVerdicts = @()
    $fakeIpHit = $false
    for ($s = 1; $s -le $Samples; $s++) {
        $rows = @($records | Where-Object { $_.Domain -eq $domain -and $_.Sample -eq $s -and $_.Status -eq 'success' })
        foreach ($row in $rows) {
            if ($row.Ips -match '(^|,)198\.18\.') { $fakeIpHit = $true }
        }
        $groups = @{}
        foreach ($row in $rows) {
            $key = (($row.Ips -split ',') | Sort-Object) -join ','
            if (-not $groups.ContainsKey($key)) { $groups[$key] = @() }
            $groups[$key] = @($groups[$key]) + $row.Group
        }
        $distinctSources = @($rows | ForEach-Object { $_.Group } | Sort-Object -Unique)
        if ($groups.Count -eq 0 -or $distinctSources.Count -lt 2) {
            $sampleVerdicts += 'insufficient_evidence'
            continue
        }
        if ($groups.Count -eq 1) {
            $sampleVerdicts += 'clean'
            continue
        }
        $ordered = @($groups.GetEnumerator() | Sort-Object { @($_.Value | Sort-Object -Unique).Count } -Descending)
        $minorityMultiple = $false
        foreach ($g in @($ordered | Select-Object -Skip 1)) {
            if (@($g.Value | Sort-Object -Unique).Count -ge 2) { $minorityMultiple = $true }
        }

        # 污染指纹：多个明文源（system/udp53）各自返回不同地址，且至少一个 DoH 源
        # 给出与全部明文组都不同的答案。正常 CDN 调度一般只产生 1-2 组一致结果。
        $transportByGroup = @{}
        foreach ($row in $rows) { $transportByGroup[$row.Group] = $row.Transport }
        $plainSets = @()
        $dohSets = @()
        foreach ($entry in $groups.GetEnumerator()) {
            $transports = @($entry.Value | ForEach-Object { $transportByGroup[$_] } | Sort-Object -Unique)
            if (($transports -contains 'udp53') -or ($transports -contains 'system')) { $plainSets += $entry.Key }
            if ($transports -contains 'doh') { $dohSets += $entry.Key }
        }
        $randomPlaintext = $false
        if ($plainSets.Count -ge 4 -and $dohSets.Count -ge 1) {
            foreach ($d in $dohSets) {
                if ($d -notin $plainSets) { $randomPlaintext = $true }
            }
        }
        if ($randomPlaintext -or $minorityMultiple) {
            $sampleVerdicts += 'suspected_pollution'
        } else {
            $sampleVerdicts += 'answer_mismatch'
        }
    }
    $verdict = 'clean'
    if ($fakeIpHit) {
        $verdict = 'fake_ip_suspected'
    } elseif ($Samples -ge 3 -and @($sampleVerdicts | Where-Object { $_ -eq 'suspected_pollution' }).Count -ge 3) {
        $verdict = 'suspected_pollution'
    } elseif (@($sampleVerdicts | Where-Object { $_ -eq 'answer_mismatch' }).Count -gt 0) {
        $verdict = 'answer_mismatch'
    } elseif (@($sampleVerdicts | Where-Object { $_ -eq 'insufficient_evidence' }).Count -eq $Samples) {
        $verdict = 'insufficient_evidence'
    }
    [pscustomobject]@{ Domain = $domain; Verdict = $verdict; PerSample = ($sampleVerdicts -join '/') }
}

Write-Host ''
Write-Host '=== 第一样本 DNS 解析明细 ==='
$records | Where-Object { $_.Sample -eq 1 } | Format-Table Domain, Source, Transport, Status, Ips, TTL -AutoSize | Out-String | Write-Host
Write-Host '=== 判定 ==='
$summary | Format-Table -AutoSize | Out-String | Write-Host

# 本地覆盖与代理状态（只读）
$winDir = $env:windir
if (-not $winDir) { $winDir = 'C:\Windows' }
$hostsPath = Join-Path -Path $winDir -ChildPath 'System32\drivers\etc\hosts'
$hostsHits = @()
if (Test-Path $hostsPath) {
    foreach ($line in Get-Content $hostsPath) {
        $text = $line.Trim()
        if ($text -and -not $text.StartsWith('#')) {
            foreach ($domain in $Domains) {
                if ($text -match [regex]::Escape($domain)) { $hostsHits += $text }
            }
        }
    }
}
$envProxyNames = @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy')
$envProxy = @($envProxyNames | Where-Object { (Get-Item "Env:$_" -ErrorAction SilentlyContinue).Value })
$reg = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
$ieProxy = 'disabled'
if ($reg -and $reg.ProxyEnable -eq 1) { $ieProxy = [string]$reg.ProxyServer }

Write-Host '=== 本地状态 ==='
Write-Host "hosts命中: $(@($hostsHits).Count) | 环境变量代理: $(if ($envProxy.Count) { $envProxy -join ',' } else { 'none' }) | IE代理: $ieProxy"
Write-Host "网关DNS: $(if ($gatewayServers.Count) { $gatewayServers -join ',' } else { 'none' })"

# TCP/TLS 链路（只读）
$link = @()
if (-not $SkipLink) {
    $target = $Domains[0]
    $tcpStatus = 'unknown'
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($target, 443, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutSec * 1000)) {
            $tcpStatus = 'timeout'
        } else {
            $client.EndConnect($iar) | Out-Null
            $tcpStatus = 'success'
        }
    } catch {
        $tcpStatus = 'connection_error: ' + $_.Exception.GetType().Name
    } finally {
        $client.Close()
    }
    $tlsStatus = 'not_run'
    if ($tcpStatus -eq 'success') {
        try {
            $client2 = New-Object System.Net.Sockets.TcpClient($target, 443)
            $stream = $client2.GetStream()
            $stream.ReadTimeout = $TimeoutSec * 1000
            $stream.WriteTimeout = $TimeoutSec * 1000
            $ssl = New-Object System.Net.Security.SslStream($stream, $false)
            $certs = New-Object System.Security.Cryptography.X509Certificates.X509CertificateCollection
            $ssl.AuthenticateAsClient($target, $certs, [System.Security.Authentication.SslProtocols]::Tls12, $false)
            $tlsStatus = 'success'
            $ssl.Dispose(); $client2.Close()
        } catch {
            $detail = $_.Exception.GetType().Name
            if ($_.Exception.InnerException) { $detail = $_.Exception.InnerException.GetType().Name }
            $tlsStatus = "failed: $detail"
        }
    }
    $link = @(
        [pscustomobject]@{ Layer = 'tcp'; Target = $target; Status = $tcpStatus },
        [pscustomobject]@{ Layer = 'tls'; Target = $target; Status = $tlsStatus }
    )
    Write-Host '=== 链路 ==='
    $link | Format-Table -AutoSize | Out-String | Write-Host
}

if ($OutJson) {
    $report = @{
        observed_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        verdicts = @($summary)
        records = $records.ToArray()
        hosts_hits = @($hostsHits)
        gateway_dns = @($gatewayServers)
        env_proxy = @($envProxy)
        ie_proxy = $ieProxy
        link = @($link)
        note = 'Read-only probe. Answer mismatch alone does not prove DNS pollution.'
    }
    $json = ConvertTo-Json -InputObject $report -Depth 6
    Set-Content -Path $OutJson -Value $json -Encoding UTF8
    Write-Host "证据已写入: $OutJson"
}

$rank = @{ 'clean' = 0; 'insufficient_evidence' = 1; 'answer_mismatch' = 2; 'fake_ip_suspected' = 3; 'suspected_pollution' = 4 }
$overall = 'clean'
foreach ($item in $summary) {
    if ($rank[$item.Verdict] -gt $rank[$overall]) { $overall = $item.Verdict }
}
Write-Host "overall_verdict=$overall"

if (-not $NoPause) {
    Write-Host ''
    Write-Host '检测完成。按回车键关闭窗口...'
    try { Read-Host | Out-Null } catch { }
}

if ($overall -eq 'clean') { exit 0 }
if ($overall -eq 'insufficient_evidence') { exit 4 }
exit 1
