<#
.SYNOPSIS
  Codex-LinkGuard DNS 只读交叉诊断（Windows PowerShell 5.1+/Server 2019）
.DESCRIPTION
  A/AAAA 分开采样，严格 UDP/DNS wire DoH，TCP/TLS/HTTPS。无凭据、无自动修复。
  默认仅显示摘要；-OutJson 显式产生私有新报告。
#>
[CmdletBinding()]
param(
    [string[]]$Domains = @('chatgpt.com', 'api.openai.com'),
    [ValidateRange(1,10)][int]$Samples = 3,
    [ValidateRange(1,30)][int]$TimeoutSec = 3,
    [switch]$Direct,
    [string]$Proxy,
    [switch]$SkipLink,
    [string]$OutJson,
    [switch]$NoPause,
    [switch]$FunctionsOnly
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function ConvertTo-DnsName {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { throw 'invalid_dns_name' }
    $idn = New-Object System.Globalization.IdnMapping
    $labels = @($Name.TrimEnd('.').Split('.') | ForEach-Object {
        $v = $idn.GetAscii($_)
        if ($v.Length -gt 63 -or $v -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$') { throw 'invalid_dns_name' }
        $v.ToLowerInvariant()
    })
    $nameAscii = $labels -join '.'
    if ($nameAscii.Length -gt 253) { throw 'invalid_dns_name' }
    return $nameAscii
}

function Read-U16 {
    param([byte[]]$Bytes,[int]$Offset)
    if ($Offset -lt 0 -or $Offset + 2 -gt $Bytes.Length) { throw 'truncated_dns_u16' }
    return (([int]$Bytes[$Offset] -shl 8) -bor [int]$Bytes[$Offset+1])
}

function Read-DnsName {
    param([byte[]]$Bytes,[int]$Offset)
    $labels = New-Object 'System.Collections.Generic.List[string]'
    $pos=$Offset; $jumped=$false; $end=$Offset; $seen=@{}; $wireLen=1
    while ($true) {
        if ($pos -lt 0 -or $pos -ge $Bytes.Length -or $seen.ContainsKey($pos)) { throw 'invalid_dns_name_pointer' }
        $seen[$pos]=$true
        $len=[int]$Bytes[$pos]
        if ($len -eq 0) {
            if (-not $jumped) { $end=$pos+1 }
            break
        }
        if (($len -band 0xC0) -eq 0xC0) {
            if ($pos+1 -ge $Bytes.Length) { throw 'truncated_dns_pointer' }
            $ptr=(($len -band 0x3F) -shl 8) -bor [int]$Bytes[$pos+1]
            if ($ptr -ge $pos) { throw 'invalid_dns_forward_pointer' }
            if (-not $jumped) { $end=$pos+2 }
            $pos=$ptr; $jumped=$true; continue
        }
        if (($len -band 0xC0) -ne 0 -or $len -gt 63) { throw 'invalid_dns_label_type' }
        $pos++
        if ($pos+$len -gt $Bytes.Length) { throw 'truncated_dns_label' }
        $wireLen += 1+$len
        if ($wireLen -gt 255) { throw 'oversized_dns_name' }
        $label=[Text.Encoding]::ASCII.GetString($Bytes,$pos,$len)
        if ($label -notmatch '^[A-Za-z0-9_-]+$') { throw 'invalid_dns_label' }
        $labels.Add($label.ToLowerInvariant()) | Out-Null
        $pos += $len
    }
    return @{Name=($labels -join '.'); End=$end}
}

function New-DnsQuery {
    param([string]$Name,[ValidateSet('A','AAAA')][string]$RecordType)
    $nameAscii=ConvertTo-DnsName $Name
    $random=New-Object byte[] 2
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($random) } finally { $rng.Dispose() }
    $id=Read-U16 $random 0
    $qtype=if ($RecordType -eq 'A') {1} else {28}
    $ms=New-Object IO.MemoryStream
    try {
        $header=[byte[]]@($random[0],$random[1],1,0,0,1,0,0,0,0,0,0)
        $ms.Write($header,0,$header.Length)
        foreach ($label in $nameAscii.Split('.')) {
            $lb=[Text.Encoding]::ASCII.GetBytes($label)
            $ms.WriteByte([byte]$lb.Length);$ms.Write($lb,0,$lb.Length)
        }
        $tail=[byte[]]@(0,0,$qtype,0,1);$ms.Write($tail,0,$tail.Length)
        return @{Id=$id;Bytes=$ms.ToArray()}
    } finally { $ms.Dispose() }
}

function Parse-DnsResponse {
    param([byte[]]$Bytes,[int]$Id,[string]$Name,[ValidateSet('A','AAAA')][string]$RecordType)
    if ($Bytes.Length -lt 12 -or $Bytes.Length -gt 65535) { throw 'invalid_dns_size' }
    $flags=Read-U16 $Bytes 2
    $qd=Read-U16 $Bytes 4; $an=Read-U16 $Bytes 6; $ns=Read-U16 $Bytes 8; $ar=Read-U16 $Bytes 10
    if ((Read-U16 $Bytes 0) -ne $Id -or ($flags -band 0x8000) -eq 0 -or ($flags -band 0x7800) -ne 0 -or ($flags -band 0x0200) -ne 0 -or $qd -ne 1) { throw 'invalid_dns_header' }
    $q=Read-DnsName $Bytes 12
    $qtype=if ($RecordType -eq 'A') {1} else {28}
    if ($q.Name -cne (ConvertTo-DnsName $Name) -or (Read-U16 $Bytes $q.End) -ne $qtype -or (Read-U16 $Bytes ($q.End+2)) -ne 1) { throw 'dns_question_mismatch' }
    $off=$q.End+4
    $records=New-Object 'System.Collections.Generic.List[object]'
    for ($i=0;$i -lt ($an+$ns+$ar);$i++) {
        $n=Read-DnsName $Bytes $off
        $off=$n.End
        if ($off+10 -gt $Bytes.Length) { throw 'truncated_dns_rr' }
        $rt=Read-U16 $Bytes $off; $class=Read-U16 $Bytes ($off+2)
        $ttl=([long]$Bytes[$off+4] -shl 24) -bor ([long]$Bytes[$off+5] -shl 16) -bor ([long]$Bytes[$off+6] -shl 8) -bor [long]$Bytes[$off+7]
        $rdlen=Read-U16 $Bytes ($off+8); $off+=10; $end=$off+$rdlen
        if ($end -gt $Bytes.Length) { throw 'truncated_dns_rdata' }
        # Authority/additional records are never answer evidence.
        if ($i -lt $an -and $class -eq 1) {
            if ($rt -eq $qtype) {
                $expected=if ($qtype -eq 1) {4} else {16}
                if ($rdlen -ne $expected) { throw 'invalid_dns_address_size' }
                $raw=New-Object byte[] $rdlen
                [Array]::Copy($Bytes,$off,$raw,0,$rdlen)
                $ip=[Net.IPAddress]::new($raw).ToString()
                $records.Add(@{Owner=$n.Name;Type=$rt;Value=$ip;Ttl=$ttl}) | Out-Null
            } elseif ($rt -eq 5) {
                $c=Read-DnsName $Bytes $off
                if ($c.End -ne $end -or -not $c.Name) { throw 'invalid_dns_cname_length' }
                $records.Add(@{Owner=$n.Name;Type=5;Value=$c.Name;Ttl=$ttl}) | Out-Null
            }
        }
        $off=$end
    }
    if ($off -ne $Bytes.Length) { throw 'unexpected_dns_trailing_bytes' }
    $rcode=$flags -band 0x0F
    $rcodeName=switch($rcode){0{'NOERROR'};1{'FORMERR'};2{'SERVFAIL'};3{'NXDOMAIN'};default{"RCODE_$rcode"}}
    if ($rcode -ne 0) {
        $status=switch($rcode){2{'servfail'};3{'nxdomain'};default{'resolver_error'}}
        return @{Status=$status;Rcode=$rcodeName;Ips=@();Cnames=@();Ttl=$null}
    }
    $owner=$q.Name;$visited=@{};$cnames=@()
    while ($true) {
        if ($visited.ContainsKey($owner) -or $visited.Count -ge 32) { throw 'dns_cname_loop' }
        $visited[$owner]=$true
        $matching=@($records | Where-Object {$_.Owner -ceq $owner})
        $aliases=@($matching | Where-Object {$_.Type -eq 5})
        $addresses=@($matching | Where-Object {$_.Type -eq $qtype})
        if ($aliases.Count -eq 0) {
            $minTtl=$null
            if ($addresses.Count -gt 0) { $minTtl=($addresses | ForEach-Object {$_.Ttl} | Measure-Object -Minimum).Minimum }
            $status=if ($addresses.Count -gt 0) {'success'} else {'empty_answer'}
            return @{Status=$status;Rcode='NOERROR';Ips=@($addresses | ForEach-Object {$_.Value} | Sort-Object -Unique);Cnames=@($cnames);Ttl=$minTtl}
        }
        $targets=@($aliases | ForEach-Object {$_.Value} | Sort-Object -Unique)
        if ($targets.Count -ne 1 -or $addresses.Count -gt 0) { throw 'ambiguous_dns_cname' }
        $cnames+=$targets[0];$owner=$targets[0]
    }
}

function Resolve-UdpDns {
    param([string]$Server,[string]$Name,[string]$RecordType,[int]$Timeout)
    $query=New-DnsQuery $Name $RecordType
    $address=[Net.IPAddress]::Parse($Server)
    $sock=[Net.Sockets.Socket]::new($address.AddressFamily,[Net.Sockets.SocketType]::Dgram,[Net.Sockets.ProtocolType]::Udp)
    try {
        $sock.ReceiveTimeout=$Timeout*1000;$sock.SendTimeout=$Timeout*1000
        # Connected UDP filters unsolicited replies from a different endpoint.
        $peer=[Net.IPEndPoint]::new($address,53)
        $sock.Connect($peer)
        if (-not $sock.RemoteEndPoint.Equals($peer)) { throw 'udp_peer_mismatch' }
        $sock.Send([byte[]]$query.Bytes) | Out-Null
        $buf=New-Object byte[] 65535
        $n=$sock.Receive($buf)
        $data=New-Object byte[] $n;[Array]::Copy($buf,0,$data,0,$n)
        return (Parse-DnsResponse $data $query.Id $Name $RecordType)
    } finally {$sock.Dispose()}
}

function Resolve-SystemDns {
    param([string]$Name,[string]$RecordType,[int]$Timeout)
    $family=if ($RecordType -eq 'A') {[Net.Sockets.AddressFamily]::InterNetwork} else {[Net.Sockets.AddressFamily]::InterNetworkV6}
    $ar=[Net.Dns]::BeginGetHostAddresses($Name,$null,$null)
    if (-not $ar.AsyncWaitHandle.WaitOne($Timeout*1000)) { throw 'system_dns_timeout' }
    $ips=@([Net.Dns]::EndGetHostAddresses($ar) | Where-Object {$_.AddressFamily -eq $family} | ForEach-Object {$_.ToString()} | Sort-Object -Unique)
    $status=if ($ips.Count -gt 0) {'success'} else {'empty_answer'}
    return @{Status=$status;Rcode='NOERROR';Ips=$ips;Cnames=@();Ttl=$null}
}

function New-ProxyRoute {
    param([bool]$DirectRequested,[string]$ProxyUrl)
    if ($DirectRequested -and $ProxyUrl) { throw 'invalid_proxy_configuration' }
    if ($ProxyUrl) {
        if ($ProxyUrl -match '[\s\x00-\x1f\x7f]' -or $ProxyUrl -notmatch '^http://(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}/?$') { throw 'invalid_proxy_configuration' }
        $uri=[Uri]::new($ProxyUrl)
        if ($uri.Port -lt 1 -or $uri.Port -gt 65535 -or $uri.UserInfo) { throw 'invalid_proxy_configuration' }
        $proxyObject=[Net.WebProxy]::new($uri,$false)
        $proxyObject.BypassProxyOnLocal=$false
        $proxyObject.Credentials=$null
        return @{Name='proxy';Group='shared-explicit-proxy';Object=$proxyObject}
    }
    if ($DirectRequested) {return @{Name='direct';Group='direct';Object=$null}}
    # Do not inspect or print configured proxy URLs/credentials. The default
    # OS route may bypass or share a proxy, so report unknown, not direct.
    $systemProxy=[Net.WebRequest]::GetSystemWebProxy()
    if ($systemProxy) {$systemProxy.Credentials=$null}
    return @{Name='unknown';Group='shared-os-http';Object=$systemProxy}
}

function New-HttpRequest {
    param([string]$Url,$Route,[int]$Timeout)
    $r=[Net.HttpWebRequest][Net.WebRequest]::Create($Url)
    $r.Proxy=$Route.Object
    $r.UseDefaultCredentials=$false;$r.Credentials=$null
    $r.AllowAutoRedirect=$false;$r.KeepAlive=$false
    $r.Timeout=$Timeout*1000;$r.ReadWriteTimeout=$Timeout*1000
    return $r
}

function Resolve-DohDns {
    param([string]$Url,[string]$Name,[string]$RecordType,[int]$Timeout,$Route)
    $query=New-DnsQuery $Name $RecordType
    $request=New-HttpRequest $Url $Route $Timeout
    $request.Method='POST';$request.ContentType='application/dns-message';$request.Accept='application/dns-message'
    $request.ContentLength=$query.Bytes.Length
    $response=$null;$stream=$null;$ms=$null
    $clock=[Diagnostics.Stopwatch]::StartNew()
    try {
        $writer=$request.GetRequestStream()
        try {$writer.Write([byte[]]$query.Bytes,0,$query.Bytes.Length)} finally {$writer.Dispose()}
        $response=[Net.HttpWebResponse]$request.GetResponse()
        if ([int]$response.StatusCode -ne 200 -or $response.ContentType -notmatch '^application/dns-message(?:\s*;|$)' -or $response.ContentLength -gt 65535) {throw 'invalid_doh_http_response'}
        $stream=$response.GetResponseStream()
        $ms=New-Object IO.MemoryStream;$buffer=New-Object byte[] 4096
        while ($true) {
            $remaining=$Timeout*1000-[int]$clock.ElapsedMilliseconds
            if ($remaining -le 0) {throw 'doh_timeout'}
            if ($stream.CanTimeout) {$stream.ReadTimeout=$remaining}
            $n=$stream.Read($buffer,0,[Math]::Min($buffer.Length,[int](65536-$ms.Length)))
            if ($n -eq 0) {break}
            $ms.Write($buffer,0,$n)
            if ($ms.Length -gt 65535) {throw 'oversized_doh_response'}
        }
        return (Parse-DnsResponse ($ms.ToArray()) $query.Id $Name $RecordType)
    } catch [Net.WebException] {
        if ($_.Exception.Response) {
            $code=[int]$_.Exception.Response.StatusCode
            $_.Exception.Response.Dispose()
            if ($code -eq 407) {throw 'proxy_auth_error'}
        }
        throw 'doh_http_error'
    } finally {
        if ($stream) {$stream.Dispose()};if ($ms) {$ms.Dispose()};if ($response) {$response.Dispose()}
        $request.Abort()
    }
}

function Get-ResolverOperator {
    param([string]$Source)
    switch ($Source.ToLowerInvariant()) {
        {$_ -in @('1.1.1.1','1.0.0.1','2606:4700:4700::1111','cloudflare-dns.com')} {return 'cloudflare'}
        {$_ -in @('8.8.8.8','8.8.4.4','2001:4860:4860::8888','dns.google')} {return 'google'}
        {$_ -in @('223.5.5.5','223.6.6.6','dns.alidns.com')} {return 'alidns'}
        {$_ -in @('119.29.29.29','doh.pub')} {return 'tencent'}
        {$_ -in @('114.114.114.114','114.114.115.115')} {return '114dns'}
        'system' {return 'unknown_system'}
        default {return 'unknown_configured_dns'}
    }
}

function New-DnsResult {
    param($Result,[string]$SourceId,[string]$Operator,[string]$Transport,[string]$RouteName,[string]$Group,[string]$Domain,[string]$RecordType,[int]$Sample,[long]$Elapsed)
    return [pscustomobject]@{
        source_id=$SourceId;resolver_operator=$Operator;transport=$Transport;path=$RouteName;direct_or_proxy=$RouteName;source_group=$Group
        target=$Domain;record_type=$RecordType;sample=$Sample;status=$Result.Status;rcode=$Result.Rcode;answers=@($Result.Ips);cname_chain=@($Result.Cnames)
        ttl=$Result.Ttl;elapsed_ms=$Elapsed;observed_at=[DateTime]::UtcNow.ToString('o')
        resolution_path=$RouteName;transport_verified=($Result.Status -eq 'success' -and $Transport -ne 'system');proxy_verified=$false
        doh_verified=($Result.Status -eq 'success' -and $Transport -eq 'doh');evidence_level='observed'
    }
}

function Get-AnswerKey {
    param($Row)
    if ($Row.status -ne 'success') {return ''}
    $valid=@(foreach ($v in $Row.answers) {
        $a=$null
        if ([Net.IPAddress]::TryParse([string]$v,[ref]$a) -and (($Row.record_type -eq 'A' -and $a.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) -or ($Row.record_type -eq 'AAAA' -and $a.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6))) {$a.ToString()}
    })
    return (($valid | Sort-Object -Unique) -join ',')
}

function Test-FakeIp {
    param($Rows)
    foreach ($row in $Rows) {
        foreach ($ip in (Get-AnswerKey $row).Split(',')) {
            if ($row.record_type -eq 'A' -and $ip -match '^198\.(18|19)\.') {return $true}
        }
    }
    return $false
}

function Test-Independent {
    param($Rows)
    $r=@($Rows | Where-Object {Get-AnswerKey $_})
    for ($i=0;$i -lt $r.Count;$i++) {
        for ($j=$i+1;$j -lt $r.Count;$j++) {
            $a=$r[$i];$b=$r[$j]
            if ($a.source_group -eq $b.source_group -or $a.resolver_operator -eq $b.resolver_operator) {continue}
            # Unknown configured/system addresses cannot prove distinct operators.
            if ($a.resolver_operator -like 'unknown*' -or $b.resolver_operator -like 'unknown*') {continue}
            if ($a.path -eq $b.path -and $a.path -in @('proxy','unknown')) {continue}
            if (($a.transport -eq 'system' -and $b.transport -eq 'udp53') -or ($b.transport -eq 'system' -and $a.transport -eq 'udp53')) {continue}
            return $true
        }
    }
    return $false
}

function Get-SampleVerdict {
    param($Rows)
    if (Test-FakeIp $Rows) {return 'fake_ip_suspected'}
    if (@($Rows | ForEach-Object {$_.record_type} | Sort-Object -Unique).Count -ne 1) {return 'insufficient_evidence'}
    $good=@($Rows | Where-Object {Get-AnswerKey $_})
    if (-not (Test-Independent $good)) {return 'insufficient_evidence'}
    $sets=@($good | ForEach-Object {Get-AnswerKey $_} | Sort-Object -Unique)
    if ($sets.Count -eq 1) {return 'clean'}
    $plain=@($good | Where-Object {$_.transport -in @('system','udp53')})
    $doh=@($good | Where-Object {$_.transport -eq 'doh'})
    $plainSets=@($plain | ForEach-Object {Get-AnswerKey $_} | Sort-Object -Unique)
    $operatorGroups=@($plain | Where-Object {$_.resolver_operator -notlike 'unknown*'} | Group-Object resolver_operator)
    $independent=@(foreach ($op in $operatorGroups) {
        $answer=@($op.Group | ForEach-Object {Get-AnswerKey $_} | Sort-Object -Unique)
        $groups=@($op.Group | ForEach-Object {$_.source_group} | Sort-Object -Unique)
        if ($answer.Count -eq 1 -and $groups.Count -eq 1 -and @($plain | Where-Object {$_.source_group -eq $groups[0]} | ForEach-Object {$_.resolver_operator} | Sort-Object -Unique).Count -eq 1) {$answer[0]}
    })
    $independent=@($independent | Sort-Object -Unique)
    if ($independent.Count -ge 4) {
        foreach ($d in $doh) {
            if ((Get-AnswerKey $d) -notin $plainSets) {
                foreach ($p in $plain) {
                    if (Test-Independent @($p,$d)) {return 'suspected_pollution'}
                }
            }
        }
    }
    # No minority/tie or known-prefix shortcut.
    return 'answer_mismatch'
}

function Get-ConsecutiveVerdict {
    param([string[]]$Verdicts)
    if ('fake_ip_suspected' -in $Verdicts) {return 'fake_ip_suspected'}
    $pollutionCount=@($Verdicts | Where-Object {$_ -eq 'suspected_pollution'}).Count
    if ($Verdicts.Count -ge 3 -and $pollutionCount * 2 -gt $Verdicts.Count) {return 'suspected_pollution'}
    if ('suspected_pollution' -in $Verdicts -or 'answer_mismatch' -in $Verdicts) {return 'answer_mismatch'}
    if ($Verdicts.Count -gt 0 -and @($Verdicts | Where-Object {$_ -ne 'clean'}).Count -eq 0) {return 'clean'}
    return 'insufficient_evidence'
}

function Get-OverallVerdict {
    param([string[]]$Verdicts)
    foreach ($v in @('fake_ip_suspected','suspected_pollution','answer_mismatch','blocked_after_dns','insufficient_evidence')) {
        if ($v -in $Verdicts) {return $v}
    }
    if ($Verdicts.Count -gt 0 -and @($Verdicts | Where-Object {$_ -ne 'clean'}).Count -eq 0) {return 'clean'}
    return 'insufficient_evidence'
}

function Test-Link {
    param([string]$Domain,[int]$Timeout,$Route)
    $tcpStatus='connection_error';$tlsStatus='not_run';$tlsVersion=$null
    $client=New-Object Net.Sockets.TcpClient;$ssl=$null
    $clock=[Diagnostics.Stopwatch]::StartNew();$tcpElapsed=$null;$tlsElapsed=$null
    try {
        $ar=$client.BeginConnect($Domain,443,$null,$null)
        if (-not $ar.AsyncWaitHandle.WaitOne($Timeout*1000)) {$tcpStatus='timeout';$tcpElapsed=$clock.ElapsedMilliseconds}
        else {
            $client.EndConnect($ar);$tcpStatus='success';$tcpElapsed=$clock.ElapsedMilliseconds
            $clock.Restart();$tlsStatus='connection_error'
            $ssl=[Net.Security.SslStream]::new($client.GetStream(),$false)
            $certs=New-Object Security.Cryptography.X509Certificates.X509CertificateCollection
            $tr=$ssl.BeginAuthenticateAsClient($Domain,$certs,[Security.Authentication.SslProtocols]::Tls12,$false,$null,$null)
            if (-not $tr.AsyncWaitHandle.WaitOne($Timeout*1000)) {$tlsStatus='timeout'}
            else {$ssl.EndAuthenticateAsClient($tr);$tlsStatus='success';$tlsVersion=$ssl.SslProtocol.ToString()}
            $tlsElapsed=$clock.ElapsedMilliseconds
        }
    } catch {
        if ($tcpStatus -eq 'success') {$tlsStatus='connection_error';$tlsElapsed=$clock.ElapsedMilliseconds}
        else {$tcpStatus='connection_error';$tcpElapsed=$clock.ElapsedMilliseconds}
    } finally {if ($ssl) {$ssl.Dispose()};$client.Close()}
    $request=$null;$response=$null;$statusCode=$null;$httpsStatus='connection_error'
    $clock.Restart()
    try {
        $request=New-HttpRequest ('https://'+$Domain+'/') $Route $Timeout
        $request.Method='HEAD'
        $response=[Net.HttpWebResponse]$request.GetResponse()
        $statusCode=[int]$response.StatusCode
        $httpsStatus=if ($statusCode -eq 407) {'proxy_auth_error'} elseif ($statusCode -ge 200 -and $statusCode -lt 400) {'success'} else {'http_error'}
    } catch [Net.WebException] {
        if ($_.Exception.Response) {
            $response=$_.Exception.Response;$statusCode=[int]$response.StatusCode
            $httpsStatus=if ($statusCode -eq 407) {'proxy_auth_error'} else {'http_error'}
        } elseif ($_.Exception.Status -eq [Net.WebExceptionStatus]::Timeout) {$httpsStatus='timeout'}
    } finally {if ($response) {$response.Dispose()};if ($request) {$request.Abort()}}
    $https=@{layer='https';status=$httpsStatus;elapsed_ms=$clock.ElapsedMilliseconds;path=$Route.Name}
    if ($null -ne $statusCode) {$https.status_code=$statusCode}
    $tls=@{layer='tls';status=$tlsStatus;elapsed_ms=$tlsElapsed;path='direct'}
    if ($tlsVersion) {$tls.version=$tlsVersion}
    return @(@{layer='tcp';status=$tcpStatus;elapsed_ms=$tcpElapsed;path='direct'},$tls,$https)
}

function Write-PrivateReport {
    param([string]$Path,[string]$Json)
    # Explicit local file only, no overwrite, no reparse-point parent traversal.
    $full=[IO.Path]::GetFullPath($Path)
    $parent=[IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($full))
    if (-not $parent.Exists) {throw 'report_parent_missing'}
    while ($parent) {
        if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {throw 'report_reparse_parent'}
        $parent=$parent.Parent
    }
    if ([IO.Path]::GetExtension($full) -ne '.json' -or [IO.File]::Exists($full)) {throw 'report_new_json_only'}
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=New-Object Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))
    # .NET Framework creates a private temporary file with ACL already set;
    # atomic same-directory move never overwrites an existing destination.
    $temp=Join-Path ([IO.Path]::GetDirectoryName($full)) ('.linkguard-'+[Guid]::NewGuid().ToString('N')+'.tmp')
    $created=$false;$stream=$null
    try {
        $stream=[IO.FileStream]::new($temp,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)
        $created=$true
        $writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false),4096,$true)
        try {$writer.Write($Json);$writer.Flush();$stream.Flush($true)} finally {$writer.Dispose()}
        $stream.Dispose();$stream=$null
        [IO.File]::Move($temp,$full);$created=$false
    } finally {
        if ($stream) {$stream.Dispose()}
        if ($created) {[IO.File]::Delete($temp)}
    }
}

if ($FunctionsOnly) {return}

try {[Console]::OutputEncoding=[Text.Encoding]::UTF8} catch {}
try {
    $Domains=@($Domains | ForEach-Object {ConvertTo-DnsName $_} | Sort-Object -Unique)
    if ($Domains.Count -eq 0) {throw 'invalid_domain'}
    $route=New-ProxyRoute ([bool]$Direct) $Proxy
} catch {Write-Host '参数无效：域名或代理格式不受支持（不接受凭据）。';exit 4}

$oldTls=[Net.ServicePointManager]::SecurityProtocol
$records=New-Object 'System.Collections.Generic.List[object]'
$summary=@();$link=@();$gateway=@()
try {
    # Process-local TLS setting, restored before returning; no OS configuration change.
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    try {
        $gateway=@(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {$_.ServerAddresses} | Where-Object {$_} | Sort-Object -Unique)
    } catch {
        # Do not infer resolver addresses by extracting arbitrary IPs from localized netsh.
        $gateway=@()
    }
    $public=@('223.5.5.5','119.29.29.29','114.114.114.114','8.8.8.8','1.1.1.1')
    $servers=@(foreach ($s in @($gateway+$public | Sort-Object -Unique)) {
        $ip=$null;if ([Net.IPAddress]::TryParse([string]$s,[ref]$ip)) {$ip.ToString()}
    })
    $servers=@($servers | Sort-Object -Unique)
    $doh=@(@{Id='tencent';Url='https://doh.pub/dns-query'},@{Id='alidns';Url='https://dns.alidns.com/dns-query'})
    $failure=@{Status='resolver_error';Rcode=$null;Ips=@();Cnames=@();Ttl=$null}
    for ($sample=1;$sample -le $Samples;$sample++) {
        foreach ($domain in $Domains) {
            foreach ($rtype in @('A','AAAA')) {
                $clock=[Diagnostics.Stopwatch]::StartNew()
                try {$result=Resolve-SystemDns $domain $rtype $TimeoutSec} catch {$result=$failure}
                $records.Add((New-DnsResult $result 'system' 'unknown_system' 'system' 'unknown' 'system' $domain $rtype $sample $clock.ElapsedMilliseconds)) | Out-Null
                $i=0
                foreach ($server in $servers) {
                    $i++;$op=Get-ResolverOperator $server
                    $clock.Restart()
                    try {$result=Resolve-UdpDns $server $domain $rtype $TimeoutSec} catch {$result=$failure}
                    $records.Add((New-DnsResult $result "udp-$i" $op 'udp53' 'direct' "udp:$op" $domain $rtype $sample $clock.ElapsedMilliseconds)) | Out-Null
                }
                foreach ($endpoint in $doh) {
                    $clock.Restart();$group=if ($route.Name -eq 'direct') {"doh:$($endpoint.Id)"} else {$route.Group}
                    try {$result=Resolve-DohDns $endpoint.Url $domain $rtype $TimeoutSec $route}
                    catch {
                        $result=$failure
                        if ($_.Exception.Message -eq 'proxy_auth_error') {$result=@{Status='proxy_auth_error';Rcode=$null;Ips=@();Cnames=@();Ttl=$null}}
                    }
                    $records.Add((New-DnsResult $result "doh-$($endpoint.Id)" $endpoint.Id 'doh' $route.Name $group $domain $rtype $sample $clock.ElapsedMilliseconds)) | Out-Null
                }
            }
        }
    }
    foreach ($domain in $Domains) {
        foreach ($rtype in @('A','AAAA')) {
            $sampleVerdicts=@(for ($sample=1;$sample -le $Samples;$sample++) {
                Get-SampleVerdict @($records | Where-Object {$_.target -eq $domain -and $_.record_type -eq $rtype -and $_.sample -eq $sample})
            })
            $summary+=[pscustomobject]@{target=$domain;record_type=$rtype;verdict=(Get-ConsecutiveVerdict $sampleVerdicts);per_sample=$sampleVerdicts}
        }
    }
    if (-not $SkipLink) {$link=@(Test-Link $Domains[0] $TimeoutSec $route)}
} finally {[Net.ServicePointManager]::SecurityProtocol=$oldTls}

$overall=Get-OverallVerdict @($summary | ForEach-Object {$_.verdict})
$reasons=@('record_types_compared_separately','strict_majority_sample_policy','pollution_not_proven')
if ($overall -eq 'clean' -and $link.Count -gt 0) {
    $selected=if ($route.Name -eq 'proxy') {@($link | Where-Object {$_.path -eq 'proxy'})} elseif ($route.Name -eq 'direct') {@($link | Where-Object {$_.path -eq 'direct'})} else {@($link | Where-Object {$_.layer -eq 'https'})}
    if (@($selected | Where-Object {$_.status -in @('connection_error','timeout','certificate_error','proxy_auth_error')}).Count -gt 0) {$overall='blocked_after_dns';$reasons+='link_transport_failed'}
}
$confidence=switch($overall){'clean'{0.8};'answer_mismatch'{0.45};'fake_ip_suspected'{0.9};'suspected_pollution'{0.75};'blocked_after_dns'{0.8};default{0.35}}
$action=switch($overall){
    'clean'{'继续观察，不修改 DNS。'}
    'answer_mismatch'{'排除 CDN、IPv4/IPv6 与共享代理后复核，不自动修复。'}
    'fake_ip_suspected'{'检查 Fake-IP、TUN 与本地覆盖，不写 hosts。'}
    'suspected_pollution'{'仍需独立路径证据，修复前取得授权。'}
    'blocked_after_dns'{'检查实际应用代理、TCP/TLS/HTTPS，不修改 DNS。'}
    default{'增加独立来源与连续采样，不修改系统配置。'}
}
# Minimize host/registry output: only a matched-domain flag, never raw lines,
# proxy address, environment values, credentials or raw exception messages.
$hostHits=0
try {
    $hostsPath=Join-Path $env:windir 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hostsPath) {
        foreach ($line in Get-Content -LiteralPath $hostsPath) {
            $parts=@(($line -split '#',2)[0].Trim() -split '\s+')
            if ($parts.Count -gt 1 -and @($parts | Select-Object -Skip 1 | Where-Object {$_ -in $Domains}).Count -gt 0) {$hostHits++}
        }
    }
} catch {}
$dohObserved=@($records | Where-Object {$_.transport -eq 'doh' -and $_.status -eq 'success'}).Count -gt 0
$report=@{
    schema_version=1;tool_version='0.3.0';knowledge_base_version='0.3.0';platform='windows';privacy_mode='local';observed_at=[DateTime]::UtcNow.ToString('o')
    verdict=$overall;confidence=$confidence;recommended_action=$action;symptom='unspecified';next_layers=@('dns','proxy','tcp','tls','https')
    reason_codes=$reasons;dns_results=$records.ToArray();link_results=$link;sample_verdicts=$summary
    path_evidence=@{probe_path=$route.Name;probe_transport='doh';doh_request_observed=$dohObserved;doh_path_evidence='unknown';proxy_verified=$false;node_path_verified=$false;gateway_upstream_doh_verified=$false;evidence_limit='Observed route request, not verified application connection or upstream path.';configured_dns_count=$gateway.Count;hosts_match_count=$hostHits}
    uncertainties=@('Configured source/path is not proof of independent upstream or actual application route.','System resolver TTL/CNAME unavailable; DNS wire results retain those fields.','Windows link probe does not test WebSocket.')
}
Write-Host ('overall_verdict='+$overall)
Write-Host ("samples=$Samples records=$($records.Count) route=$($route.Name) hosts_matches=$hostHits")
Write-Host $action
if ($OutJson) {
    try {Write-PrivateReport $OutJson (ConvertTo-Json -InputObject $report -Depth 10);Write-Host '已写入私有 JSON 新报告。'}
    catch {Write-Host '报告未写入：目标必须是新 JSON 文件且支持安全 ACL。';exit 4}
}
if (-not $NoPause) {try {Read-Host '检测完成，按回车关闭' | Out-Null} catch {}}
if ($overall -eq 'clean') {exit 0};if ($overall -eq 'insufficient_evidence') {exit 4};exit 1
