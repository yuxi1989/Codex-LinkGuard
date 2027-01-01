# Pure offline fixtures. This script must run on Windows PowerShell 5.1 CI.
$ErrorActionPreference='Stop'
$scriptPath=Join-Path $PSScriptRoot '..\tools\windows\check-codex-dns.ps1'
. $scriptPath -FunctionsOnly
$passed=0
function Assert-Equal { param($Actual,$Expected,[string]$Name)
    if ($Actual -cne $Expected) {throw "fixture failed: $Name"}
    $script:passed++
}
function Assert-Throws {param([scriptblock]$Action,[string]$Name)
    $caught=$false
    try {& $Action | Out-Null} catch {$caught=$true}
    if (-not $caught) {throw "fixture did not reject: $Name"}
    $script:passed++
}
function Bytes {param([string]$Hex)
    $text=$Hex -replace '\s',''
    $out=New-Object byte[] ($text.Length/2)
    for ($i=0;$i -lt $out.Length;$i++) {$out[$i]=[Convert]::ToByte($text.Substring($i*2,2),16)}
    return ,$out
}
# Deterministic wire replies for example.test; all addresses are documentation ranges.
$qA='076578616d706c6504746573740000010001'
$qAAAA='076578616d706c65047465737400001c0001'
$rA='c00c000100010000003c0004c0000201'
$rAAAA='c00c001c00010000003c001020010db8000000000000000000000001'
$rCname='c00c0005000100000078001405616c696173076578616d706c65047465737400'
$rAlias='05616c696173076578616d706c6504746573740000010001000000780004c0000202'
$rGlue='056f74686572047465737400000100010000003c0004cb007101'
$a=Parse-DnsResponse (Bytes ('123481800001000100000000'+$qA+$rA)) 0x1234 'example.test' 'A'
Assert-Equal $a.Status 'success' 'A status'
Assert-Equal ($a.Ips -join ',') '192.0.2.1' 'A address'
Assert-Equal $a.Ttl 60 'A TTL'
$aaaa=Parse-DnsResponse (Bytes ('123481800001000100000000'+$qAAAA+$rAAAA)) 0x1234 'example.test' 'AAAA'
Assert-Equal ($aaaa.Ips -join ',') '2001:db8::1' 'AAAA address'
$c=Parse-DnsResponse (Bytes ('123481800001000200000001'+$qA+$rCname+$rAlias+$rGlue)) 0x1234 'example.test' 'A'
Assert-Equal ($c.Ips -join ',') '192.0.2.2' 'CNAME owner only'
Assert-Equal ($c.Cnames -join ',') 'alias.example.test' 'CNAME chain'
$g=Parse-DnsResponse (Bytes ('123481800001000000000001'+$qA+$rGlue)) 0x1234 'example.test' 'A'
Assert-Equal $g.Status 'empty_answer' 'additional glue excluded'
$unrelated=Parse-DnsResponse (Bytes ('123481800001000100000000'+$qA+$rGlue)) 0x1234 'example.test' 'A'
Assert-Equal $unrelated.Status 'empty_answer' 'unrelated answer owner excluded'
$nx=Parse-DnsResponse (Bytes ('123481830001000100000000'+$qA+$rA)) 0x1234 'example.test' 'A'
Assert-Equal $nx.Status 'nxdomain' 'NXDOMAIN not success'
Assert-Equal $nx.Ips.Count 0 'NXDOMAIN no accepted IP'
Assert-Throws {Parse-DnsResponse (Bytes ('123481800001000100000000'+$qA+$rA)) 0x0001 'example.test' 'A'} 'ID mismatch'
Assert-Throws {Parse-DnsResponse (Bytes ('123401800001000100000000'+$qA+$rA)) 0x1234 'example.test' 'A'} 'QR absent'
Assert-Throws {Parse-DnsResponse (Bytes ('123483800001000100000000'+$qA+$rA)) 0x1234 'example.test' 'A'} 'TC set'
Assert-Throws {Parse-DnsResponse (Bytes ('123489800001000100000000'+$qA+$rA)) 0x1234 'example.test' 'A'} 'opcode'
Assert-Throws {Parse-DnsResponse (Bytes ('123481800001000100000000'+$qA+$rA)) 0x1234 'other.test' 'A'} 'question owner mismatch'
Assert-Throws {Parse-DnsResponse (Bytes ('123481800001000100000000'+$qA+$rA)) 0x1234 'example.test' 'AAAA'} 'question family mismatch'
Assert-Throws {Parse-DnsResponse (Bytes ('123481800001000100000000'+$qA+'c00c000100010000003c0004c00002')) 0x1234 'example.test' 'A'} 'truncated address'
Assert-Throws {Parse-DnsResponse (Bytes ('123481800001000100000000'+$qA+'c00c000500010000003c0002c00c')) 0x1234 'example.test' 'A'} 'CNAME loop'
Assert-Throws {Parse-DnsResponse (Bytes ('123481800001000100000000'+$qA+$rA+'ff')) 0x1234 'example.test' 'A'} 'trailing bytes'
Assert-Throws {New-ProxyRoute $false 'http://user:pass@proxy.test:8080'} 'proxy credentials rejected'
Assert-Throws {New-ProxyRoute $false 'https://proxy.test:8080'} 'unsupported proxy scheme rejected'
Assert-Throws {New-ProxyRoute $true 'http://proxy.test:8080'} 'conflicting route rejected'
Assert-Equal (New-ProxyRoute $true '').Name 'direct' 'explicit direct'
Assert-Equal (Get-ResolverOperator '223.5.5.5') (Get-ResolverOperator 'dns.alidns.com') 'one operator alias'
Assert-Equal (Get-ResolverOperator '10.1.2.3') (Get-ResolverOperator '10.1.2.4') 'unknown operator grouped'
function Row {param($Operator,$Group,$Transport,$Path,$Ip,$Family='A')
    [pscustomobject]@{resolver_operator=$Operator;source_group=$Group;transport=$Transport;path=$Path;record_type=$Family;status='success';answers=@($Ip)}
}
$tie=@((Row 'alidns' 'udp:a' 'udp53' 'direct' '192.0.2.1'),(Row 'tencent' 'udp:t' 'udp53' 'direct' '198.51.100.1'),(Row 'google' 'doh:g' 'doh' 'direct' '192.0.2.1'),(Row 'cloudflare' 'doh:c' 'doh' 'direct' '198.51.100.1'))
Assert-Equal (Get-SampleVerdict $tie) 'answer_mismatch' 'tie not suspected'
$shared=@((Row 'alidns' 'same' 'doh' 'proxy' '192.0.2.1'),(Row 'tencent' 'same' 'doh' 'proxy' '192.0.2.1'))
Assert-Equal (Get-SampleVerdict $shared) 'insufficient_evidence' 'shared proxy not independent'
$aliases=@((Row 'alidns' 'udp:a' 'udp53' 'direct' '192.0.2.1'),(Row 'alidns' 'doh:a' 'doh' 'direct' '192.0.2.1'))
Assert-Equal (Get-SampleVerdict $aliases) 'insufficient_evidence' 'same operator not independent'
$plain=@((Row 'alidns' 'udp:a' 'udp53' 'direct' '192.0.2.1'),(Row 'tencent' 'udp:t' 'udp53' 'direct' '192.0.2.2'),(Row 'google' 'udp:g' 'udp53' 'direct' '192.0.2.3'),(Row 'cloudflare' 'udp:c' 'udp53' 'direct' '192.0.2.4'),(Row '114dns' 'doh:114' 'doh' 'direct' '203.0.113.1'))
Assert-Equal (Get-SampleVerdict $plain) 'suspected_pollution' 'four independent plaintext sets plus differing DoH'
Assert-Equal (Get-SampleVerdict @((Row 'alidns' 'udp:a' 'udp53' 'direct' '198.19.0.1'))) 'fake_ip_suspected' 'full fake IP /15'
Assert-Equal (Get-SampleVerdict @((Row 'alidns' 'udp:a' 'udp53' 'direct' '198.20.0.1'))) 'insufficient_evidence' 'outside fake IP /15'
Assert-Equal (Get-ConsecutiveVerdict @('clean')) 'clean' 'single clean evidence only'
Assert-Equal (Get-ConsecutiveVerdict @('clean','clean','clean')) 'clean' 'three clean'
Assert-Equal (Get-ConsecutiveVerdict @('suspected_pollution','clean','suspected_pollution','suspected_pollution')) 'suspected_pollution' 'strict majority at least three'
Assert-Equal (Get-ConsecutiveVerdict @('suspected_pollution','clean','suspected_pollution','clean')) 'answer_mismatch' 'tie not confirmed'
Assert-Equal (Get-ConsecutiveVerdict @('suspected_pollution','suspected_pollution','suspected_pollution')) 'suspected_pollution' 'three consecutive suspect'
Assert-Equal (Get-OverallVerdict @('clean','insufficient_evidence')) 'insufficient_evidence' 'partial family coverage'
# Verify a wrong-family answer does not count.
Assert-Equal (Get-AnswerKey (Row 'alidns' 'udp:a' 'udp53' 'direct' '192.0.2.1' 'AAAA')) '' 'wrong address family'

$reportDir=Join-Path ([IO.Path]::GetTempPath()) ('linkguard-offline-'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($reportDir) | Out-Null
try {
    $reportPath=Join-Path $reportDir 'evidence.json'
    Write-PrivateReport $reportPath '{"schema_version":1}'
    Assert-Equal ([IO.File]::ReadAllText($reportPath)) '{"schema_version":1}' 'explicit private report'
    Assert-Throws {Write-PrivateReport $reportPath '{"overwrite":true}'} 'no report overwrite'
    $security=Get-Acl -LiteralPath $reportPath
    Assert-Equal $security.AreAccessRulesProtected $true 'private report ACL inheritance disabled'
} finally {Remove-Item -LiteralPath $reportDir -Force -Recurse}
Write-Host "PASS: $passed Windows offline fixtures (no DNS/network calls)"
