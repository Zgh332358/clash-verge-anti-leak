<#
.SYNOPSIS
  One-click Mihomo / Clash anti-leak audit script for Windows (PowerShell 5.1+).
  Checks FakeIP vs Redir-Host, DNS leaks (TXT / Akamai), IPv6 leaks, WebRTC/STUN UDP egress,
  and split routing (overseas vs mainland China).
#>
param(
  [int]$ProxyPort = 7897
)

Write-Host '=== 1. DNS Mode Check (FakeIP 198.18.x.x vs Real IP) ===' -ForegroundColor Cyan
Clear-DnsClientCache
$domains = @('google.com', 'www.gstatic.com', 'dl.google.com', 'services.googleapis.cn', 'baidu.com')
foreach ($d in $domains) {
  $a = (Resolve-DnsName -Name $d -Type A -ErrorAction SilentlyContinue | Where-Object QueryType -eq 'A' | Select-Object -ExpandProperty IPAddress) -join ','
  $aaaa = (Resolve-DnsName -Name $d -Type AAAA -ErrorAction SilentlyContinue | Where-Object QueryType -eq 'AAAA' | Select-Object -ExpandProperty IPAddress) -join ','
  $flag = if ($a -match '^198\.18\.') { '[FakeIP - may trigger Chrome LNA]' } else { '[Real IP]' }
  Write-Host ("  {0,-26} A=[{1}]  AAAA=[{2}]  {3}" -f $d, $a, $aaaa, $flag)
}

Write-Host "`n=== 2. DNS Leak Test (Google TXT + Akamai ECS TXT + whoami.akamai.net) ===" -ForegroundColor Cyan
$txtDef = (Resolve-DnsName -Name 'o-o.myaddr.l.google.com' -Type TXT -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Strings) -join ','
$txt8888 = (Resolve-DnsName -Name 'o-o.myaddr.l.google.com' -Type TXT -Server '8.8.8.8' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Strings) -join ','
$akaHelp = (Resolve-DnsName -Name 'whoami.ds.akahelp.net' -Type TXT -ErrorAction SilentlyContinue | ForEach-Object { $_.Strings -join '=' }) -join ' | '
$ak = (Resolve-DnsName -Name 'whoami.akamai.net' -Type A -ErrorAction SilentlyContinue | Where-Object QueryType -eq 'A' | Select-Object -ExpandProperty IPAddress) -join ','
Write-Host ("  o-o.myaddr.l.google.com (default)  -> {0}" -f $txtDef)
Write-Host ("  o-o.myaddr.l.google.com (@8.8.8.8) -> {0}" -f $txt8888)
Write-Host ("  whoami.ds.akahelp.net   (TXT/ECS)  -> {0}" -f $akaHelp)
Write-Host ("  whoami.akamai.net       (A)        -> {0}" -f $ak)

$ipsToCheck = @()
$ipsToCheck += ($txtDef.Split(',') | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
$ipsToCheck += ($ak.Split(',') | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
foreach ($m in [regex]::Matches($akaHelp, '\b\d+\.\d+\.\d+\.\d+\b')) {
  if ($m.Value -notlike '*.0') { $ipsToCheck += $m.Value }
}
foreach ($ip in ($ipsToCheck | Select-Object -Unique)) {
  $info = curl.exe -4 -s --max-time 6 ("https://ipinfo.io/{0}/json" -f $ip) | ConvertFrom-Json -ErrorAction SilentlyContinue
  if ($info) {
    $color = if ($info.country -eq 'CN') { 'Red' } else { 'Green' }
    Write-Host ("    -> {0} : {1}, {2} ({3})" -f $ip, $info.country, $info.city, $info.org) -ForegroundColor $color
  }
}

Write-Host "`n=== 3. Egress & Split-Routing Check ===" -ForegroundColor Cyan
Write-Host '  [Overseas via TUN - Cloudflare Trace]'
curl.exe -4 -s --max-time 6 https://www.cloudflare.com/cdn-cgi/trace | Select-String -Pattern '^(ip|loc|colo)=' | ForEach-Object { Write-Host ("    {0}" -f $_.Line) }

Write-Host ("  [Overseas via System Proxy 127.0.0.1:{0} - Cloudflare Trace]" -f $ProxyPort)
curl.exe -x ("http://127.0.0.1:{0}" -f $ProxyPort) -s --max-time 6 https://www.cloudflare.com/cdn-cgi/trace | Select-String -Pattern '^(ip|loc|colo)=' | ForEach-Object { Write-Host ("    {0}" -f $_.Line) }

Write-Host '  [Domestic Split Check - myip.ipip.net (CN IP = rule mode working; overseas IP = global mode)]'
$cnRes = curl.exe -4 -s --max-time 6 https://myip.ipip.net
Write-Host ("    {0}" -f $cnRes.Trim())

Write-Host '  [IPv6 Leak Check]'
$v6 = curl.exe -6 -s --max-time 4 https://www.cloudflare.com/cdn-cgi/trace | Select-String -Pattern '^(ip|loc)='
if ($v6) {
  $v6 | ForEach-Object { Write-Host ("    IPv6 active: {0}" -f $_.Line) -ForegroundColor Yellow }
} else {
  Write-Host '    IPv6 unreachable / disabled (no IPv6 leak)' -ForegroundColor Green
}

Write-Host "`n=== 4. WebRTC / UDP STUN Egress Check ===" -ForegroundColor Cyan
function Test-Stun($targetHost, $port) {
  try {
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.Client.ReceiveTimeout = 4000
    [byte[]]$req = @(0x00,0x01, 0x00,0x00, 0x21,0x12,0xA4,0x42, 1,2,3,4,5,6,7,8,9,10,11,12)
    $udp.Connect($targetHost, $port)
    [void]$udp.Send($req, $req.Length)
    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $resp = $udp.Receive([ref]$ep)
    $udp.Close()
    $i = 20; $mapped = @()
    while ($i + 4 -le $resp.Length) {
      $t = ([int]$resp[$i] -shl 8) -bor $resp[$i+1]
      $l = ([int]$resp[$i+2] -shl 8) -bor $resp[$i+3]
      if ($t -eq 0x0020 -and $l -ge 8 -and $resp[$i+5] -eq 1) {
        $b0=$resp[$i+8]-bxor 0x21; $b1=$resp[$i+9]-bxor 0x12; $b2=$resp[$i+10]-bxor 0xA4; $b3=$resp[$i+11]-bxor 0x42
        $mapped += "$b0.$b1.$b2.$b3"
      }
      $i += 4 + $l + ((4 - ($l % 4)) % 4)
    }
    Write-Host ("  STUN {0}:{1} -> {2}" -f $targetHost, $port, ($mapped -join ',')) -ForegroundColor Green
  } catch {
    Write-Host ("  STUN {0}:{1} -> Blocked / Failed ({2})" -f $targetHost, $port, $_.Exception.Message) -ForegroundColor Yellow
  }
}
Test-Stun 'stun.l.google.com' 19302
Test-Stun 'stun.cloudflare.com' 3478
