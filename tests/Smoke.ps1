$ErrorActionPreference='Stop'
$dir=Join-Path $env:TEMP ([guid]::NewGuid().ToString())
[void](New-Item -ItemType Directory $dir)
$scriptFile=Join-Path $dir 'review.ps1'
& "$PSScriptRoot/../skills/exchange-nemesiis/scripts/New-Checker.ps1" -Destination $scriptFile -Days 7 -WindowSeconds 20
$t=[datetime]::UtcNow.AddHours(-1)
$stamp=$t.ToString('yyyy-MM-ddTHH:mm:ss.250Z')
$xml="<Event><System><EventID>1116</EventID><TimeCreated SystemTime='$stamp'/><EventRecordID>7</EventRecordID><Channel>Microsoft-Windows-Windows Defender/Operational</Channel><Computer>host.invalid</Computer></System><EventData><Data Name='Threat Name'>Exploit:Script/IISNemes.A!exchg</Data></EventData></Event>"
@{XML=$xml;Id=1116} | ConvertTo-Json -Compress | Set-Content "$dir/Events.jsonl"
foreach($n in -2,-2,1,21){
 @{UTC=$t.AddSeconds($n).ToString('yyyy-MM-ddTHH:mm:ssZ');IP='192.0.2.1';Method='GET';URI='/owa/?privatevalue';Status=200;Source='site/web.log';Line=1} | ConvertTo-Json -Compress | Add-Content "$dir/Requests.jsonl"
}
$r=& $scriptFile -ReviewFolder $dir -OutputRoot $dir
$html=Get-Content $r.Report -Raw -Encoding UTF8
if($r.Context -ne 3 -or $r.Days -ne 7 -or $html -notmatch '-2.25' -or $html -notmatch '\+0.75' -or $html -notmatch '<td>2</td>' -or $html -match 'privatevalue|192\.0\.2\.1|host\.invalid'){throw "Timeline failed $dir"}
@('#Fields: date time c-ip cs-method cs-uri-stem sc-status',($t.ToString('yyyy-MM-dd HH:mm:ss')+' 192.0.2.1 GET / 200'),'broken') | Set-Content "$dir/sample.log"
$r=& $scriptFile -Offline -IisRoot $dir -OutputRoot $dir
if($r.Requests -ne 1 -or $r.Events -or (Import-Csv (Join-Path (Split-Path $r.Report) 'Coverage.csv')).Invalid -ne 1){throw 'Coverage failed'}
foreach($route in '/robots.txt','/owa/auth/errorCD.aspx','/owa/healthcheck.htm'){
 ($t.ToString('yyyy-MM-dd HH:mm:ss')+" 192.0.2.1 GET $route 200") | Add-Content "$dir/sample.log"
}
($t.ToString('yyyy-MM-dd HH:mm:ss')+' 192.0.2.2 GET /owa/healthcheck.htm 200') | Add-Content "$dir/sample.log"
$r=& $scriptFile -Offline -IisRoot $dir -OutputRoot $dir
$patterns=Import-Csv (Join-Path (Split-Path $r.Report) 'RequestPatterns.csv')
if($patterns.Count -ne 2 -or $patterns.Review -notcontains 'HealthOnly' -or $patterns.Review -notcontains 'MixedPaths' -or $r.Context -ne 4){throw 'Pattern grouping failed'}
'PASS'
