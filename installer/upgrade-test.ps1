# The MSI on a clean Windows Server: 0.2.0 installed and configured, upgraded to this version, a
# rebuild of the same version over a config that no longer loads, uninstall, and a reinstall that
# remembers REMOTE_ADDRESSES, then setup on a computer that never had it. One PASS or FAIL line per property; INFO lines are observations.
#
# Run as an administrator from C:\wa holding web-access-proxy-0.2.0.msi and two builds of this
# version, web-access-proxy-new-a.msi and web-access-proxy-new-b.msi (each build has its own
# ProductCode). Deletes C:\ProgramData\web-access on the way, and leaves the product installed and
# set up.
$ErrorActionPreference = 'Continue'
$data = 'C:\ProgramData\web-access'
$cfg = Join-Path $data 'config.toml'
$exe = 'C:\Program Files\web-access\web-access-proxy.exe'
$failed = 0

function Check($name, $ok, $detail = '') {
    $word = if ($ok) { 'PASS' } else { 'FAIL'; $script:failed++ }
    Write-Output "$word $name $detail"
}
function Msi([string]$arguments) {
    (Start-Process msiexec.exe -ArgumentList $arguments -Wait -PassThru).ExitCode
}
# Always an array: Windows PowerShell 5.1 gives a single PSCustomObject no Count.
function Products {
    , @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' |
        Get-ItemProperty | Where-Object { $_.DisplayName -like 'web-access*' })
}
# This version's rule, or with -Name '0.2' the rule 0.2 and earlier wrote.
function RuleFacts([string]$Name = 'web-access RDP proxy') {
    if ($Name -eq '0.2') { $Name = 'web-access proxy' }
    $r = @(Get-NetFirewallRule -DisplayName $Name -ErrorAction SilentlyContinue)
    if ($r.Count -eq 0) { return 'no rule' }
    $a = $r[0] | Get-NetFirewallApplicationFilter
    $p = $r[0] | Get-NetFirewallPortFilter
    $ad = $r[0] | Get-NetFirewallAddressFilter
    "count=$($r.Count) program=$($a.Program) localport=$($p.LocalPort) remote=$($ad.RemoteAddress -join ',')"
}
function Running([int]$secs) {
    for ($i = 0; $i -lt $secs; $i++) {
        $s = Get-Service WebAccessProxy -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq 'Running') { return $true }
        Start-Sleep 1
    }
    $false
}
function Answers {
    try { (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8443/ -TimeoutSec 5).StatusCode -eq 200 } catch { $false }
}
# The installed binary loads and runs: a missing runtime DLL shows here as 0xC0000135.
function Runs {
    if (-not (Test-Path $exe)) { return 'no exe' }
    $v = & $exe --version 2>&1
    "exit=$LASTEXITCODE $v"
}
# The service log's newest line holding `text`, waiting up to `secs` for one.
function Logged([string]$text, [int]$secs) {
    for ($i = 0; $i -lt $secs; $i++) {
        $l = Get-ChildItem $data -Filter 'web-access-proxy-*.log' | Get-Content |
            Select-String -SimpleMatch $text | Select-Object -Last 1
        if ($l) { return "$l" }
        Start-Sleep 1
    }
    ''
}
function Marked { (Test-Path $cfg) -and (Select-String -Path $cfg -SimpleMatch 'upgrade-test-marker' -Quiet) }
# How many failed starts the service logs hold; a start that never happened adds none.
function Failures {
    @(Get-ChildItem $data -Filter 'web-access-proxy-*.log' | Get-Content |
        Select-String -SimpleMatch 'service failed').Count
}
function FailedSince([int]$before, [int]$secs) {
    for ($i = 0; $i -lt $secs; $i++) {
        if ((Failures) -gt $before) { return $true }
        Start-Sleep 1
    }
    $false
}
# Whether the account made in 0.2.0 signs in, over plain HTTP.
function SignsIn {
    $body = @{ username = 'kept'; password = $password } | ConvertTo-Json
    try {
        (Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8443/api/login -Method Post -Body $body `
            -ContentType application/json -Headers @{ Origin = 'http://127.0.0.1:8443' }).StatusCode -eq 200
    } catch { $false }
}
$password = [guid]::NewGuid().ToString()
$good = @'
# upgrade-test-marker
listen = "0.0.0.0:8443"
allow_local_accounts = true

[tls]
verify = "insecure"
'@

# 1. 0.2.0, configured and running: the state a real upgrade starts from.
$e = Msi '/i C:\wa\web-access-proxy-0.2.0.msi /qn /l*v C:\wa\01-install-0.2.0.log'
Check '0.2.0 installs' ($e -eq 0) "exit $e"
Set-Content -Path $cfg -Value $good -Encoding ascii
$password, $password | & 'C:\Program Files (x86)\web-access\web-access-proxy.exe' local-account $cfg kept --admin | Out-Null
Start-Service WebAccessProxy -ErrorAction SilentlyContinue
Check '0.2.0 runs with the test config' (Running 30)
Check '0.2.0 answers on 8443' (Answers)
Check 'an account signs in to 0.2.0' (SignsIn)
Write-Output "INFO 0.2.0 rule: $(RuleFacts 0.2)"

# 2. The upgrade.
$e = Msi '/i C:\wa\web-access-proxy-new-a.msi /qn /l*v C:\wa\02-upgrade.log'
Check 'the upgrade succeeds' ($e -eq 0) "exit $e"
$run = Runs
Check 'the upgraded exe is in place and runs' ($run -like 'exit=0 *') $run
Check 'config.toml survives the upgrade from 0.2.0' (Marked)
$old = 'C:\Program Files (x86)\web-access\web-access-proxy.exe'
Check "0.2.0's copy in Program Files (x86) is removed" (-not (Test-Path $old))
$image = (Get-CimInstance Win32_Service -Filter "Name = 'WebAccessProxy'").PathName
Check 'the service runs the new exe' ($image -like "*$exe*") $image
Check 'the upgrade starts the service' (Running 60)
Check 'the new version answers on 8443' (Answers)
$warned = Logged 'PLAIN HTTP' 5
Check 'plain HTTP from before allow_plain_http goes on, with a warning' ($warned -like '*allow_plain_http*') $warned
Check 'the account made in 0.2.0 signs in' (SignsIn)
$scan = Logged 'file scanner check passed' 60
Check 'files are scanned by the anti-malware product registered with Windows' ($scan -like '*AMSI: *') $scan
$pr = Products
Check 'one product is installed' ($pr.Count -eq 1) (($pr | ForEach-Object { $_.DisplayVersion }) -join ',')
$facts = RuleFacts
Check 'one firewall rule, naming the exe' (($facts -like 'count=1 *') -and ($facts -like "*program=$exe *")) $facts
Check 'the rule has no port and admits any address' (($facts -like '*localport=Any*') -and ($facts -like '*remote=Any*')) $facts
Check "0.2.0's rule is gone" ((RuleFacts 0.2) -eq 'no rule') (RuleFacts 0.2)
Check 'the notices and licence are installed' ((Test-Path 'C:\Program Files\web-access\notices.html') -and (Test-Path 'C:\Program Files\web-access\notices-client.html') -and (Test-Path 'C:\Program Files\web-access\LICENSE.txt'))

# Setup gives that proxy a certificate, and keeps the rest.
Set-Content C:\wa\answers.toml "certificate = 'self-signed'" -Encoding ascii
$said = & $exe setup --answers C:\wa\answers.toml --yes 2>&1
Check 'setup adds a certificate to an upgraded proxy' (($LASTEXITCODE -eq 0) -and (Marked) -and ("$said" -like '*running at https://*')) ($said -join ' | ')
$said = & $exe setup --check 2>&1
Check 'its administrator is kept' ("$said" -like '*administrator: kept*') ($said -join ' | ')

# 3. A rebuild of the same version, over a config that no longer loads.
Add-Content -Path $cfg -Value 'broken = [' -Encoding ascii
$failures = Failures
$e = Msi '/i C:\wa\web-access-proxy-new-b.msi /qn /l*v C:\wa\03-same-version.log'
Check 'a rebuild of the same version upgrades in place' ($e -eq 0) "exit $e"
$pr = Products
Check 'still one product' ($pr.Count -eq 1) (($pr | ForEach-Object { $_.PSChildName }) -join ',')
$facts = RuleFacts
Check 'the rule survives the removal of the version it replaced' (($facts -like 'count=1 *') -and ($facts -like "*program=$exe *")) $facts
Check 'a failed start does not fail the upgrade' (($e -eq 0) -and -not (Running 15))
Check 'the upgrade tried to start the service' (FailedSince $failures 30)
Set-Content -Path $cfg -Value $good -Encoding ascii
Start-Service WebAccessProxy -ErrorAction SilentlyContinue
Check 'the service starts once the config is fixed' (Running 30)

# 4. Uninstall, then an install that sets REMOTE_ADDRESSES, then one that does not.
$e = Msi '/x C:\wa\web-access-proxy-new-b.msi /qn /l*v C:\wa\04-uninstall.log'
Check 'uninstall succeeds' ($e -eq 0) "exit $e"
Check 'config.toml is kept on uninstall' (Marked)
Check 'the rule goes with the product' ((RuleFacts) -eq 'no rule') (RuleFacts)
$e = Msi '/i C:\wa\web-access-proxy-new-a.msi /qn REMOTE_ADDRESSES=10.20.0.0/16 /l*v C:\wa\05-install-scoped.log'
Check 'an install with REMOTE_ADDRESSES succeeds' ($e -eq 0) "exit $e"
$facts = RuleFacts
Check 'REMOTE_ADDRESSES scopes the rule' ($facts -like '*remote=10.20.0.0/255.255.0.0*') $facts
Check 'a first install leaves the service stopped' (-not (Running 10))
$run = Runs
Check 'a first install puts a runnable exe in place' ($run -like 'exit=0 *') $run
$e = Msi '/x C:\wa\web-access-proxy-new-a.msi /qn /l*v C:\wa\06-uninstall.log'
$e2 = Msi '/i C:\wa\web-access-proxy-new-a.msi /qn /l*v C:\wa\07-reinstall.log'
$facts = RuleFacts
Check 'a reinstall remembers REMOTE_ADDRESSES' (($e -eq 0) -and ($e2 -eq 0) -and ($facts -like '*remote=10.20.0.0/255.255.0.0*')) $facts

# 5. Setup, from answers, on a computer that never had web-access.
$e = Msi '/x C:\wa\web-access-proxy-new-a.msi /qn /l*v C:\wa\08-uninstall.log'
Remove-Item -Recurse -Force $data
$e2 = Msi '/i C:\wa\web-access-proxy-new-a.msi /qn /l*v C:\wa\09-first-install.log'
Check 'a first install over nothing succeeds' (($e -eq 0) -and ($e2 -eq 0)) "exit $e $e2"
Check 'a silent install does not open setup' (-not (Get-Process web-access-proxy -ErrorAction SilentlyContinue))
Check 'the Start menu has setup' (Test-Path 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Set up web-access.lnk')
Set-Content C:\wa\password.txt ([guid]::NewGuid().ToString()) -Encoding ascii
Set-Content C:\wa\answers.toml -Encoding ascii -Value @'
port = 8443
sign_in = "local"
admin = "boss"
admin_password_file = 'C:\wa\password.txt'
computer = "127.0.0.1"
'@
$said = & $exe setup --answers C:\wa\answers.toml --yes 2>&1
Check 'setup from answers succeeds' ($LASTEXITCODE -eq 0) ($said -join ' | ')
Check 'the service runs' (Running 5)
$before = Get-FileHash $cfg
$said = & $exe setup --answers C:\wa\answers.toml --yes 2>&1
Check 'the same answers change nothing' (($LASTEXITCODE -eq 0) -and ((Get-FileHash $cfg).Hash -eq $before.Hash) -and ("$said" -like '*already as you answered*')) ($said -join ' | ')
$said = & $exe setup --check 2>&1
Check 'setup --check finds everything working' ($LASTEXITCODE -eq 0) ($said -join ' | ')
$others = (Get-Acl (Get-ChildItem $data -Filter 'https-*-key.pem')[0].FullName).Access |
    Where-Object { $_.IdentityReference -notin 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators', 'NT AUTHORITY\LOCAL SERVICE' }
Check 'only the service and administrators read the private key' (-not $others) "$($others.IdentityReference)"
Remove-Item C:\wa\password.txt, C:\wa\answers.toml
Write-Output "failed=$failed"
exit $failed
