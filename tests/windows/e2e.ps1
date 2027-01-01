<#
.SYNOPSIS
Installs OxiWG on this computer, connects it to a test server and changes engines over and over,
then tries the kill switch, the IPv6 block, the MTU and what happens without a network.

.DESCRIPTION
For a throwaway Windows machine: the "Windows test" workflow (.github/workflows/windows-test.yml)
runs it on a GitHub runner. It needs an elevated PowerShell 7, changes network settings and
uninstalls OxiWG at the end. While a full tunnel or the kill switch is on, the computer has no
Internet; a runner puts up with that for a few minutes, so it is never left on for long.

Every check is written to results.md in the output folder, with OxiWG's logs. The exit code is the
number of failed checks (at most 100).

.PARAMETER Setup
OxiWG's setup program.

.PARAMETER From
Setup program of an older version. With it, the older one is installed first and only the Upgrade
section makes sense: it installs OxiWG over it, with tunnels saved.

.PARAMETER Server
test_server.exe (crates/engine/examples/test_server.rs).

.PARAMETER Flood
udp_flood.exe (crates/engine/examples/udp_flood.rs), for traffic during the engine changes.

.PARAMETER Rounds
Rounds of engine changes. Each one goes through all six (Kernel, Userspace and TAP, both ways).

.PARAMETER Hold
Seconds to stay on each engine.

.PARAMETER Only
Run only these sections, by name (besides installing, reading the logs and uninstalling).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Setup,
    [string] $From,
    [Parameter(Mandatory)] [string] $Server,
    [Parameter(Mandatory)] [string] $Flood,
    [Parameter(Mandatory)] [string] $Out,
    [int] $Rounds = 5,
    [int] $Hold = 2,
    [string[]] $Only = @()
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$app = Join-Path $env:ProgramFiles 'OxiWG'
$cli = Join-Path $app 'oxiwg.exe'
$service = Join-Path $app 'oxiwg-service.exe'
$data = Join-Path $env:ProgramData 'OxiWG'
$inside = '10.77.0.1'
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$confs = Join-Path $Out 'confs'

$results = [System.Collections.Generic.List[object]]::new()
$changes = [System.Collections.Generic.List[object]]::new()
$section = ''
$stacks = 0

# ---------------------------------------------------------------------------------------------
# Helpers

function Say([string] $text) { Write-Host "$(Get-Date -Format HH:mm:ss)  $text" }

function Section([string] $name) {
    $script:section = $name
    Say "== $name"
}

function Add-Result([string] $name, [bool] $ok, [string] $detail) {
    $results.Add([pscustomobject]@{ Section = $section; Check = $name; Ok = $ok; Detail = $detail })
    Say "$(if ($ok) { 'ok    ' } else { 'FAILED' })  $name  $detail"
}

# Runs a check: a block that returns $true, or something else to show as the reason it failed.
function Check([string] $name, [scriptblock] $block) {
    try { $r = & $block | Select-Object -Last 1 } catch { $r = "$_" }
    if ($r -is [bool]) { Add-Result $name $r '' } else { Add-Result $name $false "$r" }
}

# Runs a section; an error in it fails that section, not the rest.
function Part([string] $name, [scriptblock] $block) {
    if ($Only -and $name -notin (@('Install', 'Logs', 'Uninstall') + $Only)) { return }
    Section $name
    try { if ($name -ne 'Install') { Restore-Service }; & $block } catch { Add-Result 'the section ran to its end' $false "$_ $($_.ScriptStackTrace)" }
}

# A service that stopped answering fails the section it did it in, not all the ones after it.
function Restore-Service {
    if (-not (Get-Service OxiWG -ErrorAction SilentlyContinue)) { return }
    if ((Run $cli @('engines') 10).Code -eq 0) { return }
    Add-Result 'the service answers' $false 'it had to be ended'
    Save-Stacks
    Get-Process oxiwg-service -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 2
    Start-Service OxiWG
    [void] (Wait-For 20 { (Run $cli @('engines') 10).Code -eq 0 })
}

# Runs a program with a time limit. Code is $null when it had to be ended.
function Run([string] $exe, [string[]] $arguments, [int] $seconds = 30) {
    $info = [System.Diagnostics.ProcessStartInfo]::new($exe)
    $arguments | ForEach-Object { $info.ArgumentList.Add($_) }
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.UseShellExecute = $false
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $p = [System.Diagnostics.Process]::Start($info)
    $text = $p.StandardOutput.ReadToEndAsync(), $p.StandardError.ReadToEndAsync()
    $done = $p.WaitForExit($seconds * 1000)
    $ms = $clock.ElapsedMilliseconds
    if (-not $done) { $p.Kill($true) }
    [void] [System.Threading.Tasks.Task]::WaitAll($text, 5000)
    [pscustomobject]@{
        Code = if ($done) { $p.ExitCode } else { $null }
        Text = (($text | Where-Object IsCompleted | ForEach-Object Result) -join '').Trim()
        Ms   = $ms
    }
}

# Runs `oxiwg` and throws if it fails. If it doesn't answer, saves what the service is doing.
function Oxi([string[]] $arguments, [int] $seconds = 60) {
    $r = Run $cli $arguments $seconds
    if ($null -eq $r.Code) {
        Save-Stacks
        throw "``oxiwg $($arguments -join ' ')`` did not answer in $seconds s"
    }
    if ($r.Code -ne 0) { throw "``oxiwg $($arguments -join ' ')``: $($r.Text)" }
    $r
}

# Tries until the block returns $true or the time is up; the milliseconds it took, or $null.
function Wait-For([int] $seconds, [scriptblock] $block) {
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    do {
        try { if ((& $block) -eq $true) { return [int] $clock.ElapsedMilliseconds } } catch { }
        Start-Sleep -Milliseconds 100
    } while ($clock.Elapsed.TotalSeconds -lt $seconds)
    $null
}

# The call every thread of the service is in: names the Windows call that hangs, if one does.
function Save-Stacks {
    $cdb = "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\x64\cdb.exe"
    $p = Get-Process oxiwg-service -ErrorAction SilentlyContinue
    if (-not $p -or -not (Test-Path $cdb)) { Say "no stacks: cdb or the service is missing"; return }
    $script:stacks++
    $file = Join-Path $Out "stacks-$stacks.txt"
    # One command per line: after `~*`, a `;` would be part of what runs for each thread.
    # No symbol server (`-y`): there may be no network, and the names of the Windows calls
    # don't need it. The service stays suspended if cdb is ended halfway, so this is only for
    # one that no longer answers.
    $commands = Join-Path $Out 'cdb.txt'
    '~*kc', 'qd' | Set-Content $commands
    (Run $cdb @('-sins', '-y', $Out, '-pv', '-p', "$($p[0].Id)", '-cf', $commands) 60).Text | Set-Content $file
    Remove-Item $commands
    Say "service stacks saved to $file"
}

function Ping([string] $address, [int] $size = 32) {
    $p = [System.Net.NetworkInformation.Ping]::new()
    try {
        $options = [System.Net.NetworkInformation.PingOptions]::new(64, $true)
        $p.Send($address, 1000, [byte[]]::new($size), $options).Status -eq 'Success'
    } finally { $p.Dispose() }
}

# 'open', 'timeout', or the socket error (AccessDenied is the firewall's answer).
function Tcp([string] $address, [int] $port = 443, [int] $ms = 4000) {
    $ip = [System.Net.IPAddress]::Parse($address)
    $c = [System.Net.Sockets.TcpClient]::new($ip.AddressFamily)
    try {
        if ($c.ConnectAsync($ip, $port).Wait($ms)) { 'open' } else { 'timeout' }
    } catch {
        $e = $_.Exception
        while ($e -and $e -isnot [System.Net.Sockets.SocketException]) { $e = $e.InnerException }
        if ($e) { "$($e.SocketErrorCode)" } else { "$_" }
    } finally { $c.Dispose() }
}

function Dns([string] $name, [string] $server) {
    $arguments = @{ Name = $name; Type = 'A'; DnsOnly = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
    if ($server) { $arguments.Server = $server }
    try { @(Resolve-DnsName @arguments | Where-Object IPAddress)[0].IPAddress } catch { "error: $_" }
}

# The adapter the tunnel is on: the one with its address.
function Tunnel-Adapter {
    (Get-NetIPAddress -IPAddress '10.77.0.2' -ErrorAction SilentlyContinue | Select-Object -First 1).InterfaceIndex
}

function Tunnel-Mtu {
    $i = Tunnel-Adapter
    if ($i) { (Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4).NlMtu }
}

function Log-Text {
    (Get-ChildItem $data -Filter 'oxiwg-service*.log' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime | Get-Content -Raw) -join "`n"
}

# The direct connection works: nothing of the tunnel was left behind.
function Check-Direct([string] $when) {
    Clear-DnsClientCache
    Check "$when`: Internet and DNS work without the tunnel" {
        $ms = Wait-For 20 { (Tcp $github) -eq 'open' -and (Dns 'github.com') -notlike 'error*' }
        if ($null -ne $ms) { $true } else { "TCP: $(Tcp $github), DNS: $(Dns 'github.com')" }
    }
    Check "$when`: the tunnel's address and routes are gone" {
        # Windows ignores what a disconnected adapter keeps. The TAP one outlives the tunnel, so it
        # keeps the address if the service is killed; the next connect removes it.
        $up = @(Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected).InterfaceIndex
        $left = @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in '0.0.0.0/1', '128.0.0.0/1', '10.77.0.0/24' -and $_.InterfaceIndex -in $up })
        if (((Tunnel-Adapter) -in $up) -or $left) { "adapter $(Tunnel-Adapter), routes $($left.DestinationPrefix -join ', ')" } else { $true }
    }
}

# What the system looks like when a tunnel is up but carries nothing.
function Save-Network([string] $name) {
    $file = Join-Path $Out "network-$($name -replace '[^\w]+', '-').txt"
    & {
        (Run $cli @('status')).Text
        Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -match 'TAP|OxiWG|WireGuard|Wintun|Hyper-V' | Format-Table Name, InterfaceDescription, ifIndex, Status
        Get-NetIPInterface -AddressFamily IPv4 | Format-Table ifIndex, InterfaceAlias, NlMtu, InterfaceMetric, Dhcp, ConnectionState
        Get-NetIPAddress -AddressFamily IPv4 | Format-Table ifIndex, IPAddress, PrefixLength, PrefixOrigin, AddressState, SkipAsSource
        Get-NetRoute -AddressFamily IPv4 | Format-Table ifIndex, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric
        Find-NetRoute -RemoteIPAddress $inside | Format-List IPAddress, InterfaceAlias, DestinationPrefix, NextHop
        (Run 'ping.exe' @('-n', '2', '-w', '1000', $inside)).Text
        (Run 'ping.exe' @('-n', '2', '-w', '1000', '-S', '10.77.0.2', $inside)).Text
        (Run $cli @('status')).Text
    } 2>&1 | Out-String -Width 200 | Set-Content $file
}

# Changes the engine of the tunnel that is up, as the window does, and checks that it works.
function Switch-Engine([string] $tunnel, [string] $from, [string] $to, [string] $note = '') {
    # A handshake with a server on the same machine takes milliseconds; its first retry is at 5 s.
    $slow = 10
    $row = [ordered]@{ Change = "$from to $to"; Note = $note; ServiceMs = $null; TrafficMs = $null; Ok = $false }
    $name = "$from to $to$(if ($note) { " ($note)" })"
    try {
        # Installing the TAP driver the first time takes a while.
        $r = Oxi @('set', $tunnel, '--engine', $to) 240
        $row.ServiceMs = $r.Ms
        $row.TrafficMs = Wait-For 45 { Ping $inside }
        $status = (Oxi @('status')).Text
        $problem = @(
            if ($null -eq $row.TrafficMs) { 'no traffic after 45 s' }
            elseif ($row.TrafficMs -gt $slow * 1000) { "no traffic for $([math]::Round($row.TrafficMs / 1000)) s" }
            if ($status -notmatch "$tunnel`: connected\s+engine $to") { "status: $($status -replace '\s+', ' ')" }
            if ($status -match 'error: (.*)') { $Matches[1] }
        ) -join '; '
        $row.Ok = -not $problem
        if ($null -eq $row.TrafficMs) { Save-Network $name }
        Add-Result $name (-not $problem) $(if ($problem) { $problem } else { "$($r.Ms) ms, traffic $($row.TrafficMs) ms later" })
    } catch {
        Add-Result $name $false "$_"
    }
    $changes.Add([pscustomobject] $row)
}

# Everything a full tunnel does to the system, once per engine.
function Check-Full([string] $engine) {
    Check "$engine`: all traffic goes into the tunnel" {
        # The test server answers for every address; a GitHub runner can't ping the Internet.
        if (Ping '1.1.1.1') { $true } else { 'no answer from 1.1.1.1' }
    }
    Check "$engine`: the system uses the tunnel's DNS" {
        $a = Dns "$([guid]::NewGuid().ToString('n')).test"
        if ($a -eq $inside) { $true } else { "got $a" }
    }
    Check "$engine`: other DNS servers are blocked" {
        $a = Dns "$([guid]::NewGuid().ToString('n')).test" '8.8.8.8'
        if ($a -like 'error*') { $true } else { "8.8.8.8 answered $a" }
    }
    Check "$engine`: the adapter has MTU 1420 and full packets cross" {
        $mtu = Tunnel-Mtu
        if ($mtu -ne 1420) { "MTU $mtu" }
        elseif (-not (Ping $inside 1392)) { 'a 1420-byte packet got no answer' }
        else { $true }
    }
}

function Check-Access {
    Check 'only SYSTEM and administrators may open the tunnel files' {
        $allowed = 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-4' # SYSTEM, administrators, the owner
        foreach ($f in Get-ChildItem (Join-Path $data 'tunnels') -Filter '*.conf.dpapi') {
            $acl = Get-Acl $f.FullName
            $sid = [System.Security.Principal.SecurityIdentifier]
            $others = @($acl.GetAccessRules($true, $true, $sid).IdentityReference.Value | Where-Object { $_ -notin $allowed })
            $owner = $acl.GetOwner($sid).Value
            if ($others -or $owner -notin 'S-1-5-18', 'S-1-5-32-544') { return "$($f.Name): owner $owner, also $($others -join ', ')" }
        }
        $true
    }
}

function Start-Helper {
    Start-Process $service @('run', '--helper') -WindowStyle Hidden
    Check 'the helper answers' { $null -ne (Wait-For 20 { (Oxi @('engines')).Text -match 'Kernel' }) }
}

# Moves between the installed service and the helper, as Settings does.
function Use-Helper {
    $r = Run $service @('uninstall') 60
    if ($r.Code -ne 0) { throw "the service could not be removed: $($r.Text)" }
    Start-Helper
}

function Use-Service {
    [void] (Run $service @('stop') 60)
    $r = Run $service @('install') 60
    if ($r.Code -ne 0) { throw "the service could not be installed: $($r.Text)" }
    Check 'the service answers' { $null -ne (Wait-For 20 { (Oxi @('engines')).Text -match 'Kernel' }) }
}

# A saved tunnel can be opened, and works.
# (Not `$name`: the block would see the one of Check.)
function Check-Tunnel([string] $tunnel, [string] $when) {
    Check "$when`: '$tunnel' connects and carries traffic" {
        $r = Run $cli @('connect', $tunnel) 60
        if ($r.Code -ne 0) { return "$($r.Text)" }
        $ms = Wait-For 20 { Ping $inside }
        [void] (Oxi @('disconnect'))
        if ($null -ne $ms) { $true } else { 'no traffic after 20 s' }
    }
}

function Tunnel-Hash([string] $name) { (Get-FileHash (Join-Path $data "tunnels\$name.conf.dpapi")).Hash }

# Runs the new setup program over the installed version.
function Upgrade {
    $old = (Get-FileHash $service).Hash
    $r = Run $Setup @('/S') 180
    Check 'the setup program ends well' { if ($r.Code -eq 0) { $true } else { "exit code $($r.Code)" } }
    Check 'the programs were replaced' { (Get-FileHash $service).Hash -ne $old }
}

function Write-Results {
    $failed = @($results | Where-Object { -not $_.Ok })
    $md = [System.Collections.Generic.List[string]]::new()
    $md.Add("# OxiWG $version on Windows")
    $md.Add('')
    $md.Add("$((Get-CimInstance Win32_OperatingSystem).Caption), $($results.Count) checks, **$($failed.Count) failed**.")
    if ($failed) {
        $md.Add("`n## Failed`n")
        $failed | ForEach-Object { $md.Add("- $($_.Section): $($_.Check). $($_.Detail)") }
    }
    if ($changes.Count) {
        $md.Add("`n## Engine changes`n")
        $md.Add('| Change | Times | Failed | Service, median / longest (ms) | First answer after that, median / longest (ms) |')
        $md.Add('| --- | --- | --- | --- | --- |')
        $changes | Group-Object Change | ForEach-Object {
            $cell = { param($values) $v = @($values | Where-Object { $null -ne $_ } | Sort-Object); if ($v.Count) { "$($v[[int][math]::Floor($v.Count / 2)]) / $($v[-1])" } else { '-' } }
            $md.Add("| $($_.Name) | $($_.Count) | $(@($_.Group | Where-Object { -not $_.Ok }).Count) | $(& $cell $_.Group.ServiceMs) | $(& $cell $_.Group.TrafficMs) |")
        }
    }
    $md.Add("`n## Every check`n")
    $results | Group-Object Section | ForEach-Object {
        $md.Add("`n### $($_.Name)`n")
        $_.Group | ForEach-Object { $md.Add("- $(if ($_.Ok) { 'ok' } else { '**FAILED**' }): $($_.Check)$(if ($_.Detail) { " ($($_.Detail))" })") }
    }
    $md | Set-Content (Join-Path $Out 'results.md')
    $failed.Count
}

# ---------------------------------------------------------------------------------------------
# The test

$version = '?'
$serverProcess = $null
$floodProcess = $null
$physical = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
$link = Get-NetIPInterface -InterfaceIndex $physical.InterfaceIndex -AddressFamily IPv4
$github = Dns 'github.com'
Say "network: $($physical.InterfaceAlias) via $($physical.NextHop), MTU $($link.NlMtu); github.com is $github"

try {
    Part 'Install' {
        $r = Run $(if ($From) { $From } else { $Setup }) @('/S', '/SERVICE') 180
        Check 'the setup program ends well' { if ($r.Code -eq 0) { $true } else { "exit code $($r.Code)" } }
        $script:version = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\OxiWG').DisplayVersion
        Check 'the service answers' { $null -ne (Wait-For 20 { (Oxi @('engines')).Text -match 'Kernel' }) }

        $script:serverProcess = Start-Process $Server @("`"$confs`"") -PassThru -NoNewWindow `
            -RedirectStandardOutput (Join-Path $Out 'server.txt') -RedirectStandardError (Join-Path $Out 'server-errors.txt')
        if ($null -eq (Wait-For 10 { Test-Path (Join-Path $confs 'away.conf') })) { throw 'the test server did not start' }
        foreach ($t in 'full', 'split', 'mtu1300', 'away') { [void] (Oxi @('import', (Join-Path $confs "$t.conf"))) }
        Move-Item (Join-Path $confs 'full.conf') $Out
        Remove-Item -Recurse $confs
    }

    Part 'Engine changes' {
        $order = 'Kernel', 'Userspace', 'TAP', 'Kernel', 'TAP', 'Userspace', 'Kernel'
        for ($round = 1; $round -le $Rounds; $round++) {
            # Every other round, with as much traffic as one thread can send, both ways.
            $busy = $round % 2 -eq 0
            $note = "round $round$(if ($busy) { ', busy' })"
            [void] (Oxi @('set', 'full', '--engine', 'Kernel'))
            [void] (Oxi @('connect', 'full'))
            Check "Kernel ($note): connects and carries traffic" { $null -ne (Wait-For 15 { Ping $inside }) }
            if ($busy) {
                $script:floodProcess = Start-Process $Flood @("$inside`:9", '1200', '600') -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $Out 'flood.txt')
            }
            if ($round -eq 1) { Check-Full 'Kernel' }
            for ($i = 1; $i -lt $order.Count; $i++) {
                Start-Sleep $Hold
                Switch-Engine 'full' $order[$i - 1] $order[$i] $note
                if ($round -eq 1 -and $i -le 2) { Check-Full $order[$i] }
            }
            if ($floodProcess) { Stop-Process $floodProcess -Force -ErrorAction SilentlyContinue; $script:floodProcess = $null }
            [void] (Oxi @('disconnect'))
            Check-Direct $note
            # Lets the runner talk to GitHub before the next round.
            Start-Sleep 10
        }
        Check 'the history has every change' {
            $n = ([regex]::Matches((Oxi @('history')).Text, 'SettingsChanged')).Count
            $expected = $Rounds * ($order.Count - 1)
            if ($n -eq $expected) { $true } else { "$n of $expected" }
        }
    }

    Part 'Kill switch' {
        [void] (Oxi @('set', 'split', '--engine', 'Kernel', '--kill-switch', 'off'))
        [void] (Oxi @('connect', 'split'))
        $luid = ((Oxi @('interfaces')).Text -split "`n" | Where-Object { $_ -match "^\s*(\d+)\s+$([regex]::Escape($physical.InterfaceAlias))\s" } | ForEach-Object { $Matches[1] })
        foreach ($engine in 'Kernel', 'Userspace', 'TAP') {
            Switch-Engine 'split' 'the previous one' $engine 'kill switch'
            Check "$engine`: off, the Internet is reachable outside the tunnel" { $t = Tcp $github; if ($t -eq 'open') { $true } else { $t } }
            [void] (Oxi @('set', 'split', '--kill-switch', 'on'))
            Check "$engine`: on, the tunnel works" { $null -ne (Wait-For 15 { Ping $inside }) }
            Check "$engine`: on, nothing gets out beside it" { $t = Tcp $github; if ($t -ne 'open') { $true } else { 'connected to github.com' } }
            [void] (Oxi @('set', 'split', '--allow-if', $luid))
            Check "$engine`: on, an adapter that is let through works" { $t = Tcp $github; if ($t -eq 'open') { $true } else { $t } }
            [void] (Oxi @('set', 'split', '--clear-allow-if', '--kill-switch', 'off'))
            Check "$engine`: off again, the Internet is back" { $t = Tcp $github; if ($t -eq 'open') { $true } else { $t } }
        }
        [void] (Oxi @('set', 'split', '--kill-switch', 'on'))
        Check 'blocked before ending the service' { (Tcp $github) -ne 'open' }
        Get-Process oxiwg-service | Stop-Process -Force
        Check 'the service is killed with the kill switch on: the network comes back by itself' {
            $ms = Wait-For 20 { (Tcp $github) -eq 'open' }
            if ($null -ne $ms) { $true } else { Tcp $github }
        }
        Start-Service OxiWG
        Check 'after that, the history says the session was interrupted' {
            [void] (Wait-For 20 { (Oxi @('engines')).Text -match 'Kernel' })
            if ((Oxi @('history')).Text -match '(?m)\ssplit\s.*Interrupted') { $true } else { ((Oxi @('history')).Text -split "`n")[0] }
        }
        [void] (Oxi @('set', 'split', '--kill-switch', 'off'))
        Check-Direct 'at the end'
    }

    Part 'IPv6 outside the tunnel' {
        # The runner has no IPv6 Internet. With an address and a route it tries anyway: the packets
        # get lost, unless the firewall refuses the connection at once.
        $outside = '2606:4700:4700::1111'
        $local6 = 'fd00:77::9'
        try {
            [void] (New-NetIPAddress -InterfaceIndex $physical.InterfaceIndex -IPAddress 'fd00:77::2' -PrefixLength 64 -PolicyStore ActiveStore)
            [void] (New-NetRoute -InterfaceIndex $physical.InterfaceIndex -DestinationPrefix '2606:4700:4700::/48' -NextHop 'fd00:77::1' -PolicyStore ActiveStore)
            Start-Sleep 3
            $before = Tcp $outside
            Check 'without the tunnel the firewall lets it try' { if ($before -ne 'AccessDenied') { $true } else { $before } }
            foreach ($engine in 'Kernel', 'Userspace', 'TAP') {
                [void] (Oxi @('set', 'full', '--engine', $engine))
                [void] (Oxi @('connect', 'full'))
                Check "$engine`: refused with an IPv4-only full tunnel" { $t = Tcp $outside; if ($t -eq 'AccessDenied') { $true } else { "$t (before: $before)" } }
                Check "$engine`: the local network's IPv6 is not" { $t = Tcp $local6; if ($t -ne 'AccessDenied') { $true } else { $t } }
                [void] (Oxi @('disconnect'))
                Check "$engine`: allowed again after disconnecting" { $t = Tcp $outside; if ($t -ne 'AccessDenied') { $true } else { $t } }
            }
        } finally {
            Remove-NetRoute -DestinationPrefix '2606:4700:4700::/48' -Confirm:$false -ErrorAction SilentlyContinue
            Remove-NetIPAddress -IPAddress 'fd00:77::2' -Confirm:$false -ErrorAction SilentlyContinue
        }
        Check-Direct 'at the end'
    }

    Part 'MTU' {
        foreach ($engine in 'Kernel', 'Userspace', 'TAP') {
            foreach ($case in @(
                    @{ Tunnel = 'split'; Mtu = 1420; Says = '1420 (measured)' },
                    @{ Tunnel = 'mtu1300'; Mtu = 1300; Says = '1300 (from the .conf)' })) {
                [void] (Oxi @('set', $case.Tunnel, '--engine', $engine))
                [void] (Oxi @('connect', $case.Tunnel))
                Check "$engine`: $($case.Says)" {
                    $status = (Oxi @('status')).Text
                    $says = if ($status -match 'MTU (.*)') { $Matches[1].Trim() }
                    if ($says -eq $case.Says -and (Tunnel-Mtu) -eq $case.Mtu) { $true } else { "status $says, adapter $(Tunnel-Mtu)" }
                }
                Check "$engine`: packets of $($case.Mtu) bytes cross" { $null -ne (Wait-For 15 { Ping $inside ($case.Mtu - 28) }) }
            }
        }
        [void] (Oxi @('disconnect'))
        try {
            Set-NetIPInterface -InterfaceIndex $physical.InterfaceIndex -AddressFamily IPv4 -NlMtuBytes 1400 -PolicyStore ActiveStore
            [void] (Oxi @('set', 'away', '--engine', 'Userspace'))
            [void] (Oxi @('connect', 'away'))
            Check 'on a 1400-byte network it is 1328, taken from the adapter' {
                $status = (Oxi @('status')).Text
                $says = if ($status -match 'MTU (.*)') { $Matches[1].Trim() }
                if ($says -eq '1328 (from the network adapter)' -and (Tunnel-Mtu) -eq 1328) { $true } else { "status $says, adapter $(Tunnel-Mtu)" }
            }
            [void] (Oxi @('disconnect'))
        } finally {
            Set-NetIPInterface -InterfaceIndex $physical.InterfaceIndex -AddressFamily IPv4 -NlMtuBytes $link.NlMtu -PolicyStore ActiveStore
        }
        Check-Direct 'at the end'
    }

    Part 'No network' {
        $restore = {
            if (-not (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
                [void] (New-NetRoute -InterfaceIndex $physical.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -NextHop $physical.NextHop -RouteMetric $physical.RouteMetric -PolicyStore ActiveStore)
            }
        }
        try {
            Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -Confirm:$false
            $r = Run $cli @('connect', 'away') 60
            Check 'connecting says there is no network' { if ($r.Text -match 'no network connection') { $true } else { "$($r.Code): $($r.Text)" } }
            Check 'and waits for one' { $s = (Oxi @('status')).Text; if ($s -match 'away: connecting') { $true } else { $s } }
            & $restore
            Check 'it connects by itself when the network is back' {
                if ($null -ne (Wait-For 90 { (Oxi @('status')).Text -match 'away: connected' })) { $true } else { (Oxi @('status')).Text }
            }
        } finally { & $restore }
        [void] (Oxi @('disconnect'))
        Check-Direct 'at the end'
    }

    Part 'On demand' {
        [void] (Oxi @('set', 'full', '--engine', 'Kernel'))
        [void] (Oxi @('connect', 'full'))
        $r = Run $service @('uninstall') 60
        Check 'the service is removed with a tunnel up' { if ($r.Code -eq 0 -and -not (Get-Service OxiWG -ErrorAction SilentlyContinue)) { $true } else { "exit code $($r.Code) $($r.Text)" } }
        Check-Direct 'after that'
        Start-Helper
        Check 'the history says the service stopped' {
            if ((Oxi @('history')).Text -match '(?m)\sfull\s.*ServiceStopped') { $true } else { ((Oxi @('history')).Text -split "`n")[0] }
        }
        # The service runs as SYSTEM and the helper as this user: each has to open what the other saved.
        $r = Run $cli @('connect', 'full')
        Check 'a tunnel saved by the service opens in the helper' { if ($r.Code -eq 0) { $true } else { $r.Text } }
        [void] (Oxi @('import', (Join-Path $Out 'full.conf'), 'helper'))
        Check-Access
        # Versions up to 0.1.5 can't open it: the rest is tried with one the helper saved.
        if ($r.Code -ne 0) { [void] (Oxi @('import', (Join-Path $Out 'full.conf'), 'full')) }
        [void] (Oxi @('connect', 'full'))
        Switch-Engine 'full' 'Kernel' 'Userspace' 'helper'
        Switch-Engine 'full' 'Userspace' 'TAP' 'helper'
        Switch-Engine 'full' 'TAP' 'Kernel' 'helper'
        $r = Run $service @('stop') 60
        Check 'the helper stops with a tunnel up' { if ($null -ne (Wait-For 15 { -not (Get-Process oxiwg-service -ErrorAction SilentlyContinue) })) { $true } else { "exit code $($r.Code) $($r.Text)" } }
        Check-Direct 'after that'
        # From a folder that every user of the computer can change.
        $open = Join-Path $env:SystemDrive 'oxiwg-open'
        Copy-Item $app $open -Recurse
        [void] (icacls $open /grant '*S-1-5-11:(OI)(CI)M')
        $r = Run (Join-Path $open 'oxiwg-service.exe') @('install') 60
        Check 'the service is not installed from a folder others can change' {
            if ($r.Code -ne 0 -and (Log-Text) -match 'other users.*oxiwg-open' -and -not (Get-Service OxiWG -ErrorAction SilentlyContinue)) { $true } else { "exit code $($r.Code) $($r.Text)" }
        }
        Remove-Item $open -Recurse -Force
        $r = Run $service @('install') 60
        Check 'the service is installed again' { if ($r.Code -eq 0 -and $null -ne (Wait-For 20 { (Oxi @('engines')).Text -match 'Kernel' })) { $true } else { "exit code $($r.Code) $($r.Text)" } }
        $r = Run $cli @('connect', 'helper')
        Check 'a tunnel saved by the helper opens in the service' { if ($r.Code -eq 0) { $true } else { $r.Text } }
        [void] (Oxi @('disconnect'))
    }

    Part 'Upgrade' {
        if (-not $From) { throw 'it needs -From' }
        $conf = Join-Path $Out 'full.conf'

        # With the service installed and a tunnel up. "full" was saved by the service.
        Use-Helper
        [void] (Oxi @('import', $conf, 'helper'))
        Use-Service
        [void] (Oxi @('set', 'full', '--engine', 'Userspace'))
        [void] (Oxi @('connect', 'full'))
        $connected = Get-Date
        $before = Tunnel-Hash 'helper'
        Upgrade
        Check 'the service is kept and answers' { (Get-Service OxiWG).Status -eq 'Running' -and $null -ne (Wait-For 20 { (Oxi @('engines')).Text -match 'Kernel' }) }
        [void] (Oxi @('disconnect'))
        Check-Direct 'after upgrading with a tunnel up'
        # Userspace and TAP dated their handshakes 27 s ahead up to 0.1.5, so the server takes the new
        # version's for repeated ones until that time has passed; the next retry is at most 5 s later.
        $r = Run $cli @('connect', 'full') 60
        $ms = if ($r.Code -eq 0) { Wait-For 45 { Ping $inside } }
        $since = [math]::Round(((Get-Date) - $connected).TotalSeconds)
        Add-Result "service, upgraded: 'full' connects and carries traffic" ($null -ne $ms -and ($ms -lt 10000 -or $since -le 35)) "$($r.Text -replace '\s+', ' '), traffic after $ms ms, $since s after the old version connected"
        if ($r.Code -eq 0) { [void] (Oxi @('disconnect')) }
        Check 'the settings of the tunnel are kept' {
            [void] (Oxi @('connect', 'full'))
            $status = (Oxi @('status')).Text
            [void] (Oxi @('disconnect'))
            if ($status -match 'engine Userspace') { $true } else { $status }
        }
        Check 'the one the old helper saved says what to do, and its file is left alone' {
            $r = Run $cli @('connect', 'helper') 60
            if ($r.Code -eq 0) { 'it opened' }
            elseif ($r.Text -notmatch 'switch back') { $r.Text }
            else { (Tunnel-Hash 'helper') -eq $before }
        }
        Use-Helper
        foreach ($t in 'full', 'helper') { Check-Tunnel $t 'then in the helper' }
        Use-Service
        foreach ($t in 'full', 'helper') { Check-Tunnel $t 'back in the service' }
        Check-Access

        # Again from the old version, now without the service. A silent uninstall keeps the tunnels.
        [void] (Run (Join-Path $app 'uninstall.exe') @('/S'))
        if ($null -eq (Wait-For 60 { -not (Test-Path $app) })) { throw 'OxiWG was not uninstalled' }
        Remove-Item -Recurse -Force (Join-Path $data 'tunnels')
        $r = Run $From @('/S', '/SERVICE') 180
        if ($r.Code -ne 0 -or $null -eq (Wait-For 20 { (Oxi @('engines')).Text -match 'Kernel' })) { throw 'the old version was not installed again' }
        [void] (Oxi @('import', $conf, 'full'))
        Use-Helper
        [void] (Oxi @('import', $conf, 'helper'))
        [void] (Oxi @('connect', 'helper'))
        Upgrade
        Check 'the helper was stopped and no service was added' { -not (Get-Process oxiwg-service -ErrorAction SilentlyContinue) -and -not (Get-Service OxiWG -ErrorAction SilentlyContinue) }
        Check-Direct 'after upgrading with the helper'
        Start-Helper
        Check-Tunnel 'helper' 'helper, upgraded'
        Use-Service
        foreach ($t in 'full', 'helper') { Check-Tunnel $t 'then in the service' }
        Use-Helper
        foreach ($t in 'full', 'helper') { Check-Tunnel $t 'back in the helper' }
        Check-Access
    }

    Part 'Logs' {
        $log = Log-Text
        Check 'every engine call that started also ended' {
            $count = { param($what) ([regex]::Matches($log, "engine (up|down): $what")).Count }
            $started = & $count 'started'
            # The service was killed once, but not in the middle of a call.
            $ended = (& $count 'done') + (& $count 'failed')
            if ($started -gt 0 -and $started -eq $ended) { $true } else { "$started started, $ended ended" }
        }
        Check 'no engine stopped responding' { $m = [regex]::Matches($log, '.*(not responding|too late|crashed).*'); if ($m.Count) { $m[0].Value } else { $true } }
        # Except the one about the folder others can change, which is expected.
        Check 'no errors' { $m = [regex]::Matches($log, '.* ERROR (?!.*oxiwg-open).*'); if ($m.Count) { "$($m.Count), the first: $($m[0].Value.Trim())" } else { $true } }
        Check 'no crash reports' { $c = @(Get-ChildItem (Join-Path $data 'crashes') -ErrorAction SilentlyContinue); if ($c) { "$($c.Count)" } else { $true } }
    }

    Part 'Uninstall' {
        # The uninstaller goes on in a copy of itself and returns at once.
        [void] (Run (Join-Path $app 'uninstall.exe') @('/S'))
        Check 'the programs are gone' {
            if ($null -ne (Wait-For 60 { -not (Test-Path $app) })) { $true } else { (Get-ChildItem $app -Recurse -File).Name -join ', ' }
        }
        Check-Direct 'at the end'
    }
} finally {
    # Whatever happened, the network comes back: Windows removes the filters with the process.
    if ($floodProcess) { Stop-Process $floodProcess -Force -ErrorAction SilentlyContinue }
    Get-Service OxiWG -ErrorAction SilentlyContinue | Stop-Service -Force -NoWait -ErrorAction SilentlyContinue
    if ($null -eq (Wait-For 15 { -not (Get-Process oxiwg-service -ErrorAction SilentlyContinue) })) {
        Save-Stacks
        Get-Process oxiwg-service -ErrorAction SilentlyContinue | Stop-Process -Force
    }
    if ($serverProcess) { Stop-Process $serverProcess -Force -ErrorAction SilentlyContinue }
    Clear-DnsClientCache
    if (Test-Path $data) {
        Get-ChildItem $data -Filter '*.log' | Copy-Item -Destination $Out
        $crashes = Join-Path $data 'crashes'
        if (Test-Path $crashes) { Copy-Item -Recurse $crashes $Out }
    }
    $failed = Write-Results
    Say "$($results.Count) checks, $failed failed"
}
exit [math]::Min($failed, 100)
