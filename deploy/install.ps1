# Installs the Abyss agent on Windows as a personal device, or updates it. In PowerShell:
#
#   irm <panel>/install.ps1 | iex
#   & ([scriptblock]::Create((irm <panel>/install.ps1))) -Uninstall [-Purge]
#
# A panel hands out this file with its address in `$Url`; a copy from the repository
# needs -Url <panel>. The agent is that of the latest public release, and of the
# panel when it serves a build of its own and puts its address into `$From`. To
# install from another trusted directory use -From <https-url-or-absolute-path>.
#
# It shows a link and a code, and waits until somebody approves the device in the
# panel. Without the rights of an administrator it asks Windows for them first and
# continues in a window of its own.
#
# This file is ASCII, as old versions of PowerShell guess the encoding of a download.
# All of the work is between braces: a download that was cut short runs nothing.
param([string]$Url, [string]$From, [switch]$Uninstall, [switch]$Purge)

& {
    param([string]$Url, [string]$From, [switch]$Uninstall, [switch]$Purge)
    Set-StrictMode -Version 2
    $ErrorActionPreference = 'Stop'
    # The bar makes a download many times slower.
    $ProgressPreference = 'SilentlyContinue'

    $panel = '__ABYSS_URL__'
    $source = 'https://github.com/abyss-hq/agent/releases/latest/download'
    if (-not $Url) { $Url = $panel }
    if (-not $From) { $From = $source }
    $Url = $Url.TrimEnd('/')
    $From = $From.TrimEnd('/', '\')

    # Ask the system, not the environment, which a user can change.
    $dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Abyss'
    $state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Abyss'
    $agent = Join-Path $dir 'abyssd.exe'
    $command = Join-Path $dir 'abyss.exe'
    $log = Join-Path $state 'abyssd.log'
    $environment = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $rules = @{
        'abyss-agent' = @{ DisplayName = 'Abyss agent'; Program = $agent }
        # The network of the panel decides who reaches this computer. By default
        # Windows lets nobody in on an interface that it does not know.
        'abyss-mesh'  = @{ DisplayName = 'Abyss Mesh'; LocalAddress = '100.64.0.0/10'; RemoteAddress = '100.64.0.0/10' }
    }

    function Test-Administrator {
        $user = [Security.Principal.WindowsIdentity]::GetCurrent()
        ([Security.Principal.WindowsPrincipal]$user).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }

    # Runs the same script again with the rights of an administrator.
    function Start-Elevated {
        if ($Url -notmatch '^https?://') { throw 'open PowerShell as administrator and run it again' }
        $again = "& ([scriptblock]::Create((Invoke-RestMethod '$Url/install.ps1')))"
        if ($From -ne $source) { $again += " -From '$From'" }
        if ($Uninstall) { $again += ' -Uninstall' }
        if ($Purge) { $again += ' -Purge' }
        try {
            Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile', '-NoExit', '-ExecutionPolicy', 'Bypass', '-Command', $again
        } catch {
            throw 'the agent needs the rights of an administrator: open PowerShell as administrator and run it again'
        }
        Write-Host 'The installation continues in the new window.'
    }

    # The document at $name in the source, as a file or as text.
    function Get-Document([string]$name, [string]$file) {
        if ($From -notmatch '^https?://') {
            $path = Join-Path $From $name
            if (-not (Test-Path -LiteralPath $path)) { throw "$path is missing" }
            if (-not $file) { return [IO.File]::ReadAllText($path) }
            [IO.File]::Copy($path, $file, $true)
            return
        }
        for ($try = 1; ; $try++) {
            try {
                if ($file) {
                    Invoke-WebRequest "$From/$name" -UseBasicParsing -OutFile $file -TimeoutSec 600
                    return
                }
                $body = (Invoke-WebRequest "$From/$name" -UseBasicParsing -TimeoutSec 30).Content
                # GitHub does not call it a text.
                if ($body -is [byte[]]) { $body = [Text.Encoding]::ASCII.GetString($body) }
                return $body
            } catch {
                if ($try -ge 3) { throw "cannot download $From/$name" }
                Start-Sleep -Seconds $try
            }
        }
    }

    function Invoke-Agent([string]$file, [string[]]$arguments) {
        & $file $arguments
        if ($LASTEXITCODE -ne 0) { throw "abyssd $($arguments[0]) $($arguments[1]) has failed" }
    }

    # The value may contain names of other variables. They have to stay names.
    function Set-MachinePath([switch]$Remove) {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($environment, $true)
        try {
            $old = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
            $parts = @($old.Split(';') | Where-Object { $_.TrimEnd('\') -ne $dir })
            if (-not $Remove) {
                if (@($env:Path.Split(';') | Where-Object { $_.TrimEnd('\') -eq $dir }).Count -eq 0) { $env:Path += ";$dir" }
                if ($parts.Count -ne $old.Split(';').Count) { return }
                $parts += $dir
            } elseif ($parts.Count -eq $old.Split(';').Count) { return }
            $key.SetValue('Path', ($parts -join ';'), $key.GetValueKind('Path'))
        } finally { $key.Close() }
        # Tells open programs that the variables have changed.
        [Environment]::SetEnvironmentVariable('AbyssInstaller', $null, 'Machine')
    }

    # An administrator can change these rules, so an update leaves them alone.
    function Set-Firewall {
        foreach ($name in $rules.Keys) {
            if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { continue }
            $rule = $rules[$name]
            try {
                [void](New-NetFirewallRule -Name $name -Group 'Abyss' -Direction Inbound -Action Allow @rule)
            } catch {
                Write-Warning "Cannot add the firewall rule '$($rule.DisplayName)'. Other devices may not reach this computer."
            }
        }
    }

    function Uninstall-Agent {
        if (Test-Path -LiteralPath $agent) {
            Invoke-Agent $agent 'service', 'stop'
            # The block of a selected exit outlives the service. Do not remove the
            # only program that can lift it.
            if (Test-Path -LiteralPath (Join-Path $state 'exit.json')) { Invoke-Agent $agent 'exit', 'recover' }
            Invoke-Agent $agent 'service', 'remove'
        }
        foreach ($name in $rules.Keys) { Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue }
        Set-MachinePath -Remove
        for ($try = 1; Test-Path -LiteralPath $dir; $try++) {
            try { Remove-Item -LiteralPath $dir -Recurse -Force } catch {
                if ($try -ge 10) { throw "cannot remove $dir while a program in it runs" }
                Start-Sleep -Milliseconds 500
            }
        }
        if ($Purge) {
            if (Test-Path -LiteralPath $state) { Remove-Item -LiteralPath $state -Recurse -Force }
            Write-Host 'The agent and its state are removed.'
        } else {
            if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log -Force }
            Write-Host "The agent is removed; its identity stays in $state (-Purge removes that too)."
        }
        Write-Host 'The panel still lists this computer until you delete it there.'
    }

    # A program that runs can be renamed, not replaced.
    function Switch-Files([string[]]$names, [string]$next, [string]$past) {
        foreach ($name in $names) {
            $file = Join-Path $dir $name
            if (Test-Path -LiteralPath $file) { Move-Item -LiteralPath $file "$file.$past" -Force }
            if (Test-Path -LiteralPath "$file.$next") { Move-Item -LiteralPath "$file.$next" $file -Force }
        }
    }

    function Install-Agent {
        if ($Url -notmatch '^https?://[^\s''"`$;]+$') {
            throw 'this copy has no panel address: download it from <panel>/install.ps1, or add -Url <panel>'
        }
        $local = '^http://(127\.0\.0\.1|localhost|\[::1\])(:|/|$)'
        if ($From -notmatch '^https://' -and $From -notmatch $local -and -not [IO.Path]::IsPathRooted($From)) {
            throw 'use HTTPS, a loopback HTTP server, or a local absolute path with -From'
        }
        $processor = (Get-ItemProperty "HKLM:\$environment").PROCESSOR_ARCHITECTURE
        if ($processor -ne 'AMD64') { throw "no agent for the processor $($processor): on Windows it runs on amd64" }
        $files = @{ 'abyssd.exe' = 'abyssd-windows-amd64.exe'; 'wintun.dll' = 'wintun-windows-amd64.dll' }
        $names = @($files.Keys)

        # Next to its final place, where only administrators can write. Nothing
        # of it runs before its checksum is right.
        [void](New-Item -ItemType Directory -Force $dir)
        $updated = $false
        try {
            Write-Host 'Downloading the agent...'
            $sums = Get-Document 'SHA256SUMS'
            foreach ($name in $names) {
                $remote = $files[$name]
                if ($sums -notmatch "(?m)^([0-9a-f]{64}) [ *]$([regex]::Escape($remote))\r?$") {
                    throw "$From/SHA256SUMS does not name $remote"
                }
                $want = $Matches[1]
                $file = Join-Path $dir "$name.new"
                Get-Document $remote $file
                if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $want) {
                    throw "the checksum of $remote is wrong: nothing was installed, try again"
                }
            }
            # Windows starts a program by the end of its name.
            $candidate = Join-Path $dir 'abyssd-new.exe'
            Move-Item -LiteralPath "$agent.new" $candidate -Force
            # Joined before anything is replaced: a refusal leaves an installed
            # agent as it was.
            try { & $candidate join --if-changed --device --url $Url } catch {
                throw "the agent does not run on this computer: $($_.Exception.Message)"
            }
            if ($LASTEXITCODE -ne 0) { throw 'the computer did not join: nothing was installed' }

            $before = Test-Path -LiteralPath $agent
            Invoke-Agent $candidate 'service', 'stop'
            Move-Item -LiteralPath $candidate "$agent.new" -Force
            $updated = $true
            Switch-Files $names 'new' 'old'
            try {
                Invoke-Agent $agent 'service', 'install'
                Invoke-Agent $agent 'service', 'start'
            } catch {
                if (-not $before) { throw "the service did not start: see $log" }
                # Windows ends the service, as the new program may not run at all.
                Stop-Service abyssd -Force -ErrorAction SilentlyContinue
                Switch-Files $names 'old' 'new'
                Invoke-Agent $agent 'service', 'install'
                Invoke-Agent $agent 'service', 'start'
                throw "the new version did not start, so the one before runs again: see $log"
            }
        } finally {
            # What an open program still holds goes with the next update.
            Get-ChildItem -LiteralPath $dir | Where-Object { $_.Name -match '\.(new|old)$|^abyssd-new\.exe$' } |
                Remove-Item -Force -ErrorAction SilentlyContinue
            if (-not $updated -and -not (Test-Path -LiteralPath $agent)) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
        }
        # The service is abyssd, and people call it as abyss.
        if (-not (Test-Path -LiteralPath $command)) { [void](cmd.exe /d /c mklink "$command" abyssd.exe) }
        Set-MachinePath
        Set-Firewall
        Write-Host 'The agent is installed and runs as the service abyssd.'
        Write-Host "Use 'abyss status' in a new terminal to see its Mesh address and peers."
    }

    $lock = $null
    try {
        # Older versions of Windows 10 do not offer it by themselves.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        if ($Purge -and -not $Uninstall) { throw '-Purge goes with -Uninstall' }
        if ([Environment]::OSVersion.Version.Build -lt 17763) { throw 'the agent needs Windows 10 version 1809, Windows Server 2019 or later' }
        if (-not [Environment]::Is64BitProcess) { throw 'open the 64-bit PowerShell and run it again' }
        if (-not (Test-Administrator)) { Start-Elevated; return }
        $lock = New-Object Threading.Mutex $false, 'Global\AbyssInstaller'
        try { $free = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $free = $true }
        if (-not $free) { $lock.Dispose(); $lock = $null; throw 'another installation of the agent is in progress' }
        if ($Uninstall) { Uninstall-Agent } else { Install-Agent }
        $global:LASTEXITCODE = 0
    } catch {
        # No `exit`, which would close the window of whoever has run this.
        Write-Host "install.ps1: $($_.Exception.Message)" -ForegroundColor Red
        $global:LASTEXITCODE = 1
    } finally {
        if ($lock) { $lock.ReleaseMutex(); $lock.Dispose() }
    }
} @PSBoundParameters
