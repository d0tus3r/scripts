# Safely retrieve events
function Try-GetWinEvent {
    param ([hashtable]$Filter)
    try {
        Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop
    } catch {
        return @()
    }
}

# System specs
function Get-SystemSpecs {
    $os     = Get-CimInstance Win32_OperatingSystem
    $cpu    = Get-CimInstance Win32_Processor | Select-Object -First 1
    $bios   = Get-CimInstance Win32_BIOS
    $memory = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
    $uptime = (Get-Date) - $os.LastBootUpTime

    [PSCustomObject]@{
        ComputerName      = $env:COMPUTERNAME
        OSVersion         = "$($os.Caption) ($($os.Version))"
        Architecture      = $cpu.Architecture
        CPU               = $cpu.Name
        Cores             = $cpu.NumberOfCores
        LogicalProcessors = $cpu.NumberOfLogicalProcessors
        BIOSVersion       = $bios.SMBIOSBIOSVersion
        MemoryGB          = $memory
        Uptime            = "$([math]::Round($uptime.TotalHours, 2)) hours"
    }
}

# GPU info
function Get-GPUInfo {
    Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, AdapterRAM, VideoProcessor
}

# Kernel bugcheck info
function Get-KernelBugcheck {
    Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" |
    Select-Object LastCrashTime, LastBugCheckCode, LastBugCheckParameter1
}

# Live kernel reports
function Get-LiveKernelReports {
    Get-ChildItem "C:\Windows\LiveKernelReports" -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -eq ".dmp" } |
    Select-Object Name, LastWriteTime, Length
}

# WHEA hardware errors
function Get-WHEAEvents {
    Try-GetWinEvent -Filter @{
        LogName      = 'System'
        ProviderName = 'Microsoft-Windows-WHEA-Logger'
        Id           = @(1, 2, 4)
    }
}

# Thermal and power events
function Get-ThermalEvents {
    Try-GetWinEvent -Filter @{
        LogName = 'System'
        Id      = @(86, 105)
    }
}

# Pagefile usage
function Get-PagefileUsage {
    Get-CimInstance Win32_PageFileUsage | Select-Object Name, AllocatedBaseSize, CurrentUsage
}
#Boot diag 2
function Get-BootDiagnostics {
    param (
        [datetime]$StartTime,
        [datetime]$EndTime
    )

    try {
        $bootEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            ProviderName = 'Microsoft-Windows-Diagnostics-Performance'
            Id = 100
            StartTime = $StartTime
            EndTime   = $EndTime
        } -ErrorAction Stop

        return $bootEvents
    }
    catch {
        Write-Warning "Boot diagnostics unavailable or inaccessible: $($_.Exception.Message)"
        return @()  # Return empty array to avoid null issues downstream
    }
}


# Boot diagnostics
function Get-BootShutdownEvents {
    param (
        [datetime]$StartTime,
        [datetime]$EndTime
    )

    try {
        $bootEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            ProviderName = 'Microsoft-Windows-Diagnostics-Performance'
            Id = 100
            StartTime = $StartTime
            EndTime   = $EndTime
        } -ErrorAction Stop

        $shutdownEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            ProviderName = 'Microsoft-Windows-Diagnostics-Performance'
            Id = 200
            StartTime = $StartTime
            EndTime   = $EndTime
        } -ErrorAction Stop

        return @{
            Boot     = $bootEvents
            Shutdown = $shutdownEvents
        }
    }
    catch {
        Write-Warning "Boot/Shutdown events unavailable via WinEvent: $($_.Exception.Message)"
        return @{ Boot = @(); Shutdown = @() }
    }
}

function Get-WMIBootDuration {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $lastBoot = $os.LastBootUpTime
        $uptime = (Get-Date) - $lastBoot

        return [PSCustomObject]@{
            LastBootTime = $lastBoot
            Uptime       = [math]::Round($uptime.TotalMinutes, 2)
        }
    }
    catch {
        Write-Warning "WMI boot duration unavailable: $($_.Exception.Message)"
        return $null
    }
}

function Get-ReliabilityImpact {
    param (
        [datetime]$StartTime,
        [datetime]$EndTime
    )

    try {
        $reliabilityEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-ReliabilityMonitor'
            StartTime = $StartTime
            EndTime   = $EndTime
        } -ErrorAction Stop

        return $reliabilityEvents | Where-Object {
            $_.Id -in @(1, 1001, 1002, 1003)  # App crash, hardware error, etc.
        }
    }
    catch {
        Write-Warning "Reliability impact data unavailable: $($_.Exception.Message)"
        return @()
    }
}



# Driver install log
function Get-DriverInstallLog {
    Get-Content "C:\Windows\INF\setupapi.dev.log" -Tail 100
}

# Scheduled task failures
function Get-ScheduledTaskFailures {
    Get-ScheduledTask | Where-Object { $_.State -ne 'Ready' }
}

# Fast startup status
function Get-FastStartupStatus {
    $key = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
    $value = Get-ItemProperty -Path $key -Name HiberbootEnabled -ErrorAction SilentlyContinue

    if ($value.HiberbootEnabled -eq 1) {
        return "Fast Startup is ENABLED"
    } elseif ($value.HiberbootEnabled -eq 0) {
        return "Fast Startup is DISABLED"
    } else {
        return "Fast Startup status unknown or unsupported"
    }
}


# Crash windows
function Get-CrashWindows {
    $shutdowns = Try-GetWinEvent -Filter @{
        LogName = 'System'
        Id      = @(6006, 6008, 1074)
    } | Sort-Object TimeCreated -Descending | Select-Object -First 3

    $windows = @()
    for ($i = 0; $i -lt $shutdowns.Count - 1; $i++) {
        $windows += [PSCustomObject]@{
            Start = $shutdowns[$i + 1].TimeCreated
            End   = $shutdowns[$i].TimeCreated
        }
    }

    if ($shutdowns.Count -gt 0) {
        $windows += [PSCustomObject]@{
            Start = $shutdowns[-1].TimeCreated
            End   = Get-Date
        }
    }

    return $windows
}

# Crash events
function Get-CrashEvents {
    param ([datetime]$StartTime, [datetime]$EndTime)
    $events = @()

    $eventIds = @{
        'System'      = @(41, 1001, 6008)
        'Application' = @(1000, 1001)
    }

    foreach ($log in $eventIds.Keys) {
        foreach ($id in $eventIds[$log]) {
            $events += Try-GetWinEvent -Filter @{
                LogName   = $log
                Id        = $id
                StartTime = $StartTime
                EndTime   = $EndTime
            }
        }
    }

    $events += Try-GetWinEvent -Filter @{
        LogName      = 'System'
        ProviderName = 'Microsoft-Windows-Resource-Exhaustion-Detector'
        StartTime    = $StartTime
        EndTime      = $EndTime
    }

    $events += Try-GetWinEvent -Filter @{
        LogName      = 'System'
        ProviderName = 'Microsoft-Windows-DriverFrameworks-UserMode'
        StartTime    = $StartTime
        EndTime      = $EndTime
    }

    $events += Try-GetWinEvent -Filter @{
        LogName   = 'System'
        Id        = @(19, 20, 21)
        StartTime = $StartTime
        EndTime   = $EndTime
    }

    return $events
}

# Signature filter
function Filter-CrashSignatures {
    param ([array]$Events)
    $Events | Where-Object {
        $_.Message -match 'Exception code|Faulting module|Access violation|BugcheckCode|Fault bucket'
    }
}

# Reliability events
function Get-ReliabilityEvents {
    param ([datetime]$StartTime, [datetime]$EndTime)
    Get-CimInstance -Namespace "root\cimv2" -ClassName Win32_ReliabilityRecords |
    Where-Object {
        $_.TimeGenerated -ge $StartTime -and $_.TimeGenerated -le $EndTime
    } |
    Select-Object TimeGenerated, SourceName, EventIdentifier, Message
}

# Fault buckets
function Extract-FaultBuckets {
    param ([array]$Events)
    $Events | Where-Object {
        $_.Id -eq 1001 -and $_.Message -match 'Fault bucket'
    } | Select-Object TimeCreated, Id, ProviderName, Message
}

Write-Host "`n System Specs:" -ForegroundColor Cyan
Get-SystemSpecs | Format-List

Write-Host "`n GPU Info:" -ForegroundColor Cyan
Get-GPUInfo | Format-Table -AutoSize

Write-Host "`n Kernel Bugcheck Info:" -ForegroundColor Cyan
Get-KernelBugcheck | Format-List

Write-Host "`n Live Kernel Reports:" -ForegroundColor Cyan
Get-LiveKernelReports | Format-Table -AutoSize

Write-Host "`n WHEA Hardware Errors:" -ForegroundColor Cyan
Get-WHEAEvents | Format-Table -AutoSize

Write-Host "`n Thermal & Power Events:" -ForegroundColor Cyan
Get-ThermalEvents | Format-Table -AutoSize

Write-Host "`n Pagefile Usage:" -ForegroundColor Cyan
Get-PagefileUsage | Format-Table -AutoSize

Write-Host "`n Boot Diagnostics:" -ForegroundColor Cyan
Get-BootDiagnostics | Format-Table -AutoSize

Write-Host "`n Driver Install Log (Last 100 lines):" -ForegroundColor Cyan
Get-DriverInstallLog

Write-Host "`n Scheduled Task Failures:" -ForegroundColor Cyan
Get-ScheduledTaskFailures | Format-Table -AutoSize

Write-Host "`n Fast Startup Status:" -ForegroundColor Cyan
Get-FastStartupStatus

$windows = Get-CrashWindows
$totalSignatures = 0
$totalReliability = 0
$totalBuckets = 0

foreach ($window in $windows) {
    Write-Host "`n--- Crash Window: $($window.Start) to $($window.End) ---" -ForegroundColor Cyan

    $events      = Get-CrashEvents -StartTime $window.Start -EndTime $window.End
    $signatures  = Filter-CrashSignatures -Events $events
    $reliability = Get-ReliabilityEvents -StartTime $window.Start -EndTime $window.End
    $buckets     = Extract-FaultBuckets -Events $events

    $totalSignatures += $signatures.Count
    $totalReliability += $reliability.Count
    $totalBuckets += $buckets.Count

    if ($signatures.Count -gt 0) {
        Write-Host "`n Signature-Matched Events:" -ForegroundColor Green
        $signatures | Select-Object TimeCreated, Id, ProviderName, Message |
        Format-Table -AutoSize
    } else {
        Write-Host "No signature-matched crash events found." -ForegroundColor Yellow
    }

    if ($reliability.Count -gt 0) {
        Write-Host "`n Reliability Monitor Events:" -ForegroundColor Magenta
        $reliability | Format-Table -AutoSize
    } else {
        Write-Host "No reliability events found in this window." -ForegroundColor DarkGray
    }

    if ($buckets.Count -gt 0) {
        Write-Host "`n Fault Buckets:" -ForegroundColor Blue
        $buckets | Format-Table -AutoSize
    } else {
        Write-Host "No fault buckets found in this window." -ForegroundColor DarkGray
    }
        Write-Host "`n--- Crash Window: $($window.Start) to $($window.End) ---" -ForegroundColor Cyan

    $diag = Get-BootShutdownEvents -StartTime $window.Start -EndTime $window.End
    $wmiBoot = Get-WMIBootDuration
    $reliabilityImpact = Get-ReliabilityImpact -StartTime $window.Start -EndTime $window.End

    if ($diag.Boot.Count -gt 0) {
        Write-Host "`n Boot Events:" -ForegroundColor Green
        $diag.Boot | Select-Object TimeCreated, Message | Format-Table -AutoSize
    } elseif ($wmiBoot) {
        Write-Host "`n WMI Boot Duration Fallback:" -ForegroundColor Yellow
        Write-Host "Last Boot: $($wmiBoot.LastBootTime)"
        Write-Host "Uptime (min): $($wmiBoot.Uptime)"
    }

    if ($diag.Shutdown.Count -gt 0) {
        Write-Host "`n Shutdown Events:" -ForegroundColor Magenta
        $diag.Shutdown | Select-Object TimeCreated, Message | Format-Table -AutoSize
    }

    if ($reliabilityImpact.Count -gt 0) {
        Write-Host "`n Reliability Impact Events:" -ForegroundColor Cyan
        $reliabilityImpact | Select-Object TimeCreated, Id, Message | Format-Table -AutoSize
    }

}

Write-Host "`n Summary:" -ForegroundColor White
Write-Host "Crash windows analyzed: $($windows.Count)"
Write-Host "Signature-matched events: $totalSignatures"
Write-Host "Reliability events: $totalReliability"
Write-Host "Fault buckets found: $totalBuckets"