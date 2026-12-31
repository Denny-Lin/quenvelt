$ErrorActionPreference = 'Stop'
$source = Split-Path -Parent $MyInvocation.MyCommand.Path
New-Item -ItemType Directory -Path C:\extended -Force | Out-Null
Start-Transcript -Path C:\extended\bootstrap.log -Force
try {
    $adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
    if (-not $adapter) { throw 'No Windows network adapter is up' }
    Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -Dhcp Disabled
    New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress 10.10.10.240 -PrefixLength 24 -DefaultGateway 10.10.10.1 | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses 10.0.2.3
    Set-LocalUser -Name Administrator -PasswordNeverExpires $true
    Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name LocalAccountTokenFilterPolicy -Type DWord -Value 1
    Set-Service WinRM -StartupType Automatic
    Start-Service WinRM
    Set-Item WSMan:\localhost\Service\Auth\Basic -Value $true
    Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $false
    $cert = New-SelfSignedCertificate -DnsName qxwin,10.10.10.240 -CertStoreLocation Cert:\LocalMachine\My
    New-Item WSMan:\localhost\Listener -Transport HTTPS -Address '*' -CertificateThumbprint $cert.Thumbprint -Force | Out-Null
    New-NetFirewallRule -DisplayName 'Extended validation HTTPS' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5986 | Out-Null
    $serial = Get-ChildItem (Join-Path $source 'vioserial\2k22\amd64') -Filter '*.inf'
    if (-not $serial) { throw 'The official driver ISO has no Server 2022 serial driver' }
    foreach ($driver in $serial) {
        & pnputil.exe /add-driver $driver.FullName /install
        if ($LASTEXITCODE -notin 0,3010) { throw "Serial driver install failed: $LASTEXITCODE" }
    }
    foreach ($installer in 'qemu-ga.msi','cloudbase.msi') {
        $arguments = '/i "' + (Join-Path $source $installer) + '" /qn /norestart /l*v C:\extended\' + $installer + '.log'
        $process = Start-Process msiexec.exe -ArgumentList $arguments -Wait -PassThru
        if ($process.ExitCode -notin 0,3010) { throw "MSI failed: $installer $($process.ExitCode)" }
    }
    Stop-Service cloudbase-init -Force -ErrorAction SilentlyContinue
    Set-Service cloudbase-init -StartupType Manual
    & sc.exe config cloudbase-init obj= LocalSystem
    if ($LASTEXITCODE -ne 0) { throw 'Cloudbase service account was not configured' }
    $ini = @'
[DEFAULT]
username=Administrator
groups=Administrators
inject_user_password=true
first_logon_behaviour=no
allow_reboot=false
stop_service_on_exit=true
metadata_services=cloudbaseinit.metadata.services.configdrive.ConfigDriveService
plugins=cloudbaseinit.plugins.windows.createuser.CreateUserPlugin,cloudbaseinit.plugins.common.setuserpassword.SetUserPasswordPlugin
logdir=C:\extended
logfile=cloudbase.log
verbose=true
debug=true
'@
    $config = 'C:\Program Files\Cloudbase Solutions\Cloudbase-Init\conf\cloudbase-init.conf'
    if (-not (Test-Path $config)) { throw 'Cloudbase configuration path is missing' }
    Set-Content -Path $config -Value $ini -Encoding Ascii
    $ready = @'
$ErrorActionPreference='Stop'
try {
Start-Sleep -Seconds 20
$agent=Get-Service | Where-Object { $_.Name -like '*qemu*' } | Select-Object -First 1
if (-not $agent) { throw 'No QEMU guest agent service' }
Start-Service $agent.Name
Start-Service WinRM
@{stage='ready';os=(Get-CimInstance Win32_OperatingSystem).Caption;build=(Get-CimInstance Win32_OperatingSystem).BuildNumber;boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress | Set-Content C:\extended\ready.json -Encoding Ascii
} catch {
    $_ | Out-String | Set-Content C:\extended\ready-error.txt -Encoding Ascii
    throw
}
'@
    Set-Content C:\extended\ready.ps1 -Value $ready -Encoding Ascii
    $action = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\extended\ready.ps1'
    $trigger = New-ScheduledTaskTrigger -AtStartup
    Register-ScheduledTask -TaskName ExtendedValidationReady -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest -Force | Out-Null
    Stop-Transcript
    Restart-Computer -Force
} catch {
    $_ | Out-String | Set-Content C:\extended\bootstrap-error.txt -Encoding Ascii
    Stop-Transcript
    throw
}
