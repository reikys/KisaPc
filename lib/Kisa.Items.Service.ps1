# KisaPc v2.0.0 - 서비스 관리 항목 (PC-04 ~ PC-09)

#region PC-04 공유 폴더 제거
$script:KisaLanmanParams = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$script:KisaEveryoneSid = 'S-1-1-0'

function Get-KisaShareInfo {
    $list = @()
    foreach ($s in @(Get-SmbShare -ErrorAction Stop)) {
        if ($s.Name -ieq 'IPC$') { continue }                                   # 프로세스 간 통신용, 폴더 공유 아님
        $isDefault = [bool]$s.Special -and ($s.Name -match '^([A-Za-z]|ADMIN)\$$')
        $access = @()
        $everyone = $false
        if (-not $isDefault) {
            foreach ($a in @(Get-SmbShareAccess -Name $s.Name -ErrorAction Stop)) {
                $sid = $null
                try { $sid = (New-Object Security.Principal.NTAccount $a.AccountName).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
                if ($sid -eq $script:KisaEveryoneSid -and [string]$a.AccessControlType -eq 'Allow') { $everyone = $true }
                $access += [pscustomobject]@{ Account = [string]$a.AccountName; Sid = $sid; Type = [string]$a.AccessControlType; Right = [string]$a.AccessRight }
            }
        }
        $list += [pscustomobject]@{ Name = $s.Name; Path = $s.Path; Description = $s.Description; Special = [bool]$s.Special; IsDefault = $isDefault; EveryoneAllowed = $everyone; Access = $access; ScopeName = $s.ScopeName }
    }
    return $list
}

function Get-KisaGuestAccount {
    Get-KisaLocalAccounts | Where-Object { $_.Sid -match '-501$' } | Select-Object -First 1
}

function Get-KisaPasswordProtectedSharing {
    # 고급 공유 설정 > 모든 네트워크 > "암호로 보호된 공유"
    # Windows 11 실측: 설정 화면의 토글은 Guest 계정 "사용 안 함"이면 켬, Guest 계정 사용이면 끔으로 표시.
    # 화면에서 켬/끔을 바꾸면 Guest 계정 사용 여부와 "네트워크에서 이 컴퓨터 액세스 거부"의 Guest 항목이 함께 바뀜.
    $guest = Get-KisaGuestAccount
    $deny = @((Get-KisaSecPolicy).PrivilegeRights['SeDenyNetworkLogonRight'])
    $guestDenied = $false
    if ($guest) { $guestDenied = @($deny | Where-Object { $_ -ieq "*$($guest.Sid)" -or $_ -ieq $guest.Name -or $_ -ieq "$env:COMPUTERNAME\$($guest.Name)" }).Count -gt 0 }
    $on = (-not $guest) -or $guest.Disabled
    [pscustomobject]@{ On = [bool]$on; GuestName = $(if ($guest) { $guest.Name } else { $null }); GuestSid = $(if ($guest) { $guest.Sid } else { $null }); GuestDisabled = $(if ($guest) { $guest.Disabled } else { $true }); GuestDenied = $guestDenied; DenyList = $deny }
}

function Test-KisaPC04 {
    param($Ctx)
    $shares = @(Get-KisaShareInfo)
    $defaults = @($shares | Where-Object { $_.IsDefault })
    $general = @($shares | Where-Object { -not $_.IsDefault })
    $auto = Get-KisaReg $script:KisaLanmanParams 'AutoShareWks'
    $checks = @()
    $checks += New-KisaCheck '기본 공유 폴더(C$, D$, ADMIN$ 등)' '존재하지 않음(공유 중지)' $(if ($defaults.Count) { ($defaults | ForEach-Object { "$($_.Name)($($_.Path))" }) -join ', ' } else { '없음' }) ($defaults.Count -eq 0)
    $checks += New-KisaCheck 'AutoShareWks (기본 공유 자동 생성 방지)' 'REG_DWORD 0' (Format-KisaRegValue $auto) (Test-KisaDword $auto 0)
    $remove = @(Get-KisaConfigValue $Ctx 'RemoveShares' @())
    $unneeded = @($general | Where-Object { $remove -contains $_.Name })
    $notes = @()
    # 가이드 세부항목 "불필요한 공유 폴더": 일반 공유는 자동 삭제하지 않으므로 항상 드러내고, RemoveShares 지정 공유만 미충족
    $list = ($general | ForEach-Object { "$($_.Name)=$($_.Path)" }) -join ', '
    $askOrg = '필요 여부는 기관 확인(불필요하면 설정 파일 RemoveShares 에 지정하거나 직접 공유 중지)'
    $shareActual = if ($general.Count -eq 0) { '일반 공유 없음' }
        elseif ($unneeded.Count) { '불필요(RemoveShares 지정): ' + (($unneeded | ForEach-Object { $_.Name }) -join ', ') + " / 일반 공유: $list" }
        else { "일반 공유: $list / $askOrg" }
    $checks += New-KisaCheck '불필요한 공유 폴더(일반 공유)' '불필요한 공유 없음(설정 파일 RemoveShares 지정 공유는 담당자가 공유 중지)' $shareActual ($unneeded.Count -eq 0)
    $pps = $null
    if ($general.Count -eq 0) {
        $notes += '일반 공유 폴더가 없어 공유 접근 권한·암호 보호 조건은 해당 없음(양호).'
    } else {
        $ev = @($general | Where-Object { $_.EveryoneAllowed })
        $checks += New-KisaCheck '일반 공유 접근 권한 "Everyone"' '제거(필요한 계정에만 권한)' $(if ($ev.Count) { 'Everyone 허용: ' + (($ev | ForEach-Object { $_.Name }) -join ', ') } else { 'Everyone 없음: ' + (($general | ForEach-Object { "$($_.Name)[" + (($_.Access | ForEach-Object { "$($_.Account):$($_.Right)" }) -join '; ') + ']' }) -join ', ') }) ($ev.Count -eq 0)
        $pps = Get-KisaPasswordProtectedSharing
        $checks += New-KisaCheck '암호로 보호된 공유' '켬' $(if ($pps.On) { '켬' } else { '끔 (Guest 계정 사용, 네트워크 액세스 허용)' }) $pps.On
    }
    @{ Checks = $checks; Notes = $notes; Data = @{ Shares = $shares; AutoShareWks = $auto; PasswordProtectedSharing = $pps } }
}

function Repair-KisaPC04 {
    param($Ctx, $Before, $Backup)
    $actions = @()
    $auto = Get-KisaReg $script:KisaLanmanParams 'AutoShareWks'
    if (-not (Test-KisaDword $auto 0)) {
        Add-KisaBackup $Backup @{ Type = 'Reg'; State = $auto; RestartService = 'LanmanServer' }
        Set-KisaReg $script:KisaLanmanParams 'AutoShareWks' 'DWord' 0
        $actions += 'AutoShareWks = 0 (REG_DWORD) 설정'
    }
    $shares = @(Get-KisaShareInfo)
    foreach ($s in @($shares | Where-Object { $_.IsDefault })) {
        # 기본(관리) 공유는 Remove-SmbShare 가 "지원되지 않는 요청"으로 거부하므로 net share 로 중지
        $out = & net.exe share $s.Name /delete /y 2>&1
        if ($LASTEXITCODE -ne 0) { throw "기본 공유 $($s.Name) 공유 중지 실패(코드 $LASTEXITCODE): $((@($out) | Where-Object { $_ }) -join ' ')" }
        $actions += "기본 공유 $($s.Name) 공유 중지"
    }
    $remove = @(Get-KisaConfigValue $Ctx 'RemoveShares' @())
    $grants = Get-KisaConfigValue $Ctx 'ShareAccessGrants' @{}
    foreach ($s in @($shares | Where-Object { -not $_.IsDefault })) {
        if ($remove -contains $s.Name) {
            # 일반 공유는 자동 삭제하지 않음(사용자 지시): 담당자가 직접 공유 중지. 권한 조치는 아래에서 계속 적용
            Add-KisaManual $Ctx "공유 $($s.Name)($($s.Path)): 설정 파일 RemoveShares 에 불필요한 공유로 지정됨 — 담당자가 직접 공유 중지하십시오(컴퓨터 관리 > 공유 폴더 > 공유 > 공유 중지)."
        }
        $needGrant = ($grants -is [hashtable]) -and $grants.ContainsKey($s.Name)
        if (-not $s.EveryoneAllowed -and -not $needGrant) { continue }
        Add-KisaBackup $Backup @{ Type = 'Share'; Name = $s.Name; Path = $s.Path; Description = $s.Description; Access = $s.Access; Existed = $true }
        if ($needGrant) {
            foreach ($g in @($grants[$s.Name])) {
                $right = if ([string]$g.Right -ieq 'Change') { 'Change' } else { 'Read' }
                Grant-SmbShareAccess -Name $s.Name -AccountName $g.Account -AccessRight $right -Force -ErrorAction Stop | Out-Null
                $actions += "공유 $($s.Name): $($g.Account) $right 권한 부여"
            }
        }
        if ($s.EveryoneAllowed) {
            $everyoneName = (New-Object Security.Principal.SecurityIdentifier $script:KisaEveryoneSid).Translate([Security.Principal.NTAccount]).Value
            $remaining = @(Get-SmbShareAccess -Name $s.Name | Where-Object { [string]$_.AccessControlType -eq 'Allow' -and $_.AccountName -ne $everyoneName })
            if ($remaining.Count -eq 0) {
                $admins = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value
                Grant-SmbShareAccess -Name $s.Name -AccountName $admins -AccessRight Full -Force -ErrorAction Stop | Out-Null
                $actions += "공유 $($s.Name): Everyone 제거 후 접근 계정이 없어 $admins 모든 권한 부여"
            }
            Revoke-SmbShareAccess -Name $s.Name -AccountName $everyoneName -Force -ErrorAction Stop | Out-Null
            $actions += "공유 $($s.Name): Everyone 권한 제거"
        }
    }
    $general = @(Get-KisaShareInfo | Where-Object { -not $_.IsDefault })
    if ($general.Count -gt 0) {
        $pps = Get-KisaPasswordProtectedSharing
        if (-not $pps.On) {
            # 설정 화면에서 "켬"으로 바꿀 때와 동일: Guest 계정 사용 안 함 + 네트워크 액세스 거부에 Guest 추가
            Add-KisaBackup $Backup @{ Type = 'AccountFlag'; Name = $pps.GuestName; Flag = 0x2; On = $false }
            Set-KisaAccountFlag -Name $pps.GuestName -Flag 0x2 -On $true
            if (-not $pps.GuestDenied) {
                Add-KisaBackup $Backup @{ Type = 'Privilege'; Right = 'SeDenyNetworkLogonRight'; Members = @($pps.DenyList) }
                Set-KisaSecPolicy -PrivilegeRights @{ SeDenyNetworkLogonRight = @(@($pps.DenyList) + "*$($pps.GuestSid)" | Where-Object { $_ } | Select-Object -Unique) }
            }
            $actions += '암호로 보호된 공유 켬 (Guest 계정 사용 안 함, 네트워크 액세스 거부에 Guest 추가)'
        }
    }
    $actions
}
#endregion

#region PC-05 불필요한 서비스 제거
# 가이드상 용도에 따라 필요할 수 있는 서비스: 중지를 시도하고, OS 오류로 중지되지 않으면 그 오류를 증빙으로 예외 처리
$script:KisaServiceStopExceptions = @('Dhcp', 'Dnscache')

function Get-KisaServiceRules {
    # 가이드 "일반적으로 불필요한 서비스" 표 → Windows 10/11 서비스 이름
    @(
        @{ Guide = 'Alerter'; Names = @('Alerter') }
        @{ Guide = 'Automatic Updates'; Names = @('wuauserv'); Need = 'AutoUpdate' }
        @{ Guide = 'Clipbook'; Names = @('ClipSrv') }
        @{ Guide = 'Computer Browser'; Names = @('Browser') }
        @{ Guide = 'Cryptographic Services'; Names = @('CryptSvc'); Need = 'AutoUpdateDependency' }
        @{ Guide = 'DHCP Client'; Names = @('Dhcp') }
        @{ Guide = 'Distributed Link Tracking Client, Server'; Names = @('TrkWks','TrkSvr'); Need = 'Domain' }
        @{ Guide = 'DNS Client'; Names = @('Dnscache') }
        @{ Guide = 'Error reporting Service'; Names = @('ERSvc','WerSvc') }
        @{ Guide = 'Human Interface Device Access'; Names = @('HidServ') }
        @{ Guide = 'IMAPI CD-Burning COM Service'; Names = @('ImapiService') }
        @{ Guide = 'Infrared Monitor'; Names = @('Irmon') }
        @{ Guide = 'Messenger'; Names = @('Messenger') }
        @{ Guide = 'NetMeeting Remote Desktop Sharing'; Names = @('mnmsrvc') }
        @{ Guide = 'Portable Media Serial Number'; Names = @('WmdmPmSN') }
        @{ Guide = 'Print Spooler'; Names = @('Spooler'); Need = 'Printer' }
        @{ Guide = 'Remote Registry'; Names = @('RemoteRegistry') }
        @{ Guide = 'Simple TCP/IP Services'; Names = @('simptcp') }
        @{ Guide = 'Universal Plug and Play Device Host'; Names = @('upnphost') }
        @{ Guide = 'Wireless Zero Configuration'; Names = @('WZCSVC','WlanSvc'); Need = 'Wireless' }
    )
}

function Get-KisaServicePurpose {
    # 가이드 표의 "불필요한 경우" 조건을 판단하는 데 필요한 시스템 사실
    $f = @{}
    $f.Dhcp = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue | Where-Object { $_.DHCPEnabled }).Count -gt 0
    $f.Domain = [bool](Get-CimInstance Win32_ComputerSystem).PartOfDomain
    $virtualPorts = '^(PORTPROMPT:|FILE:|NUL:|SHRFAX:|XPSPort:|nul|Microsoft Document Imaging Writer Port:)'
    $virtualDrivers = 'Microsoft Print To PDF|Microsoft XPS Document Writer|Microsoft Shared Fax|Send to Microsoft OneNote|OneNote|Fax'
    $printers = @(Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Where-Object { $_.PortName -notmatch $virtualPorts -and $_.DriverName -notmatch $virtualDrivers })
    $f.Printer = $printers.Count -gt 0
    $f.PrinterNames = @($printers | ForEach-Object { $_.Name })
    $f.Wireless = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.NdisPhysicalMedium -eq 9 -or $_.PhysicalMediaType -eq 9 }).Count -gt 0
    $f.AutoUpdate = $true
    return $f
}

function Get-KisaServiceTargets {
    param($Ctx)
    $purpose = Get-KisaServicePurpose
    $excluded = @(Get-KisaConfigValue $Ctx 'ServiceExclusions' @())
    $rows = @()
    foreach ($rule in Get-KisaServiceRules) {
        foreach ($name in $rule.Names) {
            $svc = Get-KisaService $name
            if (-not $svc) { continue }
            $reason = $null
            switch ($rule.Need) {
                'AutoUpdate' {
                    $reason = 'PC-10 자동 업데이트 설정 이행에 필요(가이드: 수동 패치·패치 관리 서버 사용 시에만 불필요)'
                    # 가이드 "불필요한 경우" 조건 평가: 해당해도 패치 수신에 필요하므로 자동 중지하지 않고 기관 판단으로 남김
                    $au = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
                    $cond = @()
                    if (Test-KisaDword (Get-KisaReg $au 'UseWUServer') 1) { $cond += '정책 UseWUServer=1(WSUS 패치 관리 서버 사용)' }
                    if (Test-KisaDword (Get-KisaReg $au 'NoAutoUpdate') 1) { $cond += '정책 NoAutoUpdate=1(자동 업데이트 끔, 수동 패치)' }
                    if ($cond.Count) { $reason = ($cond -join ', ') + ' - 가이드상 불필요 조건에 해당하나 패치 수신에 필요하므로 유지 — 기관 판단 필요' }
                }
                'AutoUpdateDependency' { $reason = 'Windows Update(PC-10 자동 업데이트)의 필수 의존 서비스' }
                'Domain' { if ($purpose.Domain) { $reason = 'Active Directory 도메인 가입(가이드: AD 미구성 시에만 불필요)' } }
                'Printer' { if ($purpose.Printer) { $reason = '연결된 프린터 사용 중: ' + ($purpose.PrinterNames -join ', ') } }
                'Wireless' { if ($purpose.Wireless) { $reason = '무선(802.11) 어댑터 사용 중' } }
            }
            if (-not $reason -and $excluded -contains $name) { $reason = '기관 설정(ServiceExclusions)에 업무상 필요 서비스로 지정' }
            $fail = if ($Ctx -is [hashtable] -and $Ctx.ServiceStopFailures) { $Ctx.ServiceStopFailures[$svc.Name] } else { $null }
            $rows += [pscustomobject]@{ Guide = $rule.Guide; Name = $svc.Name; DisplayName = $svc.DisplayName; State = $svc.State; StartMode = $svc.StartMode; Delayed = $svc.DelayedAutoStart; Required = [bool]$reason; Reason = $reason
                StopError = $(if ($fail) { $fail.Error } else { $null }); StopErrorAt = $(if ($fail) { $fail.At } else { $null }) }
        }
    }
    return $rows
}

function Test-KisaPC05 {
    param($Ctx)
    $rows = @(Get-KisaServiceTargets $Ctx)
    $checks = @(); $notes = @()
    foreach ($r in $rows) {
        $now = "$(ConvertTo-KisaStateText $r.State), $(ConvertTo-KisaStartModeText $r.StartMode $r.Delayed)"
        if ($r.Required) { $checks += New-KisaCheck "$($r.DisplayName) ($($r.Name))" '중지됨, 시작 유형 사용 안 함 (업무상 필요한 서비스는 사유와 함께 예외)' "$now / 예외: $($r.Reason)" $true; continue }
        if ($r.StopError -and $script:KisaServiceStopExceptions -contains $r.Name -and -not ($r.State -eq 'Stopped' -and $r.StartMode -eq 'Disabled')) {
            $fail = "중지 시도 실패(예외): $($r.StopError) [$($r.StopErrorAt)]"
            $checks += New-KisaCheck "$($r.DisplayName) ($($r.Name))" '중지됨, 시작 유형 사용 안 함 (또는 중지 시도 시 OS 오류로 중지 불가 - 오류 증빙)' "$now / $fail" $true
            $notes += "$($r.DisplayName)($($r.Name)) - 중지를 시도했으나 OS 오류로 중지 불가하여 예외 처리: $($r.StopError) [$($r.StopErrorAt)]"
            continue
        }
        $checks += New-KisaCheck "$($r.DisplayName) ($($r.Name))" '중지됨, 시작 유형 사용 안 함' $now ($r.State -eq 'Stopped' -and $r.StartMode -eq 'Disabled')
    }
    $present = @($rows | ForEach-Object { $_.Name })
    $absent = @(Get-KisaServiceRules | Where-Object { @($_.Names | Where-Object { $present -contains $_ }).Count -eq 0 } | ForEach-Object { $_.Guide })
    $req = @($rows | Where-Object { $_.Required } | ForEach-Object { $_.Name })
    if ($req.Count) { $notes += '필요 서비스로 예외 처리(사유는 세부 점검 표): ' + ($req -join ', ') }
    if ($absent.Count) { $notes += '이 OS에 제공되지 않는 서비스(해당 없음): ' + ($absent -join ', ') }
    if ($checks.Count -eq 0) { $checks += New-KisaCheck '불필요한 서비스' '중지됨, 시작 유형 사용 안 함' '점검 대상 서비스 없음' $true }
    @{ Checks = $checks; Notes = $notes; Data = @{ Services = $rows } }
}

function Repair-KisaPC05 {
    param($Ctx, $Before, $Backup)
    $actions = @()
    if (-not $Ctx.ContainsKey('ServiceStopFailures')) { $Ctx.ServiceStopFailures = @{} }
    foreach ($r in @(Get-KisaServiceTargets $Ctx | Where-Object { -not $_.Required -and -not ($_.State -eq 'Stopped' -and $_.StartMode -eq 'Disabled') })) {
        $entry = @{ Type = 'Service'; Name = $r.Name; StartMode = $r.StartMode; Delayed = $r.Delayed; State = $r.State }
        $backedUp = $false
        $stopErr = $null
        if ($r.State -ne 'Stopped') {
            # 종속 서비스는 강제 종료하지 않음: 실패하면 OS 오류(예: 1051 종속 서비스 실행 중, 1052 중지 불가 서비스)가 곧 증빙
            try {
                $res = Invoke-KisaServiceStop -Name $r.Name
                if ($res.ExitCode -ne 0 -and $res.ExitCode -ne 1062) { $stopErr = "Win32 오류 $($res.ExitCode): $($res.Output)" }   # 1062 = 이미 중지됨
                else {
                    Add-KisaBackup $Backup $entry; $backedUp = $true   # 중지 요청이 받아들여져 이후 상태가 바뀜
                    (Get-Service -Name $r.Name -ErrorAction Stop).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
                }
            } catch { $stopErr = "중지 실패: $($_.Exception.Message)" }
        }
        if ($stopErr) {
            $Ctx.ServiceStopFailures[$r.Name] = @{ Error = $stopErr; At = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
            if ($script:KisaServiceStopExceptions -contains $r.Name) { $actions += "$($r.DisplayName)($($r.Name)) 중지 시도 → 실패(예외 처리): $stopErr" }
            else { Add-KisaManual $Ctx "$($r.DisplayName)($($r.Name)): 중지 시도 실패 - $stopErr. 영향(종속 서비스 등) 확인 후 직접 중지하거나 업무상 필요하면 설정 파일 ServiceExclusions 에 추가하십시오." }
            continue
        }
        $Ctx.ServiceStopFailures.Remove($r.Name)
        if (-not $backedUp) { Add-KisaBackup $Backup $entry }
        try { Set-Service -Name $r.Name -StartupType Disabled -ErrorAction Stop }
        catch { Add-KisaManual $Ctx "$($r.DisplayName)($($r.Name)): 중지됨, 시작 유형 '사용 안 함' 변경 실패 - $($_.Exception.Message). 직접 변경하십시오."; continue }
        $actions += "$($r.DisplayName)($($r.Name)) 중지 및 사용 안 함"
        if ($r.Name -eq 'Dhcp' -and (Get-KisaServicePurpose).Dhcp) { $actions += '경고: DHCP로 IP를 받는 네트워크 어댑터가 있어 IP 임대 갱신이 멈추면 네트워크가 끊길 수 있음. 되돌리려면 메뉴 5 백업 복원, 계속 필요하면 설정 파일 ServiceExclusions 에 Dhcp 추가' }
    }
    $actions
}

function Invoke-KisaServiceStop {
    # 종속 서비스를 함께 중지하지 않는 일반 중지(sc.exe stop). 종료 코드 = Win32 오류 코드
    param([Parameter(Mandatory)][string]$Name)
    $ErrorActionPreference = 'Continue'   # PS 5.1: Stop 이면 외부 프로그램 오류 출력(2>&1)이 예외가 됨
    $out = & sc.exe stop $Name 2>&1
    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = ((@($out) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' ') }
}
#endregion

#region PC-06 비인가 상용 메신저 사용 금지
$script:KisaMessengerPolicyKey = 'Software\Policies\Microsoft\Messenger\Client'

function Get-KisaUserHives {
    # 로드된 사용자 하이브 + 로그인하지 않은 로컬 프로필의 NTUSER.DAT
    $list = @()
    foreach ($p in @(Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -match '^S-1-5-21-' })) {
        $list += [pscustomobject]@{ Sid = $p.SID; Loaded = (Test-Path -LiteralPath "Registry::HKEY_USERS\$($p.SID)"); Path = $p.LocalPath }
    }
    return $list
}

function Get-KisaInstalledPrograms {
    param([switch]$IncludeOfflineUsers)
    $roots = @(
        @{ Root = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = '컴퓨터'; Sid = $null; Offline = $false }
        @{ Root = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = '컴퓨터(32비트)'; Sid = $null; Offline = $false }
    )
    $mounted = @()
    foreach ($h in Get-KisaUserHives) {
        if ($h.Loaded) { $roots += @{ Root = "Registry::HKEY_USERS\$($h.Sid)\Software\Microsoft\Windows\CurrentVersion\Uninstall"; Scope = "사용자 $($h.Sid)"; Sid = $h.Sid; Offline = $false }; continue }
        if (-not $IncludeOfflineUsers) { continue }
        $dat = Join-Path $h.Path 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $dat)) { continue }
        $mount = "KisaOffline_$($h.Sid -replace '-','_')"
        $null = & { $ErrorActionPreference = 'Continue'; & reg.exe load "HKU\$mount" $dat 2>&1 }
        if ($LASTEXITCODE -eq 0) { $mounted += $mount; $roots += @{ Root = "Registry::HKEY_USERS\$mount\Software\Microsoft\Windows\CurrentVersion\Uninstall"; Scope = "사용자 $($h.Sid)(미로그인)"; Sid = $h.Sid; Offline = $true } }
    }
    $list = @()
    try {
        foreach ($r in $roots) {
            if (-not (Test-Path -LiteralPath $r.Root)) { continue }
            foreach ($k in @(Get-ChildItem -LiteralPath $r.Root -ErrorAction SilentlyContinue)) {
                $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                if (-not $p -or [string]::IsNullOrWhiteSpace($p.DisplayName)) { continue }
                $list += [pscustomobject]@{ Kind = 'Program'; DisplayName = [string]$p.DisplayName; Version = [string]$p.DisplayVersion; Publisher = [string]$p.Publisher; Scope = $r.Scope; KeyPath = $k.PSPath; KeyName = $k.PSChildName
                    UninstallString = [string]$p.UninstallString; QuietUninstallString = [string]$p.QuietUninstallString; WindowsInstaller = ($p.WindowsInstaller -eq 1); InstallLocation = [string]$p.InstallLocation
                    UserSid = $r.Sid; Offline = $r.Offline; SystemComponent = ($p.SystemComponent -eq 1) }
            }
        }
    } finally {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
        foreach ($m in $mounted) { $null = & { $ErrorActionPreference = 'Continue'; & reg.exe unload "HKU\$m" 2>&1 } }
    }
    return $list
}

function Find-KisaMessengers {
    param($Ctx)
    $patterns = @(Get-KisaConfigValue $Ctx 'MessengerPatterns' @('KakaoTalk','NateOn','Skype'))
    $allowed = @(Get-KisaConfigValue $Ctx 'AuthorizedMessengers' @())
    $isMessenger = { param([string]$n) foreach ($p in $patterns) { if ($n -match $p) { return $true } }; return $false }
    $isAllowed = { param([string]$n) foreach ($p in $allowed) { if ($p -and $n -match $p) { return $true } }; return $false }
    $found = @()
    foreach ($p in @(Get-KisaInstalledPrograms -IncludeOfflineUsers)) {
        if ($p.SystemComponent) { continue }
        if ((& $isMessenger $p.DisplayName) -and -not (& $isAllowed $p.DisplayName)) { $found += $p }
    }
    foreach ($a in @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue)) {
        $n = "$($a.Name) $($a.PackageFamilyName)"
        if ((& $isMessenger $n) -and -not (& $isAllowed $n)) { $found += [pscustomobject]@{ Kind = 'Appx'; DisplayName = $a.Name; Version = [string]$a.Version; Publisher = [string]$a.Publisher; Scope = '스토어 앱'; KeyPath = $null; PackageFullName = $a.PackageFullName } }
    }
    return $found
}

function Test-KisaPC06 {
    param($Ctx)
    $gpo = Get-KisaGpoValue -Scope Machine -Key $script:KisaMessengerPolicyKey -Name 'PreventRun'
    $eff = Get-KisaReg "HKLM\$script:KisaMessengerPolicyKey" 'PreventRun'
    $policyOn = ($gpo.Exists -and [uint32]$gpo.Value -eq 1 -and (Test-KisaDword $eff 1))
    $running = @(Get-Process -Name 'msmsgs' -ErrorAction SilentlyContinue)
    $found = @(Find-KisaMessengers $Ctx)
    $policyText = if ($gpo.Exists) { if ([uint32]$gpo.Value -eq 1) { '사용' } else { '사용 안 함' } } else { '구성되지 않음' }
    # 세부 점검은 판단 기준 + 조치 방법("Windows Messenger를 실행하지 않음 설정") + 조치 사례 Step 2 의 세부 설정 전체(570쪽).
    # 정책을 판정에서 빼면 양호(조치 불필요)가 되어 정책이 설정되지 않으므로 판정에 포함
    $checks = @(
        New-KisaCheck '"Windows Messenger를 실행 허용 안 함" 정책' '사용' "$policyText (적용값: $(Format-KisaRegValue $eff))" $policyOn
        New-KisaCheck 'Windows Messenger(msmsgs.exe) 실행' '실행 중 아님' $(if ($running.Count) { '실행 중' } else { '실행 중 아님' }) ($running.Count -eq 0)
        New-KisaCheck '상용 메신저 설치' '설치되지 않음' $(if ($found.Count) { ($found | ForEach-Object { "$($_.DisplayName) $($_.Version) [$($_.Scope)]" }) -join ', ' } else { '없음' }) ($found.Count -eq 0)
    )
    @{ Checks = $checks; Notes = @('탐지 범위: 컴퓨터·모든 로컬 사용자 프로필의 설치 프로그램 목록, 스토어 앱. 설정 파일 MessengerPatterns/AuthorizedMessengers 적용.'); Data = @{ Messengers = $found } }
}

function Split-KisaCommandLine {
    # 설치 프로그램 등록의 명령줄을 실행 파일과 인수로 분리 (따옴표 없는 공백 경로 예: C:\Program Files\...\uninstall.exe)
    param([string]$CommandLine)
    $c = [Environment]::ExpandEnvironmentVariables([string]$CommandLine).Trim()
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 0) { return @{ File = $c.Substring(1, $end - 1); Args = $c.Substring($end + 1).Trim() } }
    }
    foreach ($m in [regex]::Matches($c, '(?i)\.exe(?=\s|$)')) {
        $file = $c.Substring(0, $m.Index + 4)
        if (Test-Path -LiteralPath $file -PathType Leaf) { return @{ File = $file; Args = $c.Substring($m.Index + 4).Trim() } }
    }
    $sp = $c.IndexOf(' ')
    if ($sp -lt 0) { return @{ File = $c; Args = '' } }
    @{ File = $c.Substring(0, $sp); Args = $c.Substring($sp + 1).Trim() }
}

function Test-KisaNsisUninstaller {
    # NSIS 제거기 여부: 실행 파일 안에 ASCII 문자열 'Nullsoft' 가 있으면 참 (64MB 초과·읽기 실패는 거짓)
    param([string]$File)
    try {
        if (-not $File -or -not (Test-Path -LiteralPath $File -PathType Leaf)) { return $false }
        $b = [IO.File]::ReadAllBytes($File)
        if ($b.Length -gt 64MB) { return $false }
        return [Text.Encoding]::ASCII.GetString($b).Contains('Nullsoft')
    } catch { return $false }
}

function Get-KisaSilentUninstallCommand {
    # 반환: @{ File = 실행 파일; Args = 인수 }, 무인 제거 방법을 확인할 수 없으면 $null
    param($Program)
    if ($Program.QuietUninstallString) { return Split-KisaCommandLine $Program.QuietUninstallString }
    $u = [string]$Program.UninstallString
    if ($Program.WindowsInstaller -or $u -match '(?i)msiexec') {
        if ($Program.KeyName -match '^\{[0-9A-Fa-f-]{36}\}$') { return @{ File = 'msiexec.exe'; Args = "/x $($Program.KeyName) /qn /norestart" } }
        $c = Split-KisaCommandLine $u
        $c.Args = (($c.Args -replace '(?i)/I\{', '/X{') + ' /qn /norestart').Trim()
        return $c
    }
    $c = Split-KisaCommandLine $u
    if ($c.File -match '(?i)unins\d{3}\.exe$') { $c.Args = "$($c.Args) /VERYSILENT /SUPPRESSMSGBOXES /NORESTART".Trim() }
    elseif ($c.File -match '(?i)\\Update\.exe$' -and $c.Args -match '(?i)--uninstall') { $c.Args = "$($c.Args) -s" }
    elseif (Test-KisaNsisUninstaller $c.File) { $c.Args = "$($c.Args) /S".Trim() }
    else { return $null }
    $c
}

function Repair-KisaPC06 {
    param($Ctx, $Before, $Backup)
    $actions = @()
    $gpo = Get-KisaGpoValue -Scope Machine -Key $script:KisaMessengerPolicyKey -Name 'PreventRun'
    $eff = Get-KisaReg "HKLM\$script:KisaMessengerPolicyKey" 'PreventRun'
    if (-not ($gpo.Exists -and [uint32]$gpo.Value -eq 1 -and (Test-KisaDword $eff 1))) {
        Add-KisaBackup $Backup @{ Type = 'Gpo'; State = $gpo; Effective = $eff }
        Set-KisaGpoValue -Scope Machine -Key $script:KisaMessengerPolicyKey -Name 'PreventRun' -Kind DWord -Value 1
        Invoke-KisaGpUpdate -Target Computer
        $actions += '그룹 정책 "Windows Messenger를 실행 허용 안 함" = 사용'
    }
    foreach ($p in @(Get-Process -Name 'msmsgs' -ErrorAction SilentlyContinue)) { Stop-Process -Id $p.Id -Force; $actions += 'Windows Messenger 프로세스 종료' }
    $mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($m in @(Find-KisaMessengers $Ctx)) {
        if ($m.Kind -eq 'Appx') {
            Add-KisaBackup $Backup @{ Type = 'Note'; Text = "상용 메신저 삭제(복원 불가): $($m.DisplayName) $($m.Version)" }
            Remove-AppxPackage -Package $m.PackageFullName -AllUsers -ErrorAction Stop
            $actions += "스토어 앱 $($m.DisplayName) 제거"
            continue
        }
        if ($m.Offline) { Add-KisaManual $Ctx "$($m.DisplayName): 로그인하지 않은 사용자($($m.UserSid)) 프로필에 설치되어 자동 제거하지 않음. 해당 사용자로 로그인하여 제거하십시오."; continue }
        if ($m.UserSid -and $m.UserSid -ne $mySid) { Add-KisaManual $Ctx "$($m.DisplayName): 다른 사용자($($m.UserSid)) 계정에 설치된 사용자별 프로그램이라 자동 제거하지 않음. 해당 사용자로 로그인하여 제거하십시오."; continue }
        $cmd = Get-KisaSilentUninstallCommand $m
        if (-not $cmd) { Add-KisaManual $Ctx "$($m.DisplayName): 무인 제거 방법을 확인할 수 없어 자동 제거하지 않음. 프로그램 및 기능에서 직접 제거하십시오."; continue }
        Add-KisaBackup $Backup @{ Type = 'Note'; Text = "상용 메신저 삭제(복원 불가): $($m.DisplayName) $($m.Version)" }
        if ($m.InstallLocation -and (Test-Path -LiteralPath $m.InstallLocation)) {
            $loc = $m.InstallLocation.TrimEnd('\')
            # 설치 경로가 드라이브·Windows·Program Files·사용자 폴더처럼 넓게 등록된 경우 무관한 프로세스까지 종료하지 않음
            $broad = @($env:SystemDrive, $env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
            if ($loc -match '^[A-Za-z]:$' -or $loc -match '^[A-Za-z]:\\Users(\\[^\\]+(\\AppData(\\(Local|Roaming|LocalLow)(\\Programs)?)?)?)?$' -or @($broad | Where-Object { $_ -ieq $loc }).Count) {
                Write-KisaLog "$($m.DisplayName): 설치 경로($loc)가 넓어 실행 중 프로세스 종료를 건너뜀" -NoConsole
            } else {
                Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($loc, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue
            }
        }
        Write-KisaLog "메신저 제거 실행: $($m.DisplayName) -> `"$($cmd.File)`" $($cmd.Args)" -NoConsole
        $sp = @{ FilePath = $cmd.File; WindowStyle = 'Hidden'; PassThru = $true; ErrorAction = 'Stop' }
        if ($cmd.Args) { $sp.ArgumentList = $cmd.Args }
        $proc = Start-Process @sp
        if (-not $proc.WaitForExit(600000)) { throw "$($m.DisplayName) 제거가 10분 내에 끝나지 않았습니다." }
        $deadline = (Get-Date).AddSeconds(90)
        while ((Get-Date) -lt $deadline -and (Test-Path -LiteralPath $m.KeyPath)) { Start-Sleep -Seconds 3 }
        if (Test-Path -LiteralPath $m.KeyPath) { throw "$($m.DisplayName) 제거 후에도 설치 등록이 남아 있습니다(종료 코드 $($proc.ExitCode)). 프로그램 및 기능에서 직접 제거하십시오." }
        $actions += "상용 메신저 $($m.DisplayName) $($m.Version) 삭제"
    }
    $actions
}
#endregion

#region PC-07 NTFS
$script:KisaGptEsp = '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
$script:KisaGptRecovery = '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}'
$script:KisaGptMsr = '{e3c9e316-0b5c-4db8-817d-f92df00215ae}'

function Get-KisaDiskVolumes {
    $parts = @(Get-Partition -ErrorAction SilentlyContinue)
    $rows = @()
    foreach ($v in @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveType -eq 'Fixed' })) {
        $p = @($parts | Where-Object { @($_.AccessPaths) -contains $v.Path }) | Select-Object -First 1
        $gpt = if ($p) { [string]$p.GptType } else { '' }
        $role = $null
        if ($gpt -ieq $script:KisaGptEsp -or ($p -and $p.IsSystem -and $v.FileSystem -match 'FAT')) { $role = 'EFI 시스템 파티션(부팅용, 가이드 대상 아님)' }
        elseif ($gpt -ieq $script:KisaGptRecovery -or ($p -and [string]$p.Type -eq 'Recovery')) { $role = '복구 파티션' }
        elseif ([string]::IsNullOrWhiteSpace($v.FileSystem)) { $role = '파일 시스템 없음(RAW)' }
        $letter = if ($v.DriveLetter) { "$($v.DriveLetter):" } else { '' }
        $bus = ''
        if ($p) { $d = Get-Disk -Number $p.DiskNumber -ErrorAction SilentlyContinue; if ($d) { $bus = [string]$d.BusType } }
        $rows += [pscustomobject]@{ Letter = $letter; Label = $v.FileSystemLabel; FileSystem = [string]$v.FileSystem; SizeGB = [math]::Round($v.Size / 1GB, 1); Path = $v.Path; Excluded = [bool]$role; Role = $role; IsBoot = [bool]($p -and $p.IsBoot); BusType = $bus }
    }
    return $rows
}

function Test-KisaPC07 {
    param($Ctx)
    $vols = @(Get-KisaDiskVolumes)
    $checks = @(); $notes = @()
    foreach ($v in $vols) {
        $name = if ($v.Letter) { "$($v.Letter) $($v.Label)".Trim() } else { "볼륨 $($v.Label) ($($v.SizeGB)GB)" }
        if ($v.Excluded) { $notes += "$name [$($v.FileSystem)] - $($v.Role)"; continue }
        $checks += New-KisaCheck "디스크 볼륨 $name" 'NTFS' "$($v.FileSystem) ($($v.SizeGB)GB)" ($v.FileSystem -eq 'NTFS')
    }
    if ($checks.Count -eq 0) { $checks += New-KisaCheck '디스크 볼륨' 'NTFS' '점검 대상 볼륨 없음' $false }
    @{ Checks = $checks; Notes = $notes; Data = @{ Volumes = $vols } }
}

function Repair-KisaPC07 {
    param($Ctx, $Before, $Backup)
    $actions = @()
    foreach ($v in @(Get-KisaDiskVolumes | Where-Object { -not $_.Excluded -and $_.FileSystem -ne 'NTFS' })) {
        if ($v.BusType -match '^(USB|SD|MMC|1394)$') {
            $drv = if ($v.Letter) { $v.Letter } else { $v.Path }
            Add-KisaManual $Ctx "$drv($($v.FileSystem)): 외장($($v.BusType)) 디스크라 자동 변환하지 않음. 이 PC 의 디스크가 아니면 분리 후 다시 점검하고, 변환이 필요하면 데이터 백업 후 직접 변환하십시오."
            continue
        }
        if (-not $v.Letter) { Add-KisaManual $Ctx "드라이브 문자가 없는 볼륨($($v.Path))은 자동 변환할 수 없습니다. 드라이브 문자를 할당한 뒤 다시 조치하십시오."; continue }
        if ($v.FileSystem -notmatch '^FAT(32)?$') { Add-KisaManual $Ctx "$($v.Letter) $($v.FileSystem) 파일 시스템은 convert.exe 로 NTFS 변환을 지원하지 않습니다. 데이터 백업 후 NTFS로 포맷하십시오."; continue }
        if ($v.IsBoot) { Add-KisaManual $Ctx "$($v.Letter) 는 Windows 부팅 볼륨이므로 자동 변환하지 않습니다."; continue }
        Add-KisaBackup $Backup @{ Type = 'Note'; Text = "$($v.Letter) $($v.FileSystem)→NTFS 변환(되돌릴 수 없음)" }
        $label = [string]$v.Label
        $out = $label | & convert.exe $v.Letter /FS:NTFS /X 2>&1
        $vol = Get-Volume -DriveLetter $v.Letter.TrimEnd(':')
        if ($vol.FileSystem -ne 'NTFS') { throw "$($v.Letter) NTFS 변환 실패(코드 $LASTEXITCODE): $(($out | Select-Object -Last 3) -join ' ')" }
        $actions += "$($v.Letter) $($v.FileSystem) → NTFS 변환 (convert.exe)"
    }
    $actions
}
#endregion

#region PC-08 멀티 부팅
$script:KisaBcdBootMgr = '{9dea862c-5cdd-4e70-acc1-f32b344d4795}'
$script:KisaBcdCurrent = '{fa926493-6f1c-4193-a414-58f0b2456d1e}'

function Get-KisaBootEntries {
    # msconfig [부팅] 탭 / 시작 및 복구 "기본 운영 체제" 목록 = BCD 부팅 관리자 표시 순서(displayorder)의 OS 로더
    $opened = ([wmiclass]'root\wmi:BcdStore').OpenStore('')
    if (-not $opened.ReturnValue) { throw 'BCD 저장소를 열지 못했습니다.' }
    $store = [wmi]"root\wmi:$($opened.Store.__RELPATH)"
    $bm = [wmi]"root\wmi:$($store.OpenObject($script:KisaBcdBootMgr).Object.__RELPATH)"
    $order = @($bm.GetElement(0x24000001).Element.Ids)
    $default = $null; try { $default = $bm.GetElement(0x23000003).Element.Id } catch { }
    $currentId = $store.OpenObject($script:KisaBcdCurrent).Object.Id
    $rows = @()
    foreach ($id in $order) {
        $o = $store.OpenObject($id)
        if (-not $o.ReturnValue) { $rows += [pscustomobject]@{ Id = $id; Description = '(존재하지 않는 항목)'; IsCurrent = $false; IsDefault = $false; Type = 0; SystemRoot = $null }; continue }
        $obj = [wmi]"root\wmi:$($o.Object.__RELPATH)"
        $desc = $null; try { $desc = $obj.GetElement(0x12000004).Element.String } catch { }
        $path = $null; try { $path = $obj.GetElement(0x22000002).Element.String } catch { }
        $rows += [pscustomobject]@{ Id = $obj.Id; Description = $desc; IsCurrent = ($obj.Id -eq $currentId); IsDefault = ($obj.Id -eq $default); Type = $obj.Type; SystemRoot = $path }
    }
    return $rows
}

function Test-KisaPC08 {
    param($Ctx)
    $entries = @(Get-KisaBootEntries | Where-Object { $_.Type -eq 0x10200003 })
    $text = ($entries | ForEach-Object { $t = $_.Description; if ($_.IsCurrent) { $t += ' : 현재 OS' }; if ($_.IsDefault) { $t += '; 기본 OS' }; $t }) -join ' | '
    @{ Checks = @(New-KisaCheck 'PC에 설치된 OS(부팅 목록)' '1개' "$($entries.Count)개: $text" ($entries.Count -eq 1)); Notes = @(); Data = @{ Entries = $entries } }
}

function Repair-KisaPC08 {
    param($Ctx, $Before, $Backup)
    $entries = @(Get-KisaBootEntries | Where-Object { $_.Type -eq 0x10200003 })
    # 현재 실행 중인 OS 항목을 정확히 1개 찾지 못하면 현재 OS 까지 지울 수 있으므로 중단
    $current = @($entries | Where-Object { $_.IsCurrent })
    if ($current.Count -ne 1) { throw "현재 실행 중인 OS의 부팅 항목을 확인하지 못해(일치 $($current.Count)개) 부팅 항목을 삭제하지 않았습니다. msconfig [부팅] 탭에서 직접 정리하십시오." }
    $others = @($entries | Where-Object { -not $_.IsCurrent })
    if ($others.Count -eq 0) { return @() }
    $file = Join-Path $Ctx.BackupDir ('BCD-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.bcd')
    $out = & bcdedit.exe /export $file 2>&1
    if ($LASTEXITCODE -ne 0) { throw "BCD 백업 실패: $($out -join ' ')" }
    Add-KisaBackup $Backup @{ Type = 'Bcd'; File = $file }
    $actions = @()
    foreach ($e in $others) {
        $out = & bcdedit.exe /delete $e.Id /cleanup 2>&1
        if ($LASTEXITCODE -ne 0) { throw "부팅 항목 삭제 실패 $($e.Description): $($out -join ' ')" }
        $actions += "사용하지 않는 OS 부팅 항목 삭제: $($e.Description) $($e.Id)"
    }
    $actions
}
#endregion

#region PC-09 브라우저 종료 시 임시 인터넷 파일 삭제
$script:KisaIeCacheKey = 'Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'
$script:KisaIeUserCacheKey = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'

function Get-KisaIeCacheState {
    param($Ctx)
    $gpo = Get-KisaGpoValue -Scope Machine -Key $script:KisaIeCacheKey -Name 'Persistent'
    $effPolicy = Get-KisaReg "HKLM\$script:KisaIeCacheKey" 'Persistent'
    $user = Get-KisaReg (Get-KisaUserPath $Ctx $script:KisaIeUserCacheKey) 'Persistent'
    $gpoOn = $gpo.Exists -and [uint32]$gpo.Value -eq 0 -and (Test-KisaDword $effPolicy 0)
    $userOn = Test-KisaDword $user 0
    [pscustomobject]@{ Gpo = $gpo; GpoEffective = $effPolicy; User = $user; GpoOn = $gpoOn; UserOn = $userOn; GpoConfigured = $gpo.Exists }
}

function Test-KisaPC09 {
    param($Ctx)
    $s = Get-KisaIeCacheState $Ctx
    $gpoText = if (-not $s.Gpo.Exists) { '구성되지 않음' } elseif ([uint32]$s.Gpo.Value -eq 0) { '사용' } else { '사용 안 함' }
    $userText = if ($s.UserOn) { '체크됨' } else { '체크 안 됨' }
    # 가이드 조치 사례의 두 설정(그룹 정책, 인터넷 옵션 [고급] 탭)을 각각 판정
    $checks = @(
        New-KisaCheck '그룹 정책 "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기"' '사용' "그룹 정책: $gpoText" ([bool]$s.GpoOn)
        New-KisaCheck '인터넷 옵션 [고급] 탭 "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기"' '체크됨(대상 사용자)' "인터넷 옵션 고급 탭: $userText" ([bool]$s.UserOn)
    )
    @{ Checks = $checks; Notes = @('가이드 조치 사례의 그룹 정책과 인터넷 옵션 [고급] 탭 설정을 모두 점검합니다(그룹 정책이 구성되어 있으면 정책 값이 우선 적용).'); Data = @{ State = $s } }
}

function Repair-KisaPC09 {
    param($Ctx, $Before, $Backup)
    $s = Get-KisaIeCacheState $Ctx
    $actions = @()
    if (-not $s.GpoOn) {
        Add-KisaBackup $Backup @{ Type = 'Gpo'; State = $s.Gpo; Effective = $s.GpoEffective }
        Set-KisaGpoValue -Scope Machine -Key $script:KisaIeCacheKey -Name 'Persistent' -Kind DWord -Value 0
        Invoke-KisaGpUpdate -Target Computer
        $actions += '그룹 정책 "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기" = 사용'
    }
    if (-not $s.UserOn) {
        Add-KisaBackup $Backup @{ Type = 'Reg'; State = $s.User }
        Set-KisaReg (Get-KisaUserPath $Ctx $script:KisaIeUserCacheKey) 'Persistent' 'DWord' 0
        $actions += '인터넷 옵션 [고급] "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기" 체크'
    }
    $actions
}
#endregion
