# KisaPc v2.0.0 - 점검 항목 정의, 점검(Test), 조치(Repair)
# 판정은 KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 PC 항목(555~592쪽)의
# 판단 기준과 "점검 및 조치 사례"에 명시된 세부 설정만 사용하며, 결과는 양호/취약 두 가지뿐입니다.

#region 항목 목록
function Get-KisaCatalog {
    $rows = @(
        ,@('PC-01','계정 관리','상','비밀번호의 주기적 변경','555~556','최대 암호 사용 기간이 "90일" 이하로 설정된 경우','최대 암호 사용 기간이 "제한 없음"이거나 "90일"을 초과하여 설정된 경우','최대 암호 사용 기간 90일, 최소 암호 사용 기간 1일, 최근 암호 기억 24개 설정 및 계정별 "암호 사용 기간 제한 없음" 해제','Auto')
        ,@('PC-02','계정 관리','상','비밀번호 관리정책 설정','557~558','복잡성을 만족하는 비밀번호 정책이 설정된 경우','비밀번호를 사용하지 않거나, 추측하기 쉬운 문자조합으로 이루어진 짧은 자릿수의 비밀번호를 설정된 경우','최소 암호 길이 8문자 이상, "암호는 복잡성을 만족해야 함" 사용 설정','Auto')
        ,@('PC-03','계정 관리','중','복구 콘솔에서 자동 로그온을 금지하도록 설정','559~560','복구 콘솔 자동 로그온 허용이 "사용 안 함"으로 설정된 경우','복구 콘솔 자동 로그온 허용이 "사용"으로 설정된 경우','"복구 콘솔: 자동 관리 로그온 허용"을 "사용 안 함"으로 설정','Auto')
        ,@('PC-04','서비스 관리','상','공유 폴더 제거','561~565','불필요한 공유 폴더가 존재하지 않거나 공유 폴더에 접근 권한 및 비밀번호가 설정된 경우','불필요한 공유 폴더가 존재하거나 접근 권한 및 비밀번호 설정 없이 공유 폴더가 사용된 경우','기본 공유 삭제 및 AutoShareWks=0 설정, 일반 공유의 Everyone 권한 제거 및 필요한 계정에만 권한 부여, 암호로 보호된 공유 켬','Auto')
        ,@('PC-05','서비스 관리','상','항목의 불필요한 서비스 제거','566~569','일반적으로 불필요한 서비스(아래 목록 참조)가 중지된 경우','일반적으로 불필요한 서비스(아래 목록 참조)가 중지되지 않은 경우','불필요한 서비스 중지 및 시작 유형 "사용 안 함" 설정','Auto')
        ,@('PC-06','서비스 관리','상','비인가 상용 메신저 사용 금지','570','Windows Messenger가 실행 중지된 상태이거나 상용 메신저가 설치되지 않은 경우','Windows Messenger가 실행 중이거나 상용 메신저가 설치된 경우','"Windows Messenger를 실행 허용 안 함" 정책 사용 설정 및 상용 메신저 삭제','Auto')
        ,@('PC-07','서비스 관리','중','파일 시스템이 NTFS 포맷으로 설정','571~572','모든 디스크 볼륨의 파일 시스템이 NTFS인 경우','모든 디스크 볼륨의 파일 시스템이 FAT32인 경우','모든 디스크 볼륨에 대해 파일 시스템을 NTFS로 변경(convert)','Auto')
        ,@('PC-08','서비스 관리','중','대상 시스템이 Windows 서버를 제외한 다른 OS로 멀티 부팅이 가능하지 않도록 설정','573~574','PC 내에 하나의 OS만 설치된 경우','PC 내에 2개 이상의 OS가 설치된 경우','시스템 구성 [부팅] 탭에서 사용하지 않는 OS 삭제','Auto')
        ,@('PC-09','서비스 관리','하','브라우저 종료 시 임시 인터넷 파일 폴더의 내용을 삭제하도록 설정','575~576','"브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기" 설정이 "사용"으로 설정된 경우','"브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기" 설정이 "미사용"으로 설정된 경우','그룹 정책 및 인터넷 옵션 [고급] 탭의 "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기" 사용','Auto')
        ,@('PC-10','패치 관리','상','주기적 보안 패치 및 벤더 권고사항 적용','577~578','HOT FIX 설치 및 자동 업데이트 설정이 되어 있고 내부적으로 관리 절차를 수립하여 이행한 경우','HOT FIX 설치되어 있지 않거나 내부적으로 관리 절차가 수립되지 않은 경우','Windows Update 사이트에 접속하여 최신 패치 존재 여부 확인 및 패치 적용','Manual')
        ,@('PC-11','패치 관리','상','지원이 종료되지 않은 Windows OS Build 적용','579','최신 빌드가 적용되어 있고 내부적으로 관리 절차를 수립하여 이행한 경우','최신 빌드가 적용되어 있지 않거나 내부적으로 관리 절차가 수립되지 않은 경우','Windows Update 사이트에 접속하여 최신 서비스팩(빌드) 여부 확인 및 적용','Manual')
        ,@('PC-12','보안 관리','중','Windows 자동 로그인 점검','580~581','Windows 자동 로그인이 비활성화된 경우','Windows 자동 로그인이 활성화된 경우','레지스트리 AutoAdminLogon 문자열 값을 0으로 설정','Auto')
        ,@('PC-13','보안 관리','상','바이러스 백신 프로그램 설치 및 주기적 업데이트','582~583','백신이 설치되어 있고, 최신 업데이트가 적용된 경우','백신이 설치되어 있지 않거나, 최신 업데이트가 적용되지 않은 경우','바이러스 백신 설치 및 최신 업데이트 적용','Auto')
        ,@('PC-14','보안 관리','상','바이러스 백신 프로그램에서 제공하는 실시간 감시 기능 활성화','584','설치된 백신의 실시간 감시기능이 활성화된 경우','백신이 설치되어 있지 않거나 실시간 감시기능이 비활성화된 경우','바이러스 백신 실시간 감시 기능 설정','Auto')
        ,@('PC-15','보안 관리','상','OS에서 제공하는 침입차단 기능 활성화','585~586','Windows 방화벽 "사용"으로 설정된 경우 또는 유·무료 기타 방화벽을 사용한 경우','Windows 방화벽 "사용 안 함"으로 설정된 경우 또는 유·무료 기타 방화벽을 사용하지 않은 경우','Windows 방화벽 "사용"으로 설정','Auto')
        ,@('PC-16','보안 관리','상','화면보호기 대기 시간 설정 및 재시작 시 암호 보호 설정','587~588','화면보호기 설정(대기 시간 10분 이하) 및 비밀번호로 보호가 설정된 경우','화면보호기 설정(대기 시간 10분 초과) 및 비밀번호로 보호가 설정되지 않은 경우','화면보호기 설정(대기 10분 이하) 및 "다시 시작할 때 로그온 화면 표시" 설정','Auto')
        ,@('PC-17','보안 관리','상','CD, DVD, USB 메모리 등과 같은 미디어의 자동 실행 방지 등 이동식 미디어에 대한 보안대책 수립','589~590','미디어 사용 시 자동 실행되지 않고 내부적으로 관리 절차를 수립하여 이행된 경우','미디어 사용 시 자동 실행되거나 내부적으로 관리 절차가 수립되지 않은 경우','"자동 실행 끄기" 정책을 "사용, 모든 드라이브"로 설정 및 제어판 자동 실행 해제','Auto')
        ,@('PC-18','보안 관리','중','원격 지원을 금지하도록 정책이 설정','591~592','원격 지원이 "사용 안 함"으로 설정된 경우','원격 지원이 "사용"으로 설정된 경우','"원격 지원 제공 구성" 정책을 "사용 안 함"으로 설정 및 요청된 원격 지원이 허용된 경우 "요청된 원격 지원 구성" 정책을 "사용 안 함"으로 설정','Auto')
    )
    foreach ($r in $rows) {
        [pscustomobject]@{ Id = $r[0]; Category = $r[1]; Severity = $r[2]; Title = $r[3]; Pages = $r[4]; Good = $r[5]; Bad = $r[6]; Action = $r[7]; Remediation = $r[8] }
    }
}

function Resolve-KisaIds {
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { throw '항목 번호를 입력하십시오. (예: 1,3,5-8 또는 all)' }
    if ($Text.Trim() -ieq 'all') { return @(1..18 | ForEach-Object { 'PC-{0:00}' -f $_ }) }
    $ids = @()
    foreach ($token in ($Text -split '[,\s]+' | Where-Object { $_ })) {
        $t = $token.Trim().ToUpperInvariant()
        if ($t -match '^(?:PC-?)?(\d{1,2})$') { $a = [int]$Matches[1]; $b = $a }
        elseif ($t -match '^(?:PC-?)?(\d{1,2})-(?:PC-?)?(\d{1,2})$') { $a = [int]$Matches[1]; $b = [int]$Matches[2] }
        else { throw "잘못된 항목 번호: $token" }
        if ($a -lt 1 -or $b -gt 18 -or $b -lt $a) { throw "항목 번호 범위 오류(1~18): $token" }
        $ids += $a..$b
    }
    @($ids | Sort-Object -Unique | ForEach-Object { 'PC-{0:00}' -f $_ })
}
#endregion

#region 공통 보조 함수
$script:KisaBuiltinAccountRids = @{ 500 = 'Administrator'; 501 = 'Guest'; 503 = 'DefaultAccount'; 504 = 'WDAGUtilityAccount' }

function Get-KisaLocalAccounts {
    # lusrmgr.msc 와 같은 로컬 사용자 계정 플래그 (WinNT ADSI)
    $list = @()
    $computer = [ADSI]("WinNT://$env:COMPUTERNAME,computer")
    foreach ($child in $computer.Children) {
        if ($child.SchemaClassName -ne 'User') { continue }
        $flags = [int]$child.UserFlags.Value
        $sid = $null
        try { $sid = (New-Object Security.Principal.SecurityIdentifier ([byte[]]$child.objectSid.Value), 0).Value } catch { }
        $list += [pscustomobject]@{
            Name = [string]$child.Name.Value; Sid = $sid; Flags = $flags
            Disabled = [bool]($flags -band 0x2)
            PasswordNeverExpires = [bool]($flags -band 0x10000)
            PasswordNotRequired = [bool]($flags -band 0x20)
        }
    }
    return $list
}

function Set-KisaAccountFlag {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][int]$Flag, [Parameter(Mandatory)][bool]$On)
    $u = [ADSI]("WinNT://$env:COMPUTERNAME/$Name,user")
    $flags = [int]$u.UserFlags.Value
    if ($On) { $flags = $flags -bor $Flag } else { $flags = $flags -band (-bnot $Flag) }
    $u.UserFlags.Value = $flags
    $u.SetInfo()
}

function Get-KisaConfigValue {
    param($Ctx, [string]$Name, $Default)
    if ($Ctx.Config -and $Ctx.Config.ContainsKey($Name) -and $null -ne $Ctx.Config[$Name]) { return $Ctx.Config[$Name] }
    return $Default
}

$script:KisaProcedureNote = "내부 관리 절차 수립·이행 여부는 PC 설정으로 확인할 수 없어 판정에 반영하지 않았습니다(기관이 별도로 확인 필요). 판정에 반영하려면 KisaPc.config.psd1 의 ProcedureEstablished 에서 '{0}' 값을 `$true(수립·이행) 또는 `$false(미수립)로 선언하십시오."

function Test-KisaProcedure {
    # 미선언(키 없음 또는 $null)이면 $null 반환: 판정에 반영하지 않고 호출부가 $script:KisaProcedureNote 를 노트로 남김
    param($Ctx, [string]$Id)
    $p = Get-KisaConfigValue $Ctx 'ProcedureEstablished' @{}
    if (-not ($p -is [hashtable]) -or $null -eq $p[$Id]) { return $null }
    $declared = $p[$Id] -eq $true
    $actual = '미수립/미기재'
    if ($declared) { $actual = '수립·이행 (설정 파일 선언)' }
    New-KisaCheck -Name '내부 관리 절차 수립·이행' -Criterion '내부적으로 관리 절차를 수립하여 이행 (KisaPc.config.psd1 ProcedureEstablished 선언)' -Actual $actual -Pass $declared
}

function Get-KisaUserPath {
    param($Ctx, [string]$Sub)
    "HKU\$($Ctx.User.Sid)\$Sub"
}

function Add-KisaBackup {
    param($Backup, [Parameter(Mandatory)][hashtable]$Entry)
    $Backup.Add([pscustomobject]$Entry)
}

function Add-KisaManual {
    param($Ctx, [Parameter(Mandatory)][string]$Text)
    # 자동 조치하지 않고 담당자가 처리해야 하는 일을 기록 (엔진이 조치 내역에 덧붙임)
    if ($null -ne $Ctx -and $Ctx -is [hashtable] -and $Ctx.ContainsKey('Manual') -and $null -ne $Ctx.Manual) {
        if ($Ctx.Manual -notcontains $Text) { $Ctx.Manual.Add($Text) }
    }
    Write-KisaLog "수동 조치 필요: $Text" -Level Warn -NoConsole
}
#endregion

#region PC-01 비밀번호의 주기적 변경
function Test-KisaPC01 {
    param($Ctx)
    $sa = (Get-KisaSecPolicy).SystemAccess
    $max = [int]$sa['MaximumPasswordAge']; $min = [int]$sa['MinimumPasswordAge']; $hist = [int]$sa['PasswordHistorySize']
    $maxText = if ($max -le 0) { '제한 없음(암호 만료 안 함)' } else { "$max 일" }
    # 세부 점검은 판단 기준 + 조치 방법(※) + 조치 사례의 세부 설정 전체(555~556쪽). 판정에서 빼면 조치도 실행되지 않으므로(양호 = 조치 불필요) 모두 판정에 포함
    $checks = @(
        New-KisaCheck '최대 암호 사용 기간' '90일 이하 (제한 없음 아님)' $maxText ($max -ge 1 -and $max -le 90)
        New-KisaCheck '최소 암호 사용 기간' '1일 이상' "$min 일" ($min -ge 1)
        New-KisaCheck '최근 암호 기억' '24개' "$hist 개 암호 기억됨" ($hist -ge 24)
    )
    $accounts = @(Get-KisaLocalAccounts)
    $never = @($accounts | Where-Object { -not $_.Disabled -and $_.PasswordNeverExpires })
    $actual = if ($never.Count) { '해당 계정: ' + (($never | ForEach-Object { $_.Name }) -join ', ') } else { '활성 계정 모두 해제됨' }
    $checks += New-KisaCheck '계정별 "암호 사용 기간 제한 없음"' '사용 중인 로컬 계정 모두 해제' $actual ($never.Count -eq 0)
    $notes = @()
    $disabledNever = @($accounts | Where-Object { $_.Disabled -and $_.PasswordNeverExpires })
    if ($disabledNever.Count) { $notes += '사용 안 함 상태 계정(로그온 불가)은 대상에서 제외: ' + (($disabledNever | ForEach-Object { $_.Name }) -join ', ') }
    @{ Checks = $checks; Notes = $notes; Data = @{ Max = $max; Min = $min; History = $hist; NeverExpireAccounts = @($never | ForEach-Object { $_.Name }) } }
}

function Repair-KisaPC01 {
    param($Ctx, $Before, $Backup)
    $sa = (Get-KisaSecPolicy).SystemAccess
    $max = [int]$sa['MaximumPasswordAge']; $min = [int]$sa['MinimumPasswordAge']; $hist = [int]$sa['PasswordHistorySize']
    $set = @{}
    $newMax = $max
    if (-not ($max -ge 1 -and $max -le 90)) { $set['MaximumPasswordAge'] = 90; $newMax = 90 }
    if ($min -lt 1 -or $min -ge $newMax) { $set['MinimumPasswordAge'] = 1 }
    if ($hist -lt 24) { $set['PasswordHistorySize'] = 24 }
    $actions = @()
    if ($set.Count) {
        Add-KisaBackup $Backup @{ Type = 'SecPol'; SystemAccess = @{ MaximumPasswordAge = $max; MinimumPasswordAge = $min; PasswordHistorySize = $hist } }
        Set-KisaSecPolicy -SystemAccess $set
        $actions += '로컬 보안 정책 설정: ' + (($set.Keys | Sort-Object | ForEach-Object { "$_=$($set[$_])" }) -join ', ')
    }
    foreach ($a in @(Get-KisaLocalAccounts | Where-Object { -not $_.Disabled -and $_.PasswordNeverExpires })) {
        Add-KisaBackup $Backup @{ Type = 'AccountFlag'; Name = $a.Name; Flag = 0x10000; On = $true }
        Set-KisaAccountFlag -Name $a.Name -Flag 0x10000 -On $false
        $actions += "계정 '$($a.Name)' 암호 사용 기간 제한 없음 해제"
    }
    $actions
}
#endregion

#region PC-02 비밀번호 관리정책 설정
function Test-KisaPC02 {
    param($Ctx)
    $sa = (Get-KisaSecPolicy).SystemAccess
    $len = [int]$sa['MinimumPasswordLength']; $cx = [int]$sa['PasswordComplexity']
    $checks = @(
        New-KisaCheck '최소 암호 길이' '8문자 이상' "$len 문자" ($len -ge 8)
        New-KisaCheck '암호는 복잡성을 만족해야 함' '사용' $(if ($cx -eq 1) { '사용' } else { '사용 안 함' }) ($cx -eq 1)
    )
    $noPwd = @(Get-KisaLocalAccounts | Where-Object { -not $_.Disabled -and $_.PasswordNotRequired })
    $actual = if ($noPwd.Count) { '암호 불필요(PASSWD_NOTREQD) 계정: ' + (($noPwd | ForEach-Object { $_.Name }) -join ', ') } else { '없음' }
    $checks += New-KisaCheck '비밀번호를 사용하지 않는 계정' '사용 중인 계정 모두 암호 필요' $actual ($noPwd.Count -eq 0)
    @{ Checks = $checks; Notes = @('기존 비밀번호의 실제 조합은 수집하지 않습니다. 정책은 다음 비밀번호 변경 시점부터 적용됩니다.'); Data = @{ MinimumPasswordLength = $len; PasswordComplexity = $cx } }
}

function Repair-KisaPC02 {
    param($Ctx, $Before, $Backup)
    $sa = (Get-KisaSecPolicy).SystemAccess
    $len = [int]$sa['MinimumPasswordLength']; $cx = [int]$sa['PasswordComplexity']
    $set = @{}
    if ($len -lt 8) { $set['MinimumPasswordLength'] = 8 }
    if ($cx -ne 1) { $set['PasswordComplexity'] = 1 }
    $actions = @()
    if ($set.Count) {
        Add-KisaBackup $Backup @{ Type = 'SecPol'; SystemAccess = @{ MinimumPasswordLength = $len; PasswordComplexity = $cx } }
        Set-KisaSecPolicy -SystemAccess $set
        $actions += '로컬 보안 정책 설정: ' + (($set.Keys | Sort-Object | ForEach-Object { "$_=$($set[$_])" }) -join ', ')
    }
    $manual = @()
    foreach ($a in @(Get-KisaLocalAccounts | Where-Object { -not $_.Disabled -and $_.PasswordNotRequired })) {
        try {
            Set-KisaAccountFlag -Name $a.Name -Flag 0x20 -On $false
            Add-KisaBackup $Backup @{ Type = 'AccountFlag'; Name = $a.Name; Flag = 0x20; On = $true }
            $actions += "계정 '$($a.Name)' 암호 필요 설정"
        } catch {
            $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
            # 0x800708C5(NERR_PasswordTooShort): 현재 암호(빈 암호 등)가 암호 정책을 만족하지 않아 "암호 필요"로 바꿀 수 없음
            if ($e.HResult -ne -2147022651) { throw }
            if ($a.Sid -match '-501$') {
                # 기본 제공 Guest 는 암호가 없는 계정이므로 사용 안 함으로 설정 (Windows 기본 상태)
                Set-KisaAccountFlag -Name $a.Name -Flag 0x2 -On $true
                Add-KisaBackup $Backup @{ Type = 'AccountFlag'; Name = $a.Name; Flag = 0x2; On = $false }
                $actions += "계정 '$($a.Name)'(기본 제공 Guest, 암호 없음) 사용 안 함 설정"
            } else { $manual += $a.Name }
        }
    }
    foreach ($n in $manual) { Add-KisaManual $Ctx "계정 '$n' 의 현재 암호가 암호 정책(8자 이상·복잡성)을 만족하지 않아 '암호 필요'로 바꿀 수 없습니다. 해당 계정 암호를 정책에 맞게 변경한 후 다시 조치하십시오." }
    $actions
}
#endregion

#region PC-03 복구 콘솔 자동 로그온 금지
$script:KisaRecoveryConsolePath = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole'
function Test-KisaPC03 {
    param($Ctx)
    $r = Get-KisaReg $script:KisaRecoveryConsolePath 'SecurityLevel'
    $text = if (-not $r.Exists) { '정의되지 않음 (값 없음)' } elseif (Test-KisaDword $r 0) { '사용 안 함 (SecurityLevel=0)' } elseif (Test-KisaDword $r 1) { '사용 (SecurityLevel=1)' } else { Format-KisaRegValue $r }
    @{ Checks = @(New-KisaCheck '복구 콘솔: 자동 관리 로그온 허용' '사용 안 함' $text (Test-KisaDword $r 0)); Notes = @(); Data = @{ SecurityLevel = $r } }
}

function Repair-KisaPC03 {
    param($Ctx, $Before, $Backup)
    $r = Get-KisaReg $script:KisaRecoveryConsolePath 'SecurityLevel'
    Add-KisaBackup $Backup @{ Type = 'Reg'; State = $r }
    Set-KisaSecPolicy -RegistryValues @{ 'MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole\SecurityLevel' = '4,0' }
    '로컬 보안 정책 > 보안 옵션 "복구 콘솔: 자동 관리 로그온 허용" = 사용 안 함'
}
#endregion
