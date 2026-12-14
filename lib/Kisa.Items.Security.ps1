# KisaPc v2.0.0 - 패치 관리(PC-10, PC-11) / 보안 관리(PC-12 ~ PC-18)

#region Windows Update 조회 (PC-10, PC-11 공용, 실행당 1회)
function Invoke-KisaUpdateSearch {
    param($Ctx)
    if ($Ctx.UpdateSearchResult) { return $Ctx.UpdateSearchResult }
    $mode = [string](Get-KisaConfigValue $Ctx 'UpdateSearch' 'Auto')
    $timeout = [int](Get-KisaConfigValue $Ctx 'UpdateSearchTimeoutSeconds' 120)
    $result = [pscustomobject]@{ Searched = $false; Reason = $null; Source = $null; Pending = @() }
    $wsus = Get-KisaReg 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'
    $useWsus = Get-KisaReg 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'UseWUServer'
    $result.Source = if ((Test-KisaDword $useWsus 1) -and $wsus.Exists) { "WSUS($($wsus.Value))" } else { 'Microsoft Update' }
    if ($mode -ieq 'Skip') { $result.Reason = '설정 파일 UpdateSearch=Skip'; $Ctx.UpdateSearchResult = $result; return $result }
    Write-KisaLog "Windows Update 조회 중($($result.Source), 최대 $timeout 초)..."
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'KisaPc'
        $searcher = $session.CreateUpdateSearcher()
        $r = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0")
        $list = @()
        foreach ($u in $r.Updates) {
            $cats = @(); foreach ($c in $u.Categories) { $cats += [string]$c.Name }
            $kbs = @(); foreach ($k in $u.KBArticleIDs) { $kbs += "KB$k" }
            $list += [pscustomobject]@{ Title = [string]$u.Title; KB = ($kbs -join ','); Categories = $cats; Severity = [string]$u.MsrcSeverity }
        }
        ,$list
    })
    $timedOut = $false
    try {
        $h = $ps.BeginInvoke()
        if (-not $h.AsyncWaitHandle.WaitOne([TimeSpan]::FromSeconds($timeout))) {
            # Stop()·Dispose() 는 막힌 COM Search 가 끝날 때까지 기다리므로 비동기 중지만 요청하고 놓아 둠
            $timedOut = $true; [void]$ps.BeginStop($null, $null); $result.Reason = "조회 시간 초과($timeout 초)"
        }
        else {
            $out = $ps.EndInvoke($h)
            if ($ps.Streams.Error.Count) { $result.Reason = [string]$ps.Streams.Error[0].Exception.Message }
            else { $result.Searched = $true; $result.Pending = @($out | ForEach-Object { $_ }) }
        }
    } catch { $result.Reason = $_.Exception.Message } finally { if (-not $timedOut) { $ps.Dispose() } }
    $Ctx.UpdateSearchResult = $result
    return $result
}

function Test-KisaSecurityUpdate {
    param($Update)
    $cats = @($Update.Categories) -join '|'
    return ($cats -match 'Security Updates|Critical Updates|Update Rollups|보안 업데이트|중요 업데이트|업데이트 롤업' -or $Update.Title -match 'Cumulative Update|누적 업데이트|Security Update|보안 업데이트')
}

function Get-KisaOsInfo {
    $cv = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{
        Caption = $os.Caption; Build = [int]$os.BuildNumber; Ubr = [int](Get-KisaReg $cv 'UBR').Value
        DisplayVersion = [string](Get-KisaReg $cv 'DisplayVersion').Value; EditionId = [string](Get-KisaReg $cv 'EditionID').Value
    }
}
#endregion

#region PC-10 주기적 보안 패치
function Get-KisaAutoUpdateState {
    $au = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $no = Get-KisaReg $au 'NoAutoUpdate'
    $opt = Get-KisaReg $au 'AUOptions'
    $svc = Get-KisaService 'wuauserv'
    $disabledByPolicy = Test-KisaDword $no 1
    $svcDisabled = (-not $svc) -or $svc.StartMode -eq 'Disabled'
    $optText = if ($opt.Exists) { switch ([int]$opt.Value) { 2 {'다운로드 및 설치 알림'} 3 {'자동 다운로드 및 설치 알림'} 4 {'자동 다운로드 및 예약 설치'} 5 {'로컬 관리자 설정 허용'} 7 {'자동 다운로드, 설치 알림'} default { "AUOptions=$($opt.Value)" } } } else { 'Windows 기본(자동)' }
    [pscustomobject]@{ On = (-not $disabledByPolicy -and -not $svcDisabled); NoAutoUpdate = $no; AUOptions = $opt; OptionText = $optText; Service = $svc }
}

function Test-KisaPC10 {
    param($Ctx)
    $checks = @(); $notes = @()
    $hf = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]::MinValue } } -Descending)
    $latest = $hf | Select-Object -First 1
    $hfText = if ($hf.Count) { "$($hf.Count)개 설치, 최근 $($latest.HotFixID) ($(if ($latest.InstalledOn) { ([datetime]$latest.InstalledOn).ToString('yyyy-MM-dd') } else { '날짜 미상' }))" } else { '설치된 HOT FIX 없음' }
    $checks += New-KisaCheck 'HOT FIX 설치' '보안 패치(HOT FIX) 설치' $hfText ($hf.Count -gt 0)
    $au = Get-KisaAutoUpdateState
    $auText = if ($au.On) { "사용 ($($au.OptionText), Windows Update 서비스 $(ConvertTo-KisaStartModeText $au.Service.StartMode $au.Service.DelayedAutoStart))" } elseif (Test-KisaDword $au.NoAutoUpdate 1) { '사용 안 함 (그룹 정책 NoAutoUpdate=1)' } else { 'Windows Update 서비스 사용 안 함' }
    $checks += New-KisaCheck '자동 업데이트 설정' '사용' $auText $au.On
    $search = Invoke-KisaUpdateSearch $Ctx
    if ($search.Searched) {
        $sec = @($search.Pending | Where-Object { Test-KisaSecurityUpdate $_ })
        $checks += New-KisaCheck '최신 보안 패치 적용' "설치되지 않은 보안 패치 없음 ($($search.Source) 조회)" $(if ($sec.Count) { '미설치: ' + (($sec | ForEach-Object { $_.Title }) -join ' / ') } else { '미설치 보안 패치 없음' }) ($sec.Count -eq 0)
    } else {
        # 조회 불가(폐쇄망) 시 PC-11 과 같은 기준표로 비교: 같은 PC 가 네트워크 연결 여부에 따라 취약/양호로 갈리지 않게(VM 실측)
        $os = Get-KisaOsInfo
        $row = $null
        if ($os.EditionId -notmatch 'EnterpriseS') { $row = @(Get-KisaConfigValue $Ctx 'WindowsLifecycle' @()) | Where-Object { [int]$_.Build -eq $os.Build } | Select-Object -First 1 }
        if ($row -and [int]$row.LatestSecurityUbr -gt 0) {
            $checks += New-KisaCheck '최신 보안 패치 적용' "OS 빌드 $($os.Build).$($row.LatestSecurityUbr) 이상 (기준표 $(Get-KisaConfigValue $Ctx 'LifecycleTableDate' '?'))" "OS 빌드 $($os.Build).$($os.Ubr)" ($os.Ubr -ge [int]$row.LatestSecurityUbr)
            $notes += "업데이트 서버 조회 불가($($search.Reason)) - 설정 파일 기준표의 최신 보안 빌드와 비교했습니다."
        } else {
            $notes += "업데이트 서버 조회 불가($($search.Reason))이고 기준표에 최신 빌드 정보가 없어, 최신 보안 패치 존재 여부는 내부 관리 절차(WSUS·수동 패치)에 따라 확인해야 합니다(판정 미반영)."
        }
    }
    $proc = Test-KisaProcedure $Ctx 'PC-10'
    if ($proc) { $checks += $proc } else { $notes += $script:KisaProcedureNote -f 'PC-10' }
    @{ Checks = $checks; Notes = $notes; Data = @{ HotFixCount = $hf.Count; LatestHotFix = $(if ($latest) { $latest.HotFixID }); AutoUpdate = $au.OptionText; UpdateSearch = $search } }
}
#endregion

#region PC-11 지원 종료되지 않은 Windows OS Build
function Test-KisaPC11 {
    param($Ctx)
    $os = Get-KisaOsInfo
    $checks = @(); $notes = @()
    $isLtsc = $os.EditionId -match 'EnterpriseS'
    $isEnterprise = $os.EditionId -match '^(Enterprise|Education|IoTEnterprise|ServerRdsh)'
    $today = (Get-Date).Date
    $end = $null; $row = $null
    if ($isLtsc) {
        $row = @(Get-KisaConfigValue $Ctx 'WindowsLifecycleLtsc' @()) | Where-Object { [int]$_.Build -eq $os.Build } | Select-Object -First 1
        if ($row) { $end = if ($os.EditionId -match 'IoT') { $row.EndIoTLtsc } else { $row.EndLtsc } }
    } else {
        $row = @(Get-KisaConfigValue $Ctx 'WindowsLifecycle' @()) | Where-Object { [int]$_.Build -eq $os.Build } | Select-Object -First 1
        if ($row) { $end = if ($isEnterprise) { $row.EndEnterprise } else { $row.EndHomePro } }
    }
    $ver = "$($os.Caption) $($os.DisplayVersion) (OS 빌드 $($os.Build).$($os.Ubr), $($os.EditionId))"
    if ($end) {
        $endDate = [datetime]::ParseExact($end, 'yyyy-MM-dd', $null)
        $checks += New-KisaCheck '지원 종료되지 않은 OS 빌드' "지원 기간 내 (기준표 $(Get-KisaConfigValue $Ctx 'LifecycleTableDate' '?'))" "$ver, 서비스 종료일 $end" ($today -le $endDate)
    } else {
        $checks += New-KisaCheck '지원 종료되지 않은 OS 빌드' '지원 기간 내' "$ver - 수명 주기 기준표에 없는 빌드(설정 파일 WindowsLifecycle 갱신 필요)" $false
    }
    $search = Invoke-KisaUpdateSearch $Ctx
    if ($search.Searched) {
        # .NET Framework 누적 업데이트는 OS 빌드가 아니므로 제외(PC-10 보안 패치 판정에는 포함)
        # 26H2 는 월간 누적 업데이트 제목이 "2026-11 보안 업데이트 (KB…) (26300.9974)" 형식(VM 실측): 제목의 OS 빌드 번호가 현재보다 높으면 미적용
        $osUpd = @($search.Pending | Where-Object {
            $_.Title -notmatch '\.NET' -and (
                $_.Title -match 'Cumulative Update for Windows|Windows 1[01].*누적 업데이트|누적 업데이트.*Windows 1[01]|Windows 1[01].*Cumulative' -or
                ($_.Title -match "\($($os.Build)\.(\d+)\)" -and [int]$Matches[1] -gt $os.Ubr)) })
        $checks += New-KisaCheck '최신 빌드(누적 업데이트) 적용' "설치되지 않은 OS 누적 업데이트 없음 ($($search.Source) 조회)" $(if ($osUpd.Count) { '미설치: ' + (($osUpd | ForEach-Object { $_.Title }) -join ' / ') } else { "최신 (OS 빌드 $($os.Build).$($os.Ubr))" }) ($osUpd.Count -eq 0)
    } elseif ($row -and [int]$row.LatestSecurityUbr -gt 0) {
        $checks += New-KisaCheck '최신 빌드(누적 업데이트) 적용' "OS 빌드 $($os.Build).$($row.LatestSecurityUbr) 이상 (기준표 $(Get-KisaConfigValue $Ctx 'LifecycleTableDate' '?'))" "OS 빌드 $($os.Build).$($os.Ubr)" ($os.Ubr -ge [int]$row.LatestSecurityUbr)
        $notes += "업데이트 서버 조회 불가($($search.Reason)) - 설정 파일 기준표의 최신 보안 빌드와 비교했습니다."
    } else {
        $notes += "업데이트 서버 조회 불가($($search.Reason))이고 기준표에 최신 빌드 정보가 없어 최신 여부는 내부 관리 절차로 확인합니다."
    }
    $proc = Test-KisaProcedure $Ctx 'PC-11'
    if ($proc) { $checks += $proc } else { $notes += $script:KisaProcedureNote -f 'PC-11' }
    @{ Checks = $checks; Notes = $notes; Data = @{ Os = $os; EndOfService = $end } }
}
#endregion

#region PC-12 Windows 자동 로그인
$script:KisaWinlogon = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
function Test-KisaPC12 {
    param($Ctx)
    $r = Get-KisaReg $script:KisaWinlogon 'AutoAdminLogon'
    $pass = (-not $r.Exists) -or ([string]$r.Value -eq '0')
    $text = if (-not $r.Exists) { '값 없음 (자동 로그인 설정 안 됨)' } else { Format-KisaRegValue $r }
    $notes = @()
    if ((Get-KisaReg $script:KisaWinlogon 'DefaultPassword').Exists) { $notes += 'Winlogon\DefaultPassword 값(평문 비밀번호)이 존재합니다. 자동 로그인을 사용하지 않는다면 삭제를 권고합니다.' }
    @{ Checks = @(New-KisaCheck 'AutoAdminLogon (Windows 자동 로그인)' '0 또는 값 없음 (비활성화)' $text $pass); Notes = $notes; Data = @{ AutoAdminLogon = $r } }
}

function Repair-KisaPC12 {
    param($Ctx, $Before, $Backup)
    $r = Get-KisaReg $script:KisaWinlogon 'AutoAdminLogon'
    if ($r.Exists -and $r.Kind -eq 'String' -and [string]$r.Value -eq '0') { return @() }
    Add-KisaBackup $Backup @{ Type = 'Reg'; State = $r }
    Set-KisaReg $script:KisaWinlogon 'AutoAdminLogon' 'String' '0'
    'AutoAdminLogon = "0" (REG_SZ) 설정'
}
#endregion

#region PC-13 / PC-14 백신
function Get-KisaAntivirusState {
    $products = @(Get-KisaSecurityCenterProducts -Class AntiVirusProduct)
    $mp = $null
    try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
    # 보안 센터 목록이 일시적으로 비어 있어도(부팅·복원 직후, VM 실측) Defender 서비스가 동작 중이면 설치된 백신으로 인정
    if ($products.Count -eq 0 -and $mp -and $mp.AMServiceEnabled) {
        $products = @([pscustomobject]@{ DisplayName = 'Microsoft Defender'; ProductState = '(보안 센터 미등록)'; Enabled = [bool]$mp.AntivirusEnabled; UpToDate = (-not $mp.DefenderSignaturesOutOfDate); IsDefender = $true })
    }
    [pscustomobject]@{ Products = $products; Defender = $mp }
}

function Get-KisaAntivirusUpdateTargets {
    # 업데이트 판정 대상: 사용 중인 백신, 없으면 설치된 백신 전체 (실시간 감시 여부는 PC-14 에서 판정)
    param($State)
    $active = @($State.Products | Where-Object { $_.Enabled })
    if ($active.Count) { return $active }
    @($State.Products)
}

function Test-KisaAntivirusUpToDate {
    # Microsoft Defender 는 Get-MpComputerStatus(서명 최신 여부)를 우선 사용, 그 외는 보안 센터 상태값
    param($Product, $State)
    if ($Product.IsDefender -and $State.Defender) { return -not $State.Defender.DefenderSignaturesOutOfDate }
    [bool]$Product.UpToDate
}

function Test-KisaPC13 {
    param($Ctx)
    $s = Get-KisaAntivirusState
    $checks = @()
    $checks += New-KisaCheck '백신 설치' '백신 프로그램 설치' $(if ($s.Products.Count) { ($s.Products | ForEach-Object { "$($_.DisplayName)($(if ($_.Enabled) { '사용' } else { '사용 안 함' }))" }) -join ', ' } else { '등록된 백신 없음' }) ($s.Products.Count -gt 0)
    $targets = @(Get-KisaAntivirusUpdateTargets $s)
    if ($targets.Count) {
        $details = @(); $ok = $true
        foreach ($p in $targets) {
            $upToDate = Test-KisaAntivirusUpToDate $p $s
            $t = "$($p.DisplayName): $(if ($upToDate) { '최신' } else { '최신 아님' })"
            if ($p.IsDefender -and $s.Defender) {
                $last = if ($s.Defender.AntivirusSignatureLastUpdated) { ([datetime]$s.Defender.AntivirusSignatureLastUpdated).ToString('yyyy-MM-dd HH:mm') } else { '기록 없음' }
                $t += " (보안 인텔리전스 $($s.Defender.AntivirusSignatureVersion), $last 업데이트)"
            }
            if (-not $upToDate) { $ok = $false }
            $details += $t
        }
        $checks += New-KisaCheck '백신 최신 업데이트' '최신 업데이트 적용' ($details -join ', ') $ok
    } else {
        $checks += New-KisaCheck '백신 최신 업데이트' '최신 업데이트 적용' '설치된 백신 없음' $false
    }
    $notes = @('업데이트 상태: Microsoft Defender 는 보안 인텔리전스 상태(Get-MpComputerStatus), 그 외 백신은 Windows 보안 센터 상태 정보. 실시간 감시는 PC-14 에서 판정.')
    if (@($targets | Where-Object { -not $_.IsDefender }).Count) { $notes += '타사 백신의 최신 여부는 보안 센터 등록 상태값 기준이며 실제 엔진·패턴 날짜와 다를 수 있습니다. 해당 백신 프로그램에서 업데이트 날짜를 함께 확인하십시오.' }
    @{ Checks = $checks; Notes = $notes; Data = @{ Products = $s.Products } }
}

function Repair-KisaPC13 {
    param($Ctx, $Before, $Backup)
    $s = Get-KisaAntivirusState
    if ($s.Products.Count -eq 0) { Add-KisaManual $Ctx '설치된 백신이 없습니다. 기관 백신을 설치하십시오(자동 설치 불가).'; return @() }
    $actions = @()
    foreach ($p in @(Get-KisaAntivirusUpdateTargets $s | Where-Object { -not (Test-KisaAntivirusUpToDate $_ $s) })) {
        if (-not $p.IsDefender) { Add-KisaManual $Ctx "$($p.DisplayName): 해당 백신 프로그램에서 업데이트하십시오(자동 조치 불가)."; continue }
        # 폐쇄망 등으로 업데이트 서버에 접속하지 못하면 '조치 실패'가 아니라 수동 조치로 안내(VM 실측: 네트워크 불통 시 Update-MpSignature 실패)
        try { Update-MpSignature -ErrorAction Stop }
        catch { Add-KisaManual $Ctx "Microsoft Defender 보안 인텔리전스 자동 업데이트 실패: $($_.Exception.Message) 업데이트 서버에 접속할 수 없는 환경(폐쇄망)이면 기관 백신 업데이트 절차(오프라인 정의 파일 등)로 조치하십시오."; continue }
        Add-KisaBackup $Backup @{ Type = 'Note'; Text = 'Microsoft Defender 보안 인텔리전스 업데이트(되돌리지 않음)' }
        $actions += 'Microsoft Defender 보안 인텔리전스 업데이트'
    }
    $actions
}

$script:KisaDefenderRtpKey = 'Software\Policies\Microsoft\Windows Defender\Real-Time Protection'
function Test-KisaPC14 {
    param($Ctx)
    $s = Get-KisaAntivirusState
    $active = @($s.Products | Where-Object { $_.Enabled })
    $checks = @()
    if ($s.Products.Count -eq 0) {
        $checks += New-KisaCheck '백신 실시간 감시' '사용' '등록된 백신 없음' $false
    } else {
        foreach ($p in $s.Products) {
            $on = $p.Enabled
            if ($p.IsDefender -and $s.Defender) { $on = [bool]$s.Defender.RealTimeProtectionEnabled -and [bool]$s.Defender.AntivirusEnabled }
            if (-not $p.IsDefender -and -not $p.Enabled -and $active.Count) { continue }  # 다른 백신이 사용 중이면 꺼진 보조 제품은 제외
            if ($p.IsDefender -and -not $p.Enabled -and @($active | Where-Object { -not $_.IsDefender }).Count) { continue }
            $checks += New-KisaCheck "$($p.DisplayName) 실시간 보호" '사용' $(if ($on) { '켬' } else { '끔' }) ([bool]$on)
        }
    }
    @{ Checks = $checks; Notes = @(); Data = @{ Products = $s.Products } }
}

function Repair-KisaPC14 {
    param($Ctx, $Before, $Backup)
    $s = Get-KisaAntivirusState
    $actions = @()
    $def = @($s.Products | Where-Object { $_.IsDefender }) | Select-Object -First 1
    # 다른 백신이 설치돼 있으면(실시간 감시가 꺼져 있어도) Defender 를 켜지 않고 해당 백신에서 켜도록 안내
    $other = @($s.Products | Where-Object { -not $_.IsDefender })
    if (-not $def -or $other.Count) {
        foreach ($p in @($s.Products | Where-Object { -not $_.IsDefender -and -not $_.Enabled })) { Add-KisaManual $Ctx "$($p.DisplayName) 실시간 감시는 해당 백신 프로그램에서 켜십시오(자동 조치 불가)." }
        if ($s.Products.Count -eq 0) { Add-KisaManual $Ctx '백신이 설치되어 있지 않습니다. 기관 백신을 설치하십시오(자동 조치 불가).' }
        return $actions
    }
    $gpo = Get-KisaGpoValue -Scope Machine -Key $script:KisaDefenderRtpKey -Name 'DisableRealtimeMonitoring'
    if ($gpo.Exists -and [uint32]$gpo.Value -ne 0) {
        Add-KisaBackup $Backup @{ Type = 'Gpo'; State = $gpo; Effective = (Get-KisaReg "HKLM\$script:KisaDefenderRtpKey" 'DisableRealtimeMonitoring') }
        Remove-KisaGpoValue -Scope Machine -Key $script:KisaDefenderRtpKey -Name 'DisableRealtimeMonitoring'
        Remove-KisaReg "HKLM\$script:KisaDefenderRtpKey" 'DisableRealtimeMonitoring'
        Invoke-KisaGpUpdate -Target Computer
        $actions += '그룹 정책 "실시간 보호 끄기" 해제'
    }
    if (-not $s.Defender -or -not $s.Defender.RealTimeProtectionEnabled) {
        $pref = Get-MpPreference
        Add-KisaBackup $Backup @{ Type = 'Defender'; DisableRealtimeMonitoring = [bool]$pref.DisableRealtimeMonitoring }
        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
        $deadline = (Get-Date).AddSeconds(30)
        do { Start-Sleep -Seconds 2; $now = Get-MpComputerStatus } while (-not $now.RealTimeProtectionEnabled -and (Get-Date) -lt $deadline)
        if (-not $now.RealTimeProtectionEnabled) { throw 'Microsoft Defender 실시간 보호가 켜지지 않았습니다. Windows 보안 > 바이러스 및 위협 방지 설정에서 직접 켜십시오.' }
        $actions += 'Microsoft Defender 실시간 보호 켬'
    }
    $actions
}
#endregion

#region PC-15 방화벽
$script:KisaFwPolicyRoot = 'SOFTWARE\Policies\Microsoft\WindowsFirewall'
function Get-KisaFirewallState {
    $domain = [bool](Get-CimInstance Win32_ComputerSystem).PartOfDomain
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = ([string]$_.Enabled -eq 'True') } })
    $svc = Get-KisaService 'mpssvc'
    $third = @()
    try { $third = @(Get-KisaSecurityCenterProducts -Class FirewallProduct | Where-Object { $_.DisplayName -notmatch 'Windows (Defender )?(Firewall|방화벽)' }) } catch { }
    $applicable = @('Private','Public'); if ($domain) { $applicable = @('Domain') + $applicable }
    [pscustomobject]@{ Domain = $domain; Profiles = $profiles; Applicable = $applicable; Service = $svc; ThirdParty = $third }
}

function Test-KisaPC15 {
    param($Ctx)
    $s = Get-KisaFirewallState
    $checks = @(); $notes = @()
    $thirdOn = @($s.ThirdParty | Where-Object { $_.Enabled })
    if ($thirdOn.Count) {
        $checks += New-KisaCheck '유·무료 기타 방화벽' '사용' (($thirdOn | ForEach-Object { "$($_.DisplayName) 사용" }) -join ', ') $true
        return @{ Checks = $checks; Notes = @('기타 방화벽 사용 시 Windows 방화벽 상태와 관계없이 양호(가이드 판단 기준).'); Data = @{ State = $s } }
    }
    $names = @{ Domain = '도메인 네트워크'; Private = '개인 네트워크'; Public = '게스트 또는 공용 네트워크' }
    foreach ($n in $s.Applicable) {
        $p = @($s.Profiles | Where-Object { $_.Name -eq $n }) | Select-Object -First 1
        $checks += New-KisaCheck "Windows Defender 방화벽 - $($names[$n])" '사용' $(if ($p -and $p.Enabled) { '사용(켬)' } else { '사용 안 함(끔)' }) ([bool]($p -and $p.Enabled))
    }
    $svcOk = $s.Service -and $s.Service.State -eq 'Running'
    $checks += New-KisaCheck 'Windows Defender Firewall 서비스(mpssvc)' '실행 중' $(if ($s.Service) { "$(ConvertTo-KisaStateText $s.Service.State), $(ConvertTo-KisaStartModeText $s.Service.StartMode $s.Service.DelayedAutoStart)" } else { '없음' }) ([bool]$svcOk)
    if (-not $s.Domain) { $notes += '도메인 미가입 PC로 도메인 프로필은 적용 대상이 아닙니다(가이드 그림과 동일하게 개인·공용 프로필 점검).' }
    @{ Checks = $checks; Notes = $notes; Data = @{ State = $s } }
}

function Repair-KisaPC15 {
    param($Ctx, $Before, $Backup)
    $s = Get-KisaFirewallState
    $actions = @()
    if (@($s.ThirdParty | Where-Object { $_.Enabled }).Count) { return $actions }
    if ($s.Service -and ($s.Service.State -ne 'Running' -or $s.Service.StartMode -ne 'Auto')) {
        Add-KisaBackup $Backup @{ Type = 'Service'; Name = 'mpssvc'; StartMode = $s.Service.StartMode; Delayed = $s.Service.DelayedAutoStart; State = $s.Service.State }
        Set-Service -Name mpssvc -StartupType Automatic -ErrorAction Stop
        Start-Service -Name mpssvc -ErrorAction Stop
        $actions += 'Windows Defender Firewall 서비스 시작(자동)'
    }
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore)) {
        if ([string]$p.Enabled -ne 'True') {
            Add-KisaBackup $Backup @{ Type = 'Firewall'; Profile = [string]$p.Name; Enabled = [string]$p.Enabled }
            Set-NetFirewallProfile -Profile $p.Name -Enabled True -ErrorAction Stop
            $actions += "Windows Defender 방화벽 $($p.Name) 프로필 사용"
        }
    }
    foreach ($n in @('DomainProfile','PrivateProfile','PublicProfile')) {
        $g = Get-KisaGpoValue -Scope Machine -Key "$script:KisaFwPolicyRoot\$n" -Name 'EnableFirewall'
        if ($g.Exists -and [uint32]$g.Value -ne 1) {
            Add-KisaBackup $Backup @{ Type = 'Gpo'; State = $g; Effective = (Get-KisaReg "HKLM\$script:KisaFwPolicyRoot\$n" 'EnableFirewall') }
            Set-KisaGpoValue -Scope Machine -Key "$script:KisaFwPolicyRoot\$n" -Name 'EnableFirewall' -Kind DWord -Value 1
            $actions += "그룹 정책 방화벽 $n 사용"
        }
    }
    if ($actions | Where-Object { $_ -like '그룹 정책*' }) { Invoke-KisaGpUpdate -Target Computer }
    $actions
}
#endregion

#region PC-16 화면보호기
$script:KisaDesktopKey = 'Control Panel\Desktop'
$script:KisaDesktopPolicyKey = 'Software\Policies\Microsoft\Windows\Control Panel\Desktop'

function Initialize-KisaSpiNative {
    if ('Kisa.Spi' -as [type]) { return }
    Add-Type -Namespace Kisa -Name Spi -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true)] public static extern bool SystemParametersInfo(uint action, uint param, IntPtr vparam, uint winIni);
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);
'@
}

function Get-KisaScreenSaverState {
    param($Ctx)
    $names = @('ScreenSaveActive','ScreenSaveTimeOut','ScreenSaverIsSecure','SCRNSAVE.EXE')
    $user = @{}; $pol = @{}; $eff = @{}
    foreach ($n in $names) {
        $user[$n] = Get-KisaReg (Get-KisaUserPath $Ctx $script:KisaDesktopKey) $n
        $pol[$n] = Get-KisaReg (Get-KisaUserPath $Ctx $script:KisaDesktopPolicyKey) $n
        $eff[$n] = if ($pol[$n].Exists) { $pol[$n] } else { $user[$n] }
    }
    $exe = [string]$eff['SCRNSAVE.EXE'].Value
    $exeExists = $false
    if ($exe) {
        $exePath = [Environment]::ExpandEnvironmentVariables($exe)
        # 정책·설정은 경로 없이 파일 이름만 둘 수 있음(예: scrnsave.scr) → Windows 와 같이 System32 기준으로 찾음
        if (-not [IO.Path]::IsPathRooted($exePath)) { $exePath = Join-Path $env:windir "System32\$exePath" }
        $exeExists = Test-Path -LiteralPath $exePath -PathType Leaf
    }
    $timeout = 0; [void][int]::TryParse([string]$eff['ScreenSaveTimeOut'].Value, [ref]$timeout)
    [pscustomobject]@{ User = $user; Policy = $pol; Effective = $eff; Exe = $exe; ExeExists = $exeExists; Active = ([string]$eff['ScreenSaveActive'].Value -eq '1'); Timeout = $timeout; Secure = ([string]$eff['ScreenSaverIsSecure'].Value -eq '1') }
}

function Test-KisaPC16 {
    param($Ctx)
    $s = Get-KisaScreenSaverState $Ctx
    $saverText = if (-not $s.Exe) { '(없음)' } elseif (-not $s.ExeExists) { "$($s.Exe) (파일 없음)" } else { [IO.Path]::GetFileName($s.Exe) }
    $timeText = if ($s.Timeout -gt 0) { '{0}분 ({1}초)' -f [math]::Round($s.Timeout / 60, 1), $s.Timeout } else { '설정 없음' }
    $checks = @(
        New-KisaCheck '화면 보호기 사용' '화면 보호기 선택 및 사용' "$saverText, 사용=$(if ($s.Active) {'예'} else {'아니요'})" ($s.Active -and $s.ExeExists)
        New-KisaCheck '대기 시간' '10분 이하' $timeText ($s.Timeout -ge 1 -and $s.Timeout -le 600)
        New-KisaCheck '다시 시작할 때 로그온 화면 표시' '사용(체크)' $(if ($s.Secure) { '체크됨' } else { '체크 안 됨' }) $s.Secure
    )
    $notes = @("대상 사용자: $($Ctx.User.Name)")
    if (@($s.Policy.Values | Where-Object { $_.Exists }).Count) { $notes += '사용자 그룹 정책 값이 있어 정책 값이 우선 적용됩니다.' }
    @{ Checks = $checks; Notes = $notes; Data = @{ State = $s } }
}

function Repair-KisaPC16 {
    param($Ctx, $Before, $Backup)
    $s = Get-KisaScreenSaverState $Ctx
    $actions = @()
    $exe = if ($s.ExeExists) { $s.Exe } else { Join-Path $env:windir 'System32\scrnsave.scr' }
    $timeout = if ($s.Timeout -ge 1 -and $s.Timeout -le 600) { $s.Timeout } else { 600 }
    $want = @{ 'ScreenSaveActive' = '1'; 'ScreenSaveTimeOut' = [string]$timeout; 'ScreenSaverIsSecure' = '1'; 'SCRNSAVE.EXE' = $exe }
    foreach ($n in $want.Keys) {
        $u = $s.User[$n]
        if (-not ($u.Exists -and [string]$u.Value -eq $want[$n])) {
            Add-KisaBackup $Backup @{ Type = 'Reg'; State = $u; ScreenSaver = $true }
            Set-KisaReg (Get-KisaUserPath $Ctx $script:KisaDesktopKey) $n 'String' $want[$n]
        }
        $p = $s.Policy[$n]
        if ($p.Exists -and [string]$p.Value -ne $want[$n]) {
            Add-KisaBackup $Backup @{ Type = 'Reg'; State = $p; ScreenSaver = $true }
            Set-KisaReg (Get-KisaUserPath $Ctx $script:KisaDesktopPolicyKey) $n 'String' $want[$n]
        }
    }
    Update-KisaScreenSaverLive $Ctx
    $actions += "화면 보호기 $([IO.Path]::GetFileName($exe)), 대기 $([math]::Round($timeout / 60, 1))분, 다시 시작할 때 로그온 화면 표시 설정"
    $actions
}

function Update-KisaScreenSaverLive {
    # 대상 사용자 = 현재 프로세스 사용자이면 즉시 적용(SystemParametersInfo), 아니면 다음 로그온 시 적용
    param($Ctx)
    if (-not $Ctx.User.IsCurrentProcessUser) { Write-KisaLog '화면 보호기: 대상 사용자가 실행 계정과 달라 다음 로그온 시 적용됩니다.' -Level Warn; Add-KisaManual $Ctx '화면 보호기 설정은 저장되었으나 대상 사용자가 실행 계정과 달라 현재 세션에는 적용하지 못했습니다. 대상 사용자가 다시 로그온하면 적용됩니다.'; return }
    Initialize-KisaSpiNative
    $s = Get-KisaScreenSaverState $Ctx
    $okActive = [Kisa.Spi]::SystemParametersInfo(0x0011, [uint32]([int]$s.Active), [IntPtr]::Zero, 3)
    $okTimeout = $true
    if ($s.Timeout -gt 0) { $okTimeout = [Kisa.Spi]::SystemParametersInfo(0x000F, [uint32]$s.Timeout, [IntPtr]::Zero, 3) }
    $okSecure = [Kisa.Spi]::SystemParametersInfo(0x0077, [uint32]([int]$s.Secure), [IntPtr]::Zero, 3)
    $r = [UIntPtr]::Zero
    [void][Kisa.Spi]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Control Panel\Desktop', 2, 3000, [ref]$r)
    if (-not ($okActive -and $okTimeout -and $okSecure)) {
        Write-KisaLog '화면 보호기: 현재 세션에 즉시 적용(SystemParametersInfo)하지 못했습니다. 다시 로그온하면 적용됩니다.' -Level Warn
        Add-KisaManual $Ctx '화면 보호기 설정을 현재 세션에 즉시 적용하지 못했습니다. 다시 로그온하면 적용됩니다.'
    }
}
#endregion

#region PC-17 미디어 자동 실행 방지
$script:KisaExplorerPolicyKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$script:KisaAutoplayKey = 'Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers'

function Get-KisaAutorunState {
    param($Ctx)
    $gpo = Get-KisaGpoValue -Scope Machine -Key $script:KisaExplorerPolicyKey -Name 'NoDriveTypeAutoRun'
    $eff = Get-KisaReg "HKLM\$script:KisaExplorerPolicyKey" 'NoDriveTypeAutoRun'
    $user = Get-KisaReg (Get-KisaUserPath $Ctx $script:KisaAutoplayKey) 'DisableAutoplay'
    $gpoAll = $gpo.Exists -and [uint32]$gpo.Value -eq 255 -and (Test-KisaDword $eff 255)
    $userOff = Test-KisaDword $user 1
    [pscustomobject]@{ Gpo = $gpo; Effective = $eff; User = $user; GpoAll = $gpoAll; UserOff = $userOff }
}

function Test-KisaPC17 {
    param($Ctx)
    $s = Get-KisaAutorunState $Ctx
    $gpoText = if (-not $s.Gpo.Exists) { '구성되지 않음' } elseif ([uint32]$s.Gpo.Value -eq 255) { '사용(모든 드라이브)' } else { "사용(일부 드라이브, 0x{0:X2})" -f [uint32]$s.Gpo.Value }
    $userText = if ($s.UserOff) { '"모든 미디어 및 장치에 자동 실행 사용" 해제' } else { '"모든 미디어 및 장치에 자동 실행 사용" 체크' }
    $checks = @(
        New-KisaCheck '미디어 자동 실행 방지' '"자동 실행 끄기" 사용(모든 드라이브) 또는 제어판 자동 실행 사용 해제' "그룹 정책: $gpoText / 제어판: $userText" ($s.GpoAll -or $s.UserOff)
    )
    $notes = @()
    $proc = Test-KisaProcedure $Ctx 'PC-17'
    if ($proc) { $checks += $proc } else { $notes += $script:KisaProcedureNote -f 'PC-17' }
    @{ Checks = $checks; Notes = $notes; Data = @{ State = $s } }
}

function Repair-KisaPC17 {
    param($Ctx, $Before, $Backup)
    $s = Get-KisaAutorunState $Ctx
    $actions = @()
    if (-not $s.GpoAll) {
        Add-KisaBackup $Backup @{ Type = 'Gpo'; State = $s.Gpo; Effective = $s.Effective }
        Set-KisaGpoValue -Scope Machine -Key $script:KisaExplorerPolicyKey -Name 'NoDriveTypeAutoRun' -Kind DWord -Value 255
        Invoke-KisaGpUpdate -Target Computer
        $actions += '그룹 정책 "자동 실행 끄기" = 사용, 모든 드라이브'
    }
    if (-not $s.UserOff) {
        Add-KisaBackup $Backup @{ Type = 'Reg'; State = $s.User }
        Set-KisaReg (Get-KisaUserPath $Ctx $script:KisaAutoplayKey) 'DisableAutoplay' 'DWord' 1
        $actions += '제어판 자동 실행 "모든 미디어 및 장치에 자동 실행 사용" 해제'
    }
    $actions
}
#endregion

#region PC-18 원격 지원
$script:KisaTsPolicyKey = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
function Test-KisaPC18 {
    param($Ctx)
    $gpo = Get-KisaGpoValue -Scope Machine -Key $script:KisaTsPolicyKey -Name 'fAllowUnsolicited'
    $eff = Get-KisaReg "HKLM\$script:KisaTsPolicyKey" 'fAllowUnsolicited'
    $text = if (-not $gpo.Exists) { '구성되지 않음' } elseif ([uint32]$gpo.Value -eq 0) { '사용 안 함' } else { '사용' }
    $pass = $gpo.Exists -and [uint32]$gpo.Value -eq 0 -and (Test-KisaDword $eff 0)
    # 가이드 조치 방법 "원격 지원 서비스 비활성화": 요청된 원격 지원(시스템 속성 > 원격 > "이 컴퓨터에 대한 원격 지원 연결 허용")도 판정
    $s = Get-KisaSolicitedRaState
    $polText = if (-not $s.Policy.Exists) { '구성되지 않음' } elseif (Test-KisaDword $s.Policy 0) { '사용 안 함' } else { '사용' }
    $sysText = if (-not $s.System.Exists) { '값 없음(기본: 허용 안 함)' } elseif (Test-KisaDword $s.System 0) { '허용 안 함' } else { '허용' }
    $checks = @(
        New-KisaCheck '"원격 지원 제공 구성" 정책' '사용 안 함' "$text (적용값: $(Format-KisaRegValue $eff))" $pass
        New-KisaCheck '요청된 원격 지원(원격 지원 연결 허용)' '사용 안 함' "정책 `"요청된 원격 지원 구성`": $polText / 시스템 속성 `"원격 지원 연결 허용`": $sysText" (-not $s.On)
    )
    @{ Checks = $checks; Notes = @(); Data = @{ Gpo = $gpo; Effective = $eff; SolicitedOn = $s.On } }
}

function Get-KisaSolicitedRaState {
    $pol = Get-KisaReg "HKLM\$script:KisaTsPolicyKey" 'fAllowToGetHelp'
    $sys = Get-KisaReg 'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
    # 시스템 값이 없으면 꺼짐: learn.microsoft.com unattend "Microsoft-Windows-RemoteAssistance-Exe | fAllowToGetHelp" 기본값 false
    $on = if ($pol.Exists) { -not (Test-KisaDword $pol 0) } else { $sys.Exists -and -not (Test-KisaDword $sys 0) }
    [pscustomobject]@{ Policy = $pol; System = $sys; On = [bool]$on }
}

function Repair-KisaPC18 {
    param($Ctx, $Before, $Backup)
    $gpo = Get-KisaGpoValue -Scope Machine -Key $script:KisaTsPolicyKey -Name 'fAllowUnsolicited'
    $eff = Get-KisaReg "HKLM\$script:KisaTsPolicyKey" 'fAllowUnsolicited'
    $sol = Get-KisaSolicitedRaState
    Add-KisaBackup $Backup @{ Type = 'Gpo'; State = $gpo; Effective = $eff }
    Set-KisaGpoValue -Scope Machine -Key $script:KisaTsPolicyKey -Name 'fAllowUnsolicited' -Kind DWord -Value 0
    $actions = @('그룹 정책 "원격 지원 제공 구성" = 사용 안 함')
    if ($sol.On) {
        $solGpo = Get-KisaGpoValue -Scope Machine -Key $script:KisaTsPolicyKey -Name 'fAllowToGetHelp'
        Add-KisaBackup $Backup @{ Type = 'Gpo'; State = $solGpo; Effective = $sol.Policy }
        Set-KisaGpoValue -Scope Machine -Key $script:KisaTsPolicyKey -Name 'fAllowToGetHelp' -Kind DWord -Value 0
        $actions += '그룹 정책 "요청된 원격 지원 구성" = 사용 안 함'
    }
    Invoke-KisaGpUpdate -Target Computer
    $actions
}
#endregion
