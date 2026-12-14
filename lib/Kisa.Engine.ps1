# KisaPc v2.0.0 - 실행 흐름: 점검, 조치(백업 포함), 복원, 증적 캡처 연결

function New-KisaRun {
    param([Parameter(Mandatory)][string]$OutputRoot, [hashtable]$Config = @{}, [string]$TargetSid, [switch]$NoCapture)
    $id = (Get-Date -Format 'yyyyMMdd-HHmmss')
    $dir = Join-Path ([IO.Path]::GetFullPath($OutputRoot)) "$id-$env:COMPUTERNAME"
    foreach ($d in @($dir, (Join-Path $dir '증적'), (Join-Path $dir '백업'))) { [void][IO.Directory]::CreateDirectory($d) }
    $script:KisaLogPath = Join-Path $dir '실행로그.txt'
    $user = Get-KisaTargetUser -Sid $TargetSid
    $os = Get-CimInstance Win32_OperatingSystem
    $ubr = (Get-KisaReg 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR').Value
    $ctx = @{ Config = $Config; User = $user; BackupDir = (Join-Path $dir '백업'); UpdateSearchResult = $null; Manual = (New-Object Collections.Generic.List[string]) }
    $run = [pscustomobject]@{
        Id = $id; Dir = $dir; EvidenceDir = (Join-Path $dir '증적'); BackupFile = (Join-Path $dir "백업\백업_$id.json")
        Version = $script:KisaVersion; StartedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Computer = $env:COMPUTERNAME
        Os = "$($os.Caption) (OS 빌드 $($os.BuildNumber).$ubr)"; Executor = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        User = $user; Ctx = $ctx; Capture = (-not $NoCapture)
        Items = [ordered]@{}; Evidence = (New-Object Collections.Generic.List[object]); Errors = (New-Object Collections.Generic.List[object])
        Restores = (New-Object Collections.Generic.List[object]); BackupData = [ordered]@{}
    }
    Write-KisaLog "KisaPc $($script:KisaVersion) 실행 시작 - PC $($run.Computer), 대상 사용자 $($user.Name), 결과 폴더 $dir" -NoConsole
    return $run
}

function Add-KisaRunError {
    param($Run, [string]$Id, [string]$Phase, [string]$Message)
    $Run.Errors.Add([pscustomobject]@{ Id = $Id; Phase = $Phase; Message = $Message; At = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') })
    Write-KisaLog "[$Id] $Phase 오류: $Message" -Level Error
}

function Get-KisaItemEntry {
    param($Run, [string]$Id)
    if (-not $Run.Items.Contains($Id)) {
        $meta = Get-KisaCatalog | Where-Object Id -eq $Id
        $Run.Items[$Id] = [pscustomobject]@{ Meta = $meta; Check = $null; Remediation = $null; Current = $null; LastCapture = $null }
    }
    return $Run.Items[$Id]
}

function Get-KisaCheckSig {
    # 세부 점검별 판정(Name/Pass)으로 만든 상태 서명 (캡처 시점 상태 비교용).
    # 현재값 문자열(Actual)은 넣지 않음: 트리거 시작 서비스(WerSvc 등)가 스스로 켜졌다 꺼져 판정은 같은데 문자열만 달라지면 전 화면을 다시 찍게 됨(VM 실측)
    param($Res)
    (@($Res.Checks) | ForEach-Object { "$($_.Name)`t$($_.Pass)" }) -join "`n"
}

function Invoke-KisaCheckItem {
    param($Run, [Parameter(Mandatory)][string]$Id, [switch]$Quiet)
    $entry = Get-KisaItemEntry $Run $Id
    $fn = 'Test-Kisa' + ($Id -replace '-', '')
    $res = $null
    try {
        $r = & $fn $Run.Ctx
        $checks = @($r.Checks | Where-Object { $_ })
        $failed = @($checks | Where-Object { -not $_.Pass })
        $status = if ($checks.Count -gt 0 -and $failed.Count -eq 0) { '양호' } else { '취약' }
        $res = [pscustomobject]@{ Status = $status; Checks = $checks; Notes = @($r.Notes); Data = $r.Data; Error = $null; CheckedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
    } catch {
        $msg = $_.Exception.Message
        Add-KisaRunError $Run $Id '점검' $msg
        $res = [pscustomobject]@{ Status = '취약'; Checks = @(New-KisaCheck '점검 수행' '설정값 조회 성공' "조회 실패: $msg" $false); Notes = @('설정값을 조회하지 못해 양호로 판정할 수 없습니다.'); Data = $null; Error = $msg; CheckedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
    }
    $entry.Current = $res
    if (-not $Quiet) { Write-KisaCheckLine $entry.Meta $res }
    return $res
}

function Write-KisaCheckLine {
    param($Meta, $Res)
    $color = if ($Res.Status -eq '양호') { 'Green' } else { 'Red' }
    Write-Host ('  {0} [{1}] {2}' -f $Meta.Id, $Res.Status, $Meta.Title) -ForegroundColor $color
    foreach ($c in @($Res.Checks | Where-Object { -not $_.Pass })) { Write-Host ('       - {0}: {1} (기준: {2})' -f $c.Name, $c.Actual, $c.Criterion) -ForegroundColor DarkYellow }
    if ($script:KisaLogPath) { Write-KisaLog ("{0} [{1}] {2} :: {3}" -f $Meta.Id, $Res.Status, $Meta.Title, (($Res.Checks | ForEach-Object { "$($_.Name)=$($_.Actual)[$(if ($_.Pass) {'O'} else {'X'})]" }) -join '; ')) -NoConsole }
}

function Invoke-KisaCheck {
    param($Run, [string[]]$Ids, [switch]$Capture)
    foreach ($id in $Ids) {
        $res = Invoke-KisaCheckItem $Run $id
        (Get-KisaItemEntry $Run $id).Check = $res
        if ($Capture -and $Run.Capture) { Invoke-KisaCapture -Run $Run -Id $id -Stage '점검' }
    }
}

function Invoke-KisaRemediateItem {
    param($Run, [Parameter(Mandatory)][string]$Id)
    $entry = Get-KisaItemEntry $Run $Id
    Write-Host ''
    Write-Host ("[{0}] {1}" -f $Id, $entry.Meta.Title) -ForegroundColor Cyan
    $before = Invoke-KisaCheckItem $Run $Id
    $entry.Check = $before
    $rem = [pscustomobject]@{ Status = $null; Actions = @(); Error = $null; At = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Before = $before; After = $null; BeforeFromCheck = $false }
    if ($before.Status -eq '양호' -or $entry.Meta.Remediation -eq 'Manual') {
        if ($before.Status -eq '양호') { $rem.Status = '조치 불필요' } else {
            $rem.Status = '수동 조치 필요'
            $rem.Actions = @("자동 조치 대상 아님: $($entry.Meta.Action). 기관 패치 관리 절차(Windows Update/WSUS)에 따라 적용하십시오.")
        }
        $rem.After = $before
        # 조치하지 않는 항목도 현재 설정 화면을 증적으로 남김 (이번 실행에서 아직 캡처하지 않은 경우만)
        if ($Run.Capture -and -not @($Run.Evidence | Where-Object { $_.Id -eq $Id }).Count) { Invoke-KisaCapture -Run $Run -Id $Id -Stage '점검' }
    } elseif ($before.Error) {
        # 점검 자체가 실패해 현재 상태를 모르면 설정을 바꾸지 않음
        $rem.Status = '수동 조치 필요'
        $rem.Actions = @("점검 중 오류로 현재 설정을 확인하지 못해 자동 조치하지 않았습니다. 원인을 해결한 뒤 다시 점검하십시오: $($before.Error)")
        $rem.After = $before
    } else {
        # 마지막 캡처가 같은 상태의 '점검' 캡처이고 모두 성공이면 그것을 조치 전 증적으로 사용
        $lc = $entry.LastCapture
        if ($Run.Capture) {
            if ($lc -and $lc.Stage -eq '점검' -and $lc.Ok -and $lc.Sig -eq (Get-KisaCheckSig $before)) { $rem.BeforeFromCheck = $true }
            else { Invoke-KisaCapture -Run $Run -Id $Id -Stage '조치 전' }
        }
        $backup = New-Object Collections.Generic.List[object]
        $Run.Ctx.Manual.Clear()
        try {
            $rem.Actions = @(& ('Repair-Kisa' + ($Id -replace '-', '')) $Run.Ctx $before $backup | Where-Object { $_ })
        } catch {
            $rem.Error = $_.Exception.Message
            Add-KisaRunError $Run $Id '조치' $rem.Error
            # 오류 전에 적용된 변경도 보고서에 남김 (백업 항목 기준)
            if ($backup.Count) { $rem.Actions = @("오류 발생 전 변경 $($backup.Count)건 적용됨(백업 파일에 기록, 메뉴 5 백업 복원으로 되돌릴 수 있음): " + (($backup.ToArray() | ForEach-Object { if ($_.Type -eq 'Note') { $_.Text } else { "$($_.Type) $($_.Name)$($_.Profile)$($_.Right)".Trim() } }) -join ', ')) }
        } finally {
            if ($backup.Count) { Save-KisaBackupEntry -Run $Run -Id $Id -Entries $backup.ToArray() }
        }
        # Repair-Kisa* 가 Add-KisaManual 로 남긴 수동 조치 기록 (정상·예외 모두)
        $manual = @($Run.Ctx.Manual)
        foreach ($m in $manual) { $rem.Actions = @($rem.Actions) + "수동 조치 필요: $m" }
        foreach ($a in $rem.Actions) { Write-Host "   · $a" -ForegroundColor Gray; Write-KisaLog "[$Id] 조치: $a" -NoConsole }
        $after = Invoke-KisaCheckItem $Run $Id -Quiet
        $rem.After = $after
        # 남은 미충족이 관리 절차 선언(설정 파일)뿐인지
        $afterFailed = @($after.Checks | Where-Object { -not $_.Pass })
        $procOnly = ($afterFailed.Count -gt 0) -and (@($afterFailed | Where-Object { $_.Name -ne '내부 관리 절차 수립·이행' }).Count -eq 0)
        $rem.Status = if ($rem.Error) { '조치 실패' } elseif ($after.Status -eq '양호') { '조치 완료' } elseif ($manual.Count -gt 0) { '수동 조치 필요' } elseif ($procOnly) { '수동 조치 필요' } else { '조치 후 취약' }
        if (-not $rem.Error -and $after.Status -ne '양호' -and $manual.Count -eq 0 -and $procOnly) {
            $note = '설정 조치는 적용되었습니다. 남은 미충족은 관리 절차 선언(KisaPc.config.psd1 의 ProcedureEstablished)입니다.'
            $rem.Actions = @($rem.Actions) + $note
            Write-Host "   · $note" -ForegroundColor Gray; Write-KisaLog "[$Id] 조치: $note" -NoConsole
        }
        if ($Run.Capture) { Invoke-KisaCapture -Run $Run -Id $Id -Stage '조치 후' }
    }
    $entry.Remediation = $rem
    $color = switch ($rem.Status) { '조치 완료' { 'Green' } '조치 불필요' { 'Green' } '수동 조치 필요' { 'Yellow' } default { 'Red' } }
    Write-Host ("   => {0} (조치 후 판정: {1})" -f $rem.Status, $rem.After.Status) -ForegroundColor $color
    if ($rem.Error) { Write-Host "   오류: $($rem.Error)" -ForegroundColor Red }
    foreach ($c in @($rem.After.Checks | Where-Object { -not $_.Pass })) { Write-Host ('       - {0}: {1} (기준: {2})' -f $c.Name, $c.Actual, $c.Criterion) -ForegroundColor DarkYellow }
    Write-KisaLog "[$Id] 조치 결과: $($rem.Status), 조치 후 $($rem.After.Status)" -NoConsole
    return $rem
}

#region 백업·복원
function Save-KisaBackupEntry {
    param($Run, [string]$Id, [object[]]$Entries)
    if (-not $Run.BackupData.Contains($Id)) { $Run.BackupData[$Id] = @() }
    $Run.BackupData[$Id] = @($Run.BackupData[$Id]) + @($Entries)
    $guid = [string](Get-KisaReg 'HKLM\SOFTWARE\Microsoft\Cryptography' 'MachineGuid').Value
    $doc = [ordered]@{ Tool = "KisaPc $($script:KisaVersion)"; Computer = $env:COMPUTERNAME; MachineGuid = $guid; UserSid = $Run.User.Sid; RunId = $Run.Id; CreatedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Order = @($Run.BackupData.Keys); Items = $Run.BackupData }
    $json = ConvertTo-Json -InputObject $doc -Depth 12
    [IO.File]::WriteAllText($Run.BackupFile, $json, (New-Object Text.UTF8Encoding $true))
    $hash = (Get-FileHash -LiteralPath $Run.BackupFile -Algorithm SHA256).Hash
    [IO.File]::WriteAllText($Run.BackupFile + '.sha256', $hash)
}

function ConvertTo-KisaHashtable {
    param($Object)
    if ($null -eq $Object) { return $null }
    if ($Object -is [Management.Automation.PSCustomObject]) { $h = @{}; foreach ($p in $Object.PSObject.Properties) { $h[$p.Name] = ConvertTo-KisaHashtable $p.Value }; return $h }
    if ($Object -is [object[]]) { return ,@($Object | ForEach-Object { ConvertTo-KisaHashtable $_ }) }
    return $Object
}

function Restore-KisaBackup {
    # 백업 파일의 항목을 조치 역순으로 되돌립니다. 허용된 백업 형식만 처리합니다.
    param($Run, [Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "백업 파일이 없습니다: $Path" }
    $hashFile = $Path + '.sha256'
    if (-not (Test-Path -LiteralPath $hashFile)) { throw '백업 무결성 파일(.sha256)이 없습니다.' }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne ([IO.File]::ReadAllText($hashFile).Trim())) { throw '백업 파일이 변조되었거나 손상되었습니다(SHA-256 불일치).' }
    $doc = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    $guid = [string](Get-KisaReg 'HKLM\SOFTWARE\Microsoft\Cryptography' 'MachineGuid').Value
    if ($doc.MachineGuid -ne $guid) { throw "다른 PC($($doc.Computer))의 백업입니다. 같은 PC에서만 복원할 수 있습니다." }
    $restored = @()
    $order = @($doc.Order); [array]::Reverse($order)
    foreach ($id in $order) {
        $entries = @($doc.Items.$id); [array]::Reverse($entries)
        $log = @(); $err = $null
        try {
            foreach ($e in $entries) {
                # 백업 하나가 실패해도 같은 항목의 나머지 백업은 계속 복원
                try { $log += Restore-KisaBackupEntry -Run $Run -Entry $e }
                catch { $m = $_.Exception.Message; $err = if ($err) { "$err; $m" } else { $m }; Add-KisaRunError $Run $id '복원' $m }
            }
            if ($id -eq 'PC-16') { Update-KisaScreenSaverLive $Run.Ctx }
        } catch { $err = $_.Exception.Message; Add-KisaRunError $Run $id '복원' $err }
        $rec = [pscustomobject]@{ Id = $id; File = $Path; Actions = @($log | Where-Object { $_ }); Error = $err; At = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
        $Run.Restores.Add($rec)
        Write-Host ("  {0} 복원 {1}" -f $id, $(if ($err) { "실패: $err" } else { '완료' })) -ForegroundColor $(if ($err) { 'Red' } else { 'Green' })
        foreach ($a in $rec.Actions) { Write-Host "   · $a" -ForegroundColor Gray; Write-KisaLog "[$id] 복원: $a" -NoConsole }
        $restored += $id
    }
    return $restored
}

function Restore-KisaBackupEntry {
    param($Run, $Entry)
    switch ($Entry.Type) {
        'Reg' {
            $allowed = '^(HKLM\\(SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters|SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\(Winlogon|Setup\\RecoveryConsole))|HKU\\S-1-(5-21|12-1)-[\d-]+\\(Control Panel\\Desktop|Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop|Software\\Microsoft\\Windows\\CurrentVersion\\(Internet Settings\\Cache|Explorer\\AutoplayHandlers)))$'
            if ($Entry.State.Path -notmatch $allowed) { throw "허용되지 않은 레지스트리 복원 경로: $($Entry.State.Path)" }
            Restore-KisaRegState $Entry.State
            if ($Entry.RestartService) { Restart-Service -Name $Entry.RestartService -Force -ErrorAction Stop }
            return "레지스트리 $($Entry.State.Path)\$($Entry.State.Name) = $(Format-KisaRegValue $Entry.State)"
        }
        'Gpo' {
            $allowedKeys = @('Software\Policies\Microsoft\Messenger\Client','Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache','Software\Microsoft\Windows\CurrentVersion\Policies\Explorer','SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services','Software\Policies\Microsoft\Windows Defender\Real-Time Protection','SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile','SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile','SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile')
            if (@($allowedKeys | Where-Object { $_ -ieq $Entry.State.Key }).Count -eq 0) { throw "허용되지 않은 그룹 정책 복원 키: $($Entry.State.Key)" }
            Restore-KisaGpoState $Entry.State
            Invoke-KisaGpUpdate -Target Computer
            if ($Entry.Effective) { Restore-KisaRegState $Entry.Effective }
            $t = if ($Entry.State.Exists) { "값 $($Entry.State.Value)" } else { '구성되지 않음' }
            return "그룹 정책 $($Entry.State.Key)\$($Entry.State.Name) = $t"
        }
        'SecPol' {
            $sa = @{}; foreach ($p in $Entry.SystemAccess.PSObject.Properties) { if ($p.Name -in @('MaximumPasswordAge','MinimumPasswordAge','PasswordHistorySize','MinimumPasswordLength','PasswordComplexity')) { $sa[$p.Name] = [int]$p.Value } }
            Set-KisaSecPolicy -SystemAccess $sa
            return '로컬 보안 정책 ' + (($sa.Keys | Sort-Object | ForEach-Object { "$_=$($sa[$_])" }) -join ', ')
        }
        'AccountFlag' {
            if ([int]$Entry.Flag -notin @(0x2, 0x20, 0x10000)) { throw "허용되지 않은 계정 플래그: $($Entry.Flag)" }
            Set-KisaAccountFlag -Name $Entry.Name -Flag ([int]$Entry.Flag) -On ([bool]$Entry.On)
            return "계정 $($Entry.Name) 플래그 0x$('{0:X}' -f [int]$Entry.Flag) = $([bool]$Entry.On)"
        }
        'Service' {
            $mode = switch ($Entry.StartMode) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } 'Disabled' { 'Disabled' } default { 'Manual' } }
            Set-Service -Name $Entry.Name -StartupType $mode -ErrorAction Stop
            if ($Entry.StartMode -eq 'Auto' -and $Entry.Delayed) { $null = & sc.exe config $Entry.Name start= delayed-auto }
            if ($Entry.State -eq 'Running') { Start-Service -Name $Entry.Name -ErrorAction Stop }
            return "서비스 $($Entry.Name) 시작 유형 $mode, 상태 $($Entry.State)"
        }
        'Share' {
            if (-not (Get-SmbShare -Name $Entry.Name -ErrorAction SilentlyContinue)) { New-SmbShare -Name $Entry.Name -Path $Entry.Path -Description ([string]$Entry.Description) -ErrorAction Stop | Out-Null }
            foreach ($a in @(Get-SmbShareAccess -Name $Entry.Name)) { Revoke-SmbShareAccess -Name $Entry.Name -AccountName $a.AccountName -Force | Out-Null; Unblock-SmbShareAccess -Name $Entry.Name -AccountName $a.AccountName -Force -ErrorAction SilentlyContinue | Out-Null }
            foreach ($a in @($Entry.Access)) {
                if ($a.Type -eq 'Deny') { Block-SmbShareAccess -Name $Entry.Name -AccountName $a.Account -Force | Out-Null }
                else { Grant-SmbShareAccess -Name $Entry.Name -AccountName $a.Account -AccessRight $a.Right -Force | Out-Null }
            }
            return "공유 $($Entry.Name) 및 권한 복원"
        }
        'Privilege' {
            if ($Entry.Right -ne 'SeDenyNetworkLogonRight') { throw "허용되지 않은 사용자 권한 복원: $($Entry.Right)" }
            Set-KisaSecPolicy -PrivilegeRights @{ SeDenyNetworkLogonRight = @($Entry.Members | Where-Object { $_ }) }
            return "사용자 권한 $($Entry.Right) = $(@($Entry.Members) -join ',')"
        }
        'Firewall' { Set-NetFirewallProfile -Profile $Entry.Profile -Enabled $Entry.Enabled -ErrorAction Stop; return "방화벽 $($Entry.Profile) = $($Entry.Enabled)" }
        'Defender' { Set-MpPreference -DisableRealtimeMonitoring ([bool]$Entry.DisableRealtimeMonitoring) -ErrorAction Stop; return "Defender 실시간 보호 끄기 = $($Entry.DisableRealtimeMonitoring)" }
        'Bcd' {
            if (-not (Test-Path -LiteralPath $Entry.File)) { throw "BCD 백업 파일이 없습니다: $($Entry.File)" }
            $out = & bcdedit.exe /import $Entry.File 2>&1
            if ($LASTEXITCODE -ne 0) { throw "BCD 복원 실패: $($out -join ' ')" }
            return "부팅 구성(BCD) 복원: $($Entry.File)"
        }
        'Note' { return "복원 불가 항목: $($Entry.Text)" }
        default { throw "알 수 없는 백업 형식: $($Entry.Type)" }
    }
}
#endregion

#region 증적
function Invoke-KisaCaptureWorker {
    # 화면 캡처를 별도 PowerShell 프로세스에서 실행하고, 제한 시간을 넘기면 강제 종료합니다.
    param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)][string]$Path, [string]$Caption, [int]$TimeoutSec = 90)
    $id = [guid]::NewGuid().ToString('N')
    $tf = Join-Path $env:TEMP "kisa-cap-$id.json"; $rf = Join-Path $env:TEMP "kisa-cap-$id.result.json"
    [IO.File]::WriteAllText($tf, (ConvertTo-Json -InputObject $Target -Depth 10), (New-Object Text.UTF8Encoding $true))
    $worker = Join-Path $PSScriptRoot 'Kisa.CaptureWorker.ps1'
    $existing = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', "`"$worker`"", '-TargetFile', "`"$tf`"", '-ResultFile', "`"$rf`"", '-ImagePath', "`"$Path`"", '-Caption', "`"$($Caption -replace '"', "'")`"")
    if ($script:KisaLogPath) { $argList += @('-LogPath', "`"$script:KisaLogPath`"") }
    $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argList -PassThru -WindowStyle Hidden
    try {
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            $null = & taskkill.exe /PID $p.Id /T /F 2>&1
            if ($Target.Process) { Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $Target.Process -and $existing -notcontains $_.Id -and $_.ProcessName -notmatch '^(explorer|ApplicationFrameHost|SystemSettings|SecHealthUI)$' } | Stop-Process -Force -ErrorAction SilentlyContinue }
            return [pscustomobject]@{ Ok = $false; Values = $null; Error = "화면 캡처 제한 시간($TimeoutSec 초) 초과 - 예상하지 못한 창이 화면을 가리고 있는지 확인하십시오." }
        }
        if (-not (Test-Path -LiteralPath $rf)) { return [pscustomobject]@{ Ok = $false; Values = $null; Error = "화면 캡처 작업자가 결과 없이 종료(코드 $($p.ExitCode))" } }
        $res = Get-Content -LiteralPath $rf -Raw -Encoding UTF8 | ConvertFrom-Json
        $vals = [ordered]@{}
        if ($res.Values) { foreach ($pp in $res.Values.PSObject.Properties) { $vals[$pp.Name] = $pp.Value } }
        return [pscustomobject]@{ Ok = [bool]$res.Ok; Values = $vals; Error = $res.Error }
    } finally { Remove-Item -LiteralPath $tf, $rf -Force -ErrorAction SilentlyContinue }
}

function Invoke-KisaCapture {
    param($Run, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][ValidateSet('점검','조치 전','조치 후')][string]$Stage)
    # 캡처 준비·작업자 오류는 실행 오류로만 기록하고, 남은 항목의 점검·조치와 조치 기록은 계속 진행
    $entry = Get-KisaItemEntry $Run $Id
    $entry.LastCapture = $null
    try { $targets = @(Get-KisaEvidenceTargets -Id $Id -Ctx $Run.Ctx -Item $entry) }
    catch { Add-KisaRunError $Run $Id "화면 캡처($Stage) 준비" $_.Exception.Message; return }
    $n = 0; $allOk = $true
    foreach ($t in $targets) {
        $n++
        $file = '{0}_{1}_{2:00}_{3}.png' -f $Id, ($Stage -replace ' ', ''), $n, ($t.Key -replace '[^\w가-힣-]', '')
        $path = Join-Path $Run.EvidenceDir $file
        $caption = "$Id $Stage | $($t.Label) | $($Run.Computer) | $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        $rec = [pscustomobject]@{ Id = $Id; Stage = $Stage; Key = $t.Key; Label = $t.Label; File = "증적/$file"; Ok = $false; Error = $null; Values = $null; At = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
        $attempt = 0
        while ($true) {
            $attempt++
            try { $r = Invoke-KisaCaptureWorker -Target $t -Path $path -Caption $caption -TimeoutSec 150 }
            catch { $r = [pscustomobject]@{ Ok = $false; Values = $null; Error = $_.Exception.Message } }
            if ($r.Ok) { $rec.Ok = $true; $rec.Values = $r.Values; $rec.Error = $null; break }
            $rec.Error = $r.Error
            if ($attempt -ge 2) { Add-KisaRunError $Run $Id "화면 캡처($Stage $($t.Label))" $rec.Error; break }
            Start-Sleep -Seconds 1
        }
        if (-not $rec.Ok) { $allOk = $false }
        # 같은 Id+Stage+Key 기록은 파일이 덮어써지므로 기록도 교체
        $i = -1; for ($j = 0; $j -lt $Run.Evidence.Count; $j++) { $x = $Run.Evidence[$j]; if ($x.Id -eq $Id -and $x.Stage -eq $Stage -and $x.Key -eq $t.Key) { $i = $j; break } }
        if ($i -ge 0) { $Run.Evidence[$i] = $rec } else { $Run.Evidence.Add($rec) }
        Write-Host ("   [캡처] {0} {1} - {2}" -f $Stage, $t.Label, $(if ($rec.Ok) { $file } else { "실패: $($rec.Error)" })) -ForegroundColor $(if ($rec.Ok) { 'DarkGray' } else { 'Red' })
    }
    $entry.LastCapture = [pscustomobject]@{ Stage = $Stage; Sig = (Get-KisaCheckSig $entry.Current); Ok = ($n -gt 0 -and $allOk) }
}
#endregion
