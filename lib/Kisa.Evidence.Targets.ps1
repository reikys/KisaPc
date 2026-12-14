# KisaPc v2.0.0 - 항목별 증적 화면 정의 (가이드 "점검 및 조치 사례"의 화면)
# Steps: Op = Expand|Select|Click|Invoke|Scroll|Mark|Keys|Dialog|Sleep, Type = UIA 컨트롤 형식, Name = 이름 정규식,
#        Mark = 빨간 상자 표시, Read = 화면 표시값 기록 키, InDialog = 열린 대화 상자 안에서 찾기, Optional = 없으면 건너뜀

function New-KisaMmc {
    param([string]$Msc, [string]$Title, [string[]]$Tree, [string]$Key, [string]$Label)
    $steps = @()
    for ($i = 0; $i -lt $Tree.Count; $i++) {
        $op = if ($i -lt $Tree.Count - 1) { 'Expand' } else { 'Select' }
        $steps += @{ Op = $op; Type = 'TreeItem'; Name = "^$([regex]::Escape($Tree[$i]))$" }
        if ($op -eq 'Expand') { $steps += @{ Op = 'Sleep'; Ms = 300 } }
    }
    @{ Key = $Key; Label = $Label; Launch = @{ File = 'mmc.exe'; Args = $Msc }; Process = '^mmc$'; Title = $Title; Maximize = $true; Steps = $steps; KillProcess = $true }
}

function Add-KisaSteps { param($Target, [object[]]$Steps) $Target.Steps = @($Target.Steps) + @($Steps); $Target }

function New-KisaPolicyDialogSteps {
    # 목록의 정책 행 표시 + 속성 대화 상자(설정 상태 라디오 단추)
    param([string]$Policy, [string]$DialogTitle, [string[]]$Radios = @('구성되지 않음','사용','사용 안 함'), [string]$Expect)
    $esc = [regex]::Escape($Policy)
    $s = @(
        @{ Op = 'Select'; Type = 'ListItem'; Name = "^$esc$"; Mark = $true; Read = '목록 표시' }
        @{ Op = 'Keys'; Keys = '{ENTER}' }
        @{ Op = 'Dialog'; Process = '^mmc$'; Title = $DialogTitle; Place = $true }
    )
    foreach ($r in $Radios) { $s += @{ Op = 'Mark'; Type = 'RadioButton'; Name = "^$([regex]::Escape($r))(\(.\))?$"; InDialog = $true; Read = "라디오:$r"; MarkIfSelected = $true; Optional = $true } }
    $s
}

function New-KisaGpedit {
    param([string[]]$Path, [string]$Policy, [string]$Key, [string]$Label, [string]$Expect, [string[]]$Radios = @('구성되지 않음','사용','사용 안 함'))
    $t = New-KisaMmc -Msc 'gpedit.msc' -Title '^로컬 그룹 정책 편집기$' -Tree (@('로컬 컴퓨터 정책') + $Path) -Key $Key -Label $Label
    Add-KisaSteps $t (New-KisaPolicyDialogSteps -Policy $Policy -DialogTitle "^$([regex]::Escape($Policy))$" -Expect $Expect -Radios $Radios)
}

function New-KisaRegedit {
    # 레지스트리 편집기를 지정 키에서 열고 값을 선택해 편집 대화 상자를 표시(값이 없으면 키만 표시)
    param([string]$KeyPath, [string]$ValueName, [string]$Key, [string]$Label, [bool]$Exists, [string]$Kind)
    $last = '컴퓨터\' + ($KeyPath -replace '^HKLM\\', 'HKEY_LOCAL_MACHINE\' -replace '^HKU\\', 'HKEY_USERS\')
    $steps = @(@{ Op = 'Sleep'; Ms = 800 })
    if ($Exists) {
        # 실제 제목(Windows 11 한국어, VM 실측): "문자열 편집", "DWORD(32비트) 값 편집"
        $dlg = if ($Kind -eq 'String') { '^문자열 편집$' } else { '^DWORD ?\(32비트\) 값 편집$' }
        $steps += @{ Op = 'Select'; Type = 'ListItem'; Name = "^$([regex]::Escape($ValueName))$"; Mark = $true; Read = '목록 표시' }
        $steps += @{ Op = 'Keys'; Keys = '{ENTER}' }
        $steps += @{ Op = 'Dialog'; Process = '^regedit$'; Title = $dlg; Place = $true }
        $steps += @{ Op = 'Mark'; Type = 'Edit'; Name = '^값 데이터'; InDialog = $true; Read = '값 데이터'; Mark = $true }
    } else {
        $steps += @{ Op = 'Mark'; Type = 'List'; Name = '.*'; Read = '값 목록(대상 값 없음)'; Optional = $true }
    }
    @{ Key = $Key; Label = $Label; RegeditLastKey = $last; Launch = @{ File = 'regedit.exe'; Args = $null }; Process = '^regedit$'; Title = '^레지스트리 편집기$'; Maximize = $false; Steps = $steps; KillProcess = $true }
}

function Get-KisaEvidenceTargets {
    param([Parameter(Mandatory)][string]$Id, $Ctx, $Item)
    $data = if ($Item -and $Item.Current) { $Item.Current.Data } else { $null }
    $list = @()
    switch ($Id) {
        'PC-01' {
            $t = New-KisaMmc -Msc 'secpol.msc' -Title '^로컬 보안 정책$' -Tree @('계정 정책', '암호 정책') -Key 'secpol' -Label '로컬 보안 정책 > 계정 정책 > 암호 정책'
            $list += Add-KisaSteps $t @(
                @{ Op = 'Mark'; Type = 'ListItem'; Name = '^최대 암호 사용 기간$'; Mark = $true; Read = '최대 암호 사용 기간' }
                @{ Op = 'Mark'; Type = 'ListItem'; Name = '^최소 암호 사용 기간$'; Mark = $true; Read = '최소 암호 사용 기간' }
                @{ Op = 'Mark'; Type = 'ListItem'; Name = '^최근 암호 기억$'; Mark = $true; Read = '최근 암호 기억' })
            foreach ($a in @(Get-KisaLocalAccounts | Where-Object { -not $_.Disabled })) { $list += New-KisaAccountTarget $a.Name }
        }
        'PC-02' {
            $t = New-KisaMmc -Msc 'secpol.msc' -Title '^로컬 보안 정책$' -Tree @('계정 정책', '암호 정책') -Key 'secpol' -Label '로컬 보안 정책 > 계정 정책 > 암호 정책'
            $list += Add-KisaSteps $t @(
                @{ Op = 'Mark'; Type = 'ListItem'; Name = '^최소 암호 길이$'; Mark = $true; Read = '최소 암호 길이' }
                @{ Op = 'Mark'; Type = 'ListItem'; Name = '^암호는 복잡성을 만족해야 함$'; Mark = $true; Read = '암호는 복잡성을 만족해야 함' })
        }
        'PC-03' {
            $t = New-KisaMmc -Msc 'secpol.msc' -Title '^로컬 보안 정책$' -Tree @('로컬 정책', '보안 옵션') -Key 'secpol' -Label '로컬 보안 정책 > 로컬 정책 > 보안 옵션'
            $list += Add-KisaSteps $t (New-KisaPolicyDialogSteps -Policy '복구 콘솔: 자동 관리 로그온 허용' -DialogTitle '^복구 콘솔: 자동 관리 로그온 허용 속성$' -Radios @('사용','사용 안 함') -Expect '사용 안 함')
        }
        'PC-04' {
            $t = New-KisaMmc -Msc 'fsmgmt.msc' -Title '^공유 폴더$' -Tree @('공유') -Key 'shares' -Label '공유 폴더 > 공유'
            $marks = @(@{ Op = 'Mark'; Type = 'List'; Name = '.*'; Read = '공유 목록' })
            $shares = if ($data) { @($data.Shares) } else { @() }
            foreach ($s in $shares) { $marks += @{ Op = 'Mark'; Type = 'ListItem'; Name = "^$([regex]::Escape($s.Name))$"; Mark = $true; Optional = $true } }
            $list += Add-KisaSteps $t $marks
            $auto = Get-KisaReg $script:KisaLanmanParams 'AutoShareWks'
            $list += New-KisaRegedit -KeyPath $script:KisaLanmanParams -ValueName 'AutoShareWks' -Key 'autosharewks' -Label '레지스트리 LanmanServer\Parameters > AutoShareWks' -Exists $auto.Exists -Kind $auto.Kind
            $list += @{ Key = 'pwsharing'; Label = '고급 공유 설정 > 모든 네트워크 > 암호로 보호된 공유'; Launch = @{ File = 'explorer.exe'; Args = 'ms-settings:network-advancedsharing' }; Process = '^(ApplicationFrameHost|SystemSettings)$'; Title = '^설정$'; Maximize = $true
                Steps = @(@{ Op = 'Sleep'; Ms = 2500 }; @{ Op = 'ExpandGroup'; Name = '^모든 네트워크' }; @{ Op = 'Scroll'; Type = 'Button'; AutomationId = 'SystemSettings_AdvancedSharing_PasswordProtectedSharing_Toggle_ToggleSwitch'; Mark = $true; Read = '암호로 보호된 공유' }) }
            foreach ($s in @($shares | Where-Object { -not $_.IsDefault })) {
                $p = New-KisaMmc -Msc 'fsmgmt.msc' -Title '^공유 폴더$' -Tree @('공유') -Key "perm-$($s.Name)" -Label "공유 $($s.Name) 속성 > 공유 권한"
                $list += Add-KisaSteps $p @(
                    @{ Op = 'Select'; Type = 'ListItem'; Name = "^$([regex]::Escape($s.Name))$"; Mark = $true }
                    @{ Op = 'Keys'; Keys = '{ENTER}' }
                    @{ Op = 'Dialog'; Process = '^mmc$'; Title = "^$([regex]::Escape($s.Name)) 속성$"; Place = $true }
                    @{ Op = 'Select'; Type = 'TabItem'; Name = '^공유 (사용 )?권한$'; InDialog = $true }
                    @{ Op = 'Mark'; Type = 'Text'; Name = '^그룹 또는 사용자 이름'; InDialog = $true; Read = '그룹 또는 사용자 이름' }
                    @{ Op = 'Mark'; Type = 'DataItem'; Name = '^Everyone$'; InDialog = $true; Mark = $true; Optional = $true; TimeoutMs = 1500 })
            }
        }
        'PC-05' {
            $svcs = if ($data) { @($data.Services | Where-Object { -not $_.Required }) } else { @() }
            $t = @{ Key = 'services'; Label = '서비스 목록'; Launch = @{ File = 'mmc.exe'; Args = 'services.msc' }; Process = '^mmc$'; Title = '^서비스$'; Maximize = $true; KillProcess = $true; Steps = @(@{ Op = 'Sleep'; Ms = 1500 }) }
            $list += $t
            foreach ($s in $svcs) {
                $list += @{ Key = "svc-$($s.Name)"; Label = "서비스 $($s.DisplayName) 속성"; Launch = @{ File = 'mmc.exe'; Args = 'services.msc' }; Process = '^mmc$'; Title = '^서비스$'; Maximize = $true; KillProcess = $true
                    Steps = @(
                        @{ Op = 'Sleep'; Ms = 1500 }
                        @{ Op = 'Select'; Type = 'ListItem'; Name = "^$([regex]::Escape($s.DisplayName))$"; Mark = $true; Read = '목록 표시' }
                        @{ Op = 'Keys'; Keys = '{ENTER}' }
                        @{ Op = 'Dialog'; Process = '^mmc$'; Title = "^$([regex]::Escape($s.DisplayName)) 속성"; Place = $true }
                        @{ Op = 'Mark'; Type = 'ComboBox'; Name = '^시작 유형'; InDialog = $true; Mark = $true; Read = '시작 유형' }
                        @{ Op = 'Mark'; Type = 'Text'; Name = '^(실행 중|중지됨|시작 중|중지 중|일시 중지됨)$'; InDialog = $true; Mark = $true; Read = '서비스 상태'; Optional = $true }) }
            }
            foreach ($s in @($svcs | Where-Object { $_.StopError })) {
                # 중지 실패 증빙: Windows 가 내는 오류를 콘솔 화면으로. conhost.exe 로 직접 띄워 Windows Terminal(기본 터미널) 대신 고전 콘솔 창을 보장
                # 콘솔 창의 소유 PID 는 cmd(클라이언트)로 보고되는 경우가 있어 cmd|conhost 둘 다 허용, 창 제목으로 식별(관리자 권한이면 앞에 "관리자:" 가 붙음)
                $title = "KISA PC-05 $($s.Name) 중지 시도"
                $list += @{ Key = "svcstop-$($s.Name)"; Label = "서비스 $($s.DisplayName) 중지 시도 결과(sc.exe)"; Launch = @{ File = 'conhost.exe'; Args = "cmd.exe /k `"title $title & sc.exe stop $($s.Name) & sc.exe query $($s.Name)`"" }; Process = '^(cmd|conhost)$'; Title = [regex]::Escape($title); Maximize = $false; KillProcess = $true
                    Steps = @(@{ Op = 'Sleep'; Ms = 2500 }) }
            }
        }
        'PC-06' {
            $list += New-KisaGpedit -Path @('컴퓨터 구성', '관리 템플릿', 'Windows 구성 요소', 'Windows Messenger') -Policy 'Windows Messenger 실행 허용 안 함' -Key 'gpedit' -Label '그룹 정책 > Windows 구성 요소 > Windows Messenger' -Expect '사용'
            $list += @{ Key = 'programs'; Label = '제어판 > 프로그램 및 기능'; Launch = @{ File = 'control.exe'; Args = 'appwiz.cpl' }; Process = '^explorer$'; Title = '^프로그램 및 기능$'; Maximize = $true
                Steps = @(@{ Op = 'Sleep'; Ms = 2500 }; @{ Op = 'Mark'; Type = 'ListItem'; Name = '(?i)kakao|카카오|nateon|네이트온|skype|telegram|whatsapp|discord|line'; Mark = $true; Optional = $true; Read = '상용 메신저' }) }
        }
        'PC-07' {
            $list += @{ Key = 'diskmgmt'; Label = '컴퓨터 관리 > 디스크 관리'; Launch = @{ File = 'mmc.exe'; Args = 'diskmgmt.msc' }; Process = '^mmc$'; Title = '^디스크 관리$'; Maximize = $true; KillProcess = $true
                Steps = @(@{ Op = 'Dismiss'; Process = '^mmc$'; Title = '^디스크 초기화$'; TimeoutMs = 5000 }; @{ Op = 'Sleep'; Ms = 1500 }; @{ Op = 'Mark'; Type = 'List'; Name = '.*'; Read = '볼륨 목록'; Mark = $false; Optional = $true }; @{ Op = 'Mark'; Type = 'HeaderItem'; Name = '^파일 시스템$'; Mark = $true; Optional = $true }) }
        }
        'PC-08' {
            $list += @{ Key = 'msconfig'; Label = '시스템 구성 > 부팅'; Launch = @{ File = 'msconfig.exe'; Args = $null }; Process = '^(msconfig|mmc)$'; Title = '^시스템 구성$'; Maximize = $false; KillProcess = $true
                Steps = @(@{ Op = 'Select'; Type = 'TabItem'; Name = '^부팅$' }; @{ Op = 'Mark'; Type = 'List'; Name = '.*'; Mark = $true; Read = '부팅 OS 목록' }) }
            $list += @{ Key = 'startup'; Label = '시스템 속성 > 고급 > 시작 및 복구 > 기본 운영 체제'; Launch = @{ File = 'SystemPropertiesAdvanced.exe'; Args = $null }; Process = '^SystemPropertiesAdvanced$'; Title = '^시스템 속성$'; KillProcess = $true
                Steps = @(@{ Op = 'Invoke'; Type = 'Button'; Name = '^설정\(T\)'; }; @{ Op = 'Dialog'; Process = '^SystemPropertiesAdvanced$'; Title = '^시작 및 복구$'; Place = $true }
                    @{ Op = 'Expand'; Type = 'ComboBox'; Name = '^기본 운영 체제'; InDialog = $true; Optional = $true }
                    @{ Op = 'Mark'; Type = 'ComboBox'; Name = '^기본 운영 체제'; InDialog = $true; Mark = $true; Read = '기본 운영 체제' }) }
        }
        'PC-09' {
            $list += New-KisaGpedit -Path @('컴퓨터 구성', '관리 템플릿', 'Windows 구성 요소', 'Internet Explorer', '인터넷 제어판', '고급 페이지') -Policy '브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기' -Key 'gpedit' -Label '그룹 정책 > Internet Explorer > 인터넷 제어판 > 고급 페이지' -Expect '사용'
            $list += @{ Key = 'inetcpl'; Label = '인터넷 옵션 > 고급'; Launch = @{ File = 'control.exe'; Args = 'inetcpl.cpl,,6' }; Process = '^rundll32$'; Title = '^인터넷 속성$'; KillProcess = $true
                Steps = @(@{ Op = 'Select'; Type = 'TabItem'; Name = '^고급$'; Optional = $true }; @{ Op = 'Scroll'; Type = 'TreeItem'; Name = '^브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기'; Mark = $true; Read = '브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기' }) }
        }
        'PC-10' {
            foreach ($u in @(@('windowsupdate', 'Windows 업데이트'), @('windowsupdate-history', 'Windows 업데이트 > 업데이트 기록'), @('windowsupdate-options', 'Windows 업데이트 > 고급 옵션'))) {
                $list += @{ Key = $u[0]; Label = "설정 > $($u[1])"; Launch = @{ File = 'explorer.exe'; Args = "ms-settings:$($u[0])" }; Process = '^(ApplicationFrameHost|SystemSettings)$'; Title = '^설정$'; Maximize = $true; Steps = @(@{ Op = 'Sleep'; Ms = 3500 }; @{ Op = 'Mark'; Type = 'Text'; Name = '^(현재 최신 상태입니다|.*(업데이트를 사용할 수 있|다시 시작해야|설치 중|다운로드 중|보류 중|업데이트를 확인)).*'; Mark = $true; Read = '업데이트 상태'; Optional = $true }) }
            }
        }
        'PC-11' {
            $list += @{ Key = 'winver'; Label = 'Windows 정보(winver)'; Launch = @{ File = 'winver.exe'; Args = $null }; Process = '^winver$'; Title = '^Windows 정보$'; KillProcess = $true; Steps = @(@{ Op = 'Mark'; Type = 'Text'; Name = 'OS 빌드'; Mark = $true; Read = '버전'; Optional = $true }) }
            $list += @{ Key = 'windowsupdate'; Label = '설정 > Windows 업데이트'; Launch = @{ File = 'explorer.exe'; Args = 'ms-settings:windowsupdate' }; Process = '^(ApplicationFrameHost|SystemSettings)$'; Title = '^설정$'; Maximize = $true; Steps = @(@{ Op = 'Sleep'; Ms = 3500 }; @{ Op = 'Mark'; Type = 'Text'; Name = '^(현재 최신 상태입니다|.*(업데이트를 사용할 수 있|다시 시작해야|설치 중|다운로드 중|보류 중|업데이트를 확인)).*'; Mark = $true; Read = '업데이트 상태'; Optional = $true }) }
        }
        'PC-12' {
            $r = Get-KisaReg $script:KisaWinlogon 'AutoAdminLogon'
            $list += New-KisaRegedit -KeyPath $script:KisaWinlogon -ValueName 'AutoAdminLogon' -Key 'autoadminlogon' -Label '레지스트리 Winlogon > AutoAdminLogon' -Exists $r.Exists -Kind $r.Kind
        }
        'PC-13' {
            $list += @{ Key = 'protectionupdates'; Label = 'Windows 보안 > 바이러스 및 위협 방지 > 보호 업데이트'; Launch = @{ File = 'explorer.exe'; Args = 'windowsdefender://threat/' }; Process = '^(ApplicationFrameHost|SecHealthUI)$'; Title = '^Windows 보안$'; Maximize = $true
                Steps = @(@{ Op = 'Sleep'; Ms = 2500 }; @{ Op = 'Invoke'; Type = 'Hyperlink'; Name = '^보호 업데이트$' }; @{ Op = 'Sleep'; Ms = 2000 }; @{ Op = 'Mark'; Type = 'Text'; Name = '^보안 인텔리전스 버전'; Mark = $true; Read = '보안 인텔리전스 버전'; Optional = $true }; @{ Op = 'Mark'; Type = 'Text'; Name = '^마지막 업데이트'; Mark = $true; Read = '마지막 업데이트'; Optional = $true }) }
        }
        'PC-14' {
            $list += @{ Key = 'realtime'; Label = 'Windows 보안 > 바이러스 및 위협 방지 설정 > 실시간 보호'; Launch = @{ File = 'explorer.exe'; Args = 'windowsdefender://threatsettings/' }; Process = '^(ApplicationFrameHost|SecHealthUI)$'; Title = '^Windows 보안$'; Maximize = $true
                Steps = @(@{ Op = 'Sleep'; Ms = 2500 }; @{ Op = 'Mark'; Type = 'Button'; Name = '^실시간 보호'; Mark = $true; Read = '실시간 보호'; Optional = $true }) }
        }
        'PC-15' {
            $list += @{ Key = 'firewall'; Label = '제어판 > Windows Defender 방화벽'; Launch = @{ File = 'control.exe'; Args = 'firewall.cpl' }; Process = '^explorer$'; Title = '^Windows Defender 방화벽$'; Maximize = $true; Steps = @(@{ Op = 'Sleep'; Ms = 2000 }) }
            $list += @{ Key = 'firewall-settings'; Label = 'Windows Defender 방화벽 > 설정 사용자 지정'; Launch = @{ File = 'control.exe'; Args = 'firewall.cpl' }; Process = '^explorer$'; Title = '^Windows Defender 방화벽$'; Maximize = $true
                Steps = @(@{ Op = 'Sleep'; Ms = 2000 }; @{ Op = 'Invoke'; Type = 'Hyperlink'; Name = '방화벽 설정 또는 해제' }; @{ Op = 'Sleep'; Ms = 2000 }
                    @{ Op = 'Mark'; Type = 'RadioButton'; Name = 'Windows Defender 방화벽 사용$'; Read = '방화벽 사용'; MarkIfSelected = $true; All = $true; Optional = $true }; @{ Op = 'Mark'; Type = 'RadioButton'; Name = 'Windows Defender 방화벽 사용 안 함'; Read = '방화벽 사용 안 함'; MarkIfSelected = $true; All = $true; Optional = $true }) }
        }
        'PC-16' {
            $list += @{ Key = 'screensaver'; Label = '화면 보호기 설정'; Launch = @{ File = 'control.exe'; Args = 'desk.cpl,,@screensaver' }; Process = '^rundll32$'; Title = '^화면 보호기 설정$'; KillProcess = $true
                Steps = @(@{ Op = 'Mark'; Type = 'ComboBox'; Name = '.*'; Mark = $true; Read = '화면 보호기'; Optional = $true }
                    @{ Op = 'Mark'; Type = 'Spinner'; Name = '.*'; Read = '대기(분)'; Optional = $true }
                    @{ Op = 'Mark'; Type = 'Edit'; Name = '^대기'; Mark = $true; Read = '대기'; Optional = $true }
                    @{ Op = 'Mark'; Type = 'CheckBox'; Name = '다시 시작할 때 로그온 화면 표시'; Mark = $true; Read = '다시 시작할 때 로그온 화면 표시'; Optional = $true }) }
        }
        'PC-17' {
            $list += New-KisaGpedit -Path @('컴퓨터 구성', '관리 템플릿', 'Windows 구성 요소', '자동 실행 정책') -Policy '자동 실행 끄기' -Key 'gpedit' -Label '그룹 정책 > Windows 구성 요소 > 자동 실행 정책 > 자동 실행 끄기' -Expect '사용'
            $list += @{ Key = 'autoplay'; Label = '제어판 > 하드웨어 및 소리 > 자동 실행'; Launch = @{ File = 'control.exe'; Args = '/name Microsoft.AutoPlay' }; Process = '^explorer$'; Title = '^자동 실행$'; Maximize = $true
                Steps = @(@{ Op = 'Sleep'; Ms = 2000 }; @{ Op = 'Mark'; Type = 'CheckBox'; Name = '모든 미디어 및 장치에 자동 실행 사용'; Mark = $true; Read = '모든 미디어 및 장치에 자동 실행 사용' }) }
        }
        'PC-18' {
            $list += New-KisaGpedit -Path @('컴퓨터 구성', '관리 템플릿', '시스템', '원격 지원') -Policy '원격 지원 제공 구성' -Key 'gpedit' -Label '그룹 정책 > 시스템 > 원격 지원 > 원격 지원 제공 구성' -Expect '사용 안 함'
            $list += New-KisaGpedit -Path @('컴퓨터 구성', '관리 템플릿', '시스템', '원격 지원') -Policy '요청된 원격 지원 구성' -Key 'gpedit-solicited' -Label '그룹 정책 > 시스템 > 원격 지원 > 요청된 원격 지원 구성' -Expect '사용 안 함'
        }
    }
    return $list
}

function New-KisaAccountTarget {
    param([string]$Name)
    $t = New-KisaMmc -Msc 'lusrmgr.msc' -Title '^lusrmgr' -Tree @('사용자') -Key "account-$Name" -Label "로컬 사용자 및 그룹 > 사용자 > $Name 속성"
    Add-KisaSteps $t @(
        @{ Op = 'Select'; Type = 'ListItem'; Name = "^$([regex]::Escape($Name))$"; Mark = $true }
        @{ Op = 'Keys'; Keys = '{ENTER}' }
        @{ Op = 'Dialog'; Process = '^mmc$'; Title = "^$([regex]::Escape($Name)) 속성$"; Place = $true }
        @{ Op = 'Mark'; Type = 'CheckBox'; Name = '^암호 사용 기간 제한 없음'; InDialog = $true; Mark = $true; Read = '암호 사용 기간 제한 없음' }
        @{ Op = 'Mark'; Type = 'CheckBox'; Name = '^계정 사용 안 함'; InDialog = $true; Mark = $true; Read = '계정 사용 안 함' })
}
