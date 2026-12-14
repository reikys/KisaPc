@{
    # ------------------------------------------------------------------
    # KisaPc v2.0.0 기관 설정 파일
    # 이 파일은 실행 폴더에 두며, 기관 상황에 맞게 값을 수정한 뒤 배포합니다.
    # ------------------------------------------------------------------

    # [PC-10, PC-11, PC-17] 판단 기준의 "내부적으로 관리 절차를 수립하여 이행"
    # PC 설정으로 확인할 수 없는 조건이므로 기관이 직접 선언합니다.
    #   $true  = 관리 절차를 수립하여 이행 중 (판정에 '충족'으로 반영)
    #   $false = 미수립 또는 미이행 (해당 항목은 취약으로 판정)
    #   $null  = 미선언(기본). 판정에 반영하지 않고 기술 점검만으로 판정하며, 결과에 기관이 별도로 확인하라는 안내를 남깁니다.
    ProcedureEstablished = @{
        'PC-10' = $null   # 보안 패치(HOT FIX) 관리 절차
        'PC-11' = $null   # OS 빌드(업데이트) 관리 절차
        'PC-17' = $null   # 이동식 미디어 관리 절차
    }

    # [PC-04] 업무상 꼭 필요한 일반 공유 폴더에 부여할 계정 권한.
    # Everyone 권한을 제거한 뒤 아래 계정에만 권한을 부여합니다. Right 는 Read 또는 Change.
    # 예) ShareAccessGrants = @{ 'Share_Test' = @( @{ Account = 'KISA-PC\user1'; Right = 'Change' } ) }
    # 지정하지 않은 공유에서 Everyone 제거 후 남는 권한이 없으면 Administrators 모든 권한을 부여합니다.
    ShareAccessGrants = @{ }

    # [PC-04] 불필요한 일반 공유 이름. 자동 삭제하지 않고 취약으로 표시 + 수동 조치(담당자가 직접 공유 중지) 안내. 기본 공유(C$, ADMIN$ 등)는 항상 제거합니다.
    RemoveShares = @()

    # [PC-05] 업무상 필요하여 "불필요한 서비스"에서 제외할 서비스 이름(예: 'Spooler').
    ServiceExclusions = @()

    # [PC-06] 상용 메신저 탐지 패턴(설치 프로그램 표시 이름 또는 스토어 앱 이름, 정규식).
    MessengerPatterns = @(
        'KakaoTalk', '카카오톡', 'NateOn', '네이트온', 'Skype',
        '(?-i)^LINE( \d|$)', 'Telegram', 'WhatsApp', 'WeChat', '위챗',
        'Discord', '(?-i)^Signal( \d|$)', 'Viber', 'Facebook Messenger'
    )
    # [PC-06] 기관이 인가한 메신저(표시 이름 정규식). 일치하는 제품은 비인가 메신저로 보지 않습니다.
    AuthorizedMessengers = @()

    # [PC-10, PC-11] Windows Update(또는 WSUS) 온라인 조회. 폐쇄망에서 조회가 불가하면
    # 아래 수명 주기 기준표와 관리 절차 선언으로 판정합니다.
    #   'Auto' = 조회 시도(실패 시 기준표 사용), 'Skip' = 조회하지 않음
    UpdateSearch = 'Auto'
    UpdateSearchTimeoutSeconds = 120

    # [PC-11] Windows 수명 주기 기준표 (출처: learn.microsoft.com/windows/release-health, 2026-10-31 확인)
    # LatestSecurityUbr: 기준일 현재 최신 월간 보안 업데이트(B 릴리스)의 OS 빌드 수정 번호.
    # 새 보안 업데이트가 나오면 기관에서 이 표를 갱신합니다.
    LifecycleTableDate = '2026-10-31'
    WindowsLifecycle = @(
        @{ Product = 'Windows 11'; Version = '26H2'; Build = 26300; EndHomePro = '2028-10-10'; EndEnterprise = '2029-10-09'; LatestSecurityUbr = 9974 }   # 9974 = 2026-11 보안 업데이트 KB5132061 (2026-11-12 Windows Update 실측)
        @{ Product = 'Windows 11'; Version = '26H1'; Build = 28000; EndHomePro = '2028-03-14'; EndEnterprise = '2029-03-13'; LatestSecurityUbr = 0 }
        @{ Product = 'Windows 11'; Version = '25H2'; Build = 26200; EndHomePro = '2027-10-12'; EndEnterprise = '2028-10-10'; LatestSecurityUbr = 9711 }
        @{ Product = 'Windows 11'; Version = '24H2'; Build = 26100; EndHomePro = '2026-10-13'; EndEnterprise = '2027-10-12'; LatestSecurityUbr = 9711 }
        @{ Product = 'Windows 11'; Version = '23H2'; Build = 22631; EndHomePro = '2025-11-11'; EndEnterprise = '2026-11-10'; LatestSecurityUbr = 0 }
        @{ Product = 'Windows 11'; Version = '22H2'; Build = 22621; EndHomePro = '2024-10-08'; EndEnterprise = '2025-10-14'; LatestSecurityUbr = 0 }
        @{ Product = 'Windows 11'; Version = '21H2'; Build = 22000; EndHomePro = '2023-10-10'; EndEnterprise = '2024-10-08'; LatestSecurityUbr = 0 }
        @{ Product = 'Windows 10'; Version = '22H2'; Build = 19045; EndHomePro = '2025-10-14'; EndEnterprise = '2025-10-14'; LatestSecurityUbr = 0 }
    )
    # LTSC(장기 서비스 채널, EditionID 가 EnterpriseS / IoTEnterpriseS) 기준표
    WindowsLifecycleLtsc = @(
        @{ Product = 'Windows 11 LTSC 2024'; Build = 26100; EndLtsc = '2029-10-09'; EndIoTLtsc = '2034-10-10' }
        @{ Product = 'Windows 10 LTSC 2021'; Build = 19044; EndLtsc = '2027-01-12'; EndIoTLtsc = '2032-01-13' }
        @{ Product = 'Windows 10 LTSC 2019'; Build = 17763; EndLtsc = '2029-01-09'; EndIoTLtsc = '2029-01-09' }
        @{ Product = 'Windows 10 LTSB 2016'; Build = 14393; EndLtsc = '2026-10-13'; EndIoTLtsc = '2026-10-13' }
    )
}
