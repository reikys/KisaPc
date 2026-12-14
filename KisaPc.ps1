<#
.SYNOPSIS
  KISA 주요정보통신기반시설 PC 취약점(PC-01 ~ PC-18) 점검·조치 도구 v2.0.0

.DESCRIPTION
  Windows 10/11 PC 를 KISA 상세가이드 기준으로 점검(양호/취약)하고, 취약 항목을 조치합니다.
  조치 전 설정은 백업되며 메뉴 5(또는 -Mode Restore)로 되돌릴 수 있습니다.
  설정 화면(로컬 보안 정책, 그룹 정책 편집기, 레지스트리 편집기 등)을 캡처하여 증적으로 보고서에 첨부합니다.

.EXAMPLE
  .\KisaPc.ps1                                    # 메뉴(TUI)
  .\KisaPc.ps1 -Mode Check -Ids all               # 전체 점검(무인)
  .\KisaPc.ps1 -Mode Remediate -Ids 1,4,16        # 선택 항목 조치(무인)
  .\KisaPc.ps1 -Mode Restore -BackupPath '...\백업\백업_20261031-101010.json'
#>
[CmdletBinding()]
param(
    [ValidateSet('Tui', 'Check', 'Remediate', 'Restore', 'Capture')][string]$Mode = 'Tui',
    [string[]]$Ids = @('all'),
    [string]$OutputDirectory,
    [string]$ConfigPath,
    [string]$BackupPath,
    [string]$TargetUserSid,
    [switch]$NoCapture
)

$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
foreach ($f in @('Kisa.Core.ps1', 'Kisa.Items.ps1', 'Kisa.Items.Service.ps1', 'Kisa.Items.Security.ps1', 'Kisa.Evidence.ps1', 'Kisa.Evidence.Targets.ps1', 'Kisa.Engine.ps1', 'Kisa.Report.ps1')) {
    . (Join-Path $root "lib\$f")
}

function Read-KisaConfig {
    param([string]$Path)
    if (-not $Path) { $Path = Join-Path $root 'KisaPc.config.psd1' }
    if (-not (Test-Path -LiteralPath $Path)) { Write-KisaLog "설정 파일이 없어 기본값을 사용합니다: $Path" -Level Warn; return @{} }
    $cfg = Import-PowerShellDataFile -LiteralPath $Path
    return $cfg
}

function Write-KisaBanner {
    param($Run)
    Write-Host ''
    Write-Host ('=' * 74) -ForegroundColor Cyan
    Write-Host " KISA PC 취약점 점검·조치 도구 v$($script:KisaVersion)  (상세가이드 PC-01 ~ PC-18)" -ForegroundColor Cyan
    Write-Host " 제작: $($script:KisaVendor)" -ForegroundColor Cyan
    Write-Host " PC: $($Run.Computer)   대상 사용자: $($Run.User.Name)" -ForegroundColor Cyan
    Write-Host " 결과 폴더: $($Run.Dir)" -ForegroundColor Cyan
    Write-Host ('=' * 74) -ForegroundColor Cyan
}

function Write-KisaMenu {
    Write-Host ''
    Write-Host ' 1. 전체 점검            2. 선택 점검'
    Write-Host ' 8. 전체 점검(캡처 없음) 9. 선택 점검(캡처 없음)'
    Write-Host ' 3. 전체 조치            4. 선택 조치'
    Write-Host ' 5. 백업 복원            6. 설정 화면 캡처'
    Write-Host ' 7. 보고서 저장          0. 저장 후 종료'
    Write-Host (' ' + ('-' * 72))
}

function Read-KisaIds {
    param([string]$Prompt)
    $text = Read-Host $Prompt
    # 0 / b / 빈 값 = 뒤로 가기 (유효 항목은 1~18 이라 0 과 겹치지 않음). 빈 배열을 돌려주면 호출부가 메뉴로 복귀한다.
    if ([string]::IsNullOrWhiteSpace($text) -or $text.Trim() -in '0', 'b') { Write-Host ' 주 메뉴로 돌아갑니다.' -ForegroundColor Gray; return @() }
    return @(Resolve-KisaIds $text)
}

function Write-KisaSummary {
    param($Run, [string[]]$Ids)
    $sel = @($Run.Items.Values | Where-Object { $Ids -contains $_.Meta.Id -and $_.Current })
    $g = @($sel | Where-Object { $_.Current.Status -eq '양호' }).Count
    Write-Host ''
    Write-Host (" 결과: 양호 {0} / 취약 {1} (총 {2}개)" -f $g, ($sel.Count - $g), $sel.Count) -ForegroundColor White
}

function Save-KisaAll {
    param($Run)
    $path = Export-KisaReport -Run $Run
    Write-Host " 보고서: $path" -ForegroundColor Green
    return $path
}

function Find-KisaBackups {
    param([string]$OutputRoot)
    if (-not (Test-Path -LiteralPath $OutputRoot)) { return @() }
    @(Get-ChildItem -LiteralPath $OutputRoot -Recurse -Filter '백업_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
}

function Invoke-KisaTui {
    param($Run, [string]$OutputRoot)
    Write-KisaBanner $Run
    while ($true) {
        Write-KisaMenu
        $choice = (Read-Host ' 메뉴 번호를 입력하세요')
        if ($null -eq $choice) { Save-KisaAll $Run | Out-Null; return }
        $choice = $choice.Trim()
        try {
            switch ($choice) {
                { $_ -in '1', '2', '8', '9' } {
                    # 1·2: 점검 + 설정 화면 캡처, 8·9: 캡처 없이 점검만 (빠름)
                    $ids = if ($choice -in '1', '8') { Resolve-KisaIds 'all' } else { Read-KisaIds ' 점검할 항목 (예: 1,3,5-8 / 뒤로: 0)' }
                    if (-not $ids) { break }
                    $cap = ($choice -in '1', '2') -and $Run.Capture
                    if (-not $cap) { Write-Host ' 화면 캡처 없이 점검합니다.' -ForegroundColor Gray }
                    Invoke-KisaCheck -Run $Run -Ids $ids -Capture:$cap; Write-KisaSummary $Run $ids; Save-KisaAll $Run | Out-Null
                }
                { $_ -in '3', '4' } {
                    $ids = if ($choice -eq '3') { Resolve-KisaIds 'all' } else { Read-KisaIds ' 조치할 항목 (예: 1,12,16 / 뒤로: 0)' }
                    if (-not $ids) { break }
                    Write-Host ' 조치는 Windows 설정을 변경합니다. 변경 전 설정은 백업되어 메뉴 5로 복원할 수 있습니다.' -ForegroundColor Yellow
                    Write-Host ' (상용 메신저 삭제, NTFS 변환, Defender 업데이트는 복원되지 않습니다.)' -ForegroundColor Yellow
                    $ok = Read-Host ' 진행하시겠습니까? (Y/N)'
                    if ($ok -notmatch '^[Yy]') { Write-Host ' 조치를 취소했습니다.'; break }
                    foreach ($id in $ids) { [void](Invoke-KisaRemediateItem -Run $Run -Id $id) }
                    Write-KisaSummary $Run $ids
                    Write-Host " 백업 파일: $($Run.BackupFile)" -ForegroundColor Gray
                    Save-KisaAll $Run | Out-Null
                }
                '5' {
                    $list = @(Find-KisaBackups $OutputRoot)
                    if ($list.Count) {
                        Write-Host ' 백업 파일 목록 (최근 순):'
                        for ($i = 0; $i -lt [Math]::Min($list.Count, 15); $i++) { Write-Host ("  {0,2}. {1}  ({2:yyyy-MM-dd HH:mm})" -f ($i + 1), $list[$i].FullName, $list[$i].LastWriteTime) }
                    } else { Write-Host ' 결과 폴더에서 백업 파일을 찾지 못했습니다.' }
                    $sel = Read-Host ' 복원할 백업 번호 또는 파일 전체 경로 (취소: 빈 값)'
                    if ([string]::IsNullOrWhiteSpace($sel)) { Write-Host ' 복원을 취소했습니다.'; break }
                    $path = if ($sel -match '^\d+$' -and [int]$sel -ge 1 -and [int]$sel -le $list.Count) { $list[[int]$sel - 1].FullName } else { $sel.Trim('"') }
                    $ok = Read-Host " '$path' 의 설정으로 복원합니다. 진행하시겠습니까? (Y/N)"
                    if ($ok -notmatch '^[Yy]') { Write-Host ' 복원을 취소했습니다.'; break }
                    $restored = @(Restore-KisaBackup -Run $Run -Path $path)
                    if ($restored.Count) { Write-Host ' 복원 후 재점검:'; Invoke-KisaCheck -Run $Run -Ids $restored; Write-KisaSummary $Run $restored }
                    Save-KisaAll $Run | Out-Null
                }
                '6' {
                    $ids = Read-KisaIds ' 캡처할 항목 (예: 12,16 또는 all / 뒤로: 0)'
                    if (-not $ids) { break }
                    foreach ($id in $ids) { [void](Invoke-KisaCheckItem $Run $id); (Get-KisaItemEntry $Run $id).Check = (Get-KisaItemEntry $Run $id).Current; Invoke-KisaCapture -Run $Run -Id $id -Stage '점검' }
                    Save-KisaAll $Run | Out-Null
                }
                '7' { Save-KisaAll $Run | Out-Null }
                '0' { Save-KisaAll $Run | Out-Null; Write-Host " 종료합니다. 결과 폴더: $($Run.Dir)" -ForegroundColor Green; return }
                default { Write-Host ' 입력 오류: 0~9 중 하나를 입력하세요.' -ForegroundColor Yellow }
            }
        } catch {
            Write-Host " 오류: $($_.Exception.Message)" -ForegroundColor Red
            Write-KisaLog "메뉴 $choice 처리 오류: $($_.Exception.Message) $($_.ScriptStackTrace)" -Level Error -NoConsole
        }
    }
}

# ---------------------------------------------------------------- 시작
if (-not (Test-KisaAdmin)) {
    Write-Host '관리자 권한이 필요합니다. 실행.cmd 를 마우스 오른쪽 단추로 클릭하여 "관리자 권한으로 실행" 하십시오.' -ForegroundColor Red
    exit 2
}
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root '결과' }
$config = Read-KisaConfig $ConfigPath
$run = New-KisaRun -OutputRoot $OutputDirectory -Config $config -TargetSid $TargetUserSid -NoCapture:$NoCapture
$exit = 0
try {
    switch ($Mode) {
        'Tui' { Invoke-KisaTui -Run $run -OutputRoot $OutputDirectory }
        'Check' {
            Write-KisaBanner $run
            $list = @(Resolve-KisaIds ($Ids -join ','))
            Invoke-KisaCheck -Run $run -Ids $list -Capture:(-not $NoCapture)
            Write-KisaSummary $run $list
        }
        'Capture' {
            Write-KisaBanner $run
            foreach ($id in @(Resolve-KisaIds ($Ids -join ','))) { [void](Invoke-KisaCheckItem $run $id); (Get-KisaItemEntry $run $id).Check = (Get-KisaItemEntry $run $id).Current; Invoke-KisaCapture -Run $run -Id $id -Stage '점검' }
        }
        'Remediate' {
            Write-KisaBanner $run
            $list = @(Resolve-KisaIds ($Ids -join ','))
            foreach ($id in $list) { [void](Invoke-KisaRemediateItem -Run $run -Id $id) }
            Write-KisaSummary $run $list
            Write-Host " 백업 파일: $($run.BackupFile)"
        }
        'Restore' {
            Write-KisaBanner $run
            if (-not $BackupPath) { throw '-BackupPath 에 복원할 백업 파일 경로를 지정하십시오.' }
            $restored = @(Restore-KisaBackup -Run $run -Path $BackupPath)
            if ($restored.Count) { Invoke-KisaCheck -Run $run -Ids $restored }
        }
    }
} catch {
    Add-KisaRunError $run '-' '실행' $_.Exception.Message
    Write-KisaLog $_.ScriptStackTrace -Level Error -NoConsole
    $exit = 1
} finally {
    if ($Mode -ne 'Tui') { try { Save-KisaAll $run | Out-Null } catch { Write-Host "보고서 저장 실패: $($_.Exception.Message)" -ForegroundColor Red; $exit = 1 } }
}
if ($run.Errors.Count -and $exit -eq 0) { $exit = 1 }
exit $exit
