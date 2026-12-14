# KisaPc v2.0.0 - 화면 캡처 작업자(별도 프로세스)
# 본 도구는 화면 캡처를 이 작업자 프로세스로 분리 실행하고 시간 제한을 둡니다.
# 예상하지 못한 대화 상자 등으로 화면 조작이 멈추더라도 점검·조치가 중단되지 않게 하기 위함입니다.
param([Parameter(Mandatory)][string]$TargetFile, [Parameter(Mandatory)][string]$ResultFile, [Parameter(Mandatory)][string]$ImagePath, [string]$Caption, [string]$LogPath)
$ErrorActionPreference = 'Stop'
$lib = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $lib 'Kisa.Core.ps1')
. (Join-Path $lib 'Kisa.Evidence.ps1')
if ($LogPath) { $script:KisaLogPath = $LogPath }
$result = [ordered]@{ Ok = $false; Values = $null; Error = $null; Pid = $PID }
try {
    $target = Get-Content -LiteralPath $TargetFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $r = Invoke-KisaEvidenceTarget -Target $target -Path $ImagePath -Caption $Caption
    $result.Ok = $true; $result.Values = $r.Values
} catch {
    $result.Error = $_.Exception.Message
}
[IO.File]::WriteAllText($ResultFile, (ConvertTo-Json -InputObject $result -Depth 6), (New-Object Text.UTF8Encoding $true))
