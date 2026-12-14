# KisaPc v2.0.0 - 보고서 (HTML / JSON / CSV)

function ConvertTo-KisaHtml { param($Text) [Net.WebUtility]::HtmlEncode([string]$Text) }

function Get-KisaFinalStatus {
    param($Entry)
    if ($Entry.Current) { return $Entry.Current.Status }
    return '미점검'
}

function Export-KisaReport {
    param([Parameter(Mandatory)]$Run)
    $h = { param($t) ConvertTo-KisaHtml $t }
    $entries = @($Run.Items.Values | Sort-Object { $_.Meta.Id })
    $good = @($entries | Where-Object { (Get-KisaFinalStatus $_) -eq '양호' }).Count
    $bad = @($entries | Where-Object { (Get-KisaFinalStatus $_) -eq '취약' }).Count
    $initialBad = @($entries | Where-Object { ($_.Remediation -and $_.Remediation.Before.Status -eq '취약') -or (-not $_.Remediation -and $_.Check -and $_.Check.Status -eq '취약') }).Count
    $sb = New-Object Text.StringBuilder
    $css = @'
body{font-family:'Malgun Gothic','맑은 고딕',sans-serif;margin:0;background:#f4f6f8;color:#1d2733}
header{background:#12355b;color:#fff;padding:22px 32px}header h1{margin:0 0 6px;font-size:22px}header p{margin:2px 0;font-size:13px;opacity:.9}
main{padding:20px 32px;max-width:1500px}section{background:#fff;border:1px solid #dde3ea;border-radius:8px;margin:0 0 18px;padding:16px 20px}
h2{font-size:17px;margin:0 0 12px;color:#12355b}h3{font-size:15px;margin:0}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #dde3ea;padding:6px 8px;text-align:left;vertical-align:top}th{background:#eef2f6}
.ok{color:#0a7a32;font-weight:bold}.ng{color:#c0221b;font-weight:bold}.na{color:#666}
.badge{display:inline-block;padding:2px 10px;border-radius:10px;font-size:12px;font-weight:bold;color:#fff}.b-ok{background:#1e8e4a}.b-ng{background:#c62828}.b-na{background:#7a8691}
.cards{display:flex;gap:14px;flex-wrap:wrap}.card{flex:1;min-width:150px;background:#f7f9fb;border:1px solid #dde3ea;border-radius:8px;padding:12px 16px}.card b{display:block;font-size:24px}
.item-head{display:flex;align-items:center;gap:10px;margin-bottom:10px}.crit{font-size:12.5px;margin:6px 0 10px;line-height:1.6}.crit span{font-weight:bold}
.shots{display:flex;flex-wrap:wrap;gap:12px;margin-top:10px}.shot{border:1px solid #dde3ea;border-radius:6px;padding:6px;background:#fafbfc;max-width:48%}.shot img{max-width:100%;max-height:520px;display:block;cursor:zoom-in}.shot p{margin:4px 0 0;font-size:12px}
ul{margin:4px 0 0 18px;padding:0;font-size:12.5px}.err{color:#c0221b}small{color:#5b6773}
.brand{display:flex;justify-content:space-between;align-items:center;background:#fff;padding:10px 32px;border-bottom:1px solid #dde3ea}.brand-logo{height:30px}.brand-name{font-size:13px;color:#333}
@media print{body{background:#fff}section{break-inside:avoid}.shot{max-width:100%}}
'@
    # 제작사 로고: 보고서 파일 하나만 옮겨도 보이도록 이미지를 내장(파일이 없으면 이름만 표시)
    $logoHtml = ''
    $logoFile = Join-Path (Split-Path -Parent $PSScriptRoot) 'assets\seam_logo_report.png'
    if (Test-Path -LiteralPath $logoFile) { try { $logoHtml = "<img class=`"brand-logo`" src=`"data:image/png;base64,$([Convert]::ToBase64String([IO.File]::ReadAllBytes($logoFile)))`" alt=`"SEAM`">" } catch { } }
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>KISA PC 취약점 점검 보고서</title>')
    [void]$sb.AppendLine("<style>$css</style></head><body>")
    [void]$sb.AppendLine("<div class=`"brand`"><span>$logoHtml</span><span class=`"brand-name`">$(& $h $script:KisaVendor)</span></div>")
    [void]$sb.AppendLine("<header><h1>KISA PC 취약점 점검·조치 보고서</h1><p>기준: 2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 07. PC (PC-01 ~ PC-18)</p>")
    [void]$sb.AppendLine("<p>PC: $(& $h $Run.Computer) · OS: $(& $h $Run.Os) · 대상 사용자: $(& $h $Run.User.Name) · 실행 계정: $(& $h $Run.Executor) · 실행: $(& $h $Run.StartedAt) · 도구: KisaPc $(& $h $Run.Version)</p></header><main>")
    [void]$sb.AppendLine("<section><h2>요약</h2><div class='cards'><div class='card'>점검 항목<b>$($entries.Count)</b></div><div class='card'>현재 양호<b class='ok'>$good</b></div><div class='card'>현재 취약<b class='ng'>$bad</b></div><div class='card'>최초 점검 취약<b>$initialBad</b></div><div class='card'>오류<b class='$(if ($Run.Errors.Count) {'ng'} else {'ok'})'>$($Run.Errors.Count)</b></div></div>")
    [void]$sb.AppendLine("<table style='margin-top:14px'><tr><th>코드</th><th>분류</th><th>중요도</th><th>점검 항목</th><th>점검 결과</th><th>조치</th><th>현재 결과</th></tr>")
    foreach ($e in $entries) {
        $first = if ($e.Remediation) { $e.Remediation.Before.Status } elseif ($e.Check) { $e.Check.Status } else { '-' }
        $final = Get-KisaFinalStatus $e
        $rem = if ($e.Remediation) { $e.Remediation.Status } else { '-' }
        $cls = { param($s) if ($s -eq '양호') { 'ok' } elseif ($s -eq '취약') { 'ng' } else { 'na' } }
        [void]$sb.AppendLine("<tr><td><a href='#$($e.Meta.Id)'>$($e.Meta.Id)</a></td><td>$(& $h $e.Meta.Category)</td><td>$($e.Meta.Severity)</td><td>$(& $h $e.Meta.Title)</td><td class='$(& $cls $first)'>$first</td><td>$(& $h $rem)</td><td class='$(& $cls $final)'>$final</td></tr>")
    }
    [void]$sb.AppendLine('</table></section>')
    foreach ($e in $entries) {
        $m = $e.Meta; $final = Get-KisaFinalStatus $e
        $badge = if ($final -eq '양호') { 'b-ok' } elseif ($final -eq '취약') { 'b-ng' } else { 'b-na' }
        [void]$sb.AppendLine("<section id='$($m.Id)'><div class='item-head'><span class='badge $badge'>$final</span><h3>$($m.Id) $(& $h $m.Title) <small>($(& $h $m.Category) · 중요도 $($m.Severity) · 가이드 $($m.Pages)쪽)</small></h3></div>")
        [void]$sb.AppendLine("<div class='crit'><span class='ok'>양호</span>: $(& $h $m.Good)<br><span class='ng'>취약</span>: $(& $h $m.Bad)<br><span>조치 방법</span>: $(& $h $m.Action)</div>")
        $res = $e.Current
        if ($res) {
            [void]$sb.AppendLine("<table><tr><th style='width:24%'>세부 점검</th><th style='width:24%'>양호 기준</th><th>현재 설정(점검 시각 $(& $h $res.CheckedAt))</th><th style='width:60px'>판정</th></tr>")
            foreach ($c in $res.Checks) { [void]$sb.AppendLine("<tr><td>$(& $h $c.Name)</td><td>$(& $h $c.Criterion)</td><td>$(& $h $c.Actual)</td><td class='$(if ($c.Pass) {'ok'} else {'ng'})'>$(if ($c.Pass) {'충족'} else {'미충족'})</td></tr>") }
            [void]$sb.AppendLine('</table>')
            if (@($res.Notes).Count) { [void]$sb.AppendLine('<ul>' + ((@($res.Notes) | ForEach-Object { "<li>$(& $h $_)</li>" }) -join '') + '</ul>') }
        }
        if ($e.Remediation) {
            $r = $e.Remediation
            [void]$sb.AppendLine("<p style='font-size:13px;margin:10px 0 2px'><b>조치 결과: $(& $h $r.Status)</b> ($(& $h $r.At)) · 조치 전 $($r.Before.Status) → 조치 후 $($r.After.Status)</p>")
            if (@($r.Actions).Count) { [void]$sb.AppendLine('<ul>' + ((@($r.Actions) | ForEach-Object { "<li>$(& $h $_)</li>" }) -join '') + '</ul>') }
            if ($r.Error) { [void]$sb.AppendLine("<p class='err'>오류: $(& $h $r.Error)</p>") }
        }
        $shots = @($Run.Evidence.ToArray() | Where-Object { $_.Id -eq $m.Id })
        if ($shots.Count) {
            [void]$sb.AppendLine("<div class='shots'>")
            foreach ($s in $shots) {
                $stage = if ($s.Stage -eq '점검' -and $e.Remediation -and $e.Remediation.BeforeFromCheck) { '점검(조치 전)' } else { $s.Stage }
                $vals = ''
                if ($s.Values -and @($s.Values.Keys).Count) { $joined = (@($s.Values.Keys) | ForEach-Object { & $h "$_ = $($s.Values[$_])" }) -join ' / '; $vals = "<br><small>화면 표시값: $joined</small>" }
                if ($s.Ok) { [void]$sb.AppendLine("<div class='shot'><a href='$($s.File)' target='_blank'><img src='$($s.File)' alt='$(& $h $s.Label)'></a><p><b>[$(& $h $stage)]</b> $(& $h $s.Label) <small>$(& $h $s.At)</small>$vals</p></div>") }
                else { [void]$sb.AppendLine("<div class='shot'><p class='err'><b>[$(& $h $stage)]</b> $(& $h $s.Label) 캡처 실패: $(& $h $s.Error)</p></div>") }
            }
            [void]$sb.AppendLine('</div>')
        }
        [void]$sb.AppendLine('</section>')
    }
    if ($Run.Restores.Count) {
        [void]$sb.AppendLine("<section><h2>백업 복원 기록</h2><table><tr><th>코드</th><th>시각</th><th>복원 내용</th><th>결과</th></tr>")
        foreach ($r in $Run.Restores.ToArray()) { [void]$sb.AppendLine("<tr><td>$($r.Id)</td><td>$(& $h $r.At)</td><td>$((@($r.Actions) | ForEach-Object { & $h $_ }) -join '<br>')</td><td class='$(if ($r.Error) {'ng'} else {'ok'})'>$(if ($r.Error) { & $h $r.Error } else { '완료' })</td></tr>") }
        [void]$sb.AppendLine('</table></section>')
    }
    [void]$sb.AppendLine("<section><h2>실행 오류</h2>")
    if ($Run.Errors.Count) {
        [void]$sb.AppendLine('<table><tr><th>코드</th><th>단계</th><th>시각</th><th>내용</th></tr>')
        foreach ($x in $Run.Errors.ToArray()) { [void]$sb.AppendLine("<tr><td>$($x.Id)</td><td>$(& $h $x.Phase)</td><td>$(& $h $x.At)</td><td class='err'>$(& $h $x.Message)</td></tr>") }
        [void]$sb.AppendLine('</table>')
    } else { [void]$sb.AppendLine('<p class="ok">실행 오류 없음</p>') }
    [void]$sb.AppendLine("</section><p><small>판정은 가이드의 양호/취약 두 가지 기준만 사용합니다. 세부 점검 중 하나라도 미충족이면 취약입니다. 백업 파일: $(& $h $Run.BackupFile)<br>제작: $(& $h $script:KisaVendor) · KisaPc $(& $h $Run.Version)</small></p></main></body></html>")
    $html = Join-Path $Run.Dir '점검보고서.html'
    [IO.File]::WriteAllText($html, $sb.ToString(), (New-Object Text.UTF8Encoding $true))

    $doc = [ordered]@{ Tool = "KisaPc $($Run.Version)"; RunId = $Run.Id; Computer = $Run.Computer; Os = $Run.Os; User = $Run.User.Name; UserSid = $Run.User.Sid; Executor = $Run.Executor; StartedAt = $Run.StartedAt; SavedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Items = @($entries | ForEach-Object { [ordered]@{ Id = $_.Meta.Id; Title = $_.Meta.Title; Severity = $_.Meta.Severity; Status = (Get-KisaFinalStatus $_); Check = $_.Check; Current = $_.Current; Remediation = $_.Remediation } })
        Evidence = $Run.Evidence.ToArray(); Restores = $Run.Restores.ToArray(); Errors = $Run.Errors.ToArray() }
    [IO.File]::WriteAllText((Join-Path $Run.Dir '점검결과.json'), (ConvertTo-Json -InputObject $doc -Depth 8), (New-Object Text.UTF8Encoding $true))

    $csv = @($entries | ForEach-Object {
        [pscustomobject]@{ '코드' = $_.Meta.Id; '분류' = $_.Meta.Category; '중요도' = $_.Meta.Severity; '점검 항목' = $_.Meta.Title
            '점검 결과' = $(if ($_.Remediation) { $_.Remediation.Before.Status } elseif ($_.Check) { $_.Check.Status } else { '' })
            '조치' = $(if ($_.Remediation) { $_.Remediation.Status } else { '' }); '현재 결과' = (Get-KisaFinalStatus $_)
            '미충족 세부 항목' = $(if ($_.Current) { (@($_.Current.Checks | Where-Object { -not $_.Pass }) | ForEach-Object { "$($_.Name): $($_.Actual)" }) -join ' / ' } else { '' }) }
    })
    $csvPath = Join-Path $Run.Dir '점검결과.csv'
    $csvText = ($csv | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
    [IO.File]::WriteAllText($csvPath, $csvText, (New-Object Text.UTF8Encoding $true))
    return $html
}
