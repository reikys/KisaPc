# KisaPc v2.0.0 - 설정 화면 증적 캡처 (UI Automation)
# 가이드 "점검 및 조치 사례"의 화면(로컬 보안 정책, 그룹 정책 편집기, 레지스트리 편집기, 서비스,
# 공유 폴더, 화면 보호기 등)을 열고 해당 항목을 선택·표시한 뒤 화면을 PNG로 저장합니다.
# 화면에 표시된 값은 UI Automation 으로 읽어 기록하며(GuiValues), 설정값과 화면 표시의 일치를 확인합니다.

function Initialize-KisaUiNative {
    if ('Kisa.Win32' -as [type]) { return }
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing, System.Windows.Forms
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace Kisa {
    public static class Win32 {
        [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
        [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
        [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
        [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
        [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
        [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
        [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
        [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr h, uint cmd);
        [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
        [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint a, uint b, bool attach);
        [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
        [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
        [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
        [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
        [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
        [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
        [DllImport("user32.dll")] public static extern void mouse_event(uint flags, int dx, int dy, uint data, UIntPtr extra);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
        public delegate bool EnumProc(IntPtr h, IntPtr l);
        [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
        [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int attr, out RECT r, int size);
        [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
        public static RECT Bounds(IntPtr h) {
            RECT r;
            if (DwmGetWindowAttribute(h, 9, out r, Marshal.SizeOf(typeof(RECT))) != 0) GetWindowRect(h, out r);
            return r;
        }
        public static bool ForceForeground(IntPtr h) {
            if (IsIconic(h)) ShowWindow(h, 9);
            IntPtr fg = GetForegroundWindow();
            if (fg == h) return true;
            uint pid; uint fgThread = GetWindowThreadProcessId(fg, out pid);
            uint me = GetCurrentThreadId();
            bool attached = fgThread != me && AttachThreadInput(me, fgThread, true);
            keybd_event(0x12, 0, 0, UIntPtr.Zero); keybd_event(0x12, 0, 2, UIntPtr.Zero);
            BringWindowToTop(h); bool ok = SetForegroundWindow(h);
            if (attached) AttachThreadInput(me, fgThread, false);
            return ok || GetForegroundWindow() == h;
        }
        public static System.Collections.Generic.List<IntPtr> TopWindows(uint pid) {
            var list = new System.Collections.Generic.List<IntPtr>();
            EnumWindows(delegate (IntPtr h, IntPtr l) { uint p; GetWindowThreadProcessId(h, out p); if (p == pid && IsWindowVisible(h)) list.Add(h); return true; }, IntPtr.Zero);
            return list;
        }
        [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr l);
        public static IntPtr FindChildByClass(IntPtr parent, string cls) {
            IntPtr found = IntPtr.Zero;
            EnumChildWindows(parent, delegate (IntPtr h, IntPtr l) { if (IsWindowVisible(h) && Class(h) == cls) { found = h; return false; } return true; }, IntPtr.Zero);
            return found;
        }
        public static string Text(IntPtr h) { var sb = new StringBuilder(512); GetWindowText(h, sb, 512); return sb.ToString(); }
        public static string Class(IntPtr h) { var sb = new StringBuilder(256); GetClassName(h, sb, 256); return sb.ToString(); }
    }
}
'@
    [void][Kisa.Win32]::SetProcessDPIAware()
}

#region UI Automation 기본 동작
$script:KisaUia = $null
function Get-KisaUiaTypes {
    if (-not $script:KisaUia) {
        Initialize-KisaUiNative
        $script:KisaUia = @{
            Root = [Windows.Automation.AutomationElement]::RootElement
            Types = @{
                TreeItem = [Windows.Automation.ControlType]::TreeItem; ListItem = [Windows.Automation.ControlType]::ListItem
                Button = [Windows.Automation.ControlType]::Button; Hyperlink = [Windows.Automation.ControlType]::Hyperlink
                TabItem = [Windows.Automation.ControlType]::TabItem; CheckBox = [Windows.Automation.ControlType]::CheckBox
                RadioButton = [Windows.Automation.ControlType]::RadioButton; ComboBox = [Windows.Automation.ControlType]::ComboBox
                Edit = [Windows.Automation.ControlType]::Edit; Text = [Windows.Automation.ControlType]::Text
                Window = [Windows.Automation.ControlType]::Window; Group = [Windows.Automation.ControlType]::Group
                DataItem = [Windows.Automation.ControlType]::DataItem; List = [Windows.Automation.ControlType]::List
                Pane = [Windows.Automation.ControlType]::Pane; Custom = [Windows.Automation.ControlType]::Custom
                MenuItem = [Windows.Automation.ControlType]::MenuItem; Spinner = [Windows.Automation.ControlType]::Spinner
                Document = [Windows.Automation.ControlType]::Document; Header = [Windows.Automation.ControlType]::Header
                HeaderItem = [Windows.Automation.ControlType]::HeaderItem
            }
        }
    }
    return $script:KisaUia
}

function Find-KisaUi {
    # Root 아래에서 컨트롤 형식·이름(정규식)이 일치하는 요소를 찾습니다(최대 대기 TimeoutMs).
    param([Parameter(Mandatory)]$Root, [string]$Type, [string]$Name, [string]$AutomationId, [int]$TimeoutMs = 8000, [switch]$All, [switch]$Children)
    $u = Get-KisaUiaTypes
    $cond = [Windows.Automation.Condition]::TrueCondition
    if ($Type) { $cond = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, $u.Types[$Type]) }
    if ($AutomationId) { $cond = New-Object Windows.Automation.AndCondition($cond, (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::AutomationIdProperty, $AutomationId))) }
    # 정확한 이름(^...$, 정규식 특수문자 없음)이면 UI Automation 조건으로 직접 검색(빠름)
    if ($Name -and $Name -match '^\^(.+)\$$') {
        $literal = $Matches[1] -replace '\\(.)', '$1'
        if ($Matches[1] -notmatch '(?<!\\)[\[\]\(\)\|\*\+\?\{\}\.]') {
            $cond = New-Object Windows.Automation.AndCondition($cond, (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::NameProperty, $literal)))
            $Name = $null
        }
    }
    $scope = if ($Children) { [Windows.Automation.TreeScope]::Children } else { [Windows.Automation.TreeScope]::Descendants }
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    do {
        $found = @()
        try {
            foreach ($e in $Root.FindAll($scope, $cond)) {
                $n = $null; try { $n = $e.Current.Name } catch { continue }
                if (-not $Name -or ($n -match $Name)) { $found += $e; if (-not $All) { break } }
            }
        } catch { }
        if ($found.Count) { if ($All) { return $found } else { return $found[0] } }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($All) { return @() }
    return $null
}

function Get-KisaUiPattern {
    param($Element, [string]$Pattern)
    $p = $null
    $id = switch ($Pattern) {
        'ExpandCollapse' { [Windows.Automation.ExpandCollapsePattern]::Pattern } 'SelectionItem' { [Windows.Automation.SelectionItemPattern]::Pattern }
        'Invoke' { [Windows.Automation.InvokePattern]::Pattern } 'Toggle' { [Windows.Automation.TogglePattern]::Pattern }
        'Value' { [Windows.Automation.ValuePattern]::Pattern } 'ScrollItem' { [Windows.Automation.ScrollItemPattern]::Pattern }
        'Window' { [Windows.Automation.WindowPattern]::Pattern } 'Selection' { [Windows.Automation.SelectionPattern]::Pattern }
        'LegacyIAccessible' { [Windows.Automation.LegacyIAccessiblePattern]::Pattern } 'GridItem' { [Windows.Automation.GridItemPattern]::Pattern }
        'RangeValue' { [Windows.Automation.RangeValuePattern]::Pattern }
    }
    if ($Element.TryGetCurrentPattern($id, [ref]$p)) { return $p }
    return $null
}

function Get-KisaUiRect {
    param($Element)
    $r = $Element.Current.BoundingRectangle
    if ($r.IsEmpty) { return $null }
    return New-Object Drawing.Rectangle ([int]$r.X), ([int]$r.Y), ([int]$r.Width), ([int]$r.Height)
}

function Invoke-KisaUiClick {
    param($Element, [switch]$Double, [switch]$Right)
    $r = Get-KisaUiRect $Element
    if (-not $r) { throw "클릭할 위치를 확인할 수 없습니다: $($Element.Current.Name)" }
    $x = $r.X + [int]($r.Width / 2); $y = $r.Y + [int]($r.Height / 2)
    [void][Kisa.Win32]::SetCursorPos($x, $y); Start-Sleep -Milliseconds 80
    $down = 0x2; $up = 0x4; if ($Right) { $down = 0x8; $up = 0x10 }
    $n = if ($Double) { 2 } else { 1 }
    for ($i = 0; $i -lt $n; $i++) { [Kisa.Win32]::mouse_event($down, 0, 0, 0, [UIntPtr]::Zero); [Kisa.Win32]::mouse_event($up, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 60 }
}

function Send-KisaKeys {
    param([string]$Keys)
    [Windows.Forms.SendKeys]::SendWait($Keys)
}

function Get-KisaElementText {
    # 요소의 화면 표시 텍스트: 이름 + (값/체크 상태) + 하위 텍스트(목록의 열 값)
    param($Element)
    $parts = @([string]$Element.Current.Name)
    $v = Get-KisaUiPattern $Element 'Value'; if ($v) { $parts += [string]$v.Current.Value }
    if ($Element.Current.ControlType -eq [Windows.Automation.ControlType]::ComboBox) {
        # 드롭다운 목록 콤보박스(서비스 시작 유형, 화면 보호기 등)는 Value 가 없으므로 선택 항목 → 창 텍스트 순으로 판독
        $sel = Get-KisaUiPattern $Element 'Selection'
        if ($sel) { foreach ($s in @($sel.Current.GetSelection())) { $sn = $null; try { $sn = [string]$s.Current.Name } catch { }; if ($sn -and $parts -notcontains $sn) { $parts += $sn } } }
        $h = $Element.Current.NativeWindowHandle
        if ($h -and ('Kisa.Win32' -as [type])) { $wt = [Kisa.Win32]::Text([IntPtr]$h); if ($wt -and $parts -notcontains $wt) { $parts += $wt } }
    }
    foreach ($c in @($Element.FindAll([Windows.Automation.TreeScope]::Children, [Windows.Automation.Condition]::TrueCondition))) {
        $cn = $null; try { $cn = $c.Current.Name } catch { }
        if ($cn -and $parts -notcontains $cn) { $parts += $cn }
    }
    ($parts | Where-Object { $_ }) -join ' | '
}
#endregion

#region 창 관리
function Wait-KisaWindow {
    # 지정 프로세스(정규식)의 표시된 최상위 창 중 제목(정규식)이 일치하는 창
    param([string]$Process, [string]$Title, [int]$TimeoutMs = 20000, [IntPtr[]]$Exclude = @())
    Initialize-KisaUiNative
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    do {
        foreach ($p in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { -not $Process -or $_.ProcessName -match $Process })) {
            foreach ($h in [Kisa.Win32]::TopWindows([uint32]$p.Id)) {
                if ($Exclude -contains $h) { continue }
                $t = [Kisa.Win32]::Text($h)
                if ($t -and (-not $Title -or $t -match $Title)) { return [pscustomobject]@{ Handle = $h; Title = $t; ProcessId = $p.Id; ProcessName = $p.ProcessName } }
            }
        }
        Start-Sleep -Milliseconds 300
    } while ([DateTime]::UtcNow -lt $deadline)
    return $null
}

function Get-KisaUiFromHandle { param([IntPtr]$Handle) [Windows.Automation.AutomationElement]::FromHandle($Handle) }

function Close-KisaWindow {
    param([IntPtr]$Handle)
    if (-not [Kisa.Win32]::IsWindow($Handle)) { return }
    try { $w = Get-KisaUiPattern (Get-KisaUiFromHandle $Handle) 'Window'; if ($w) { $w.Close(); return } } catch { }
    [void][Kisa.Win32]::PostMessage($Handle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
}
#endregion

#region 캡처
function Save-KisaScreenImage {
    # 창(들)의 화면 영역을 캡처하고 강조 표시(빨간 상자)와 하단 정보 띠를 그려 PNG로 저장
    param([IntPtr[]]$Handles, [Drawing.Rectangle[]]$Marks = @(), [string]$Path, [string]$Caption)
    $rects = @()
    foreach ($h in $Handles) { if ([Kisa.Win32]::IsWindow($h) -and [Kisa.Win32]::IsWindowVisible($h)) { $b = [Kisa.Win32]::Bounds($h); $rects += New-Object Drawing.Rectangle $b.Left, $b.Top, ($b.Right - $b.Left), ($b.Bottom - $b.Top) } }
    if (-not $rects.Count) { throw '캡처할 창이 화면에 없습니다.' }
    $u = $rects[0]; foreach ($r in $rects) { $u = [Drawing.Rectangle]::Union($u, $r) }
    $screen = [Windows.Forms.SystemInformation]::VirtualScreen
    $u = [Drawing.Rectangle]::Intersect($u, $screen)
    $footer = 28
    $bmp = New-Object Drawing.Bitmap $u.Width, ($u.Height + $footer)
    $g = [Drawing.Graphics]::FromImage($bmp)
    try {
        $g.Clear([Drawing.Color]::White)
        $g.CopyFromScreen($u.Location, [Drawing.Point]::Empty, $u.Size)
        $pen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(230, 220, 20, 20)), 3
        foreach ($m in $Marks) { if ($m.Width -gt 0) { $g.DrawRectangle($pen, ($m.X - $u.X - 2), ($m.Y - $u.Y - 2), ($m.Width + 4), ($m.Height + 4)) } }
        $pen.Dispose()
        $g.FillRectangle([Drawing.Brushes]::Black, 0, $u.Height, $u.Width, $footer)
        $font = New-Object Drawing.Font ('Malgun Gothic', 10)
        $g.DrawString($Caption, $font, [Drawing.Brushes]::White, 6, ($u.Height + 5))
        $font.Dispose()
    } finally { $g.Dispose() }
    $bmp.Save($Path, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
}
#endregion

#region 증적 대상 실행
function Invoke-KisaEvidenceTarget {
    # Target: @{ Key; Label; Launch=@{File;Args}|$null; Process; Title; Steps=@(...); Cleanup=@{...} }
    param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)][string]$Path, [string]$Caption)
    Initialize-KisaUiNative
    $null = Get-KisaUiaTypes
    $existing = @()
    if ($Target.Title) { $w = Wait-KisaWindow -Process $Target.Process -Title $Target.Title -TimeoutMs 1; while ($w) { $existing += $w.Handle; Close-KisaWindow $w.Handle; Start-Sleep -Milliseconds 500; $w = Wait-KisaWindow -Process $Target.Process -Title $Target.Title -TimeoutMs 1 -Exclude $existing } }
    if ($Target.RegeditLastKey) {
        Get-Process regedit -ErrorAction SilentlyContinue | Stop-Process -Force
        $applet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Applets\Regedit'
        if (-not (Test-Path $applet)) { New-Item -Path $applet -Force | Out-Null }
        Set-ItemProperty -Path $applet -Name LastKey -Value $Target.RegeditLastKey -Force
    }
    $proc = $null
    if ($Target.Launch) {
        $args = @{ FilePath = $Target.Launch.File; PassThru = $true }
        if ($Target.Launch.Args) { $args.ArgumentList = $Target.Launch.Args }
        $proc = Start-Process @args
    }
    $win = Wait-KisaWindow -Process $Target.Process -Title $Target.Title -TimeoutMs 30000
    if (-not $win) { throw "설정 화면이 열리지 않았습니다: $($Target.Label) (창 제목 $($Target.Title))" }
    $handles = New-Object Collections.Generic.List[IntPtr]; $handles.Add($win.Handle)
    $marks = New-Object Collections.Generic.List[Drawing.Rectangle]
    $values = [ordered]@{}
    $state = @{ Window = $win; Root = (Get-KisaUiFromHandle $win.Handle); Handles = $handles; Marks = $marks; Values = $values; Dialog = $null }
    try {
        if ($Target.Maximize) { [void][Kisa.Win32]::ShowWindow($win.Handle, 3) }
        [void][Kisa.Win32]::ForceForeground($win.Handle); Start-Sleep -Milliseconds 700
        $sw = [Diagnostics.Stopwatch]::StartNew()
        foreach ($step in @($Target.Steps)) {
            $t0 = $sw.ElapsedMilliseconds
            Invoke-KisaEvidenceStep -Step $step -State $state
            Write-KisaLog ("  [캡처 단계] {0} {1} {2} {3}ms" -f $Target.Key, $step.Op, $step.Name, ($sw.ElapsedMilliseconds - $t0)) -NoConsole
        }
        Start-Sleep -Milliseconds 600
        $top = if ($state.Dialog) { $state.Dialog.Handle } else { $win.Handle }
        [void][Kisa.Win32]::SetCursorPos(0, [Windows.Forms.SystemInformation]::VirtualScreen.Bottom - 1)   # 마우스 툴팁이 화면을 가리지 않게
        [void][Kisa.Win32]::ForceForeground($top); Start-Sleep -Milliseconds 700
        Save-KisaScreenImage -Handles $handles.ToArray() -Marks $marks.ToArray() -Path $Path -Caption $Caption
        return [pscustomobject]@{ Values = $values; Window = $win.Title }
    } finally {
        if ($Target.KeepOpen -ne $true) { foreach ($h in @($handles.ToArray() | Select-Object -Skip 1)) { Close-KisaWindow $h; Start-Sleep -Milliseconds 300 } }
        if ($Target.KeepOpen -ne $true) { Close-KisaWindow $win.Handle }
        Start-Sleep -Milliseconds 500
        if ($proc -and -not $proc.HasExited -and $Target.KillProcess) { try { $proc.Kill() } catch { } }
    }
}

function Invoke-KisaEvidenceStep {
    param($Step, $State)
    $root = if ($Step.InDialog -and $State.Dialog) { $State.Dialog.Root } else { $State.Root }
    switch ($Step.Op) {
        'Sleep' { Start-Sleep -Milliseconds ([int]$Step.Ms); return }
        'Keys' { [void][Kisa.Win32]::ForceForeground($(if ($State.Dialog -and $Step.InDialog) { $State.Dialog.Handle } else { $State.Window.Handle })); Start-Sleep -Milliseconds 200; Send-KisaKeys $Step.Keys; Start-Sleep -Milliseconds 500; return }
        'Dialog' {
            $d = Wait-KisaWindow -Process $Step.Process -Title $Step.Title -TimeoutMs ([int]$(if ($Step.TimeoutMs) { $Step.TimeoutMs } else { 15000 })) -Exclude $State.Handles.ToArray()
            if (-not $d) { throw "대화 상자가 열리지 않았습니다: $($Step.Title)" }
            $State.Handles.Add($d.Handle)
            $State.Dialog = [pscustomobject]@{ Handle = $d.Handle; Root = (Get-KisaUiFromHandle $d.Handle); Title = $d.Title }
            if ($Step.Place) {
                $mb = [Kisa.Win32]::Bounds($State.Window.Handle); $db = [Kisa.Win32]::Bounds($d.Handle)
                $x = $mb.Right - ($db.Right - $db.Left) - 20; $y = $mb.Top + 60
                [void][Kisa.Win32]::SetWindowPos($d.Handle, [IntPtr]::Zero, [Math]::Max(0, $x), [Math]::Max(0, $y), 0, 0, 0x0001 -bor 0x0004)
            }
            [void][Kisa.Win32]::ForceForeground($d.Handle); Start-Sleep -Milliseconds 600
            return
        }
        'Dismiss' {
            # 설정을 바꾸는 예기치 않은 대화 상자(예: 디스크 초기화)는 취소로 닫음
            $d = Wait-KisaWindow -Process $Step.Process -Title $Step.Title -TimeoutMs ([int]$(if ($Step.TimeoutMs) { $Step.TimeoutMs } else { 3000 })) -Exclude $State.Handles.ToArray()
            if ($d) {
                $root = Get-KisaUiFromHandle $d.Handle
                $cancel = Find-KisaUi -Root $root -Type 'Button' -Name '^취소' -TimeoutMs 1000
                if ($cancel) { $ip = Get-KisaUiPattern $cancel 'Invoke'; if ($ip) { $ip.Invoke() } else { Close-KisaWindow $d.Handle } } else { Close-KisaWindow $d.Handle }
                Start-Sleep -Milliseconds 800
                $State.Values["닫은 대화 상자"] = $d.Title
            }
            return
        }
        'ExpandGroup' {
            # 설정 앱의 접힌 그룹(예: 모든 네트워크) 펼치기
            $g = Find-KisaUi -Root $root -Type 'Group' -Name $Step.Name -TimeoutMs 8000
            if (-not $g) { if ($Step.Optional) { return }; throw "그룹을 찾지 못했습니다: $($Step.Name)" }
            $si = Get-KisaUiPattern $g 'ScrollItem'; if ($si) { try { $si.ScrollIntoView() } catch { } }
            foreach ($b in @($g.FindAll([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::Button))))) {
                $ep = Get-KisaUiPattern $b 'ExpandCollapse'
                if ($ep -and [string]$ep.Current.ExpandCollapseState -ne 'Expanded') { try { $ep.Expand() } catch { } }
            }
            Start-Sleep -Milliseconds 1200
            return
        }
    }
    $timeout = [int]$(if ($Step.TimeoutMs) { $Step.TimeoutMs } else { 10000 })
    # 트리/목록 항목은 해당 트리·목록 컨트롤 안에서만 찾음(MMC 창 전체 순회 방지)
    $scope = $root
    if ($Step.Type -in @('TreeItem', 'ListItem') -and -not $Step.InDialog) {
        $containerType = if ($Step.Type -eq 'TreeItem') { 'Tree' } else { 'List' }
        $key = "Container-$containerType"
        if (-not $State.ContainsKey($key) -or -not $State[$key]) {
            # Win32 컨트롤(SysTreeView32/SysListView32)은 창 핸들로 바로 찾음(펼쳐진 트리 전체 순회 방지)
            $cls = if ($containerType -eq 'Tree') { 'SysTreeView32' } else { 'SysListView32' }
            $h = [Kisa.Win32]::FindChildByClass($State.Window.Handle, $cls)
            if ($h -ne [IntPtr]::Zero) { $State[$key] = Get-KisaUiFromHandle $h }
            else {
                $ct = if ($containerType -eq 'Tree') { [Windows.Automation.ControlType]::Tree } else { [Windows.Automation.ControlType]::List }
                $State[$key] = $root.FindFirst([Windows.Automation.TreeScope]::Descendants, (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, $ct)))
            }
        }
        if ($State[$key]) { $scope = $State[$key] }
    }
    $e = $null
    if ($Step.Type -eq 'ListItem') {
        # 보고서(자세히) 보기 목록은 항목이 ListItem 또는 DataItem 으로 노출됨(예: 레지스트리 편집기 값 목록 = DataItem)
        $deadline = [DateTime]::UtcNow.AddMilliseconds($timeout)
        while (-not $e -and [DateTime]::UtcNow -lt $deadline) {
            $e = Find-KisaUi -Root $scope -Type 'ListItem' -Name $Step.Name -TimeoutMs 1
            if (-not $e) { $e = Find-KisaUi -Root $scope -Type 'DataItem' -Name $Step.Name -TimeoutMs 1 }
            if (-not $e) { Start-Sleep -Milliseconds 300 }
        }
    } else {
        $e = Find-KisaUi -Root $scope -Type $Step.Type -Name $Step.Name -AutomationId $Step.AutomationId -TimeoutMs $timeout
    }
    if (-not $e -and $scope -ne $root) { $e = Find-KisaUi -Root $root -Type $Step.Type -Name $Step.Name -AutomationId $Step.AutomationId -TimeoutMs 2000 }
    if (-not $e) {
        if ($Step.Optional) { return }
        throw "화면 요소를 찾지 못했습니다: $($Step.Type) '$($Step.Name)'"
    }
    switch ($Step.Op) {
        'Expand' { $p = Get-KisaUiPattern $e 'ExpandCollapse'; if ($p -and $p.Current.ExpandCollapseState -ne 'Expanded') { $p.Expand() }; Start-Sleep -Milliseconds 400 }
        'Select' {
            $si = Get-KisaUiPattern $e 'ScrollItem'; if ($si) { try { $si.ScrollIntoView() } catch { } }
            $p = Get-KisaUiPattern $e 'SelectionItem'; if ($p) { $p.Select() } else { Invoke-KisaUiClick $e }
            # 선택만으로는 키보드 포커스가 이동하지 않음(예: regedit 은 키 트리에 남아 이어지는 {ENTER} 가 값 편집을 열지 못함)
            try { $e.SetFocus() } catch { }
            Start-Sleep -Milliseconds 600
        }
        'Click' { $si = Get-KisaUiPattern $e 'ScrollItem'; if ($si) { try { $si.ScrollIntoView() } catch { } }; Invoke-KisaUiClick $e -Double:([bool]$Step.Double); Start-Sleep -Milliseconds 700 }
        'Invoke' { $p = Get-KisaUiPattern $e 'Invoke'; if ($p) { $p.Invoke() } else { Invoke-KisaUiClick $e }; Start-Sleep -Milliseconds 900 }
        'Scroll' { $si = Get-KisaUiPattern $e 'ScrollItem'; if ($si) { $si.ScrollIntoView() }; Start-Sleep -Milliseconds 400 }
        'Mark' { }
        'Read' { }
        default { throw "알 수 없는 증적 단계: $($Step.Op)" }
    }
    $elements = @($e)
    if ($Step.All) { $elements = @(Find-KisaUi -Root $(if ($Step.InDialog -and $State.Dialog) { $State.Dialog.Root } else { $root }) -Type $Step.Type -Name $Step.Name -TimeoutMs 1000 -All); if (-not $elements.Count) { $elements = @($e) } }
    $texts = @()
    foreach ($el in $elements) {
        $selected = $null
        $sp = Get-KisaUiPattern $el 'SelectionItem'
        if ($sp -and $Step.Type -eq 'RadioButton') { $selected = [bool]$sp.Current.IsSelected }
        $doMark = ($Step.Mark -eq $true) -or ($Step.Op -eq 'Mark' -and $null -eq $Step.Mark -and -not $Step.MarkIfSelected)
        if ($Step.MarkIfSelected -and $selected) { $doMark = $true }
        if ($doMark) { Start-Sleep -Milliseconds 150; $r = Get-KisaUiRect $el; if ($r) { $State.Marks.Add($r) } }
        if ($Step.Read) {
            $text = Get-KisaElementText $el
            $tp = Get-KisaUiPattern $el 'Toggle'
            if ($tp) { $text += ' | 체크=' + [string]$tp.Current.ToggleState }
            if ($null -ne $selected) { $text += ' | 선택=' + [string]$selected }
            $texts += $text
        }
    }
    if ($Step.Read) { $State.Values[$Step.Read] = $texts -join ' || ' }
}
#endregion
