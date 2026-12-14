# KisaPc v2.0.0 - 공통 기능 (Windows PowerShell 5.1)
# 레지스트리, 로컬 보안 정책(secedit), 로컬 그룹 정책(registry.pol), 서비스, 대상 사용자, 로그.

$script:KisaVersion = '2.0.4'
$script:KisaVendor = '새암정보기술 (SEAM Information Technology)'

#region 로그
function Write-KisaLog {
    param([Parameter(Position=0)][string]$Message, [ValidateSet('Info','Warn','Error','Ok','Head')][string]$Level = 'Info', [switch]$NoConsole)
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    if ($script:KisaLogPath) { try { [IO.File]::AppendAllText($script:KisaLogPath, "[$Level] $line`r`n", (New-Object Text.UTF8Encoding $true)) } catch { } }
    if ($NoConsole) { return }
    $color = switch ($Level) { 'Warn' {'Yellow'} 'Error' {'Red'} 'Ok' {'Green'} 'Head' {'Cyan'} default {'Gray'} }
    Write-Host $line -ForegroundColor $color
}
#endregion

#region 환경
function Test-KisaAdmin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-KisaTargetUser {
    # 점검 대상 사용자: 현재 세션의 탐색기(explorer.exe) 소유자 = 화면에 로그인한 사용자.
    param([string]$Sid)
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $Sid) {
        $sessionId = [Diagnostics.Process]::GetCurrentProcess().SessionId
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue)) {
            if ($p.SessionId -ne $sessionId) { continue }
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction SilentlyContinue
            if ($o -and $o.Sid) { $Sid = $o.Sid; break }
        }
        if (-not $Sid) { $Sid = $current.User.Value }
    }
    if ($Sid -notmatch '^S-1-(5-21|12-1)-\d+-\d+-\d+-\d+$') { throw "지원하지 않는 대상 사용자 SID입니다: $Sid" }
    $name = $Sid
    try { $name = (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value } catch { }
    $profilePath = $null
    try { $profilePath = (Get-CimInstance Win32_UserProfile -Filter "SID='$Sid'" -ErrorAction Stop).LocalPath } catch { }
    if (-not (Test-Path -LiteralPath "Registry::HKEY_USERS\$Sid")) { throw "대상 사용자($name)의 레지스트리 하이브가 로드되어 있지 않습니다. 대상 사용자로 로그인한 상태에서 실행하십시오." }
    [pscustomobject]@{ Sid = $Sid; Name = $name; ProfilePath = $profilePath; IsCurrentProcessUser = ($Sid -eq $current.User.Value) }
}
#endregion

#region 레지스트리
function Split-KisaRegPath {
    param([string]$Path)
    if ($Path -match '^(HKLM|HKEY_LOCAL_MACHINE)\\(.+)$') { return @{ Hive = [Microsoft.Win32.RegistryHive]::LocalMachine; Sub = $Matches[2] } }
    if ($Path -match '^(HKU|HKEY_USERS)\\(.+)$') { return @{ Hive = [Microsoft.Win32.RegistryHive]::Users; Sub = $Matches[2] } }
    throw "지원하지 않는 레지스트리 경로입니다: $Path"
}

function Get-KisaReg {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
    $p = Split-KisaRegPath $Path
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($p.Hive, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey($p.Sub, $false)
        if ($null -eq $key) { return [pscustomobject]@{ Path = $Path; Name = $Name; KeyExists = $false; Exists = $false; Kind = $null; Value = $null } }
        try {
            $exists = @($key.GetValueNames()) -contains $Name
            if (-not $exists) { return [pscustomobject]@{ Path = $Path; Name = $Name; KeyExists = $true; Exists = $false; Kind = $null; Value = $null } }
            $kind = [string]$key.GetValueKind($Name)
            $value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($kind -eq 'DWord') { $value = [uint32]([long]$value -band 0xFFFFFFFFL) }
            return [pscustomobject]@{ Path = $Path; Name = $Name; KeyExists = $true; Exists = $true; Kind = $kind; Value = $value }
        } finally { $key.Close() }
    } finally { $base.Close() }
}

function Set-KisaReg {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][ValidateSet('String','ExpandString','DWord','QWord','MultiString','Binary')][string]$Kind, [Parameter(Mandatory)][AllowEmptyString()]$Value)
    $p = Split-KisaRegPath $Path
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($p.Hive, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.CreateSubKey($p.Sub)
        try {
            switch ($Kind) {
                'DWord' { $data = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]([long]$Value -band 0xFFFFFFFFL)), 0) }
                'QWord' { $data = [long]$Value }
                'MultiString' { $data = [string[]]@($Value) }
                'Binary' { $data = [byte[]]@($Value) }
                default { $data = [string]$Value }
            }
            $key.SetValue($Name, $data, [Microsoft.Win32.RegistryValueKind]$Kind)
        } finally { $key.Close() }
    } finally { $base.Close() }
}

function Remove-KisaReg {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
    $p = Split-KisaRegPath $Path
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($p.Hive, [Microsoft.Win32.RegistryView]::Registry64)
    try { $key = $base.OpenSubKey($p.Sub, $true); if ($key) { try { $key.DeleteValue($Name, $false) } finally { $key.Close() } } } finally { $base.Close() }
}

function Restore-KisaRegState {
    # Get-KisaReg 결과(백업)를 그대로 되돌립니다.
    param([Parameter(Mandatory)]$State)
    if ($State.Exists) { Set-KisaReg -Path $State.Path -Name $State.Name -Kind $State.Kind -Value $State.Value }
    else { Remove-KisaReg -Path $State.Path -Name $State.Name }
}

function Format-KisaRegValue {
    param($State)
    if ($null -eq $State -or -not $State.Exists) { return '값 없음' }
    if ($State.Kind -eq 'DWord') { return ('{0} (0x{0:x8}, REG_DWORD)' -f [uint32]$State.Value) }
    if ($State.Kind -eq 'String') { return ('"{0}" (REG_SZ)' -f $State.Value) }
    return ('{0} ({1})' -f (@($State.Value) -join ','), $State.Kind)
}

function Test-KisaDword {
    param($State, [uint32]$Expected)
    return [bool]($null -ne $State -and $State.Exists -and $State.Kind -eq 'DWord' -and [uint32]$State.Value -eq $Expected)
}
#endregion

#region 로컬 보안 정책 (secedit)
function Get-KisaSecPolicy {
    $tmp = Join-Path $env:TEMP ('kisa-sec-' + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        $out = & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY USER_RIGHTS 2>&1
        if ($LASTEXITCODE -ne 0) { throw "secedit /export 실패(코드 $LASTEXITCODE): $($out -join ' ')" }
        $section = ''; $sys = @{}; $reg = @{}; $priv = @{}
        foreach ($line in [IO.File]::ReadAllLines($tmp, [Text.Encoding]::Unicode)) {
            if ($line -match '^\s*\[(.+)\]\s*$') { $section = $Matches[1]; continue }
            if ($line -notmatch '^\s*([^=]+?)\s*=\s*(.*)$') { continue }
            if ($section -eq 'System Access') { $sys[$Matches[1]] = $Matches[2].Trim() }
            elseif ($section -eq 'Registry Values') { $reg[$Matches[1]] = $Matches[2].Trim() }
            elseif ($section -eq 'Privilege Rights') { $priv[$Matches[1]] = @($Matches[2].Trim() -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        }
        return [pscustomobject]@{ SystemAccess = $sys; RegistryValues = $reg; PrivilegeRights = $priv }
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

function Set-KisaSecPolicy {
    # PrivilegeRights: @{ 'SeDenyNetworkLogonRight' = @('*S-1-5-...', ...) } (빈 배열이면 권한 할당 비움)
    param([hashtable]$SystemAccess = @{}, [hashtable]$RegistryValues = @{}, [hashtable]$PrivilegeRights = @{})
    $lines = New-Object Collections.Generic.List[string]
    $lines.Add('[Unicode]'); $lines.Add('Unicode=yes')
    $areas = @()
    if ($SystemAccess.Count) { $lines.Add('[System Access]'); foreach ($k in $SystemAccess.Keys) { $lines.Add("$k = $($SystemAccess[$k])") }; $areas += 'SECURITYPOLICY' }
    # [Registry Values](보안 옵션)는 SECURITYPOLICY 영역 소속 (REGKEYS 는 레지스트리 키 권한 영역)
    if ($RegistryValues.Count) { $lines.Add('[Registry Values]'); foreach ($k in $RegistryValues.Keys) { $lines.Add("$k=$($RegistryValues[$k])") }; if ($areas -notcontains 'SECURITYPOLICY') { $areas += 'SECURITYPOLICY' } }
    if ($PrivilegeRights.Count) { $lines.Add('[Privilege Rights]'); foreach ($k in $PrivilegeRights.Keys) { $lines.Add("$k = $((@($PrivilegeRights[$k]) | Where-Object { $_ }) -join ',')") }; $areas += 'USER_RIGHTS' }
    $lines.Add('[Version]'); $lines.Add('signature="$CHICAGO$"'); $lines.Add('Revision=1')
    $id = [guid]::NewGuid().ToString('N')
    $inf = Join-Path $env:TEMP "kisa-cfg-$id.inf"; $db = Join-Path $env:TEMP "kisa-cfg-$id.sdb"; $log = Join-Path $env:TEMP "kisa-cfg-$id.log"
    try {
        [IO.File]::WriteAllLines($inf, $lines.ToArray(), [Text.Encoding]::Unicode)
        # 영역 이름은 각각 별도 인수로 전달해야 함 (공백 포함 단일 인수는 secedit 사용법 오류)
        $out = & secedit.exe /configure /db $db /cfg $inf /areas @areas /log $log /quiet 2>&1
        if ($LASTEXITCODE -ne 0) {
            $detail = ''; if (Test-Path -LiteralPath $log) { $detail = (Get-Content -LiteralPath $log -ErrorAction SilentlyContinue | Select-Object -Last 5) -join ' ' }
            throw "secedit /configure 실패(코드 $LASTEXITCODE): $($out -join ' ') $detail"
        }
    } finally { foreach ($f in @($inf, $db, $log, "$db.jfm")) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } }
}
#endregion

#region 로컬 그룹 정책 (gpedit.msc 와 같은 registry.pol 저장소)
function Initialize-KisaGpoNative {
    if ('Kisa.LocalGpo' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
namespace Kisa {
    [ComImport, Guid("EA502723-A23D-11D1-A7D3-0000F87571E3"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IGroupPolicyObject {
        void New([MarshalAs(UnmanagedType.LPWStr)] string domain, [MarshalAs(UnmanagedType.LPWStr)] string displayName, uint flags);
        void OpenDSGPO([MarshalAs(UnmanagedType.LPWStr)] string path, uint flags);
        void OpenLocalMachineGPO(uint flags);
        void OpenRemoteMachineGPO([MarshalAs(UnmanagedType.LPWStr)] string computerName, uint flags);
        void Save([MarshalAs(UnmanagedType.Bool)] bool machine, [MarshalAs(UnmanagedType.Bool)] bool add, [MarshalAs(UnmanagedType.LPStruct)] Guid extension, [MarshalAs(UnmanagedType.LPStruct)] Guid app);
        void Delete();
        void GetName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int maxLength);
        void GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int maxLength);
        void SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetPath([MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int maxPath);
        void GetDSPath(uint section, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int maxPath);
        void GetFileSysPath(uint section, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int maxPath);
        [PreserveSig] int GetRegistryKey(uint section, out IntPtr key);
        [PreserveSig] int GetOptions(out uint options);
        void SetOptions(uint options, uint mask);
        void GetType(out IntPtr gpoType);
        void GetMachineName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int maxLength);
        [PreserveSig] int GetPropertySheetPages(out IntPtr pages, out uint count);
    }
    [ComImport, Guid("EA502722-A23D-11D1-A7D3-0000F87571E3")]
    class GPOClass { }
    public static class LocalGpo {
        static readonly Guid RegistryExtension = new Guid("35378EAC-683F-11D2-A89A-00C04FBBCFA2");
        static readonly Guid GpeSnapIn = new Guid("8FC0B734-A0E1-11D1-A7D3-0000F87571E3");
        // value 가 null 이면 해당 정책 값을 registry.pol 에서 제거합니다(구성되지 않음).
        public static void Write(bool machine, string keyPath, string valueName, RegistryValueKind kind, object value) {
            IGroupPolicyObject gpo = (IGroupPolicyObject)new GPOClass();
            try {
                gpo.OpenLocalMachineGPO(1);
                IntPtr hkey;
                int hr = gpo.GetRegistryKey(machine ? 2u : 1u, out hkey);
                if (hr != 0) Marshal.ThrowExceptionForHR(hr);
                using (RegistryKey root = RegistryKey.FromHandle(new SafeRegistryHandle(hkey, true))) {
                    if (value == null) {
                        using (RegistryKey key = root.OpenSubKey(keyPath, true)) { if (key != null) key.DeleteValue(valueName, false); }
                    } else {
                        using (RegistryKey key = root.CreateSubKey(keyPath)) { key.SetValue(valueName, value, kind); }
                    }
                }
                gpo.Save(machine, true, RegistryExtension, GpeSnapIn);
            } finally { Marshal.FinalReleaseComObject(gpo); }
        }
    }
}
'@
}

function Get-KisaPolFile {
    param([ValidateSet('Machine','User')][string]$Scope = 'Machine')
    Join-Path $env:windir "System32\GroupPolicy\$Scope\Registry.pol"
}

function Read-KisaPolEntries {
    # registry.pol (PReg v1) 파서. 반환: Key, Name, Type(uint), Data(byte[])
    param([ValidateSet('Machine','User')][string]$Scope = 'Machine')
    $file = Get-KisaPolFile $Scope
    $list = New-Object Collections.Generic.List[object]
    if (-not (Test-Path -LiteralPath $file)) { return ,$list }
    $b = [IO.File]::ReadAllBytes($file)
    if ($b.Length -lt 8) { return ,$list }
    if ([Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { throw "registry.pol 형식 오류: $file" }
    $i = 8
    while ($i + 1 -lt $b.Length) {
        if (-not ($b[$i] -eq 0x5B -and $b[$i + 1] -eq 0)) { $i += 2; continue }
        $i += 2
        $fields = @()
        for ($f = 0; $f -lt 2; $f++) {
            $start = $i
            while ($i + 1 -lt $b.Length -and -not ($b[$i] -eq 0 -and $b[$i + 1] -eq 0)) { $i += 2 }
            $fields += [Text.Encoding]::Unicode.GetString($b, $start, $i - $start)
            $i += 4
        }
        $type = [BitConverter]::ToUInt32($b, $i); $i += 6
        $size = [BitConverter]::ToUInt32($b, $i); $i += 6
        $data = New-Object byte[] $size
        if ($size -gt 0) { [Array]::Copy($b, $i, $data, 0, $size) }
        $i += $size + 2
        $list.Add([pscustomobject]@{ Key = $fields[0]; Name = $fields[1]; Type = $type; Data = $data })
    }
    return ,$list
}

function Get-KisaGpoValue {
    # 로컬 그룹 정책 편집기(gpedit.msc)에 저장된 정책 값.
    param([ValidateSet('Machine','User')][string]$Scope = 'Machine', [Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Name)
    $entries = Read-KisaPolEntries -Scope $Scope
    $match = @($entries | Where-Object { $_.Key -ieq $Key -and $_.Name -ieq $Name }) | Select-Object -Last 1
    if (-not $match) { return [pscustomobject]@{ Scope = $Scope; Key = $Key; Name = $Name; Exists = $false; Kind = $null; Value = $null } }
    $kind = switch ($match.Type) { 1 {'String'} 2 {'ExpandString'} 3 {'Binary'} 4 {'DWord'} 7 {'MultiString'} 11 {'QWord'} default {"Type$($match.Type)"} }
    $value = $match.Data
    switch ($match.Type) {
        4 { if ($match.Data.Length -ge 4) { $value = [BitConverter]::ToUInt32($match.Data, 0) } }
        11 { if ($match.Data.Length -ge 8) { $value = [BitConverter]::ToUInt64($match.Data, 0) } }
        1 { $value = [Text.Encoding]::Unicode.GetString($match.Data).TrimEnd([char]0) }
        2 { $value = [Text.Encoding]::Unicode.GetString($match.Data).TrimEnd([char]0) }
        7 { $value = @([Text.Encoding]::Unicode.GetString($match.Data).TrimEnd([char]0) -split [char]0) }
    }
    [pscustomobject]@{ Scope = $Scope; Key = $Key; Name = $Name; Exists = $true; Kind = $kind; Value = $value }
}

function Set-KisaGpoValue {
    param([ValidateSet('Machine','User')][string]$Scope = 'Machine', [Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Name,
          [ValidateSet('String','ExpandString','DWord','MultiString')][string]$Kind = 'DWord', [Parameter(Mandatory)]$Value)
    Initialize-KisaGpoNative
    $data = $Value
    if ($Kind -eq 'DWord') { $data = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$Value), 0) }
    [Kisa.LocalGpo]::Write(($Scope -eq 'Machine'), $Key, $Name, [Microsoft.Win32.RegistryValueKind]$Kind, $data)
}

function Remove-KisaGpoValue {
    param([ValidateSet('Machine','User')][string]$Scope = 'Machine', [Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Name)
    Initialize-KisaGpoNative
    [Kisa.LocalGpo]::Write(($Scope -eq 'Machine'), $Key, $Name, [Microsoft.Win32.RegistryValueKind]::DWord, $null)
}

function Restore-KisaGpoState {
    param([Parameter(Mandatory)]$State)
    if ($State.Exists) { Set-KisaGpoValue -Scope $State.Scope -Key $State.Key -Name $State.Name -Kind $State.Kind -Value $State.Value }
    else { Remove-KisaGpoValue -Scope $State.Scope -Key $State.Key -Name $State.Name }
}

function Invoke-KisaGpUpdate {
    param([ValidateSet('Computer','User')][string]$Target = 'Computer')
    # PS 5.1 은 $ErrorActionPreference='Stop' 에서 외부 프로그램 오류 출력(2>&1)을 예외로 바꾸므로 이 함수 안에서만 Continue
    $ErrorActionPreference = 'Continue'
    # 로그오프·재시작 확인(Y/N)이 화면에 보이지 않은 채 멈추지 않도록 N 을 입력
    $out = 'N' | & gpupdate.exe "/target:$Target" /force /wait:120 2>&1
    if ($LASTEXITCODE -ne 0) { Write-KisaLog "gpupdate 경고(코드 $LASTEXITCODE): $((@($out) | Where-Object { $_ }) -join ' ')" -Level Warn -NoConsole }
}
#endregion

#region 서비스·보안 센터
function Get-KisaService {
    param([string]$Name)
    $s = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if (-not $s) { return $null }
    [pscustomobject]@{ Name = $s.Name; DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode; DelayedAutoStart = [bool]$s.DelayedAutoStart }
}

function ConvertTo-KisaStartModeText {
    param([string]$StartMode, [bool]$Delayed)
    switch ($StartMode) { 'Auto' { if ($Delayed) { '자동(지연된 시작)' } else { '자동' } } 'Manual' { '수동' } 'Disabled' { '사용 안 함' } 'Boot' { '부팅' } 'System' { '시스템' } default { $StartMode } }
}

function ConvertTo-KisaStateText {
    param([string]$State)
    switch ($State) { 'Running' { '실행 중' } 'Stopped' { '중지됨' } 'Paused' { '일시 중지됨' } 'Start Pending' { '시작 중' } 'Stop Pending' { '중지 중' } default { $State } }
}

function Get-KisaSecurityCenterProducts {
    # 보안 센터(Windows 보안)에 등록된 백신/방화벽 제품과 상태.
    param([ValidateSet('AntiVirusProduct','FirewallProduct')][string]$Class)
    $list = @()
    foreach ($p in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $Class -ErrorAction Stop)) {
        $state = [uint32]$p.productState
        $list += [pscustomobject]@{
            DisplayName = [string]$p.displayName
            ProductState = ('0x{0:X6}' -f $state)
            Enabled = ((($state -shr 12) -band 0xF) -eq 1)
            UpToDate = (($state -band 0xFF) -eq 0)
            IsDefender = ([string]$p.displayName -match 'Windows Defender|Microsoft Defender')
        }
    }
    return $list
}
#endregion

#region 결과 모델
function New-KisaCheck {
    # 세부 점검 1건: Name=점검 항목, Criterion=양호 기준(가이드), Actual=현재값, Pass=충족 여부
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Criterion, [AllowNull()][AllowEmptyString()][string]$Actual, [Parameter(Mandatory)][bool]$Pass)
    [pscustomobject]@{ Name = $Name; Criterion = $Criterion; Actual = $Actual; Pass = $Pass }
}
#endregion
