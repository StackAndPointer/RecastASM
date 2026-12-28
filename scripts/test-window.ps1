# SPDX-FileCopyrightText: 2026 StackAndPointer
# SPDX-License-Identifier: MIT

#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Exe,
    [ValidateRange(2,120)][int]$Seconds = 12,
    [string]$ExpectedClass,
    [string]$Report
)
$ErrorActionPreference = 'Stop'
$file = Get-Item -LiteralPath $Exe
if ($file.Extension -ine '.exe') { throw 'Expected a Windows executable.' }
if (-not ('RecastWindow' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public class RecastWindow {
    delegate bool Callback(IntPtr hwnd, IntPtr state);
    [DllImport("user32.dll")] static extern bool EnumWindows(Callback callback, IntPtr state);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern bool IsHungAppWindow(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [StructLayout(LayoutKind.Sequential)] struct Rect { public int left, top, right, bottom; }
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr h, out Rect rect);
    public long Handle;
    public string Class, Title;
    public int Width, Height;
    public bool Visible, Hung;
    public static List<RecastWindow> List(uint id) {
        var result = new List<RecastWindow>();
        EnumWindows((h, _) => {
            uint pid;
            GetWindowThreadProcessId(h, out pid);
            if(pid != id) return true;
            var cls = new StringBuilder(256);
            var title = new StringBuilder(256);
            GetClassName(h, cls, cls.Capacity);
            GetWindowText(h, title, title.Capacity);
            Rect rect;
            GetClientRect(h, out rect);
            result.Add(new RecastWindow { Handle=h.ToInt64(), Class=cls.ToString(), Title=title.ToString(),
                Width=rect.right, Height=rect.bottom, Visible=IsWindowVisible(h), Hung=IsHungAppWindow(h) });
            return true;
        }, IntPtr.Zero);
        return result;
    }
}
'@
}
$clock = [Diagnostics.Stopwatch]::StartNew()
$samples = [Collections.Generic.List[object]]::new()
$p = Start-Process -FilePath $file.FullName -WorkingDirectory $file.DirectoryName -WindowStyle Normal -PassThru
$stable = $null
$handle = $null
$windows = @()
$dialogs = @()
$ms = 0
try {
    do {
        if ($p.HasExited) { break }
        $windows = @([RecastWindow]::List($p.Id))
        $ms = $clock.ElapsedMilliseconds
        $samples.Add([ordered]@{ Ms=$ms; Windows=$windows })
        $main = $windows | Where-Object {
            $_.Visible -and -not $_.Hung -and $_.Class -ne '#32770' -and
            $_.Width -gt 0 -and $_.Height -gt 0 -and
            (($ExpectedClass -and $_.Class -ceq $ExpectedClass) -or
                (-not $ExpectedClass -and $_.Width -ge 320 -and $_.Height -ge 200))
        } | Select-Object -First 1
        $dialogs = @($windows | Where-Object { $_.Visible -and $_.Class -eq '#32770' })
        if (-not $main -or $dialogs.Count) { $stable = $null; $handle = $null }
        elseif ($main.Handle -ne $handle) { $stable = $ms; $handle = $main.Handle }
        Start-Sleep -Milliseconds 250
    } while ($clock.Elapsed.TotalSeconds -lt $Seconds)
    $result = [ordered]@{
        Executable=$file.FullName; ProcessId=$p.Id; ElapsedMs=$clock.ElapsedMilliseconds
        ExitCode=if ($p.HasExited) { '0x{0:X8}' -f $p.ExitCode }
        StableWindow=($null -ne $stable -and -not $p.HasExited -and ($ms - $stable) -ge 1500)
        ExpectedClass=$ExpectedClass; StableSinceMs=$stable; LastWindows=$windows; VisibleDialogs=$dialogs
    }
    $result | ConvertTo-Json -Depth 5
    if ($Report) {
        $result.Samples = $samples
        $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Report -Encoding utf8
    }
} finally {
    if (-not $p.HasExited) {
        [void]$p.CloseMainWindow()
        if (-not $p.WaitForExit(2000)) { $p.Kill(); $p.WaitForExit() }
    }
    $p.Dispose()
}
