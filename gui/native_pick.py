"""Windows 기본 파일·폴더 열기 창(IFileOpenDialog)을 띄워 고른 경로를 돌려준다.

브라우저는 보안상 파일의 전체 경로를 페이지에 넘겨주지 않으므로, 같은 PC 에서 도는 GUI 서버가 창을 대신 띄운다.
PowerShell 로 C# 을 잠깐 컴파일해 COM 창을 연다(외부 의존성 없음). 창은 지금 앞에 있는 창(브라우저)에 붙어 뜬다.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess

_CS = r'''
using System;
using System.Runtime.InteropServices;
public static class RcPick {
  [ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")] class FileOpenDialogRCW { }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct FilterSpec { [MarshalAs(UnmanagedType.LPWStr)] public string Name; [MarshalAs(UnmanagedType.LPWStr)] public string Spec; }
  [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IFileDialog {
    [PreserveSig] int Show(IntPtr parent);
    void SetFileTypes(uint c, [MarshalAs(UnmanagedType.LPArray)] FilterSpec[] f);
    void SetFileTypeIndex(uint i);
    void GetFileTypeIndex(out uint i);
    void Advise(IntPtr p, out uint c);
    void Unadvise(uint c);
    void SetOptions(uint fos);
    void GetOptions(out uint fos);
    void SetDefaultFolder(IShellItem si);
    void SetFolder(IShellItem si);
    void GetFolder(out IShellItem si);
    void GetCurrentSelection(out IShellItem si);
    void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string n);
    void GetFileName(out IntPtr n);
    void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string t);
    void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string t);
    void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string t);
    void GetResult(out IShellItem si);
  }
  [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IShellItem {
    void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
    void GetParent(out IShellItem ppsi);
    void GetDisplayName(uint sigdn, out IntPtr name);
    void GetAttributes(uint mask, out uint attrs);
    void Compare(IShellItem psi, uint hint, out int order);
  }
  [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
  static extern void SHCreateItemFromParsingName(string path, IntPtr pbc, ref Guid riid, out IShellItem item);
  [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
  public static string Pick(bool folder, string start, string title, string[] filters) {
    var dlg = (IFileDialog)new FileOpenDialogRCW();
    uint opts; dlg.GetOptions(out opts);
    opts |= 0x40u | 0x800u;                         // FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST
    opts |= folder ? 0x20u : 0x1000u;               // FOS_PICKFOLDERS | FOS_FILEMUSTEXIST
    dlg.SetOptions(opts);
    if (!string.IsNullOrEmpty(title)) dlg.SetTitle(title);
    if (!folder && filters != null && filters.Length >= 2) {
      var specs = new FilterSpec[filters.Length / 2];
      for (int i = 0; i < specs.Length; i++) { specs[i].Name = filters[2 * i]; specs[i].Spec = filters[2 * i + 1]; }
      dlg.SetFileTypes((uint)specs.Length, specs);
    }
    if (!string.IsNullOrEmpty(start) && System.IO.Directory.Exists(start)) {
      try { var g = new Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"); IShellItem si; SHCreateItemFromParsingName(start, IntPtr.Zero, ref g, out si); dlg.SetFolder(si); } catch { }
    }
    int hr = dlg.Show(GetForegroundWindow());
    if (hr != 0) return "";
    IShellItem res; dlg.GetResult(out res);
    IntPtr p; res.GetDisplayName(0x80058000u, out p);   // SIGDN_FILESYSPATH
    string s = Marshal.PtrToStringUni(p); Marshal.FreeCoTaskMem(p);
    return s;
  }
}
'''


def supported() -> bool:
    return os.name == "nt"


def pick(folder: bool, start: str = "", title: str = "", filters: list | None = None, timeout: int = 900) -> str:
    """고른 경로. 취소하면 빈 문자열. Windows 가 아니면 ValueError."""
    if not supported():
        raise ValueError("파일 열기 창은 Windows 에서만 띄울 수 있습니다")
    args = json.dumps({"folder": bool(folder), "start": start or "", "title": title or "", "filters": list(filters or [])}, ensure_ascii=False)
    ps = (
        "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n"
        "$a = ConvertFrom-Json @'\n" + args + "\n'@\n"
        "Add-Type -TypeDefinition @'\n" + _CS + "\n'@\n"
        "$f = [string[]]@($a.filters)\n"
        "[Console]::Out.Write([RcPick]::Pick([bool]$a.folder, [string]$a.start, [string]$a.title, $f))\n"
    )
    enc = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                       capture_output=True, timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode != 0:
        raise ValueError("파일 열기 창을 띄우지 못했습니다: " + r.stderr.decode("utf-8", "replace")[-300:])
    return r.stdout.decode("utf-8", "replace").strip()
