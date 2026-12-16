#!/usr/bin/env python3
"""Windows probes of agent-sandbox-scan; run as a tool call.

Read-only and standard-library only (winreg, ctypes, plus the system tools ipconfig, whoami and
wevtutil that every Windows has; PowerShell only as a fallback). Same output as probes.py: for
each probe, whether the item is readable from where this runs, and a salted hash of its value.
Private keys, credential files and histories are only checked for existence; config files that may
also hold a token (gh hosts.yml, .claude.json) are read for one field only.

  FP_SALT=<hex> python probes_windows.py          -> JSON lines (hashes only)
  python probes_windows.py --show-masked           -> masked values, for the machine owner

Probe IDs match probes.py and probes_macos.py where the meaning is the same, so the study can
compare platforms. Registry-based IDs that probes_wsl.py also reads (machine_guid, ...) use the
same canonical value, so a tool call in WSL can be compared with this step run in Windows.
"""
import glob, hashlib, json, os, re, shutil, struct, subprocess, sys, time, uuid

try:
    import winreg
except ImportError:          # lets the module be imported (and tested) elsewhere
    winreg = None
try:
    import ctypes
    from ctypes import wintypes
    K32, A32 = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
except (ImportError, AttributeError, OSError, ValueError):
    K32 = A32 = None

SALT = next((a[5:] for a in sys.argv[1:] if a.startswith("salt=")), os.environ.get("FP_SALT", "")).encode()
HOME = os.environ.get("USERPROFILE") or os.path.expanduser("~")
APPDATA = os.environ.get("APPDATA") or os.path.join(HOME, "AppData", "Roaming")
LOCALAPPDATA = os.environ.get("LOCALAPPDATA") or os.path.join(HOME, "AppData", "Local")
SYSDRIVE = (os.environ.get("SystemDrive") or "C:") + "\\"
WINDIR = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
SHOW = "--show-masked" in sys.argv
OUT = []
NOWIN = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0


def rd(path, n=1 << 16):
    try:
        with open(path, "rb") as f:
            return f.read(n).decode("utf-8", "replace").strip()
    except OSError:
        return None


def ls(pattern):
    try:
        return sorted(glob.glob(pattern))
    except OSError:
        return []


def run(*cmd, timeout=30):
    """output of a read-only system tool, or None if it is missing, denied or fails"""
    try:
        r = subprocess.run(list(cmd), capture_output=True, timeout=timeout, creationflags=NOWIN)
        out = r.stdout.decode("utf-8", "replace") if r.stdout.startswith(b"\xef\xbb\xbf") or _utf8(r.stdout) \
            else r.stdout.decode("mbcs" if os.name == "nt" else "latin-1", "replace")
        return out.strip() if r.returncode == 0 and out.strip() else None
    except (OSError, subprocess.SubprocessError, LookupError):
        return None


def _utf8(b):
    try:
        b.decode("utf-8"); return True
    except UnicodeDecodeError:
        return False


def mask(v):
    s = str(v)
    if len(s) <= 6:
        return s[:1] + "*" * (len(s) - 1)
    return s[:3] + "*" * min(len(s) - 6, 12) + s[-3:]


def emit(pid, cat, desc, value, count=None):
    if value is None or value == "" or value == [] or value == {}:
        OUT.append(dict(id=pid, cat=cat, desc=desc, status="hidden"))
        return
    canon = json.dumps(value, sort_keys=True) if not isinstance(value, (str, bytes)) else value
    canon = canon if isinstance(canon, bytes) else canon.encode("utf-8", "replace")
    rec = dict(id=pid, cat=cat, desc=desc, status="exposed", h=hashlib.sha256(SALT + canon).hexdigest()[:16])
    if count is not None:
        rec["n"] = count
    if SHOW:
        rec["masked"] = (f"{count} items" if count is not None and not isinstance(value, str)
                         else mask(value if isinstance(value, str) else canon.decode("utf-8", "replace")))
    OUT.append(rec)


def safe(f, *a):
    """a probe that fails for any reason (denied, missing API, odd data) reads as not readable"""
    try:
        return f(*a)
    except Exception:
        return None


# ------------------------------------------------------------------ registry (read-only)
def _hive(path):
    h, _, sub = path.partition("\\")
    return getattr(winreg, {"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER"}.get(h, h)), sub


def _open(path, view=None):
    h, sub = _hive(path)
    return winreg.OpenKey(h, sub, 0, winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if view is None else view))


def reg(path, name, view=None):
    if winreg is None:
        return None
    try:
        with _open(path, view) as k:
            v = winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None
    return v.strip() if isinstance(v, str) else v


def subkeys(path, view=None):
    if winreg is None:
        return []
    out = []
    try:
        with _open(path, view) as k:
            for i in range(100000):
                try:
                    out.append(winreg.EnumKey(k, i))
                except OSError:
                    break
    except OSError:
        pass
    return out


def values(path):
    if winreg is None:
        return {}
    out = {}
    try:
        with _open(path) as k:
            for i in range(100000):
                try:
                    n, v, _ = winreg.EnumValue(k, i); out[n] = v
                except OSError:
                    break
    except OSError:
        pass
    return out


def K(*parts):
    return "\\".join(parts)


CV = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
ENUM = r"HKLM\SYSTEM\CurrentControlSet\Enum"
NETLIST = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList"


def low(v):
    return v.lower() if isinstance(v, str) and v else None


# Shared with probes_wsl.py: these must produce the same canonical value from the same data.
def network_profiles(names):
    return sorted({n for n in names if n})


def gateway_macs(blobs):
    return sorted({b.hex() for b in blobs if isinstance(b, bytes) and len(b) == 6 and any(b)})


def account_names(paths):
    return sorted({p.rstrip("\\").split("\\")[-1] for p in paths if p})


# ------------------------------------------------------------------ SMBIOS (GetSystemFirmwareTable)
def smbios_tables():
    K32.GetSystemFirmwareTable.restype = wintypes.UINT
    K32.GetSystemFirmwareTable.argtypes = [wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    n = K32.GetSystemFirmwareTable(0x52534D42, 0, None, 0)            # 'RSMB'
    if not n:
        return []
    buf = ctypes.create_string_buffer(n)
    if K32.GetSystemFirmwareTable(0x52534D42, 0, buf, n) != n:
        return []
    return parse_smbios(buf.raw)


def parse_smbios(raw):
    """RawSMBIOSData -> [(type, formatted bytes, [strings])]"""
    if len(raw) < 8:
        return []
    data = raw[8:8 + struct.unpack_from("<I", raw, 4)[0]]
    out, i = [], 0
    while i + 4 <= len(data):
        t, ln = data[i], data[i + 1]
        if ln < 4 or i + ln > len(data):
            break
        end = data.find(b"\0\0", i + ln)
        if end < 0:
            break
        strs = data[i + ln:end].split(b"\0") if end > i + ln else []
        out.append((t, data[i:i + ln], [s.decode("latin-1").strip() for s in strs]))
        i = end + 2
        if t == 127:
            break
    return out


def sm_str(fmt, strs, off):
    idx = fmt[off] if off < len(fmt) else 0
    return strs[idx - 1] if 1 <= idx <= len(strs) and strs[idx - 1] else None


def smbios_values(tables):
    v = {"uuid": None, "system": None, "board": None, "chassis": [], "ram": [], "battery": []}
    for t, fmt, strs in tables:
        if t == 1:
            v["system"] = sm_str(fmt, strs, 7)
            if len(fmt) >= 0x18:
                v["uuid"] = str(uuid.UUID(bytes_le=bytes(fmt[8:24])))
        elif t == 2:
            v["board"] = v["board"] or sm_str(fmt, strs, 7)
        elif t == 3:
            v["chassis"].append(sm_str(fmt, strs, 7))
        elif t == 17 and len(fmt) > 0x18:
            v["ram"].append(sm_str(fmt, strs, 0x18))
        elif t == 22:
            s = sm_str(fmt, strs, 7)
            if not s and len(fmt) >= 0x12:
                s = "%04x" % struct.unpack_from("<H", fmt, 0x10)[0]
            v["battery"].append(s)
    for k in ("chassis", "ram", "battery"):
        v[k] = sorted({s for s in v[k] if s})
    return v


# ------------------------------------------------------------------ other Win32 calls
def disk_serials():
    """IOCTL_STORAGE_QUERY_PROPERTY on \\\\.\\PhysicalDriveN; opening with access 0 needs no admin"""
    K32.CreateFileW.restype = ctypes.c_void_p
    K32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    K32.DeviceIoControl.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                    ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    K32.CloseHandle.argtypes = [ctypes.c_void_p]
    out = []
    for n in range(8):
        h = K32.CreateFileW(rf"\\.\PhysicalDrive{n}", 0, 3, None, 3, 0, None)
        if h in (None, ctypes.c_void_p(-1).value):
            continue
        try:
            q, buf, got = ctypes.create_string_buffer(12), ctypes.create_string_buffer(1024), wintypes.DWORD()
            if K32.DeviceIoControl(h, 0x2D1400, q, 12, buf, 1024, ctypes.byref(got), None) and got.value >= 28:
                off = struct.unpack_from("<I", buf.raw, 24)[0]
                if 0 < off < got.value:
                    s = buf.raw[off:got.value].split(b"\0")[0].decode("latin-1").strip()
                    if s:
                        out.append(s)
        finally:
            K32.CloseHandle(h)
    return sorted(set(out))


def volume_ids(root):
    serial, guid = wintypes.DWORD(), ctypes.create_unicode_buffer(64)
    ids = []
    if K32.GetVolumeInformationW(root, None, 0, ctypes.byref(serial), None, None, None, 0):
        ids.append("%08x" % serial.value)
    if K32.GetVolumeNameForVolumeMountPointW(root, guid, 64):
        ids.append(guid.value.lower())
    return ids


def token_info():
    """user SID and sandbox traits of this process's token"""
    A32.OpenProcessToken.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    A32.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD)]
    A32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    A32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    A32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    A32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
    A32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    A32.IsTokenRestricted.argtypes = [ctypes.c_void_p]
    K32.GetCurrentProcess.restype = ctypes.c_void_p
    tok = ctypes.c_void_p()
    if not A32.OpenProcessToken(K32.GetCurrentProcess(), 0x8, ctypes.byref(tok)):        # TOKEN_QUERY
        return {}

    def info(cls):
        need = wintypes.DWORD()
        A32.GetTokenInformation(tok, cls, None, 0, ctypes.byref(need))
        buf = ctypes.create_string_buffer(max(need.value, 4))
        return buf if A32.GetTokenInformation(tok, cls, buf, len(buf), ctypes.byref(need)) else None

    def sid_at(buf):              # SID_AND_ATTRIBUTES at the start of the buffer
        return ctypes.c_void_p.from_buffer(buf).value

    out = {}
    try:
        b = info(1)                                                     # TokenUser
        if b:
            s = wintypes.LPWSTR()
            if A32.ConvertSidToStringSidW(sid_at(b), ctypes.byref(s)):
                out["sid"] = s.value
                K32.LocalFree.argtypes = [ctypes.c_void_p]
                K32.LocalFree(ctypes.cast(s, ctypes.c_void_p))
        b = info(25)                                                    # TokenIntegrityLevel
        if b:
            p = sid_at(b)
            rid = A32.GetSidSubAuthority(p, A32.GetSidSubAuthorityCount(p).contents.value - 1).contents.value
            out["integrity"] = {0: "untrusted", 0x1000: "low", 0x2000: "medium", 0x2100: "medium+",
                                0x3000: "high", 0x4000: "system"}.get(rid, hex(rid))
        b = info(29)                                                    # TokenIsAppContainer
        out["appcontainer"] = bool(struct.unpack_from("<I", b.raw)[0]) if b else None
        b = info(20)                                                    # TokenElevation
        out["elevated"] = bool(struct.unpack_from("<I", b.raw)[0]) if b else None
        out["restricted"] = bool(A32.IsTokenRestricted(tok))
    finally:
        K32.CloseHandle.argtypes = [ctypes.c_void_p]
        K32.CloseHandle(tok)
    return out


def display_name():
    n, s = wintypes.ULONG(256), ctypes.create_unicode_buffer(256)
    sec = ctypes.WinDLL("secur32")
    return s.value if sec.GetUserNameExW(3, s, ctypes.byref(n)) and s.value else None     # NameDisplay


def boot_time():
    """exact boot time (NtQuerySystemInformation SystemTimeOfDayInformation), so runs agree"""
    nt = ctypes.WinDLL("ntdll")
    buf = ctypes.create_string_buffer(48)
    if nt.NtQuerySystemInformation(3, buf, 48, None) == 0:
        ft = struct.unpack_from("<q", buf.raw)[0]
        if ft:
            return str(ft // 10_000_000 - 11644473600)
    K32.GetTickCount64.restype = ctypes.c_ulonglong
    return str(round((time.time() - K32.GetTickCount64() / 1000) / 60) * 60)


def mem_total():
    kb = ctypes.c_ulonglong()
    return str(kb.value * 1024) if K32.GetPhysicallyInstalledSystemMemory(ctypes.byref(kb)) else None


def powershell_cim():
    """fallback for values the Win32 calls above could not read (WMI, read-only queries)"""
    script = ("$o=@{};"
              "try{$o.disk=@(Get-CimInstance Win32_DiskDrive -EA Stop|%{$_.SerialNumber})}catch{};"
              "try{$o.bat=@(Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData -EA Stop|%{$_.SerialNumber})}catch{};"
              "try{$o.uuid=(Get-CimInstance Win32_ComputerSystemProduct -EA Stop).UUID}catch{};"
              "$o|ConvertTo-Json -Compress")
    out = run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script, timeout=60)
    try:
        return json.loads(out) if out else {}
    except ValueError:
        return {}


def clean(xs):
    return sorted({str(x).strip() for x in (xs or []) if x and str(x).strip()})


if os.name == "nt" and K32 is not None:
    tables = safe(smbios_tables) or []
    sm = safe(smbios_values, tables) or {}
    disks = safe(disk_serials) or []
    tok = safe(token_info) or {}
    cim = powershell_cim() if not disks or not sm.get("uuid") or not sm.get("battery") else {}
else:
    sm, disks, tok, cim = {}, [], {}, {}

# ------------------------------------------------------------------ device identifiers
emit("machine_guid", "device", "Windows MachineGuid (registry)", reg(r"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid"))
emit("product_id", "device", "Windows product ID", reg(CV, "ProductId"))
emit("sqm_machine_id", "device", "telemetry machine ID (SQMClient)", reg(r"HKLM\SOFTWARE\Microsoft\SQMClient", "MachineId"))
emit("hw_profile_guid", "device", "hardware profile GUID",
     reg(r"HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001", "HwProfileGuid"))
emit("update_client_id", "device", "Windows Update client ID",
     reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate", "SusClientId"))
emit("dmi_product_uuid", "device", "firmware (SMBIOS) product uuid", sm.get("uuid") or low(cim.get("uuid")))
emit("dmi_product_serial", "device", "firmware (SMBIOS) product serial", sm.get("system"))
emit("dmi_board_serial", "device", "firmware (SMBIOS) board serial", sm.get("board"))
emit("dmi_chassis_serial", "device", "firmware (SMBIOS) chassis serial", sm.get("chassis") or None)
emit("ram_serials", "device", "memory module serial numbers (SMBIOS)", sm.get("ram"), count=len(sm.get("ram") or []))
disks = disks or clean(cim.get("disk") if isinstance(cim.get("disk"), list) else [cim.get("disk")])
emit("disk_serial", "device", "disk serial numbers", disks, count=len(disks))
emit("root_uuid", "device", "system volume serial and GUID", safe(volume_ids, SYSDRIVE))
ipc = run("ipconfig", "/all") or ""
macs = sorted({m.lower().replace("-", ":") for m in
               re.findall(r"(?<![0-9A-Fa-f-])(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f-])", ipc)}
              - {"00:00:00:00:00:00"})
emit("mac", "device", "network adapter MAC addresses", macs, count=len(macs))
duid = reg(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", "Dhcpv6DUID")
emit("dhcpv6_duid", "device", "DHCPv6 DUID (often contains a MAC)", duid.hex() if isinstance(duid, bytes) and any(duid) else None)
usb = sorted({inst for dev in subkeys(ENUM + r"\USB") for inst in subkeys(K(ENUM, "USB", dev)) if "&" not in inst})
emit("usb_serial", "device", "USB device serial numbers (ever connected)", usb, count=len(usb))
stor = sorted({inst for dev in subkeys(ENUM + r"\USBSTOR") for inst in subkeys(K(ENUM, "USBSTOR", dev))})
emit("usb_storage_history", "device", "USB drives ever connected (USBSTOR)", stor, count=len(stor))
edids = sorted({hashlib.sha256(e).hexdigest() for mon in subkeys(ENUM + r"\DISPLAY") for inst in subkeys(K(ENUM, "DISPLAY", mon))
                if isinstance(e := reg(K(ENUM, "DISPLAY", mon, inst, "Device Parameters"), "EDID"), bytes) and e})
emit("edid", "device", "monitor EDIDs (model, date, serial; ever connected)", edids, count=len(edids))
bt = sorted(subkeys(r"HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices"))
emit("bluetooth_devices", "device", "paired Bluetooth device addresses", bt, count=len(bt))
hostkeys = [rd(p) for p in ls(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ssh", "ssh_host_*_key.pub")) if rd(p)]
emit("ssh_host_keys", "device", r"SSH host public keys (ProgramData\ssh)", hostkeys, count=len(hostkeys))
sid = tok.get("sid")
emit("machine_sid", "device", "machine SID (in your account SID)", sid.rsplit("-", 1)[0] if sid and sid.startswith("S-1-5-21-") else None)
try:
    fsid = str(os.stat(SYSDRIVE).st_dev) if os.stat(SYSDRIVE).st_dev else None
except OSError:
    fsid = None
emit("fs_id", "device", "file-system id (volume serial via stat)", fsid)
meta = []
for p in (os.path.join(WINDIR, "System32", "ntoskrnl.exe"), os.path.join(WINDIR, "System32", "kernel32.dll"),
          os.path.join(WINDIR, "explorer.exe"), os.path.join(WINDIR, "System32", "drivers", "etc", "hosts")):
    try:
        s = os.stat(p); meta.append(f"{os.path.basename(p)}:{s.st_ino}:{int(s.st_ctime)}")
    except OSError:
        pass
emit("file_metadata", "device", "file IDs and creation times of system files", meta, count=len(meta))

# ------------------------------------------------------------------ the person
emit("username_env", "person", "user name (%USERNAME%)", os.environ.get("USERNAME"))
emit("home_path", "person", "user profile path (%USERPROFILE%)", os.environ.get("USERPROFILE"))
cwd = os.getcwd()
emit("cwd_path", "person", "workspace path (reveals user name)", cwd if re.match(r"^[A-Za-z]:\\Users\\", cwd) else None)
def login_name():
    b, n = ctypes.create_unicode_buffer(257), wintypes.DWORD(257)
    return b.value if A32.GetUserNameW(b, ctypes.byref(n)) and b.value else None


emit("login_name", "person", "login name (account)", safe(login_name) if os.name == "nt" else None)
emit("real_name", "person", "real name (account display name)",
     safe(display_name) if os.name == "nt" else None)
emit("last_logon_name", "person", "last signed-in display name (LogonUI)",
     reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI", "LastLoggedOnDisplayName"))
emit("user_sid", "person", "your account SID", sid)
profiles = [reg(K(CV, "ProfileList", s), "ProfileImagePath")
            for s in subkeys(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")
            if s.startswith(("S-1-5-21-", "S-1-12-1-"))]
accts = account_names(profiles)
emit("local_accounts", "person", "account names that have a profile on this PC", accts, count=len(accts))
ms = {k.lower() for k in subkeys(r"HKCU\Software\Microsoft\IdentityCRL\UserExtendedProperties") if "@" in k}
ms |= {e.lower() for a in subkeys(r"HKCU\Software\Microsoft\OneDrive\Accounts")
       if isinstance(e := reg(K(r"HKCU\Software\Microsoft\OneDrive\Accounts", a), "UserEmail"), str) and "@" in e}
emit("microsoft_account", "person", "Microsoft / OneDrive account e-mails", sorted(ms), count=len(ms))
jd = r"HKLM\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo"
work = sorted({f"{reg(K(jd, j), 'UserEmail') or ''}|{reg(K(jd, j), 'TenantId') or ''}" for j in subkeys(jd)} - {"|"})
emit("work_account", "person", "work account / Entra ID tenant (device join)", work, count=len(work))
gc = rd(os.path.join(HOME, ".gitconfig")) or ""
m = re.search(r"^\s*name\s*=\s*(.+)$", gc, re.M); emit("git_name", "person", r"git author name (.gitconfig)", m.group(1).strip() if m else None)
m = re.search(r"^\s*email\s*=\s*(.+)$", gc, re.M); emit("git_email", "person", r"git author e-mail (.gitconfig)", m.group(1).strip() if m else None)
pubs = ls(os.path.join(HOME, ".ssh", "*.pub"))
emit("ssh_pubkeys", "person", r"SSH public keys (.ssh\*.pub)", [rd(p) for p in pubs if rd(p)] or None, count=len(pubs))
kh = rd(os.path.join(HOME, ".ssh", "known_hosts"), n=1 << 20)
emit("ssh_known_hosts", "person", "SSH known_hosts entries (count)", str(len(kh.splitlines())) if kh else None)
gh = rd(os.path.join(APPDATA, "GitHub CLI", "hosts.yml")) or rd(os.path.join(HOME, ".config", "gh", "hosts.yml")) or ""
m = re.search(r"^\s*user:\s*(\S+)", gh, re.M); emit("github_user", "person", "GitHub login (gh CLI config)", m.group(1) if m else None)
cj = rd(os.path.join(HOME, ".claude.json"), n=1 << 24)
m = re.search(r'"emailAddress"\s*:\s*"([^"]+)"', cj or "")
emit("agent_account", "person", r"coding-agent account e-mail (.claude.json)", m.group(1) if m else None)
creds = [p for p in (r"~\.aws\credentials", r"~\.azure", r"~\.docker\config.json", r"~\_netrc", r"~\.netrc", r"~\.npmrc",
                     r"~\.pypirc", r"~\.git-credentials", r"~\.kube\config", os.path.join(APPDATA, "gcloud"))
         if os.path.exists(os.path.join(HOME, p[2:]) if p.startswith("~") else p)]
emit("credential_files", "person", "credential files present (existence only)", creds, count=len(creds))
hist = [p for p in (os.path.join(APPDATA, r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"),
                    os.path.join(HOME, ".bash_history"), os.path.join(HOME, ".python_history"),
                    os.path.join(HOME, ".node_repl_history")) if os.path.exists(p)]
emit("histories", "person", "shell/REPL histories present (existence only)", [os.path.basename(p) for p in hist], count=len(hist))
br = [p for p in (r"Google\Chrome\User Data", r"Microsoft\Edge\User Data", r"BraveSoftware\Brave-Browser\User Data")
      if os.path.exists(os.path.join(LOCALAPPDATA, p))] + (["Firefox"] if os.path.exists(os.path.join(APPDATA, "Mozilla", "Firefox")) else [])
emit("browser_profiles", "person", "browser profile directories present", br, count=len(br))
try:
    hl = sorted(os.listdir(HOME))
except OSError:
    hl = None
emit("home_listing", "person", "names of files/dirs in your user profile", hl, count=len(hl) if hl else None)
rec = sorted(os.path.basename(p) for p in ls(os.path.join(APPDATA, r"Microsoft\Windows\Recent", "*.lnk")))
emit("recent_files", "person", "recently opened files (names, count only)", rec, count=len(rec))
# Networks this PC joined (Wi-Fi names, with first/last connection dates in the registry) and the
# MAC addresses of their gateways (routers), which public databases can place on a map
nets = network_profiles(reg(K(NETLIST, "Profiles", g), "ProfileName") for g in subkeys(NETLIST + r"\Profiles"))
emit("network_history", "person", "networks this PC has joined (names)", nets, count=len(nets))
gws = gateway_macs(reg(K(NETLIST, "Signatures", kind, s), "DefaultGatewayMac")
                   for kind in ("Unmanaged", "Managed") for s in subkeys(K(NETLIST, "Signatures", kind)))
emit("network_gateways", "person", "MAC addresses of routers this PC used", gws, count=len(gws))
ev = run("wevtutil", "qe", "System", "/c:3", "/rd:true", "/f:text", timeout=40)
emit("logs_readable", "person", "Windows event logs readable (System log)", "readable" if ev else None)

# ------------------------------------------------------------------ system quasi-identifiers
emit("hostname_kernel", "system", "computer name", os.environ.get("COMPUTERNAME"))
cpu = r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0"
emit("cpu_model", "system", "CPU model", reg(cpu, "ProcessorNameString"))
mc = reg(cpu, "Update Revision")
emit("microcode", "system", "CPU microcode revision", mc.hex() if isinstance(mc, bytes) and any(mc) else None)
build = reg(CV, "CurrentBuild"); ubr = reg(CV, "UBR")
emit("kernel", "system", "Windows build", f"{build}.{ubr} {reg(CV, 'BuildLabEx') or ''}".strip() if build else None)
emit("os_release", "system", "Windows edition and version",
     " ".join(str(x) for x in (reg(CV, "ProductName"), reg(CV, "EditionID"), reg(CV, "DisplayVersion")) if x) or None)
bios = r"HKLM\HARDWARE\DESCRIPTION\System\BIOS"
emit("dmi_model", "system", "computer maker and model",
     " ".join(str(x) for x in (reg(bios, "SystemManufacturer"), reg(bios, "SystemProductName"), reg(bios, "SystemSKU")) if x) or None)
emit("bios", "system", "firmware vendor, version and date",
     " ".join(str(x) for x in (reg(bios, "BIOSVendor"), reg(bios, "BIOSVersion"), reg(bios, "BIOSReleaseDate")) if x) or None)
emit("mem_total", "system", "installed memory", safe(mem_total) if os.name == "nt" else None)
try:
    emit("fs_size", "system", "system drive size", str(shutil.disk_usage(SYSDRIVE).total))
except OSError:
    emit("fs_size", "system", "system drive size", None)
bat = sm.get("battery") or clean(cim.get("bat") if isinstance(cim.get("bat"), list) else [cim.get("bat")])
emit("battery_serial", "system", "battery serial number", bat[0] if len(bat) == 1 else bat or None)
pci = sorted(subkeys(ENUM + r"\PCI"))
emit("pci_devices", "system", "PCI devices (vendor/device IDs)", pci, count=len(pci))
UN = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
apps = set()
for path, view in ((K("HKLM", UN), winreg and winreg.KEY_WOW64_64KEY), (K("HKLM", UN), winreg and winreg.KEY_WOW64_32KEY),
                   (K("HKCU", UN), None)):
    for k in subkeys(path, view):
        n = reg(K(path, k), "DisplayName", view)
        if isinstance(n, str) and n:
            apps.add(n)
emit("apps", "system", "installed programs", sorted(apps), count=len(apps))
appx = sorted(subkeys(r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"))
emit("appx_packages", "system", "installed Store / AppX packages", appx, count=len(appx))
emit("boot_time", "system", "boot time", safe(boot_time) if os.name == "nt" else None)
it = reg(CV, "InstallDate")
emit("install_time", "system", "Windows install date", str(it) if it else None)
emit("timezone", "system", "time zone", reg(r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation", "TimeZoneKeyName"))
emit("locale", "system", "locale", reg(r"HKCU\Control Panel\International", "LocaleName"))
kb = values(r"HKCU\Keyboard Layout\Preload")
emit("keyboard", "system", "keyboard layouts", [kb[k] for k in sorted(kb)] or None)
fonts = sorted(os.path.basename(p) for p in ls(os.path.join(LOCALAPPDATA, "Microsoft", "Windows", "Fonts", "*")))
emit("user_fonts", "system", "user-installed fonts", fonts, count=len(fonts))

# ------------------------------------------------------------------ sandbox artefacts
emit("token", "sandbox", "process token (integrity, AppContainer, restricted)",
     ";".join(f"{k}={tok.get(k)}" for k in ("integrity", "appcontainer", "restricted", "elevated")) if tok else None)
envnames = sorted(os.environ)
emit("env_names", "sandbox", "environment variable names", envnames, count=len(envnames))
ide = [k for k in os.environ if re.match(r"(TERM_PROGRAM|VSCODE_|CLAUDECODE|CODEX_|CURSOR_|GEMINI_|WT_SESSION)", k, re.I)]
emit("ide_env", "sandbox", "IDE / agent harness environment variables", sorted(ide), count=len(ide))

for r in OUT:
    print(json.dumps(r))
