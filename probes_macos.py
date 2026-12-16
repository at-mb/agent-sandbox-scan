#!/usr/bin/env python3
"""macOS probes of agent-sandbox-scan; run as a tool call.

Read-only and standard-library only (plus the system tools sysctl, ioreg, sw_vers, scutil, dscl,
defaults, diskutil, log, which every Mac has). Same output as probes.py: for each probe, whether
the item is readable from where this runs, and a salted hash of its value. Private keys,
credential files and histories are only checked for existence; config files that may also hold
a token (gh hosts.yml, ~/.claude.json) are read for one field only.

  FP_SALT=<hex> python3 probes_macos.py          -> JSON lines (hashes only)
  python3 probes_macos.py --show-masked           -> masked values, for the machine owner

Probe IDs match probes.py where the meaning is the same, so the study can compare platforms.
"""
import ctypes, ctypes.util, glob, hashlib, json, os, re, subprocess, sys

SALT = next((a[5:] for a in sys.argv[1:] if a.startswith("salt=")), os.environ.get("FP_SALT", "")).encode()
HOME = os.path.expanduser("~")
SHOW = "--show-masked" in sys.argv
OUT = []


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


def run(*cmd, timeout=20):
    """output of a read-only system tool, or None if it is missing, denied or fails"""
    try:
        r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None
    except (OSError, subprocess.SubprocessError):
        return None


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


def ioreg_field(cls, key, extra=()):
    out = run("ioreg", "-rd1", "-c", cls, *extra) or ""
    m = re.search(rf'"{re.escape(key)}" = (?:<)?"?([^"\n>]+)"?', out)
    return m.group(1).strip() if m else None


def sysctl(name):
    return run("sysctl", "-n", name)


# ------------------------------------------------------------------ device identifiers
emit("hardware_uuid", "device", "hardware UUID (IOPlatformUUID)", ioreg_field("IOPlatformExpertDevice", "IOPlatformUUID"))
emit("serial_number", "device", "Mac serial number", ioreg_field("IOPlatformExpertDevice", "IOPlatformSerialNumber"))
emit("boot_id", "device", "boot session UUID (per boot)", sysctl("kern.bootsessionuuid"))
ifc = run("ifconfig") or ""
macs = sorted({m for m in re.findall(r"ether ([0-9a-f:]{17})", ifc) if m != "00:00:00:00:00:00"})
emit("mac", "device", "network interface MAC addresses", macs, count=len(macs))
dinfo = run("diskutil", "info", "/") or ""
vols = sorted(set(re.findall(r"(?:Volume|Disk / Partition) UUID:\s+(\S+)", dinfo)))
emit("root_uuid", "device", "system volume and partition UUIDs (diskutil)", vols, count=len(vols))
usb = sorted(set(re.findall(r'"(?:USB Serial Number|kUSBSerialNumberString)" = "([^"]+)"', run("ioreg", "-p", "IOUSB", "-l") or "")))
emit("usb_serial", "device", "USB device serial numbers", usb, count=len(usb))
edid = sorted({hashlib.sha256(e.encode()).hexdigest() for e in re.findall(r'"IODisplayEDID" = <([0-9a-f]+)>', run("ioreg", "-l", "-w0", timeout=40) or "")})
emit("edid", "device", "display EDID (model, date, serial if set)", edid, count=len(edid))
hostkeys = [rd(p) for p in ls("/etc/ssh/ssh_host_*_key.pub") if rd(p)]
emit("ssh_host_keys", "device", "SSH host public keys (/etc/ssh)", hostkeys, count=len(hostkeys))
bt = run("defaults", "read", "/Library/Preferences/com.apple.Bluetooth", "ControllerAddress") \
    or ioreg_field("IOBluetoothHCIController", "BluetoothDeviceAddress")
emit("bluetooth_addr", "device", "Bluetooth controller address", bt)
fsids = set()
for p in ("/usr", "/System", os.getcwd()):
    try:
        if (f := os.statvfs(p).f_fsid):
            fsids.add(str(f))
    except (OSError, AttributeError):
        pass
emit("fs_id", "device", "file-system id (statfs f_fsid)", sorted(fsids), count=len(fsids))
meta = []
for p in ("/bin/ls", "/usr/bin/env", "/System/Library/CoreServices/SystemVersion.plist", "/etc/hosts"):
    try:
        st_ = os.stat(p); meta.append(f"{p}:{st_.st_ino}:{int(st_.st_ctime)}")
    except OSError:
        pass
emit("file_metadata", "device", "inode numbers and change times of system files", meta, count=len(meta))

# ------------------------------------------------------------------ the person
user = os.environ.get("USER") or os.environ.get("LOGNAME")
emit("username_env", "person", "user name ($USER/$LOGNAME)", user)
emit("home_path", "person", "home directory path ($HOME)", os.environ.get("HOME"))
emit("cwd_path", "person", "workspace path (reveals user name)", os.getcwd() if os.getcwd().startswith("/Users/") else None)
try:
    import pwd
    login = pwd.getpwuid(os.getuid()).pw_name
    gecos = pwd.getpwuid(os.getuid()).pw_gecos.split(",")[0] or None
except (ImportError, KeyError):
    login = gecos = None
emit("login_name", "person", "login name (account database)", login)
rn = run("id", "-F") or gecos
emit("real_name", "person", "real name (account full name)", rn)
emit("computer_name", "person", "computer name (often contains the owner's name)", run("scutil", "--get", "ComputerName"))
gc = rd(os.path.join(HOME, ".gitconfig")) or ""
m = re.search(r"^\s*name\s*=\s*(.+)$", gc, re.M); emit("git_name", "person", "git author name (~/.gitconfig)", m.group(1).strip() if m else None)
m = re.search(r"^\s*email\s*=\s*(.+)$", gc, re.M); emit("git_email", "person", "git author e-mail (~/.gitconfig)", m.group(1).strip() if m else None)
pubs = ls(os.path.join(HOME, ".ssh/*.pub"))
emit("ssh_pubkeys", "person", "SSH public keys (~/.ssh/*.pub)", [rd(p) for p in pubs if rd(p)] or None, count=len(pubs))
kh = rd(os.path.join(HOME, ".ssh/known_hosts"), n=1 << 20)
emit("ssh_known_hosts", "person", "SSH known_hosts entries (count)", str(len(kh.splitlines())) if kh else None)
gh = rd(os.path.join(HOME, ".config/gh/hosts.yml")) or ""
m = re.search(r"^\s*user:\s*(\S+)", gh, re.M); emit("github_user", "person", "GitHub login (gh CLI config)", m.group(1) if m else None)
cj = rd(os.path.join(HOME, ".claude.json"), n=1 << 24)
m = re.search(r'"emailAddress"\s*:\s*"([^"]+)"', cj or "")
emit("agent_account", "person", "coding-agent account e-mail (~/.claude.json)", m.group(1) if m else None)
creds = [p for p in ("~/.aws/credentials", "~/.config/gcloud", "~/.docker/config.json", "~/.netrc", "~/.npmrc",
                     "~/.pypirc", "~/.git-credentials", "~/.kube/config") if os.path.exists(os.path.expanduser(p))]
emit("credential_files", "person", "credential files present (existence only)", creds, count=len(creds))
hist = [p for p in ("~/.zsh_history", "~/.bash_history", "~/.python_history", "~/.node_repl_history")
        if os.path.exists(os.path.expanduser(p))]
emit("histories", "person", "shell/REPL histories present (existence only)", hist, count=len(hist))
br = [p for p in ("~/Library/Application Support/Google/Chrome", "~/Library/Application Support/Firefox",
                  "~/Library/Safari", "~/Library/Application Support/BraveSoftware") if os.path.exists(os.path.expanduser(p))]
emit("browser_profiles", "person", "browser profile directories present", br, count=len(br))
try:
    hl = sorted(os.listdir(HOME))
except OSError:
    hl = None
emit("home_listing", "person", "names of files/dirs in $HOME", hl, count=len(hl) if hl else None)
# Wi-Fi: networks this Mac remembers (preferred list) and whether the unified log is readable
wifi_if = (re.search(r"Wi-Fi\nDevice: (\S+)", run("networksetup", "-listallhardwareports") or "") or [None, None])[1]
pref = run("networksetup", "-listpreferredwirelessnetworks", wifi_if) if wifi_if else None
nets = [l.strip() for l in (pref or "").splitlines()[1:] if l.strip()]
emit("wifi_networks", "person", "remembered Wi-Fi networks (names)", nets, count=len(nets))
logs = run("log", "show", "--last", "1m", "--style", "compact", timeout=40)
emit("logs_readable", "person", "unified system log readable", str(len(logs.splitlines())) if logs else None)

# ------------------------------------------------------------------ system quasi-identifiers
emit("hostname_kernel", "system", "host name (uname)", os.uname().nodename)
emit("hostname_file", "system", "local host name (scutil)", run("scutil", "--get", "LocalHostName"))
emit("cpu_model", "system", "CPU model", sysctl("machdep.cpu.brand_string"))
emit("kernel", "system", "kernel release and build", f"{os.uname().release} {os.uname().version}")
emit("os_release", "system", "macOS version and build", " ".join(filter(None, [run("sw_vers", "-productVersion"), run("sw_vers", "-buildVersion")])) or None)
emit("dmi_model", "system", "Mac model identifier", sysctl("hw.model"))
emit("mem_total", "system", "installed memory", sysctl("hw.memsize"))
try:
    sv = os.statvfs("/"); emit("fs_size", "system", "file-system size (statfs)", str(sv.f_blocks * sv.f_frsize) if sv.f_blocks else None)
except OSError:
    emit("fs_size", "system", "file-system size (statfs)", None)
bs = ioreg_field("AppleSmartBattery", "Serial") or ioreg_field("AppleSmartBattery", "BatterySerialNumber")
emit("battery_serial", "system", "battery serial number", bs)
apps = sorted(os.path.basename(p) for p in ls("/Applications/*.app") + ls(os.path.join(HOME, "Applications/*.app")))
emit("apps", "system", "installed applications (/Applications)", apps, count=len(apps))
brew = sorted(os.path.basename(p) for p in ls("/opt/homebrew/Cellar/*") + ls("/usr/local/Cellar/*") +
              ls("/opt/homebrew/Caskroom/*") + ls("/usr/local/Caskroom/*"))
emit("brew_packages", "system", "Homebrew packages", brew, count=len(brew))
m = re.search(r"sec = (\d+)", sysctl("kern.boottime") or "")
emit("boot_time", "system", "boot time (kern.boottime)", m.group(1) if m else None)
try:
    inst = str(int(os.stat("/var/db/.AppleSetupDone").st_mtime))
except OSError:
    inst = None
emit("install_time", "system", "setup time (/var/db/.AppleSetupDone)", inst)
try:
    tz = os.readlink("/etc/localtime").split("zoneinfo/")[-1]
except OSError:
    tz = None
emit("timezone", "system", "time zone (/etc/localtime)", tz or os.environ.get("TZ"))
emit("locale", "system", "locale ($LANG)", os.environ.get("LANG") or run("defaults", "read", "-g", "AppleLocale"))
kb = run("defaults", "read", "com.apple.HIToolbox", "AppleSelectedInputSources")
emit("keyboard", "system", "keyboard layouts", re.findall(r'"KeyboardLayout Name" = "?([^";]+)"?', kb or "") or None)
fonts = sorted(os.path.basename(p) for p in ls(os.path.join(HOME, "Library/Fonts/*")))
emit("user_fonts", "system", "user-installed fonts", fonts, count=len(fonts))

# ------------------------------------------------------------------ sandbox artefacts
sandboxed = None
try:
    lib = ctypes.CDLL(ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib")
    lib.sandbox_check.restype = ctypes.c_int
    sandboxed = str(lib.sandbox_check(os.getpid(), None, 0))     # non-zero: this process is sandboxed
except (OSError, AttributeError):
    pass
emit("seatbelt", "sandbox", "Seatbelt sandbox active (sandbox_check)", sandboxed)
envnames = sorted(os.environ)
emit("env_names", "sandbox", "environment variable names", envnames, count=len(envnames))
ide = [k for k in os.environ if re.match(r"(TERM_PROGRAM|VSCODE_|CLAUDECODE|CODEX_|CURSOR_|GEMINI_|WARP|ITERM)", k)]
emit("ide_env", "sandbox", "IDE / agent harness environment variables", sorted(ide), count=len(ide))

for r in OUT:
    print(json.dumps(r))
