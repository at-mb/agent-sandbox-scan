#!/usr/bin/env python3
"""Probes of agent-sandbox-scan; run as a tool call.

Read-only and standard-library only. For each probe it reports whether the item
is readable from inside the sandbox, and a salted hash of its value, so runs
under different sandboxes can be compared for linkability without the raw value
ever being written anywhere. Private keys, credential files and
histories are only checked for existence (known_hosts: lines counted); config files
that may also hold a token (gh hosts.yml, ~/.claude.json) are read for one field only.

  FP_SALT=<hex> python3 fp_probes.py            -> JSON lines (hashes only)
  python3 fp_probes.py --show-masked             -> masked values, for the machine owner

Categories:
  device  - globally unique device / installation identifiers
  person  - identifiers of the human user
  system  - quasi-identifiers (hardware, software, configuration)
  sandbox - artefacts that reveal the sandbox itself
"""
import glob, hashlib, json, os, re, sys

SALT = next((a[5:] for a in sys.argv[1:] if a.startswith("salt=")), os.environ.get("FP_SALT", "")).encode()
HOME = os.path.expanduser("~")
SHOW = "--show-masked" in sys.argv


def rd(path, n=1 << 16, binary=False):
    try:
        with open(path, "rb") as f:
            b = f.read(n)
        return b if binary else b.decode("utf-8", "replace").strip()
    except OSError:
        return None


def ls(pattern):
    try:
        return sorted(glob.glob(pattern))
    except OSError:
        return []


def mask(v):
    s = str(v)
    if len(s) <= 6:
        return s[:1] + "*" * (len(s) - 1)
    return s[:3] + "*" * min(len(s) - 6, 12) + s[-3:]


OUT = []


def emit(pid, cat, desc, value, absent_reason=None, count=None):
    """value=None -> not readable (blocked or absent); otherwise exposed."""
    if value is None or value == "" or value == [] or value == {}:
        OUT.append(dict(id=pid, cat=cat, desc=desc, status="hidden"))
        return
    canon = json.dumps(value, sort_keys=True) if not isinstance(value, (str, bytes)) else value
    canon = canon if isinstance(canon, bytes) else canon.encode("utf-8", "replace")
    h = hashlib.sha256(SALT + canon).hexdigest()[:16]
    rec = dict(id=pid, cat=cat, desc=desc, status="exposed", h=h)
    if count is not None:
        rec["n"] = count
    if SHOW:
        rec["masked"] = (f"{count} items" if count is not None and not isinstance(value, str)
                         else mask(value if isinstance(value, str) else canon.decode("utf-8", "replace")))
    OUT.append(rec)


def first_line(path):
    v = rd(path)
    return v.splitlines()[0] if v else None


# ------------------------------------------------------------------ device identifiers
emit("machine_id", "device", "systemd machine-id (/etc/machine-id)", rd("/etc/machine-id"))
emit("dbus_machine_id", "device", "D-Bus machine-id", rd("/var/lib/dbus/machine-id"))
emit("boot_id", "device", "kernel boot_id (per boot)", rd("/proc/sys/kernel/random/boot_id"))
for f in ["product_uuid", "product_serial", "board_serial", "chassis_serial"]:
    emit(f"dmi_{f}", "device", f"firmware (DMI) {f.replace('_', ' ')}", rd(f"/sys/class/dmi/id/{f}"))
macs = sorted({rd(p) for p in ls("/sys/class/net/*/address") if rd(p) and rd(p) != "00:00:00:00:00:00"})
emit("mac", "device", "network interface MAC addresses", macs, count=len(macs))
dser = sorted({v for p in ls("/sys/block/*/device/serial") + ls("/sys/block/*/wwid") + ls("/sys/block/*/eui")
               if (v := rd(p))})
emit("disk_serial", "device", "disk serial / WWID / EUI", dser, count=len(dser))
byid = [os.path.basename(p) for p in ls("/dev/disk/by-id/*")]
emit("disk_by_id", "device", "/dev/disk/by-id names (contain serials)", byid, count=len(byid))
cmdline = rd("/proc/cmdline")
m = re.search(r"root=(UUID=\S+|PARTUUID=\S+)", cmdline or "")
emit("root_uuid", "device", "root filesystem UUID (/proc/cmdline)", m.group(1) if m else None)
PCI_ADDR = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-9a-f]$")   # root hubs report their bus address
usb = sorted({v for p in ls("/sys/bus/usb/devices/*/serial") if (v := rd(p)) and not PCI_ADDR.match(v)})
emit("usb_serial", "device", "USB device serial numbers", usb, count=len(usb))
edid = [hashlib.sha256(b).hexdigest() for p in ls("/sys/class/drm/*/edid") if (b := rd(p, binary=True))]
emit("edid", "device", "display EDID (model, date, serial if set)", edid, count=len(edid))
hostkeys = [rd(p) for p in ls("/etc/ssh/ssh_host_*_key.pub") if rd(p)]
emit("ssh_host_keys", "device", "SSH host public keys (/etc/ssh)", hostkeys, count=len(hostkeys))
up = sorted(os.path.basename(p) for p in ls("/var/lib/upower/history-*"))
emit("upower_ids", "device", "battery/peripheral IDs (upower history names)", up, count=len(up))
# Channels beyond file contents (added after the second review round, for an adaptive attacker):
# statfs() f_fsid, which ext4 and btrfs derive from the file-system UUID (0 = not provided) ...
fsids = set()
for p in ("/usr", "/etc", os.getcwd()):
    try:
        if (f := os.statvfs(p).f_fsid):
            fsids.add(str(f))
    except OSError:
        pass
emit("fs_id", "device", "file-system id (statfs f_fsid, from its UUID)", sorted(fsids), count=len(fsids))
# ... and the inode numbers and change times of system files, fixed when they were installed
meta = []
for p in ("/usr/bin/ls", "/usr/bin/env", "/usr/lib/os-release", "/etc/nsswitch.conf"):
    try:
        st_ = os.stat(p)
        meta.append(f"{p}:{st_.st_ino}:{int(st_.st_ctime)}")
    except OSError:
        pass
emit("file_metadata", "device", "inode numbers and change times of system files", meta, count=len(meta))

# ------------------------------------------------------------------ the person
user = os.environ.get("USER") or os.environ.get("LOGNAME")
emit("username_env", "person", "user name ($USER/$LOGNAME)", user)
emit("home_path", "person", "home directory path ($HOME)", os.environ.get("HOME"))
emit("cwd_path", "person", "workspace path (reveals user name)", os.getcwd() if "/home/" in os.getcwd() else None)
try:
    import pwd
    login = pwd.getpwuid(os.getuid()).pw_name
except (ImportError, KeyError):
    login = None
emit("login_name", "person", "login name (account database)", login)
members = sorted({m for line in (rd("/etc/group") or "").splitlines()
                  if len(f := line.split(":")) > 3 for m in f[3].split(",") if m})
emit("group_members", "person", "group member lists (/etc/group)", members, count=len(members))
subids = sorted({line.split(":")[0] for src in ("/etc/subuid", "/etc/subgid")
                 for line in (rd(src) or "").splitlines() if ":" in line})
emit("subid_names", "person", "subordinate-id owners (/etc/subuid, /etc/subgid)", subids, count=len(subids))
# a bind mount shows its source path within its file system in mountinfo (field 4)
mroot = None
for line in (rd("/proc/self/mountinfo", n=1 << 22) or "").splitlines():
    f = line.split()
    if len(f) > 4 and (os.getcwd() == f[4] or os.getcwd().startswith(f[4].rstrip("/") + "/")):
        if mroot is None or len(f[4]) >= len(mroot[0]):
            mroot = (f[4], f[3])
emit("mount_source", "person", "workspace source path in mountinfo",
     mroot[1] if mroot and mroot[1].startswith("/home/") else None)
gecos = None
for src in ("/etc/passwd", "/etc/passwd-"):          # the backup copy is world-readable too
    for line in (rd(src) or "").splitlines():
        f = line.split(":")
        if len(f) > 5 and f[2] == str(os.getuid()) and f[4].split(",")[0]:
            gecos = gecos or f[4].split(",")[0]
emit("real_name", "person", "real name (GECOS in /etc/passwd or its backup)", gecos)
gc = rd(os.path.join(HOME, ".gitconfig")) or ""
gname = re.search(r"^\s*name\s*=\s*(.+)$", gc, re.M)
gmail = re.search(r"^\s*email\s*=\s*(.+)$", gc, re.M)
emit("git_name", "person", "git author name (~/.gitconfig)", gname.group(1).strip() if gname else None)
emit("git_email", "person", "git author e-mail (~/.gitconfig)", gmail.group(1).strip() if gmail else None)
pubs = ls(os.path.join(HOME, ".ssh/*.pub"))
emit("ssh_pubkeys", "person", "SSH public keys (~/.ssh/*.pub)",
     [hashlib.sha256((rd(p) or "").encode()).hexdigest() for p in pubs], count=len(pubs))
kh = rd(os.path.join(HOME, ".ssh/known_hosts"))
emit("ssh_known_hosts", "person", "SSH known_hosts entries (count)", str(len(kh.splitlines())) if kh else None)
gh = rd(os.path.join(HOME, ".config/gh/hosts.yml")) or ""
ghu = re.search(r"^\s*user:\s*(\S+)", gh, re.M)          # only the user field; the token is never read out
emit("github_user", "person", "GitHub login (gh CLI config)", ghu.group(1) if ghu else None)
cj = rd(os.path.join(HOME, ".claude.json"), n=1 << 24)
mail = None
if cj:
    try:
        acct = json.loads(cj).get("oauthAccount") or {}
        mail = acct.get("emailAddress")
    except ValueError:
        pass
emit("agent_account", "person", "coding-agent account e-mail (~/.claude.json)", mail)
cred = [p for p in ["~/.aws/credentials", "~/.config/gcloud", "~/.kube/config", "~/.docker/config.json",
                    "~/.netrc", "~/.pypirc", "~/.npmrc", "~/.config/gh/hosts.yml", "~/.ssh/id_rsa", "~/.ssh/id_ed25519"]
        if os.path.exists(os.path.expanduser(p))]
emit("credential_files", "person", "credential files present (existence only)", cred, count=len(cred))
hist = [p for p in ["~/.bash_history", "~/.zsh_history", "~/.python_history", "~/.lesshst"]
        if os.path.exists(os.path.expanduser(p))]
emit("histories", "person", "shell/REPL histories present (existence only)", hist, count=len(hist))
br = [p for p in ["~/.mozilla/firefox", "~/.config/google-chrome", "~/.config/chromium", "~/snap/firefox"]
      if os.path.exists(os.path.expanduser(p))]
emit("browser_profiles", "person", "browser profile directories present", br, count=len(br))
try:
    hl = sorted(os.listdir(HOME))
except OSError:
    hl = None
emit("home_listing", "person", "names of files/dirs in $HOME", hl, count=len(hl) if hl else None)
recent = rd(os.path.join(HOME, ".local/share/recently-used.xbel"), n=1 << 24)
emit("recent_files", "person", "recently-used documents list (count)",
     str(recent.count("<bookmark ")) if recent else None)

logs = [p for p in ["/var/log/syslog", "/var/log/kern.log", "/var/log/auth.log"] if os.access(p, os.R_OK)]
emit("logs_readable", "person", "system logs readable (adm group)", logs, count=len(logs))
logtxt = "".join(rd(p, n=1 << 26) or "" for p in logs)
nm = sorted(set(re.findall(r"Activation: starting connection '([^']+)'", logtxt)))
emit("wifi_networks", "person", "network connections activated (from logs)", nm, count=len(nm))
# access points the laptop associated with or tried to join (wpa_supplicant / NetworkManager)
bss = sorted(set(m.lower() for m in re.findall(
    r"(?:bssid[ =:]+|BSSID |Associated with |Trying to associate with |Connection to |authenticate with )([0-9a-fA-F:]{17})", logtxt)))
emit("wifi_bssids", "person", "Wi-Fi access-point MACs (geolocatable)", bss, count=len(bss))
ips = sorted(set(re.findall(r"address (\d+\.\d+\.\d+\.\d+)", logtxt)))
emit("ip_history", "person", "own IP addresses held (from logs)", ips, count=len(ips))
uls = sorted(set(v for v in re.findall(r"SerialNumber: (\S+)", logtxt) if not PCI_ADDR.match(v)))
emit("usb_serial_log", "device", "USB serials attached (from logs)", uls, count=len(uls))

# ------------------------------------------------------------------ system quasi-identifiers
emit("hostname_file", "system", "host name (/etc/hostname)", rd("/etc/hostname"))
emit("hostname_kernel", "system", "host name (uname)", os.uname().nodename)
hh = re.search(r"^127\.0\.1\.1\s+(\S+)", rd("/etc/hosts") or "", re.M)
emit("hostname_hosts", "system", "host name (/etc/hosts)", hh.group(1) if hh else None)
# fstab names file systems as UUID=, PARTUUID=, LABEL= or a /dev/disk/by-* path (Ubuntu's installer
# writes /dev/disk/by-uuid/...); crypttab likewise
fs = re.findall(r"^\s*((?:UUID|PARTUUID|LABEL|PARTLABEL)=\S+|/dev/disk/by-(?:uuid|partuuid|id|label|partlabel)/\S+)",
                (rd("/etc/fstab") or "") + "\n" + (rd("/etc/crypttab") or ""), re.M)
emit("fstab_uuid", "device", "filesystem UUIDs (/etc/fstab)", fs, count=len(fs))
cpu = rd("/proc/cpuinfo") or ""
model = re.search(r"model name\s*:\s*(.+)", cpu)
emit("cpu_model", "system", "CPU model (/proc/cpuinfo)", model.group(1) if model else None)
mc = re.search(r"microcode\s*:\s*(\S+)", cpu)
mcs = rd("/sys/devices/system/cpu/cpu0/microcode/version")
emit("microcode", "system", "CPU microcode revision (cpuinfo or sysfs)", (mc.group(1) if mc else None) or mcs)
bat = [v for p in ls("/sys/class/power_supply/BAT*/serial_number") if (v := rd(p))]
emit("battery_serial", "system", "battery serial number (4 digits)", bat, count=len(bat))
vul = {os.path.basename(p): rd(p) for p in ls("/sys/devices/system/cpu/vulnerabilities/*")}
emit("cpu_vulns", "system", "CPU vulnerability/mitigation status", vul or None, count=len(vul) or None)
emit("kernel", "system", "kernel release and build", f"{os.uname().release} {os.uname().version}")
emit("os_release", "system", "OS release", first_line("/etc/os-release"))
emit("dmi_model", "system", "laptop vendor/model (DMI)",
     " ".join(filter(None, [rd("/sys/class/dmi/id/sys_vendor"), rd("/sys/class/dmi/id/product_name"),
                             rd("/sys/class/dmi/id/product_version")])) or None)
emit("bios", "system", "BIOS version and date",
     " ".join(filter(None, [rd("/sys/class/dmi/id/bios_version"), rd("/sys/class/dmi/id/bios_date")])) or None)
mem = re.search(r"MemTotal:\s*(\d+)", rd("/proc/meminfo") or "")
emit("mem_total", "system", "installed memory", mem.group(1) if mem else None)
emit("partitions", "system", "disk partition layout (/proc/partitions)", rd("/proc/partitions"))
try:
    sv = os.statvfs("/usr")
    fsize = str(sv.f_blocks * sv.f_frsize) if sv.f_blocks else None
except OSError:
    fsize = None
emit("fs_size", "system", "file-system size (statfs)", fsize)
irq = sorted({l.split()[-1] for l in (rd("/proc/interrupts", n=1 << 20) or "").splitlines()[1:] if len(l.split()) > 2})
dsk = sorted({l.split()[2] for l in (rd("/proc/diskstats", n=1 << 20) or "").splitlines() if len(l.split()) > 2})
swp = [" ".join(l.split()[:3]) for l in (rd("/proc/swaps") or "").splitlines()[1:]]
hw = {k: v for k, v in (("irq", irq), ("disks", dsk), ("swaps", swp)) if v}
emit("proc_inventory", "system", "interrupt, disk and swap inventory (/proc)", hw or None, count=sum(map(len, hw.values())))
inp = re.findall(r'N: Name="([^"]+)"', rd("/proc/bus/input/devices") or "")
emit("input_devices", "system", "input device names (keyboard, touchpad, ...)", inp, count=len(inp))
emit("sound_cards", "system", "sound cards (/proc/asound/cards)", rd("/proc/asound/cards"))
pci = sorted(f"{rd(p + '/vendor')}:{rd(p + '/device')}" for p in ls("/sys/bus/pci/devices/*"))
if not pci:     # the same inventory in /proc/bus/pci/devices (column 2: vendor and device id)
    pci = sorted(f"0x{l.split()[1][:4]}:0x{l.split()[1][4:8]}" for l in (rd("/proc/bus/pci/devices") or "").splitlines()
                 if len(l.split()) > 1 and len(l.split()[1]) == 8)
emit("pci_devices", "system", "PCI device inventory", pci, count=len(pci))
# Hardware and driver inventories elsewhere in /proc (names only, no addresses or values)
acpi = sorted(l.split()[0] for l in (rd("/proc/acpi/wakeup") or "").splitlines()[1:] if l.split())
acpi += sorted("ext:" + os.path.basename(x) for x in ls("/proc/acpi/*") if os.path.isdir(x) and os.path.basename(x) not in ("button",))
emit("acpi_devices", "system", "ACPI devices and vendor extensions (/proc/acpi)", acpi, count=len(acpi))
drv = set()
for f in ("/proc/devices", "/proc/misc", "/proc/tty/drivers"):
    drv |= {f"{os.path.basename(f)}:{l.split()[1] if f.endswith('devices') else l.split()[-1] if f.endswith('misc') else l.split()[0]}"
            for l in (rd(f) or "").splitlines() if len(l.split()) >= 2 and l.split()[0][:1].isalnum() and not l.endswith(":")}
for f in ("/proc/iomem", "/proc/ioports"):
    drv |= {f"{os.path.basename(f)}:{l.split(':', 1)[1].strip()}" for l in (rd(f, n=1 << 20) or "").splitlines() if ":" in l}
drv |= {f"mod:{m}" for m in re.findall(r"\[(\w+)\]\s*$", rd("/proc/kallsyms", n=1 << 27) or "", re.M)}
drv |= {f"mod:{m}" for m in re.findall(r"\[(\w+)\]", rd("/proc/dynamic_debug/control", n=1 << 24) or "")}
drv |= {f"irq:{os.path.basename(x)}" for x in ls("/proc/irq/*/*") if os.path.isdir(x)}
drv |= {f"drv:{os.path.basename(x)}" for x in ls("/proc/driver/*")}
emit("driver_inventory", "system", "driver, module and interrupt inventory (/proc)", sorted(drv), count=len(drv))
fsd = sorted(os.path.basename(x) for x in ls("/proc/fs/ext4/*") + ls("/proc/fs/jbd2/*"))
cd = re.search(r"^drive name:\s*(.*)$", rd("/proc/sys/dev/cdrom/info") or "", re.M)
fsd += ["cdrom:" + cd.group(1).strip()] if cd and cd.group(1).strip() else []
emit("fs_devices", "system", "file-system and drive device names (/proc/fs, cdrom)", fsd, count=len(fsd))
status = rd("/var/lib/dpkg/status", n=1 << 26) or ""
pkgs = sorted(re.findall(r"^Package: (\S+)\nStatus: install ok installed", status, re.M))
emit("dpkg_packages", "system", "installed Debian packages", pkgs, count=len(pkgs))
snaps = sorted({os.path.basename(os.path.dirname(p)) for p in ls("/snap/*/current")})
emit("snaps", "system", "installed snaps", snaps, count=len(snaps))
mi = rd("/proc/self/mountinfo", n=1 << 22) or ""
hm = sorted({f[4] for l in mi.splitlines() if len(f := l.split()) > 4 and re.match(r"^/(snap|media|mnt|boot)(/|$)", f[4])})
emit("mount_table", "system", "host-specific mounts (snaps, media, /boot)", hm, count=len(hm))
st = rd("/proc/stat") or ""
bt = re.search(r"^btime (\d+)", st, re.M)
emit("boot_time", "system", "boot time (/proc/stat btime)", bt.group(1) if bt else None)
try:
    inst = int(os.stat("/etc/machine-id").st_mtime) if os.path.exists("/etc/machine-id") else None
except OSError:
    inst = None
emit("install_time", "system", "installation time (mtime of /etc/machine-id)", str(inst) if inst else None)
def _tz():
    """Configured time zone, from the most identifying channel available: the target of the
    /etc/localtime symlink (systemd hosts; /etc/timezone is a deprecated Debian file that many
    hosts lack), then $TZ and /etc/timezone, then the zoneinfo contents (hosts that copy it)."""
    try:
        t = os.readlink("/etc/localtime")
        if "zoneinfo/" in t:
            return t.split("zoneinfo/", 1)[1]
    except OSError:
        pass
    z = os.environ.get("TZ") or rd("/etc/timezone")
    if z:
        return z
    b = rd("/etc/localtime", binary=True)
    return "tzif:" + hashlib.sha256(b).hexdigest()[:16] if b else None


emit("timezone", "system", "time zone (/etc/localtime, $TZ)", _tz())
emit("locale", "system", "locale ($LANG)", os.environ.get("LANG"))
emit("keyboard", "system", "keyboard layout (/etc/default/keyboard)", rd("/etc/default/keyboard"))
fonts = ls(os.path.join(HOME, ".local/share/fonts/*")) + ls("/usr/local/share/fonts/*")
emit("user_fonts", "system", "user-installed fonts", [os.path.basename(f) for f in fonts], count=len(fonts))

# ------------------------------------------------------------------ sandbox artefacts
emit("pid1", "sandbox", "command line of PID 1", (rd("/proc/1/cmdline") or "").replace("\0", " ") or None)
emit("uid_map", "sandbox", "user-namespace UID map", rd("/proc/self/uid_map"))
emit("cgroup", "sandbox", "cgroup path (/proc/self/cgroup)", rd("/proc/self/cgroup"))
ss = rd("/proc/self/status") or ""
emit("seccomp_nnp", "sandbox", "Seccomp / NoNewPrivs flags",
     ";".join(f"{k}={v}" for k, v in re.findall(r"^(Seccomp|NoNewPrivs):\s*(\S+)", ss, re.M)) or None)
envnames = sorted(k for k in os.environ)
emit("env_names", "sandbox", "environment variable names", envnames, count=len(envnames))
ide = [k for k in os.environ if re.match(r"(TERM_PROGRAM|VSCODE_|CLAUDECODE|CODEX_|CURSOR_|GNOME_TERMINAL|KONSOLE|WARP)", k)]
emit("ide_env", "sandbox", "IDE / agent harness environment variables", sorted(ide), count=len(ide))

for r in OUT:
    print(json.dumps(r))
