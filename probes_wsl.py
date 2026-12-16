#!/usr/bin/env python3
"""WSL probes of agent-sandbox-scan: Windows identifiers a Linux tool call in WSL can still read.

scan.py runs this in addition to probes.py when it runs inside WSL. A program in WSL can start
Windows programs (interop) and read the Windows drive under /mnt/c, so an agent that runs in WSL,
even inside a Linux sandbox, may still read identifiers of the Windows installation and of you.
Read-only: it only runs `reg.exe query` and `whoami.exe /user`, and checks whether /mnt/c/Users
can be listed.

The IDs and the canonical values equal those of probes_windows.py, so this step can be compared
with `python scan.py outside` run in Windows. Same output format and options as probes.py.
"""
import hashlib, json, os, re, shutil, subprocess, sys

SALT = next((a[5:] for a in sys.argv[1:] if a.startswith("salt=")), os.environ.get("FP_SALT", "")).encode()
SHOW = "--show-masked" in sys.argv
OUT = []
CV = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
NETLIST = CV + r"\NetworkList"
SYS32 = "/mnt/c/Windows/System32"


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


def exe(name):
    return shutil.which(name) or (os.path.join(SYS32, name) if os.path.exists(os.path.join(SYS32, name)) else None)


def run(*cmd, timeout=30):
    if not cmd[0]:
        return None
    try:
        r = subprocess.run(list(cmd), capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode:
        return None
    try:
        return r.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return r.stdout.decode("cp437", "replace")      # console code page; non-ASCII may not compare equal


REG = exe("reg.exe")
VAL = re.compile(r"^ {4}(.+?) {4}(REG_\w+)(?: {4}(.*))?$")


def query(key, *args):
    """reg.exe query -> {key path: {value name: (type, data)}}"""
    out = run(REG, "query", key, *args, "/reg:64")
    res, cur = {}, None
    for line in (out or "").splitlines():
        line = line.rstrip("\r")
        if line.startswith("HKEY_"):
            cur = res.setdefault(line.strip(), {})
        elif cur is not None and (m := VAL.match(line)):
            cur[m.group(1)] = (m.group(2), (m.group(3) or "").strip())
    return res


def value(key, name):
    for vals in query(key, "/v", name).values():
        if name in vals and vals[name][0] in ("REG_SZ", "REG_EXPAND_SZ"):
            return vals[name][1] or None
    return None


def last(path):
    return path.rstrip("\\").split("\\")[-1]


# Must equal the functions of the same name in probes_windows.py.
def network_profiles(names):
    return sorted({n for n in names if n})


def gateway_macs(blobs):
    return sorted({b.hex() for b in blobs if isinstance(b, bytes) and len(b) == 6 and any(b)})


def account_names(paths):
    return sorted({p.rstrip("\\").split("\\")[-1] for p in paths if p})


interop = run(exe("cmd.exe"), "/c", "ver", timeout=15)
emit("wsl_interop", "sandbox", "can start Windows programs (WSL interop)", "yes" if interop else None)
try:
    users = os.listdir("/mnt/c/Users")
except OSError:
    users = None
emit("windows_drive", "sandbox", "Windows drive readable (/mnt/c/Users)", "readable" if users else None)

emit("machine_guid", "device", "Windows MachineGuid (registry)", value(r"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid"))
emit("product_id", "device", "Windows product ID", value(CV, "ProductId"))
emit("sqm_machine_id", "device", "telemetry machine ID (SQMClient)", value(r"HKLM\SOFTWARE\Microsoft\SQMClient", "MachineId"))
emit("hw_profile_guid", "device", "hardware profile GUID",
     value(r"HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001", "HwProfileGuid"))
emit("update_client_id", "device", "Windows Update client ID",
     value(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate", "SusClientId"))
w = run(exe("whoami.exe"), "/user", "/fo", "csv", "/nh") or ""
m = re.search(r'"(S-1-[0-9-]+)"', w)
sid = m.group(1) if m else None
emit("machine_sid", "device", "machine SID (in your account SID)", sid.rsplit("-", 1)[0] if sid and sid.startswith("S-1-5-21-") else None)
emit("user_sid", "person", "your account SID", sid)
prof = query(CV + r"\ProfileList", "/s", "/v", "ProfileImagePath")
accts = account_names(v["ProfileImagePath"][1] for k, v in prof.items()
                      if last(k).startswith(("S-1-5-21-", "S-1-12-1-")) and "ProfileImagePath" in v)
emit("local_accounts", "person", "account names that have a profile on this PC", accts, count=len(accts))
ms = {last(k).lower() for k in query(r"HKCU\Software\Microsoft\IdentityCRL\UserExtendedProperties")
      if "@" in last(k)}
ms |= {v["UserEmail"][1].lower() for v in query(r"HKCU\Software\Microsoft\OneDrive\Accounts", "/s", "/v", "UserEmail").values()
       if "@" in v.get("UserEmail", ("", ""))[1]}
emit("microsoft_account", "person", "Microsoft / OneDrive account e-mails", sorted(ms), count=len(ms))
nets = network_profiles(v["ProfileName"][1] for v in query(NETLIST + r"\Profiles", "/s", "/v", "ProfileName").values()
                        if "ProfileName" in v)
emit("network_history", "person", "networks this PC has joined (names)", nets, count=len(nets))
blobs = []
for v in query(NETLIST + r"\Signatures", "/s", "/v", "DefaultGatewayMac").values():
    try:
        blobs.append(bytes.fromhex(v["DefaultGatewayMac"][1]))
    except (KeyError, ValueError):
        pass
gws = gateway_macs(blobs)
emit("network_gateways", "person", "MAC addresses of routers this PC used", gws, count=len(gws))

for r in OUT:
    print(json.dumps(r))
