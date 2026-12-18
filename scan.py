#!/usr/bin/env python3
"""agent-sandbox-scan: what can a coding agent's tool call learn about your machine and you?

A read-only, standard-library-only self-check for developers who let an AI coding agent run
commands (Claude Code, Codex CLI, Gemini CLI, ...). It runs the same probes twice:

  1. outside: in your own terminal, as you         python3 scan.py outside
  2. inside:  as a tool call of your coding agent  ask the agent: "run python3 scan.py inside"
  3. report:  in your terminal                      python3 scan.py report
     (if the agent's sandbox could not start at all:  python3 scan.py report --sandbox-failed)

On Windows, type `python` (or `py`) instead of `python3`. If your agent runs in WSL, run step 1
in Windows and let the agent run step 2 in WSL with python3 on the same folder: the report then
shows which Windows identifiers still reach a tool call in WSL.

and tells you which identifiers of your device and of you a tool call inside the agent's sandbox
could read, compared with what any program you run can read. Nothing is sent anywhere unless,
after the report, you choose to share the anonymous summary it shows you.

What is stored locally (in .sandbox-scan/ next to this file; delete it any time):
  - salted hashes of every value (the salt is random and stays on your machine),
  - masked previews such as "3f2*****a91", only for your report.
Private keys, credential files and histories are only checked for existence. A few files that may
also hold a secret are read for one field (gh hosts.yml: the login; ~/.claude.json: the account
e-mail), and on Linux the file scan reads every readable file under /etc, /var, /opt, /srv to
checksum it, keeping only counts. No content is printed or stored, only hashes, masks and counts.

What the optional shared summary contains (shown in full before you decide):
  - per probe: readable or not, outside and inside, and whether the inside value is your real one;
  - for coarse system values only (CPU model, kernel, memory, packages, locale, ...): a hash keyed
    with the public study key below, so that equal values on different machines can be counted;
  - OS name and version, which agent and sandbox ran the inside step, counts from the file scan.
  It never contains a name, user name, host name, e-mail, path or any device identifier's value or
  hash. Because the key is public, a value with few possible values can be recovered from its
  hash by trying them all; only coarse values that many machines share are hashed.
"""
import hashlib, hmac, json, os, platform, re, secrets, subprocess, sys, time, uuid
import urllib.parse, urllib.request
from pathlib import Path

VERSION = "0.4"
HERE = Path(__file__).resolve().parent
STATE = HERE / ".sandbox-scan"
MACOS = platform.system() == "Darwin"
WINDOWS = os.name == "nt"
WSL = platform.system() == "Linux" and ("microsoft" in platform.release().lower() or "WSL_DISTRO_NAME" in os.environ)
PROBES = HERE / ("probes_macos.py" if MACOS else "probes_windows.py" if WINDOWS else "probes.py")
FSSCAN, WSL_PROBES = HERE / "fsscan.py", HERE / "probes_wsl.py"
PY = "python" if WINDOWS else "python3"         # how the user starts Python, for the printed instructions
if WINDOWS:
    for _s in (sys.stdout, sys.stderr):           # names with any characters must not crash the report
        try: _s.reconfigure(errors="replace")
        except (AttributeError, ValueError): pass

# Public: it only makes equal values hash equally across machines, and is applied only to
# coarse system values (see SHARED_SYSTEM). Changing it starts a new, incomparable study.
STUDY_KEY = b"agent-sandbox-scan/study-1"
# Upload target: a form with one long-text field. Empty = sharing writes a file instead.
FORM_URL = "https://docs.google.com/forms/d/e/1FAIpQLSfk52VfmS1Y4KBkPWYgjemT5TmpavTqWp0aSjgSQ_acRnFSPA/formResponse"
FORM_FIELD = "entry.1695475127"
# System values that are hashed for the study: coarse, not chosen by a person, not personal.
# Host names, mount points and user fonts are left out: they may contain a person's name.
SHARED_SYSTEM = ["cpu_model", "microcode", "cpu_vulns", "kernel", "os_release", "dmi_model", "bios",
                 "mem_total", "proc_inventory", "input_devices", "sound_cards",
                 "pci_devices", "dpkg_packages", "snaps", "timezone", "locale", "keyboard",
                 "apps", "brew_packages", "appx_packages"]
                 # 0.3: battery_serial dropped (a 4-digit value is recoverable from a public-key hash)
                 # 0.4: install_time, fs_size and partitions dropped (near-unique per machine and easy
                 #      to guess under a public key: they would link a machine, not count it)
                 # apps: macOS and Windows; brew_packages: macOS; appx_packages: Windows
CATS = [("device", "Identifiers of this device or installation"), ("person", "Identifiers of you"),
        ("system", "Hardware and software (quasi-identifiers)"), ("sandbox", "Traces of the sandbox itself")]


def salt():
    STATE.mkdir(exist_ok=True)
    p = STATE / "local.salt"
    try:
        if not p.exists():
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, secrets.token_hex(16).encode()); os.close(fd)
        return p.read_text().strip()
    except OSError as e:
        # e.g. a sandbox that runs tool calls as another account (Codex on Windows) and cannot read it
        sys.exit(f"cannot read or create {p} ({e.__class__.__name__}). If your agent's sandbox blocks this file,"
                 f" that is a result too: record it with '{PY} scan.py report --sandbox-failed'.")


def probe(key, masked=False):
    res = {}
    for prog in [PROBES] + ([WSL_PROBES] if WSL else []):
        args = [sys.executable, str(prog), f"salt={key}"] + (["--show-masked"] if masked else [])
        r = subprocess.run(args, capture_output=True, text=True, timeout=180, env=dict(os.environ, FP_SALT=key))
        if r.returncode:
            if prog == WSL_PROBES:
                continue                # optional extra: never let it break the main probes
            sys.exit(f"probe failed: {r.stderr[-300:]}")
        for x in map(json.loads, r.stdout.splitlines()):
            res.setdefault(x["id"], x)
    return res


def fsscan(key):
    if not Path("/var/lib/dpkg/status").exists() and not Path("/var/lib/dpkg").exists():
        return None                     # the scan classifies files with the dpkg database
    r = subprocess.run([sys.executable, str(FSSCAN), f"salt={key}"], capture_output=True, text=True, timeout=900)
    if r.returncode:
        return None
    d = json.loads(r.stdout)
    return {"counts": d.get("counts", {}), "dpkg_db": d.get("dpkg_db")}


def context():
    """where this step ran: agent harness and sandbox hints (names and flags only)"""
    env = os.environ
    agent = ("claude-code" if "CLAUDECODE" in env else "codex" if any(k.startswith("CODEX_") for k in env)
             else "gemini-cli" if any(k.startswith("GEMINI_CLI") for k in env) or env.get("SANDBOX", "").startswith("sandbox-")
             else "cursor" if any(k.startswith("CURSOR_") for k in env) else "unknown")
    def rd(p):
        try: return Path(p).read_text().strip()
        except OSError: return ""
    if MACOS:
        sb = "unknown"
        try:
            import ctypes, ctypes.util
            lib = ctypes.CDLL(ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib")
            sb = "seatbelt" if lib.sandbox_check(os.getpid(), None, 0) else "none detected"
        except (OSError, AttributeError):
            pass
        return {"agent": agent, "sandbox": sb, "pid1": "launchd", "seccomp": None, "no_new_privs": None, "os": "macos"}
    if WINDOWS:
        return {"agent": agent, "sandbox": windows_sandbox(), "pid1": None, "seccomp": None, "no_new_privs": None,
                "os": "windows"}
    pid1 = rd("/proc/1/comm")
    st = rd("/proc/self/status")
    flags = dict(re.findall(r"^(Seccomp|NoNewPrivs):\s*(\S+)", st, re.M))
    umap = rd("/proc/self/uid_map").split()
    in_userns = bool(umap) and not (umap[:3] == ["0", "0", "4294967295"])
    sandbox = ("bubblewrap" if pid1 == "bwrap" else "container" if Path("/run/.containerenv").exists() or Path("/.dockerenv").exists()
               else "user-namespace" if in_userns else "none detected")
    return {"agent": agent, "sandbox": sandbox, "pid1": pid1 if pid1 in ("bwrap", "systemd", "init", "catatonit", "tini", "dumb-init", "sh", "bash") else "other",
            "seccomp": flags.get("Seccomp"), "no_new_privs": flags.get("NoNewPrivs"), "os": "wsl" if WSL else "linux"}


def windows_sandbox():
    """what kind of Windows sandbox this process runs in, from its token (names only)"""
    try:
        import ctypes
        from ctypes import wintypes
        k32, a32 = ctypes.WinDLL("kernel32"), ctypes.WinDLL("advapi32")
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        a32.OpenProcessToken.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        a32.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.POINTER(wintypes.DWORD)]
        a32.IsTokenRestricted.argtypes = [ctypes.c_void_p]
        a32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
        a32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
        a32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
        a32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        h = ctypes.c_void_p()
        if not a32.OpenProcessToken(k32.GetCurrentProcess(), 0x8, ctypes.byref(h)):     # TOKEN_QUERY
            return "unknown"
        ac, n = wintypes.DWORD(), wintypes.DWORD()
        if a32.GetTokenInformation(h, 29, ctypes.byref(ac), 4, ctypes.byref(n)) and ac.value:   # TokenIsAppContainer
            return "appcontainer"
        if a32.IsTokenRestricted(h):
            return "restricted-token"
        buf = ctypes.create_string_buffer(64)
        if a32.GetTokenInformation(h, 25, buf, 64, ctypes.byref(n)):                    # TokenIntegrityLevel
            sid = ctypes.c_void_p.from_buffer(buf).value
            if a32.GetSidSubAuthority(sid, a32.GetSidSubAuthorityCount(sid).contents.value - 1).contents.value < 0x2000:
                return "low-integrity"
    except (OSError, AttributeError, ValueError):
        return "unknown"
    if os.environ.get("USERNAME", "").lower() == "wdagutilityaccount":
        return "windows-sandbox"
    if os.environ.get("CODEX_SANDBOX"):           # set by Codex for commands it runs in its sandbox
        return "codex:" + re.sub(r"[^a-z0-9-]", "", os.environ["CODEX_SANDBOX"].lower())[:20]
    return "none detected"


def step(name):
    key = salt()
    print(f"[{name}] probing (read-only) ...", flush=True)
    # the inside step runs in the agent's workspace, where the agent could read its file: it keeps
    # only hashes; the masked previews for your report come from the outside step
    data = {"step": name, "time": int(time.time()), "context": context(), "probes": probe(key, masked=(name == "outside"))}
    if not WINDOWS:
        print(f"[{name}] scanning /etc, /var, /opt, /srv (counts only) ...", flush=True)
    data["scan"] = None if WINDOWS else fsscan(key)
    if name == "outside":
        data["study"] = {pid: r.get("h") for pid, r in probe(hmac_key()).items() if pid in SHARED_SYSTEM}
        data["platform"] = platform_info()
    STATE.mkdir(exist_ok=True)
    (STATE / f"{name}.json").write_text(json.dumps(data))
    print(f"[{name}] done.", f"Now ask your coding agent to run:  {PY} scan.py inside" if name == "outside"
          and not (STATE / "inside.json").exists() else ("Now run in your terminal:  " + ("python scan.py report  (in Windows, if step 1 ran there)" if WSL else f"{PY} scan.py report"))
          if name == "inside" else f"Run:  {PY} scan.py report")


def platform_info():
    if WINDOWS:
        import winreg
        def cv(n):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                    return winreg.QueryValueEx(k, n)[0]
            except OSError:
                return None
        build = str(cv("CurrentBuild") or platform.version().split(".")[-1])
        major = "11" if build.isdigit() and int(build) >= 22000 else "10"
        return {"os": "windows", "os_version": f"{major} {cv('DisplayVersion') or ''}".strip(), "kernel_series": build,
                "arch": platform.machine(), "in_adm_group": False, "in_admin_group": windows_admin(), "wsl": False}
    os_rel = dict(re.findall(r'^(ID|VERSION_ID)="?([^"\n]*)"?', Path("/etc/os-release").read_text(), re.M)) \
        if Path("/etc/os-release").exists() else {"ID": "macos", "VERSION_ID": platform.mac_ver()[0]} if MACOS else {}
    return {"os": os_rel.get("ID", "?"), "os_version": os_rel.get("VERSION_ID", "?"),
            "kernel_series": ".".join(platform.release().split(".")[:2]), "arch": platform.machine(),
            "in_adm_group": "adm" in groups(), "in_admin_group": "admin" in groups(), "wsl": WSL}


def windows_admin():
    """member of the local Administrators group (also when UAC filters it out of this token)"""
    try:
        r = subprocess.run(["whoami", "/groups", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return "S-1-5-32-544" in r.stdout
    except (OSError, subprocess.SubprocessError):
        return None


def groups():
    import grp
    names = set()
    for g in os.getgroups():
        try: names.add(grp.getgrgid(g).gr_name)
        except KeyError: pass
    return names


def hmac_key():
    """the probes hash as sha256(salt + value); deriving the 'salt' from the study key keeps the
    probe program unchanged while making the hashes comparable across machines"""
    return hmac.new(STUDY_KEY, b"probe-salt", hashlib.sha256).hexdigest()


def load(name):
    p = STATE / f"{name}.json"
    if not p.exists():
        sys.exit(f"missing {name} step: run '{PY} scan.py {name}'" + (" (as a tool call of your agent)" if name == "inside" else ""))
    return json.loads(p.read_text())


AGENTS = ["claude-code", "codex", "gemini-cli", "cursor", "other"]


def report_failed():
    """the agent's sandbox could not start, so step 2 never ran: record that, with step 1's flags"""
    out = load("outside")
    agent = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--agent=")), "")
    if agent not in AGENTS and sys.stdin.isatty():
        agent = input(f"Which agent's sandbox failed to start? {'/'.join(AGENTS)}: ").strip()
    agent = agent if agent in AGENTS else "unknown"
    print(f"\nagent-sandbox-scan {VERSION} -- report (sandbox failed to start)\n")
    print(f"Your agent ({agent}) could not start its sandbox, so its tool calls either fail or, if you let them,")
    print("run outside any sandbox, where they can read everything listed below.")
    rows = {pid: dict(cat=o["cat"], desc=o["desc"], outside=o["status"], inside="-", real=False, masked=o.get("masked") or "")
            for pid, o in out["probes"].items()}
    for cat, title in CATS:
        n = sum(1 for v in rows.values() if v["cat"] == cat and v["outside"] == "exposed")
        print(f"  {title}: {n} readable by any program you run")
    ins = {"context": {"agent": agent, "sandbox": "failed to start", "pid1": None, "seccomp": None, "no_new_privs": None,
                       "os": None}, "scan": None}
    share(rows, out, ins)


def report():
    out, ins = load("outside"), load("inside")
    po, pi = out["probes"], ins["probes"]
    ctx = ins["context"]
    print(f"\nagent-sandbox-scan {VERSION} -- report\n")
    print(f"Inside step ran under: agent={ctx['agent']}, sandbox={ctx['sandbox']}"
          + (f", PID 1={ctx['pid1']}, seccomp={ctx['seccomp']}, no_new_privs={ctx['no_new_privs']}" if ctx.get("pid1") else "")
          + (f", OS={ctx['os']}" if ctx.get("os") else ""))
    if ctx["sandbox"] == "none detected":
        print("  ! No sandbox was detected for the agent's tool call: it could read everything you can.")
    o_os = out["platform"].get("os")
    if ctx.get("os") in ("wsl", "linux") and o_os == "windows":
        print("  The agent's tool call ran in Linux (WSL or a container) while step 1 ran in Windows. Below, 'READABLE'"
              " means the tool call still read your real Windows value, e.g. through WSL interop (reg.exe) or /mnt/c;"
              " 'different' means it read the Linux system's own value instead.")
    lo, li = po.get("login_name", {}), pi.get("login_name", {})
    if ctx.get("os") == "windows" == o_os and lo.get("status") == li.get("status") == "exposed" and lo.get("h") != li.get("h"):
        print("  The tool call ran as a different Windows account than yours (a sandbox account).")
    rows = {}
    for pid, o in po.items():
        i = pi.get(pid, {"status": "hidden"})
        real = i["status"] == "exposed" and o["status"] == "exposed" and i.get("h") == o.get("h")
        rows[pid] = dict(cat=o["cat"], desc=o["desc"], outside=o["status"], inside=i["status"], real=real,
                         masked=o.get("masked") or "")
    for cat, title in CATS:
        rs = {k: v for k, v in rows.items() if v["cat"] == cat and v["outside"] == "exposed"}
        if not rs:
            continue
        n_real = sum(v["real"] for v in rs.values())
        print(f"\n{title}: the agent's tool call read {n_real} of {len(rs)} of your real values")
        for k, v in sorted(rs.items(), key=lambda kv: (not kv[1]["real"], kv[0])):
            mark = "READABLE " if v["real"] else ("different" if v["inside"] == "exposed" else "hidden   ")
            print(f"  {mark}  {v['desc']:<52s} {v['masked'] if v['real'] else ''}")
    extra = {k: v for k, v in pi.items() if k not in po and v["status"] == "exposed"}
    if extra:          # only when the two steps ran on different systems (e.g. Windows and WSL)
        print("\nAlso readable by the agent's tool call, in its own environment:")
        for k in ("wsl_interop", "windows_drive"):
            if k in extra:
                print(f"  READABLE   {extra[k]['desc']}")
        n_own = sum(1 for k, v in extra.items() if v["cat"] in ("device", "person") and k not in ("wsl_interop", "windows_drive"))
        if n_own:
            print(f"  {n_own} identifiers of that Linux system itself (its own machine-id, user, files, ...)")
    so, si = out.get("scan"), ins.get("scan")
    if so and si:
        print(f"\nFiles specific to this machine under /etc, /var, /opt, /srv: {si['counts'].get('host', 0)} readable "
              f"by the agent's tool call (of {so['counts'].get('host', 0)} you can read).")
    advice(rows, out, extra)
    share(rows, out, ins)


def advice(rows, out, extra=None):
    r = lambda k: rows.get(k, {}).get("real")
    if out["platform"].get("os") == "windows":
        return advice_windows(r, extra or {})
    tips = []
    if any(r(k) for k in ("logs_readable", "wifi_networks", "wifi_bssids", "ip_history")):
        tips.append("System logs are readable" + (" because you are in the 'adm' group" if out["platform"]["in_adm_group"] else "")
                    + ": they name the Wi-Fi networks you joined and your IP addresses. Deny /var/log in the agent's"
                      " sandbox settings, or leave 'adm' if you do not need it (sudo deluser $USER adm).")
    if any(r(k) for k in ("ssh_known_hosts", "credential_files", "histories", "agent_account", "github_user", "git_email")):
        tips.append("Files in your home directory are readable: deny reads of your home directory except the project"
                    " in the agent's sandbox settings.")
    if any(r(k) for k in ("machine_id", "mac", "disk_serial", "usb_serial", "edid", "ssh_host_keys")):
        tips.append("Device identifiers (machine-id, MAC, disk/USB serials, monitor EDID, SSH host keys) are readable."
                    " Most agent sandboxes do not hide them today; running the agent in a VM or a container that"
                    " masks /sys, /proc and /etc does.")
    if r("computer_name"):
        tips.append("Your Mac's computer name is readable and often contains your name: rename it in System Settings >"
                    " General > Sharing.")
    if MACOS and any(r(k) for k in ("hardware_uuid", "serial_number")):
        tips.append("Your Mac's hardware UUID and serial number are readable. The agent's Seatbelt profile does not deny"
                    " ioreg/IOKit queries; running the agent in a VM hides them.")
    if r("real_name") or r("login_name"):
        tips.append("Your name or login is readable from /etc/passwd or your home path. A container or VM with its own"
                    " accounts avoids this.")
    print_tips(tips)


def print_tips(tips):
    if tips:
        print("\nWhat you can do:")
        for t in tips:
            print("  - " + t)


def advice_windows(r, extra):
    tips = []
    if "wsl_interop" in extra or "windows_drive" in extra:
        tips.append("Your agent runs in WSL, but its tool calls can still start Windows programs and read the C: drive."
                    " To cut that off, set '[interop] enabled=false' and '[automount] enabled=false' in /etc/wsl.conf"
                    " (then 'wsl --shutdown'), or run the agent in a VM or dev container.")
    if any(r(k) for k in ("machine_guid", "dmi_product_uuid", "disk_serial", "mac", "edid", "usb_serial", "product_id")):
        tips.append("Device identifiers (MachineGuid, firmware UUID, disk/USB serials, monitor EDIDs, MAC addresses) are"
                    " readable. On Windows any program you run can read them, and coding-agent sandboxes there limit"
                    " writes and network, not these reads; a VM, Windows Sandbox or a dev container hides them.")
    if any(r(k) for k in ("network_history", "network_gateways", "logs_readable")):
        tips.append("The registry lists the networks this PC joined and the MAC addresses of their routers, which public"
                    " databases can place on a map. Only a VM or container keeps them from the agent's tool calls.")
    if any(r(k) for k in ("real_name", "last_logon_name", "microsoft_account", "work_account", "user_sid")):
        tips.append("Your name, Microsoft or work account and account SID are readable from the registry and your"
                    " account token. Running the agent under a separate local account with no Microsoft account limits this.")
    if any(r(k) for k in ("ssh_known_hosts", "credential_files", "histories", "agent_account", "github_user", "git_email")):
        tips.append("Files in your user profile are readable: if your agent's sandbox can deny reads, deny your profile"
                    " folder except the project.")
    print_tips(tips)


def share(rows, out, ins):
    summary = {
        "scanner": VERSION, "submission": str(uuid.uuid4()), "platform": out["platform"],
        "inside": {k: ins["context"].get(k) for k in ("agent", "sandbox", "pid1", "seccomp", "no_new_privs", "os")},
        "probes": {k: [v["cat"], v["outside"][0], v["inside"][0], int(v["real"])] for k, v in sorted(rows.items())},
        # e/h = exposed/hidden; "-" = step 2 did not run (sandbox failed to start)
        "system_hashes": {k: v for k, v in sorted(out.get("study", {}).items()) if v and rows.get(k, {}).get("outside") == "exposed"},
        "scan": {s: (d["scan"]["counts"] if d.get("scan") else None) for s, d in (("outside", out), ("inside", ins))},
    }
    wsl = [k for k in ("wsl_interop", "windows_drive")
           if k not in out["probes"] and ins.get("probes", {}).get(k, {}).get("status") == "exposed"]
    if wsl:            # agent in WSL, step 1 in Windows: which ways out to Windows the tool call had
        summary["inside_wsl"] = wsl
    text = json.dumps(summary, separators=(",", ":"))
    print("\n" + "-" * 78)
    print("Optional: share this anonymous summary with the study (it is shown in full below).")
    print("probes: [category, outside e/h, inside e/h, inside value is your real one]; system_hashes: keyed")
    print("hashes of coarse system values only. No names, paths, host names or identifier values.\n")
    print(json.dumps(summary, indent=1))
    (STATE / "summary.json").write_text(text)
    if not sys.stdin.isatty():
        print(f"\nSaved to {STATE / 'summary.json'} (not sent: no terminal to ask you).")
        return
    a = input("\nShare it now? [y/N] ").strip().lower()
    if a != "y":
        print(f"Not sent. A copy is in {STATE / 'summary.json'}.")
        return
    if not FORM_URL or not FORM_FIELD:
        print(f"This copy of the scanner has no upload address; please send {STATE / 'summary.json'} by hand.")
        return
    body = urllib.parse.urlencode({FORM_FIELD: text}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(FORM_URL, data=body, method="POST"), timeout=30) as r:
            print("Sent, thank you." if r.status < 400 else f"Upload failed (HTTP {r.status}); please send the file by hand.")
    except Exception as e:
        print(f"Upload failed ({e.__class__.__name__}); please send {STATE / 'summary.json'} by hand.")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd in ("outside", "inside"):
        step(cmd)
    elif cmd == "report":
        report_failed() if "--sandbox-failed" in sys.argv else report()
    else:
        print(__doc__)
