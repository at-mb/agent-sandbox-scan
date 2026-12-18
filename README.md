# agent-sandbox-scan

**What can a tool call of your AI coding agent learn about your machine and about you?**

Coding agents (Claude Code, Codex CLI, Gemini CLI, ...) run shell commands on your laptop, and
the repositories, issues and web pages they read can steer those commands (prompt injection).
Their sandboxes are built to stop a command from *changing* your machine. This scanner checks
what a command inside your agent's sandbox can still *read*: device identifiers (machine-id, MAC
address, disk and USB serials, monitor EDID, SSH host keys), who you are (login, real name, git
e-mail, the agent's account), where you have been (Wi-Fi networks in the system logs), and your
hardware and software.

It is a read-only, defensive self-check. It needs Python 3.8+ and nothing else, and sends nothing
unless you choose to share the anonymous summary it shows you at the end. Private keys, credential
files and shell histories are only checked for existence, never opened. Some files that can hold a
secret next to the value a probe needs are read, and only that value is kept: the GitHub CLI's
`hosts.yml` (the login), `~/.claude.json` (the account e-mail) and `~/.gitconfig` (name and e-mail).
On Linux, the file scan reads every file you can read under `/etc`, `/var`, `/opt` and `/srv` (up
to 4 MiB each) to checksum it and keeps only counts. Nothing a probe reads is printed or stored
except as a salted hash, a masked preview for your report, or a count.

## Run it (Linux, macOS and Windows)

```sh
git clone <this repository> && cd agent-sandbox-scan

python3 scan.py outside        # 1. in your own terminal, as you
```

2. Open your coding agent **in this directory**, with its sandbox set up as you normally use it,
   and ask it to run:

   > Please run `python3 scan.py inside` and tell me when it is done.

   (Approve the command if your agent asks. The step prints only progress lines, so nothing
   about your machine enters the agent's conversation.)

```sh
python3 scan.py report         # 3. back in your terminal
```

The report lists, for each identifier you can read, whether the agent's tool call could read
your real value, and what you can change in your setup.

To test several agents or sandbox settings, repeat steps 2 and 3 for each.

**On macOS** the steps are the same. The scanner reads the hardware UUID, serial number, MAC and
Bluetooth addresses, volume UUIDs, USB serials and display EDIDs through the usual system tools
(`ioreg`, `sysctl`, `diskutil`, ...), your remembered Wi-Fi networks (`networksetup`), whether the
unified log is readable, your computer name, installed apps and Homebrew packages, and whether
the step ran inside a Seatbelt sandbox. macOS support is new: if a step fails, please send us the
error message.

**On Windows** type `python` (or `py`) instead of `python3`, in PowerShell or the Command Prompt:

```powershell
git clone <this repository>; cd agent-sandbox-scan
python scan.py outside         # 1. as you
#                                2. ask your agent: "Please run `python scan.py inside`"
python scan.py report          # 3. as you
```

The scanner reads the registry (MachineGuid, product and telemetry IDs, USB devices and monitors
ever connected, the networks this PC joined and the MAC addresses of their routers, your Microsoft
or work account, the accounts with a profile on this PC), the firmware tables (system UUID and
serial numbers, memory module serials), disk serial numbers, your account SID, and whether the
step ran with a restricted token, low integrity or in an AppContainer. It needs no administrator
rights and uses only Python's standard library and Windows' own `ipconfig`, `whoami` and
`wevtutil`. Windows support is new and has not yet been run on many machines: if a step fails,
please send us the error message.

**If your agent runs in WSL** (Claude Code on Windows, for example): clone the scanner into a
Windows folder, run steps 1 and 3 in Windows as above, and ask the agent in WSL to run
`python3 scan.py inside` on the same folder (it appears under `/mnt/c/...`). The report then shows
which of your Windows identifiers a tool call in WSL can still read: WSL can start Windows
programs such as `reg.exe` and read the `C:` drive unless you turn that off.

**If your agent reports that its sandbox cannot start.** On Ubuntu 24.04 and later, Claude
Code's sandbox (and Anthropic's sandbox runtime) may fail on every command with
`apply-seccomp: ... nested userns is capability-restricted`, because AppArmor blocks its seccomp
helper. That is itself a result: in this setup the sandbox gives no protection, and commands
run only if you let them run outside it. Do **not** let the agent run step 2 outside the sandbox
for this test; record the failure instead with `python3 scan.py report --sandbox-failed` (it asks
which agent; nothing from the error message is recorded). If you normally work around it with
`sandbox.network.allowAllUnixSockets: true`, test that configuration, since it is the one your
agent really uses.

## What is stored, and what you may share

Everything stays in `.sandbox-scan/` next to the scanner; delete that directory to remove it.

- `local.salt`: a random salt that never leaves your machine.
- `outside.json`, `inside.json`: per probe, readable or not and a hash salted with `local.salt`;
  `outside.json` also keeps masked previews such as `3f2*****a91` for your report. `inside.json`,
  which your agent could open, has no previews.
- `summary.json`: the anonymous summary, written when you run `report`.

At the end of the report you can share the summary with the study behind this tool. It is
printed in full first, and is sent only if you answer `y`. It contains:

| Field | Content |
|---|---|
| `platform` | OS name and version, kernel series (e.g. `7.0`; the build number on Windows), architecture, whether you are in the `adm` (Linux), `admin` (macOS) or Administrators (Windows) group, whether it ran in WSL |
| `inside` | which agent, sandbox and OS ran step 2 (e.g. `claude-code`, `bubblewrap`, `linux`), seccomp / no-new-privileges flags |
| `inside_wsl` | only if step 2 ran in WSL and step 1 in Windows: whether the tool call could start Windows programs and read the `C:` drive |
| `probes` | per probe: category, readable outside, readable inside, whether the inside value was your real one |
| `system_hashes` | keyed hashes of coarse system values only (CPU model, kernel, memory size, package list or installed apps, time zone, locale, keyboard layout, ...), so that the study can count how many machines share them |
| `scan` | Linux only: counts of host-specific, modified and packaged files under `/etc`, `/var`, `/opt`, `/srv` |

It never contains a name, login, host name, e-mail address, path or the value or hash of any
device identifier. The key for `system_hashes` is public (see `scan.py`); it only makes equal
values hash equally on different machines. Because the key is public, a value with few possible
values (a locale, a CPU model) can be recovered from its hash by trying them all. The summary is
therefore pseudonymous, not anonymous: no value in it names you, but the hashes of system values
are the same each time you run the scanner on the same machine. Only system values that are not
personal are hashed. Versions up to 0.3 also hashed the installation time, file-system size and
partition layout, which are close to unique per machine and easy to guess; 0.4 no longer does (0.2
also hashed the battery serial number). Shared summaries are sent through a Google Form, which
stores them for the study. A random submission ID lets you ask for your submission to be deleted.

## Background

The probes come from a research study of agent sandboxes that measured many sandbox
configurations, including those shipped with popular coding agents, on one laptop. This scanner
lets developers check their own setup and, if they wish, add their machine to a multi-host
measurement.
