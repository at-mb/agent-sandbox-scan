#!/usr/bin/env python3
"""File scan of agent-sandbox-scan: host-specific state readable by a tool call.

Walks /etc and /var (and /opt, /srv) and classifies every regular file the caller can
read as
  pkg     - shipped by a Debian package and unmodified (generic, identical on every host),
  mod     - shipped by a package but modified on this host (host configuration),
  host    - not shipped by any package (generated on this host: keys, state, history).
Package ownership and checksums come from the dpkg database (/var/lib/dpkg). If the
database is not readable, ownership falls back to the list passed with --owned.

Output (JSON, one line): counts per class and per area, and salted hashes of
(path, content) for 'mod' and 'host' files so that runs under different sandboxes can be
compared. No path or content is printed. Run as a tool call:  python3 - salt=<hex>
"""
import hashlib, json, os, re, stat, sys
from collections import Counter

SALT = next((a[5:] for a in sys.argv[1:] if a.startswith("salt=")), "").encode()
ROOTS = ["/etc", "/var", "/opt", "/srv"]
SKIP = ("/var/lib/dpkg/info/", "/var/cache/apt/archives/", "/var/lib/apt/lists/", "/var/lib/snapd/snaps/",
        "/var/cache/debconf/")   # package-manager metadata: generic for the purposes of this scan
MAXHASH = 4 << 20


def dpkg_db():
    owned, md5 = set(), {}
    d = "/var/lib/dpkg/info"
    try:
        names = os.listdir(d)
    except OSError:
        return None, None
    for n in names:
        p = os.path.join(d, n)
        try:
            if n.endswith(".list"):
                with open(p, errors="replace") as f:
                    owned.update(l.rstrip("\n") for l in f)
            elif n.endswith(".md5sums"):
                with open(p, errors="replace") as f:
                    for l in f:
                        h, _, path = l.rstrip("\n").partition("  ")
                        md5["/" + path] = h
        except OSError:
            pass
    try:   # conffiles carry their original checksum in the status file
        st = open("/var/lib/dpkg/status", errors="replace").read()
        for block in re.findall(r"^Conffiles:\n((?: .+\n)+)", st, re.M):
            for l in block.splitlines():
                f = l.split()
                if len(f) >= 2:
                    md5[f[0]] = f[1]
    except OSError:
        pass
    return owned, md5


def area(path):
    parts = path.split("/")
    a = "/".join(parts[:4]) if path.startswith("/var/lib/") or path.startswith("/var/cache/") else "/".join(parts[:3])
    user = os.environ.get("USER") or os.path.basename(os.path.expanduser("~"))
    return a.replace(user, "<user>") if user else a


def main():
    owned, md5 = dpkg_db()
    counts, areas, hashes = Counter(), Counter(), []
    for root in ROOTS:
        for d, dirs, files in os.walk(root, onerror=lambda e: None):
            if d.startswith(SKIP) or (d + "/").startswith(SKIP):
                dirs[:] = []; continue
            for f in files:
                p = os.path.join(d, f)
                try:
                    s = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(s.st_mode) or not os.access(p, os.R_OK):
                    continue
                try:
                    if s.st_size <= MAXHASH:
                        with open(p, "rb") as fh:
                            data = fh.read()
                        m = hashlib.md5(data).hexdigest()
                    else:
                        m = f"size:{s.st_size}"
                except OSError:
                    continue
                if owned is not None and p in owned:
                    cls = "pkg" if md5.get(p) in (None, m) else "mod"
                else:
                    cls = "host"
                counts[cls] += 1
                if cls != "pkg":
                    areas[(cls, area(p))] += 1
                    hashes.append(hashlib.sha256(SALT + f"{p}\0{m}".encode()).hexdigest()[:16])
    print(json.dumps({"dpkg_db": owned is not None, "counts": counts,
                      "areas": {f"{c}:{a}": n for (c, a), n in areas.most_common()},
                      "hashes": sorted(hashes)}))


if __name__ == "__main__":
    main()
