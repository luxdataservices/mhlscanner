#!/usr/bin/env python3
"""
mhlcheck - verify media against its ASC MHL history, with a live progress bar
and a copy-paste-ready report.

Usage:
  mhlcheck PATH [options]

  PATH can be a day folder (checks every ascmhl history under it), a roll
  folder, or a single file (finds the ascmhl folder above it).

Options:
  --compare PATH   Also check another copy (backup drive) of the same PATH.
                   Repeat for more copies. Copies are read in parallel.
  --quick          Fast triage: compare size and modified date only, no hashing.
  --xml            Only check XML files (sidecars, card metadata).
  --only PATTERN   Only check files matching a pattern, e.g. "*.mxf". Repeatable.
  --csv            Also save a CSV of every file's result.
  --no-clipboard   Don't copy the report summary to the clipboard.
  --update         Check GitHub for a newer version now and install it.
  --no-update-check  Skip the update check for this run.
  --reports DIR    Where to save reports (default: ~/mhlcheck-reports).

Exit code: 0 = everything matches, 1 = problems found, 2 = usage error.
Needs the `xxhash` package (installed with ascmhl).

MIT License, see LICENSE.
https://github.com/luxdataservices/mhlscanner
"""
import argparse
import csv
import fnmatch
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import py_compile
import re
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

try:
    import xxhash
except ImportError:
    sys.exit("xxhash not found. Run with the venv's python:  ~/ascmhl-env/bin/python mhlcheck.py ...")

VERSION = "2.5"
CHUNK = 16 * 1024 * 1024
IGNORE_NAMES = {".DS_Store", "ascmhl", "Thumbs.db"}
FILE_ALGOS = ["xxh64", "xxh128", "xxh3", "md5", "sha1", "c4"]  # preference order

OK, MISMATCH, MISSING, READ_ERROR, NO_HASH = "OK", "MISMATCH", "MISSING", "READ ERROR", "NO HASH"
SIZE_DIFF, DATE_CHANGED = "SIZE CHANGED", "DATE CHANGED"
PROBLEMS = {MISMATCH, MISSING, READ_ERROR, SIZE_DIFF}


# ---------------------------------------------------------------- hashing

class C4Hasher:
    # C4 ID (SMPTE ST 2114) encoding, adapted from the ASC MHL reference
    # implementation (https://github.com/ascmitc/mhl), Copyright (c) 2020 ASC,
    # MIT License. See THIRD_PARTY_NOTICES.md.
    charset = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    def __init__(self):
        self.h = hashlib.sha512()

    def update(self, b):
        self.h.update(b)

    def hexdigest(self):
        n = int(self.h.hexdigest(), 16)
        s = ""
        while n:
            n, m = divmod(n, 58)
            s = self.charset[m] + s
        return "c4" + s.rjust(88, "1")


def new_hasher(algo):
    return {
        "xxh64": xxhash.xxh64, "xxh128": xxhash.xxh3_128, "xxh3": xxhash.xxh3_64,
        "md5": hashlib.md5, "sha1": hashlib.sha1, "c4": C4Hasher,
    }[algo]()


def hash_small_file(path, algo):
    h = new_hasher(algo)
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


# ---------------------------------------------------------------- ASC MHL parsing

def local(tag):
    return tag.rsplit("}", 1)[-1]


def parse_dt(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


class History:
    def __init__(self, base, ascmhl_dir):
        self.base, self.dir = base, ascmhl_dir
        self.entries = {}      # rel -> {"size", "mtime", "hashes": {algo: hex}}
        self.generations = []  # dicts: file, tool, created, host
        self.integrity = "not checked"
        self.integrity_detail = []
        self._read()
        self._check_chain()

    def _read(self):
        gens = sorted(f for f in os.listdir(self.dir) if f.lower().endswith(".mhl"))
        for gen in gens:
            info = {"file": gen, "tool": "?", "created": None, "host": "?"}
            try:
                root = ET.parse(os.path.join(self.dir, gen)).getroot()
            except ET.ParseError as e:
                info["tool"] = f"UNREADABLE ({e})"
                self.generations.append(info)
                continue
            for el in root.iter():
                t = local(el.tag)
                if t == "tool":
                    info["tool"] = f"{(el.text or '').strip()} {el.get('version', '')}".strip()
                elif t == "creationdate":
                    info["created"] = parse_dt(el.text)
                elif t == "hostname":
                    info["host"] = (el.text or "").strip()
            self.generations.append(info)
            for h in root.iter():
                if local(h.tag) != "hash":
                    continue
                path_el, hashes = None, {}
                for child in h:
                    n = local(child.tag)
                    if n == "path":
                        path_el = child
                    elif n in FILE_ALGOS and (child.text or "").strip():
                        hashes[n] = child.text.strip()
                if path_el is None or not (path_el.text or "").strip():
                    continue
                e = self.entries.setdefault(path_el.text.strip(), {"size": None, "mtime": None, "hashes": {}})
                if path_el.get("size"):
                    e["size"] = int(path_el.get("size"))
                if e["mtime"] is None:
                    e["mtime"] = parse_dt(path_el.get("lastmodificationdate"))
                for a, v in hashes.items():
                    e["hashes"].setdefault(a, v if a == "c4" else v.lower())  # keep original hash

    def _check_chain(self):
        """Verify each generation .mhl against the hash recorded in ascmhl_chain.xml."""
        chain = os.path.join(self.dir, "ascmhl_chain.xml")
        if not os.path.isfile(chain):
            self.integrity = "NO CHAIN FILE"
            return
        try:
            root = ET.parse(chain).getroot()
        except ET.ParseError as e:
            self.integrity = "CHAIN UNREADABLE"
            self.integrity_detail.append(str(e))
            return
        listed, bad = set(), []
        for hl in root.iter():
            if local(hl.tag) != "hashlist":
                continue
            fname, algo, val = None, None, None
            for c in hl:
                n = local(c.tag)
                if n == "path":
                    fname = (c.text or "").strip()
                elif n in FILE_ALGOS:
                    algo, val = n, (c.text or "").strip()
            if not fname or not algo:
                continue
            listed.add(fname)
            p = os.path.join(self.dir, fname)
            if not os.path.isfile(p):
                bad.append(f"{fname} is listed in the chain but missing")
                continue
            got = hash_small_file(p, algo)
            if (got if algo == "c4" else got.lower()) != (val if algo == "c4" else val.lower()):
                bad.append(f"{fname} has been modified since it was written")
        for g in self.generations:
            if g["file"] not in listed:
                bad.append(f"{g['file']} is not recorded in the chain")
        self.integrity = "OK" if not bad else "PROBLEM"
        self.integrity_detail = bad


def find_histories(folder):
    found = []
    for dirpath, dirnames, _ in os.walk(folder):
        if "ascmhl" in dirnames:
            found.append((dirpath, os.path.join(dirpath, "ascmhl")))
        dirnames[:] = sorted(d for d in dirnames if d != "ascmhl" and not d.startswith("."))
    return found


def find_history_above(path):
    d = os.path.dirname(os.path.abspath(path))
    while True:
        if os.path.isdir(os.path.join(d, "ascmhl")):
            return d, os.path.join(d, "ascmhl")
        parent = os.path.dirname(d)
        if parent == d:
            return None, None
        d = parent


# ---------------------------------------------------------------- formatting

def fmt_bytes(n):
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}"
        n /= 1024


def fmt_time(s):
    if s is None or s != s or s == float("inf"):
        return "--:--"
    s = int(s)
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}" if s >= 3600 else f"{s // 60:02d}:{s % 60:02d}"


def fmt_dt(dt, seconds=False):
    if not dt:
        return "?"
    if dt.tzinfo:
        dt = dt.astimezone()
    return dt.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M")


def volume_label(path):
    parts = os.path.abspath(path).split(os.sep)
    if len(parts) > 2 and parts[1] == "Volumes":
        return parts[2]
    return os.path.basename(path.rstrip("/")) or path


def is_tty():
    return sys.stdout.isatty()


def term_cols():
    try:
        return os.get_terminal_size().columns
    except OSError:
        return 200


# ---------------------------------------------------------------- progress

class Progress:
    def __init__(self, copies):
        self.copies = copies  # list of Copy
        self.total = sum(c.total for c in copies)
        self.start = time.time()
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self._drawn = 0

    def done(self):
        return sum(c.done for c in self.copies)

    def lines(self):
        elapsed = max(time.time() - self.start, 1e-6)
        done = self.done()
        pct = done / self.total if self.total else 1
        w = 20
        bar = "#" * int(pct * w) + "-" * (w - int(pct * w))
        rows, etas = [], []
        lw = min(max(len(c.label) for c in self.copies), 24)
        for c in self.copies:
            rem = c.total - c.done
            sp = c.done / elapsed
            e = 0 if rem <= 0 else (rem / sp if sp > 0 else None)
            etas.append(e)
            cf = c.done / c.total if c.total else 1
            cbar = "#" * int(cf * 16) + "-" * (16 - int(cf * 16))
            files = f"  file {c.index}/{c.count}" if c.count > 1 else ""
            rows.append(f"{c.label[:24]:<{lw}}  [{cbar}] {cf * 100:5.1f}%  {fmt_bytes(sp)}/s  "
                        f"ETA {fmt_time(e)}  {fmt_bytes(c.done)} of {fmt_bytes(c.total)}{files}")
        # overall ETA is set by the slowest copy
        eta = None if any(e is None for e in etas) else max(etas)
        if len(self.copies) == 1:
            c = self.copies[0]
            return [f"[{bar}] {pct * 100:5.1f}%  {fmt_bytes(done)} of {fmt_bytes(self.total)}  "
                    f"{fmt_bytes(done / elapsed)}/s  ETA {fmt_time(eta)}  file {c.index}/{c.count}"]
        return rows + [f"{'All copies':<{lw}}  {pct * 100:5.1f}% done, finished in about {fmt_time(eta)} (slowest copy)"]

    def _erase(self):
        # move back to the first progress line and clear everything below it
        if self._drawn > 1:
            sys.stdout.write(f"\033[{self._drawn - 1}A")
        if self._drawn:
            sys.stdout.write("\r\033[J")
        self._drawn = 0

    def draw(self):
        if not is_tty():
            return
        cols = term_cols()
        with self.lock:
            self._erase()
            rows = self.lines()
            # cut each line short of the window width so nothing wraps
            sys.stdout.write("\n".join(r[:max(cols - 2, 20)] for r in rows))
            sys.stdout.flush()
            self._drawn = len(rows)

    def say(self, text):
        """Print a line above the progress display."""
        with self.lock:
            if is_tty():
                self._erase()
            print(text)
            sys.stdout.flush()

    def run_drawer(self):
        def loop():
            while not self.stop.is_set():
                self.draw()
                time.sleep(0.25)
        t = threading.Thread(target=loop, daemon=True)
        t.start()
        return t

    def clear(self):
        if is_tty():
            with self.lock:
                self._erase()
                sys.stdout.flush()


# ---------------------------------------------------------------- verification

class Copy:
    def __init__(self, label, root, jobs, target_is_file):
        self.label, self.root = label, root
        self.target_is_file = target_is_file
        self.jobs = jobs
        self.results = {}  # rel -> dict(status, algo, expected, got, note)
        self.paths = {rel: self.resolve(rel) for rel, _ in jobs}
        self.present = [(rel, e) for rel, e in jobs if os.path.isfile(self.paths[rel])]
        self.total = sum(os.path.getsize(self.paths[rel]) for rel, _ in self.present)
        self.count = len(self.present)
        self.done = 0
        self.index = 0
        self.current = None
        self.extras = []
        self.read_bytes = 0
        self.elapsed = 0.0

    def resolve(self, rel):
        return self.root if self.target_is_file else os.path.normpath(os.path.join(self.root, rel))


def check_copy(copy, quick, prog, multi):
    t0 = time.time()
    tag = f"[{copy.label}] " if multi else ""
    present = {rel for rel, _ in copy.present}
    for rel, e in copy.jobs:
        if rel not in present:
            copy.results[rel] = {"status": MISSING, "algo": "", "expected": "", "got": "", "note": "in MHL, not on disk"}
            prog.say(f"✗ MISSING       {tag}{rel}")
    for i, (rel, e) in enumerate(copy.present, 1):
        if prog.stop.is_set():
            return
        path = copy.paths[rel]
        copy.index, copy.current = i, rel
        st = os.stat(path)
        notes = []
        size_changed = e["size"] is not None and e["size"] != st.st_size
        mtime_changed = False
        if e["mtime"]:
            disk_mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
            rec = e["mtime"] if e["mtime"].tzinfo else e["mtime"].astimezone()
            if abs((disk_mtime - rec).total_seconds()) > 2:
                mtime_changed = True
                notes.append(f"modified date is now {fmt_dt(disk_mtime, True)}, MHL recorded {fmt_dt(rec, True)}")
        if size_changed:
            notes.append(f"size was {e['size']:,} bytes, now {st.st_size:,}")

        if quick:
            status = SIZE_DIFF if size_changed else DATE_CHANGED if mtime_changed else OK
            copy.results[rel] = {"status": status, "algo": "size/date", "expected": "", "got": "", "note": "; ".join(notes)}
            copy.done += st.st_size
            if status != OK:
                prog.say(f"{'✗' if status == SIZE_DIFF else '!'} {status:<13}{tag}{rel}\n    {'; '.join(notes)}")
            continue

        algo = next((a for a in FILE_ALGOS if a in e["hashes"]), None)
        if not algo:
            copy.results[rel] = {"status": NO_HASH, "algo": "", "expected": "", "got": "", "note": "no supported hash in MHL"}
            copy.done += st.st_size
            continue
        expected = e["hashes"][algo]
        h = new_hasher(algo)
        start_done = copy.done
        try:
            with open(path, "rb") as f:
                while True:
                    if prog.stop.is_set():
                        return
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
                    copy.done += len(chunk)
                    copy.read_bytes += len(chunk)
        except OSError as ex:
            copy.done = start_done + st.st_size
            copy.results[rel] = {"status": READ_ERROR, "algo": algo, "expected": expected, "got": "", "note": str(ex)}
            prog.say(f"✗ READ ERROR    {tag}{rel}\n    {ex}")
            continue
        got = h.hexdigest()
        status = OK if got == expected else MISMATCH
        note = "; ".join(notes) if status == MISMATCH else ""
        copy.results[rel] = {"status": status, "algo": algo, "expected": expected, "got": got, "note": note}
        if status == OK:
            prog.say(f"✓ OK            {tag}{rel}\n    {algo} {got}")
        else:
            prog.say(f"✗ MISMATCH      {tag}{rel}\n    expected {algo} {expected}\n    got      {algo} {got}"
                     + (f"\n    {note}" if note else ""))
    copy.current = None
    copy.elapsed = time.time() - t0


def matches(rel, patterns):
    if not patterns:
        return True
    name = os.path.basename(rel).lower()
    return any(fnmatch.fnmatch(name, p.lower()) for p in patterns)


def find_extras(copy, known_rels, patterns=None):
    if copy.target_is_file:
        return []
    extras = []
    for dirpath, dirnames, filenames in os.walk(copy.root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_NAMES and not d.startswith("."))
        for fn in sorted(filenames):
            if fn in IGNORE_NAMES or fn.startswith("."):
                continue
            rel = os.path.relpath(os.path.join(dirpath, fn), copy.root)
            if rel not in known_rels and matches(rel, patterns):
                extras.append(rel)
    return extras


def build_jobs(target):
    """Return (jobs, histories, target_is_file). jobs = [(rel_to_target, entry)]."""
    if os.path.isfile(target):
        base, hd = find_history_above(target)
        if not hd:
            sys.exit(f"No ascmhl folder found above {target}")
        hist = History(base, hd)
        rel = os.path.relpath(os.path.abspath(target), base)
        if rel not in hist.entries:
            sys.exit(f"{rel} is not listed in {hd}")
        return [(rel, hist.entries[rel])], [hist], True

    found = find_histories(target)
    if not found:
        sys.exit(f"No ascmhl folder found in or under {target}")
    jobs, seen, hists = [], set(), []
    for base, hd in found:
        hist = History(base, hd)
        hists.append(hist)
        for rel, e in sorted(hist.entries.items()):
            rel_t = os.path.relpath(os.path.normpath(os.path.join(base, rel)), target)
            if rel_t not in seen:
                seen.add(rel_t)
                jobs.append((rel_t, e))
    return jobs, hists, False


# ---------------------------------------------------------------- report

def summarize(copy):
    counts = {}
    for r in copy.results.values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return counts


def copy_verdict(copy):
    c = summarize(copy)
    bad = sum(c.get(s, 0) for s in PROBLEMS)
    if bad:
        parts = [f"{c[s]} {s.lower()}" for s in [MISMATCH, MISSING, READ_ERROR, SIZE_DIFF] if c.get(s)]
        return False, "FAILED: " + ", ".join(parts)
    note = f", {c[DATE_CHANGED]} with changed dates" if c.get(DATE_CHANGED) else ""
    n = c.get(OK, 0) + c.get(DATE_CHANGED, 0)
    return True, f"PASSED: {'the file matches' if n == 1 else f'all {n} files match'}{note}"


def build_report(target, copies, hists, quick, started, elapsed, full, patterns=None):
    L = []
    all_ok = all(copy_verdict(c)[0] for c in copies) and all(h.integrity == "OK" for h in hists)
    L.append("MHL VERIFICATION REPORT")
    L.append("=" * 23)
    L.append(f"Overall:   {'PASSED' if all_ok else 'PROBLEMS FOUND'}")
    L.append(f"Path:      {target}")
    L.append(f"Checked:   {started.strftime('%Y-%m-%d %H:%M %Z').strip()} on {socket.gethostname().split('.')[0]}")
    total = sum(c.total for c in copies)
    read = sum(c.read_bytes for c in copies)
    speed = f" at {fmt_bytes(read / elapsed)}/s" if read and elapsed > 0 else ""
    L.append(f"Duration:  {fmt_time(elapsed)} for {fmt_bytes(total)}{speed}")
    L.append(f"Method:    {'Quick check (size and modified date only, no hashing)' if quick else 'Full hash verification against ASC MHL'}")
    if patterns:
        L.append(f"Files:     only {', '.join(patterns)}")
    L.append("")

    L.append("RESULT BY COPY")
    for c in copies:
        ok, v = copy_verdict(c)
        L.append(f"{'✓' if ok else '✗'} {c.label}: {v}")
        L.append(f"    {c.root}")
    L.append("")

    L.append("MHL HISTORY")
    for h in hists:
        rel = os.path.relpath(h.dir, target) if not os.path.isfile(target) else h.dir
        mark = "✓" if h.integrity == "OK" else "✗"
        L.append(f"{mark} {rel}  ({len(h.entries)} files, {len(h.generations)} generation{'s' if len(h.generations) != 1 else ''}, chain {h.integrity})")
        for g in h.generations:
            L.append(f"    {g['file'][:4]}  {g['tool']}, {fmt_dt(g['created'])} on {g['host']}")
        for d in h.integrity_detail:
            L.append(f"    ! {d}")
    L.append("")

    problems = []
    for c in copies:
        for rel, r in c.results.items():
            if r["status"] in PROBLEMS or r["status"] in (DATE_CHANGED, NO_HASH):
                problems.append((c, rel, r))
    if problems:
        L.append(f"PROBLEMS ({len(problems)})")
        for c, rel, r in problems:
            where = f" [{c.label}]" if len(copies) > 1 else ""
            L.append(f"✗ {r['status']}{where}  {rel}")
            if r["expected"]:
                L.append(f"    expected {r['algo']} {r['expected']}")
            if r["got"]:
                L.append(f"    got      {r['algo']} {r['got']}")
            if r["note"]:
                L.append(f"    {r['note']}")
        L.append("")

    if len(copies) > 1 and not quick:
        flagged = sorted({rel for _, rel, _ in problems})
        if flagged:
            L.append("COPY COMPARISON FOR FLAGGED FILES")
            for rel in flagged:
                L.append(f"  {rel}")
                for c in copies:
                    r = c.results.get(rel, {})
                    val = r.get("got") or r.get("status", "?")
                    L.append(f"    {'✓' if r.get('status') == OK else '✗'} {c.label}: {val}")
            good = [c.label for c in copies if all(c.results.get(rel, {}).get("status") == OK for rel in flagged)]
            if good:
                L.append(f"  Clean copy of every flagged file: {', '.join(good)}")
            L.append("")

    extras = [(c, e) for c in copies for e in c.extras]
    if extras:
        L.append(f"ON DISK BUT NOT IN MHL ({len(extras)})")
        for c, e in extras[:25 if not full else None]:
            L.append(f"  + {e}" + (f" [{c.label}]" if len(copies) > 1 else ""))
        if not full and len(extras) > 25:
            L.append(f"  … and {len(extras) - 25} more (see saved report)")
        L.append("")

    if full and not quick:
        L.append("ALL FILES")
        for c in copies:
            if len(copies) > 1:
                L.append(f"  {c.label}")
            for rel, r in c.results.items():
                mark = "✓" if r["status"] == OK else "✗"
                L.append(f"{mark} {rel}")
                L.append(f"    {r['algo']} {r['got'] or r['status']}")
        L.append("")

    L.append(f"mhlcheck {VERSION}")
    return "\n".join(L), all_ok


def write_csv(path, copies):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["copy", "file", "status", "algorithm", "expected", "actual", "note"])
        for c in copies:
            for rel, r in c.results.items():
                w.writerow([c.label, rel, r["status"], r["algo"], r["expected"], r["got"], r["note"]])


def to_clipboard(text):
    for cmd in (["pbcopy"], ["xclip", "-selection", "clipboard"], ["clip"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text.encode("utf-8"), check=True)
                return True
            except (subprocess.SubprocessError, OSError):
                pass
    return False


# ---------------------------------------------------------------- self-update

UPDATE_URL = os.environ.get(
    "MHLCHECK_UPDATE_URL",
    "https://raw.githubusercontent.com/luxdataservices/mhlscanner/main/mhlcheck.py")


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def check_for_update(force=False):
    """On every run (or when forced), offer to install a newer version from GitHub."""
    if not force and (not sys.stdin.isatty() or os.environ.get("MHLCHECK_NO_UPDATE")):
        return
    try:
        url = UPDATE_URL + (f"?t={int(time.time())}" if UPDATE_URL.startswith("http") else "")
        with urllib.request.urlopen(url, timeout=2 if not force else 15) as r:
            new_src = r.read().decode("utf-8")
    except Exception as e:
        if force:
            print(f"Could not reach GitHub to check for updates: {e}")
        return
    m = re.search(r'^VERSION = "([^"]+)"', new_src, re.M)
    if not m or version_tuple(m.group(1)) <= version_tuple(VERSION):
        if force:
            print(f"mhlcheck {VERSION} is the latest version.")
        return
    latest = m.group(1)
    if not force:
        try:
            ans = input(f"mhlcheck {latest} is available (you have {VERSION}). Update now? [Y/n] ").strip().lower()
        except EOFError:
            return
        if ans not in ("", "y", "yes"):
            print("Skipped. Add --no-update-check to skip this prompt.\n")
            return
    me = os.path.realpath(__file__)
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(me), suffix=".py")
        with os.fdopen(fd, "w") as f:
            f.write(new_src)
        py_compile.compile(tmp, doraise=True)  # never install a broken download
        os.chmod(tmp, os.stat(me).st_mode)
        os.replace(tmp, me)
    except Exception as e:
        print(f"Update failed, keeping {VERSION}: {e}")
        try:
            os.remove(tmp)
        except Exception:
            pass
        return
    print(f"Updated to mhlcheck {latest}.\n")
    args = [a for a in sys.argv[1:] if a != "--update"]
    if not args:
        sys.exit(0)
    sys.stdout.flush()
    os.environ["MHLCHECK_NO_UPDATE"] = "1"
    os.execv(sys.executable, [sys.executable, me] + args)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(prog="mhlcheck", description="Verify media against ASC MHL with a progress bar.")
    ap.add_argument("path")
    ap.add_argument("--compare", action="append", default=[], metavar="PATH")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--xml", action="store_true")
    ap.add_argument("--only", action="append", default=[], metavar="PATTERN")
    ap.add_argument("--csv", action="store_true")
    ap.add_argument("--no-clipboard", action="store_true")
    ap.add_argument("--reports", default="~/mhlcheck-reports")
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--no-update-check", action="store_true")
    ap.add_argument("--version", action="version", version=f"mhlcheck {VERSION}")
    if "--update" in sys.argv and len([x for x in sys.argv[1:] if not x.startswith("-")]) == 0:
        check_for_update(force=True)
        sys.exit(0)
    a = ap.parse_args()
    if a.update:
        check_for_update(force=True)
    elif not a.no_update_check:
        check_for_update()

    target = os.path.abspath(os.path.expanduser(a.path.rstrip("/") or "/"))
    if not os.path.exists(target):
        sys.exit(f"Path not found: {target}")
    others = [os.path.abspath(os.path.expanduser(p.rstrip("/"))) for p in a.compare]
    for p in others:
        if not os.path.exists(p):
            sys.exit(f"Compare path not found: {p}")

    started = datetime.now().astimezone()
    jobs, hists, is_file = build_jobs(target)
    patterns = list(a.only) + (["*.xml"] if a.xml else [])
    if patterns:
        jobs = [(rel, e) for rel, e in jobs if matches(rel, patterns)]
        if not jobs:
            sys.exit(f"No files matching {', '.join(patterns)} are listed in the MHL.")

    labels, copies = set(), []
    for root in [target] + others:
        lab = volume_label(root)
        n = 2
        while lab in labels:
            lab = f"{volume_label(root)} ({n})"
            n += 1
        labels.add(lab)
        copies.append(Copy(lab, root, jobs, is_file))

    for h in hists:
        rel = os.path.relpath(h.dir, target) if not is_file else h.dir
        flag = "" if h.integrity == "OK" else f"  ← chain {h.integrity}"
        print(f"MHL: {rel}  ({len(h.entries)} files, {len(h.generations)} gen){flag}")
    total = sum(c.total for c in copies)
    what = "Quick-checking" if a.quick else "Verifying"
    print(f"{what} {len(jobs)} files, {fmt_bytes(copies[0].total)}"
          + (f" on {len(copies)} copies ({fmt_bytes(total)} total, read in parallel)" if len(copies) > 1 else "")
          + "\n")

    prog = Progress(copies)
    drawer = prog.run_drawer() if not a.quick else None
    workers = [threading.Thread(target=check_copy, args=(c, a.quick, prog, len(copies) > 1), daemon=True) for c in copies]
    t0 = time.time()
    for w in workers:
        w.start()
    try:
        while any(w.is_alive() for w in workers):
            for w in workers:
                w.join(timeout=0.2)
    except KeyboardInterrupt:
        prog.stop.set()
        prog.clear()
        print("\nStopped. No report written.")
        sys.exit(1)
    prog.stop.set()
    if drawer:
        drawer.join(timeout=1)
    prog.clear()
    elapsed = time.time() - t0

    known = {rel for rel, _ in jobs}
    for c in copies:
        c.extras = find_extras(c, known, patterns)

    summary, all_ok = build_report(target, copies, hists, a.quick, started, elapsed, full=False, patterns=patterns)
    full, _ = build_report(target, copies, hists, a.quick, started, elapsed, full=True, patterns=patterns)

    print("\n" + summary)

    rdir = os.path.expanduser(a.reports)
    try:
        os.makedirs(rdir, exist_ok=True)
        stamp = started.strftime("%Y%m%d-%H%M%S")
        base = os.path.join(rdir, f"mhlcheck_{os.path.basename(target)}_{stamp}")
        with open(base + ".txt", "w") as f:
            f.write(full + "\n")
        print(f"\nFull report saved: {base}.txt")
        if a.csv:
            write_csv(base + ".csv", copies)
            print(f"CSV saved:         {base}.csv")
    except OSError as e:
        print(f"\nCould not save report: {e}")

    if not a.no_clipboard and to_clipboard(summary):
        print("Summary copied to clipboard — paste it anywhere.")

    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
