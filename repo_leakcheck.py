"""Find personal data and plaintext passwords inside databases and archives in a repository."""

import argparse
import csv
import gzip
import hashlib
import io
import json
import re
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from collections import namedtuple
from pathlib import Path

__version__ = "0.1.0"

Finding = namedtuple("Finding", "path table column kind count")

MAX_BYTES = 100 * 1024 * 1024  # per file or archive member
MAX_TOTAL = 500 * 1024 * 1024  # unpacked from one archive
MAX_MEMBERS = 5000
MAX_DEPTH = 3
MAX_ROWS = 5000

ZIP_SUFFIXES = (".zip", ".jar", ".apk", ".war", ".nupkg", ".whl")

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
HASHED = re.compile(r"^(\$(2[abxy]?|1|5|6|argon2\w*|y)\$|pbkdf2[:_]|scrypt:|[0-9a-fA-F]{32,128}$|\{S?SHA)")
CARD = re.compile(r"^(?:\d[ -]?){12,18}\d$")
RESERVED_DOMAINS = ("example.com", "example.org", "example.net", ".test", ".invalid", ".localhost")

COLUMNS = {
    "password": re.compile(r"(?i)^(user_?)?(password|passwd|pwd)(_?hash)?$"),
    "phone": re.compile(r"(?i)(phone|mobile|telephone)"),
    "government id": re.compile(r"(?i)^(ssn|sin|passport(_?(no|number))?|national_?id|tc_?kimlik(_?no)?)$"),
    "birth date": re.compile(r"(?i)^(dob|birth_?(date|day)|date_?of_?birth)$"),
    "address": re.compile(r"(?i)^(home_?|street_?)?address$"),
}


class Scanner:
    def __init__(self):
        self.findings = []
        self.skipped = []

    # -- dispatch ---------------------------------------------------------

    def scan_bytes(self, path, data, depth=0):
        name = path.lower()
        try:
            if data.startswith(b"SQLite format 3\x00"):
                self._sqlite(path, data)
            elif name.endswith(ZIP_SUFFIXES):
                self._zip(path, data, depth)
            elif name.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
                self._tar(path, data, depth)
            elif name.endswith(".gz"):
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                    inner = stream.read(MAX_BYTES + 1)
                self._member(path, path[:-3].rsplit("/", 1)[-1], inner, depth)
            elif name.endswith((".csv", ".tsv")):
                self._csv(path, data, "\t" if name.endswith(".tsv") else ",")
            elif name.endswith((".sql", ".dump")):
                self._sql(path, data)
        except Exception as error:  # untrusted input: report it and carry on
            self.skipped.append((path, f"could not read ({type(error).__name__})"))

    def _member(self, archive, name, data, depth):
        inner = f"{archive}!{name}"
        if len(data) > MAX_BYTES:
            self.skipped.append((inner, "too large"))
        else:
            self.scan_bytes(inner, data, depth + 1)

    # -- archives (read in memory, nothing is extracted to disk) ----------

    def _zip(self, path, data, depth):
        if depth >= MAX_DEPTH:
            self.skipped.append((path, "nested too deeply"))
            return
        total = 0
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = [m for m in archive.infolist() if not m.is_dir()]
            if len(members) > MAX_MEMBERS:
                self.skipped.append((path, f"only the first {MAX_MEMBERS} members were read"))
            for member in members[:MAX_MEMBERS]:
                if member.flag_bits & 1:
                    self.skipped.append((f"{path}!{member.filename}", "encrypted"))
                    continue
                with archive.open(member) as stream:
                    content = stream.read(MAX_BYTES + 1)
                total += len(content)
                if total > MAX_TOTAL:
                    self.skipped.append((path, "unpacks to too much data"))
                    return
                self._member(path, member.filename, content, depth)

    def _tar(self, path, data, depth):
        if depth >= MAX_DEPTH:
            self.skipped.append((path, "nested too deeply"))
            return
        total = count = 0
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive:
                if not member.isfile():
                    continue
                count += 1
                total += member.size
                if count > MAX_MEMBERS or total > MAX_TOTAL:
                    self.skipped.append((path, "too much data, stopped early"))
                    return
                if member.size > MAX_BYTES:
                    self.skipped.append((f"{path}!{member.name}", "too large"))
                    continue
                self._member(path, member.name, archive.extractfile(member).read(), depth)

    # -- data formats -----------------------------------------------------

    def _sqlite(self, path, data):
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder, "copy.db")
            copy.write_bytes(data)
            db = sqlite3.connect(f"{copy.as_uri()}?mode=ro&immutable=1", uri=True)
            try:
                db.execute("PRAGMA trusted_schema=OFF")
                db.text_factory = lambda raw: raw.decode("utf-8", "replace")
                steps = [0]

                def too_long():
                    steps[0] += 1
                    return steps[0] > 2000

                db.set_progress_handler(too_long, 10000)
                tables = db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND sql NOT LIKE 'CREATE VIRTUAL%'"
                ).fetchall()
                for (table,) in tables:
                    quoted = '"' + table.replace('"', '""') + '"'
                    cursor = db.execute(f"SELECT * FROM {quoted} LIMIT {MAX_ROWS}")
                    names = [d[0] for d in cursor.description]
                    self._rows(path, table, names, cursor.fetchall())
            finally:
                db.close()

    def _csv(self, path, data, delimiter):
        text = io.StringIO(data.decode("utf-8-sig", "replace"), newline="")
        reader = csv.reader(text, delimiter=delimiter)
        header = next(reader, None)
        if header:
            rows = [row for _, row in zip(range(MAX_ROWS), reader)]
            self._rows(path, "", header, rows)

    def _sql(self, path, data):
        inserts = [line for line in data.decode("utf-8", "replace").splitlines()
                   if re.match(r"(?i)\s*(INSERT\s+INTO|COPY\s)", line) or line.lstrip().startswith("(")]
        emails = {e.lower() for line in inserts for e in EMAIL.findall(line) if is_real_email(e)}
        if emails:
            self.findings.append(Finding(path, "", "", "email address", len(emails)))

    def _rows(self, path, table, names, rows):
        for index, name in enumerate(names):
            values = [str(row[index]).strip() for row in rows
                      if index < len(row) and row[index] not in (None, "") and not isinstance(row[index], bytes)]
            if not values:
                continue
            column = str(name).strip()
            emails = sum(1 for v in values if EMAIL.fullmatch(v) and is_real_email(v))
            if emails:
                self.findings.append(Finding(path, table, column, "email address", emails))
            cards = sum(1 for v in values if CARD.match(v) and is_card(v))
            if cards:
                self.findings.append(Finding(path, table, column, "payment card number", cards))
            for kind, pattern in COLUMNS.items():
                if not pattern.search(column):
                    continue
                if kind == "password":
                    plain = sum(1 for v in values if not HASHED.match(v))
                    if plain:
                        self.findings.append(Finding(path, table, column, "plaintext password", plain))
                    if len(values) > plain:
                        self.findings.append(Finding(path, table, column, "password hash", len(values) - plain))
                else:
                    self.findings.append(Finding(path, table, column, kind, len(values)))


def is_real_email(value):
    domain = value.rsplit("@", 1)[-1].lower()
    return not any(domain == r.lstrip(".") or domain.endswith(r if r.startswith(".") else "." + r)
                   for r in RESERVED_DOMAINS)


def is_card(value):
    digits = [int(c) for c in value if c.isdigit()]
    if not 13 <= len(digits) <= 19 or digits[0] not in (3, 4, 5, 6):
        return False
    total = sum(digits[-1::-2]) + sum(sum(divmod(2 * d, 10)) for d in digits[-2::-2])
    return total % 10 == 0


def git(root, *args, stdin=None):
    return subprocess.run(["git", "-C", str(root), *args], input=stdin, capture_output=True, check=True).stdout


def working_files(root):
    """Files a push or `git add .` would publish; every file if this is not a git repository."""
    try:
        listed = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        return [root / name for name in listed.decode("utf-8", "surrogateescape").split("\0") if name]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return [p for p in root.rglob("*") if ".git" not in p.parts]


def history_blobs(root):
    """Yield (object id, path, size) for each file version reachable from any ref."""
    listed = git(root, "-c", "core.quotepath=off", "rev-list", "--objects", "--all")
    paths = {}
    for line in listed.decode("utf-8", "replace").splitlines():
        oid, _, name = line.partition(" ")
        if name:
            paths[oid] = name
    if not paths:
        return
    checked = git(root, "cat-file", "--batch-check", stdin="".join(f"{o}\n" for o in paths).encode())
    for line in checked.decode().splitlines():
        oid, kind, size = line.split()
        if kind == "blob":
            yield oid, paths[oid], int(size)


def scan(target, history=False):
    scanner = Scanner()
    root = Path(target).resolve()
    seen = set()
    files = [root] if root.is_file() else working_files(root)
    for file in files:
        if file.is_symlink() or not file.is_file():
            continue
        name = file.name if file == root else file.relative_to(root).as_posix()
        if file.stat().st_size > MAX_BYTES:
            scanner.skipped.append((name, "too large"))
            continue
        data = file.read_bytes()
        seen.add(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest())
        scanner.scan_bytes(name, data)
    if history:
        # Git may store other bytes than the working copy (line endings), so also skip indexed versions.
        staged = git(root, "ls-files", "-s", "-z").decode("utf-8", "surrogateescape").split("\0")
        unchanged = not git(root, "status", "--porcelain", "--untracked-files=no")
        if unchanged:
            seen.update(entry.split()[1] for entry in staged if entry)
        for oid, name, size in history_blobs(root):
            if oid in seen:
                continue
            label = f"{name} (history {oid[:8]})"
            if size > MAX_BYTES:
                scanner.skipped.append((label, "too large"))
                continue
            before = len(scanner.findings)
            # The suffix decides the format, so scan under the real name and relabel afterwards.
            scanner.scan_bytes(name, git(root, "cat-file", "blob", oid))
            scanner.findings[before:] = [
                f._replace(path=label + f.path[len(name):]) for f in scanner.findings[before:]]
    return scanner


def printable(text):
    """Names come from the scanned files, so keep control characters away from the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="repo-leakcheck", description=__doc__)
    parser.add_argument("path", nargs="?", default=".", help="folder or file to scan")
    parser.add_argument("--history", action="store_true", help="also scan old file versions in git history")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if not Path(args.path).exists():
        parser.error(f"no such path: {args.path}")
    try:
        result = scan(args.path, args.history)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("error: --history needs git and a git repository", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"findings": [f._asdict() for f in result.findings],
                          "skipped": [{"path": p, "reason": r} for p, r in result.skipped]}, indent=2))
    else:
        for f in result.findings:
            where = " > ".join(printable(part) for part in (f.path, f.table, f.column) if part)
            print(f"{where}: {f.count} x {f.kind}")
        for path, reason in result.skipped:
            print(f"skipped {printable(path)}: {reason}", file=sys.stderr)
        print(f"{len(result.findings)} finding(s), {len(result.skipped)} skipped")
    return 1 if result.findings else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    sys.exit(main())
