#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reproduce the inputs, search settings and primary results recorded in RESULTS.md."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROVERIF_VERSION = "2.05"
PROVERIF_ARCHIVE = "4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4"
PROVERIF_BINARIES = (
    "dc8fd9e7b8e4ecc6697555520196d8658a42c96f434442905d80b1db80cfe344",
    "b095af8ce67d43fa97d81961874b55613d5d8fc87ccec3179964cb8fad2c44a4",
    "1f9b071deedfc45404fc0f4f05866df968eda11ce71a939914f8bc5943c5a484",
)
TYPED = b"set ignoreTypes = false.\n"
NO_REDUNDANCY = {("auth.pv", 5), ("envelopecross.pv", 1), ("unconfirmed.pv", 2)}
SUPPLEMENTAL = (b"RESULT (but ", b"RESULT (even ", b"RESULT (query encoded as ")

# A period in a comment, quoted string, or numeric literal cannot end a query.
TOKEN = re.compile(
    rb"""\(\*|\*\)|"|[A-Za-z~][A-Za-z'_0-9\x80-\xff]*"""
    rb"""|[0-9]+(?:\.[0-9]+|\.[eE][+-]?[0-9]+)?|\."""
)
COMMENT_MARK = re.compile(rb"\(\*|\*\)")
STRING = re.compile(rb'"(?:[^"\\]|\\.)*"', re.S)
# The archived splitter removed whitespace through the last blank line after
# a query, leaving the newline before the next nonblank line.
QUERY_SPACE = re.compile(rb"\s*$", re.M)


def query_spans(data):
    spans = []
    pos = 0
    start = None
    while match := TOKEN.search(data, pos):
        token = match[0]
        pos = match.end()
        if token == b"(*":
            depth = 1
            for mark in COMMENT_MARK.finditer(data, pos):
                depth += 1 if mark[0] == b"(*" else -1
                if depth == 0:
                    pos = mark.end()
                    break
            else:
                raise ValueError("unterminated comment")
        elif token == b"*)":
            raise ValueError("unmatched comment terminator")
        elif token == b'"':
            string = STRING.match(data, match.start())
            if string is None:
                raise ValueError("unterminated string")
            pos = string.end()
        elif token == b"query":
            if start is not None:
                raise ValueError("query before previous query terminator")
            start = match.start()
        elif token == b"." and start is not None:
            space = QUERY_SPACE.match(data, pos)
            if space:
                pos = space.end()
            spans.append((start, pos))
            start = None
    if start is not None:
        raise ValueError("unterminated query")
    return spans


def single_query(data, spans, keep):
    parts = []
    pos = 0
    for number, (start, end) in enumerate(spans, 1):
        if number != keep:
            parts.append(data[pos:start])
            pos = end
    parts.append(data[pos:])
    return b"".join(parts)


def recorded_digest(label):
    document = (HERE / "RESULTS.md").read_text(encoding="utf-8")
    pattern = rf"^Current {label} SHA-256:\n\n```text\n([0-9a-f]{{64}})\n```$"
    values = re.findall(pattern, document, re.M)
    if len(values) != 1:
        raise ValueError(f"expected one current {label} digest in RESULTS.md")
    return values[0]


def checked_sources():
    manifest = (HERE / "MODEL-SHA256SUMS").read_bytes()
    if sha256(manifest).hexdigest() != recorded_digest("source manifest"):
        raise ValueError("MODEL-SHA256SUMS differs from the recorded source manifest")
    sources = {}
    for line in manifest.decode("ascii").splitlines():
        digest, name = line.split("  ")
        data = (HERE / name).read_bytes()
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"{name} differs from the recorded source")
        sources[name] = data
    if sources.keys() != {"ake.pvl", "check.sh", "replay.py", *(p.name for p in HERE.glob("*.pv"))}:
        raise ValueError("model inventory differs from MODEL-SHA256SUMS")
    return sources


@dataclass
class Run:
    model: str
    mode: str
    first: int
    expected: tuple
    data: bytes
    single: bool = False
    stop_after_prefix: bool = False
    setting: str = "default"

    def arguments(self):
        args = ["-lib", "ake"]
        if self.setting != "default":
            args.extend(["-set", *self.setting.split("=")])
        return [*args, self.filename()]

    def rows(self, library_digest, replay_digest):
        digest = sha256(self.data).hexdigest()
        for number, outcome in enumerate(self.expected, self.first):
            kind = "single" if self.single else "full"
            fields = (self.model, self.mode, str(number), kind, self.setting, outcome,
                      digest, " ".join(self.arguments()), library_digest, replay_digest,
                      PROVERIF_VERSION, PROVERIF_ARCHIVE, ",".join(PROVERIF_BINARIES))
            yield "\t".join(fields) + "\n"

    def filename(self):
        suffix = f"-{self.first}" if self.single else ""
        return f"{self.mode}-{Path(self.model).stem}{suffix}.pv"


def plan(sources):
    for model in sorted(name for name in sources if name.endswith(".pv")):
        data = sources[model]
        spans = query_spans(data)
        headers = re.findall(rb"^\(\* expect: ((?:true|false)(?: (?:true|false))*) \*\)\r?$", data, re.M)
        if len(headers) != 1:
            raise ValueError(f"{model}: expected one result vector")
        expected = tuple(headers[0].decode("ascii").split())
        if len(expected) != len(spans):
            raise ValueError(f"{model}: expected results must cover every query")
        for mode in ("u", "t"):
            prefix = TYPED if mode == "t" else b""
            full_count = len(expected)
            if model == "auth.pv":
                full_count = 3 if mode == "u" else 4
            elif model in ("envelopecross.pv", "unconfirmed.pv"):
                full_count = 0
            if full_count:
                yield Run(model, mode, 1, expected[:full_count], prefix + data,
                          stop_after_prefix=full_count < len(expected))
            for number in range(full_count + 1, len(expected) + 1):
                setting = "redundancyElim=no" if (model, number) in NO_REDUNDANCY else "default"
                yield Run(model, mode, number, (expected[number - 1],),
                          prefix + single_query(data, spans, number), single=True,
                          setting=setting)


def replay(binary, root, run):
    filename = run.filename()
    (root / filename).write_bytes(run.data)
    log = (root / filename).with_suffix(".log")
    count = 0
    stopped = False
    with log.open("wb") as output, subprocess.Popen(
        [binary, *run.arguments()], cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ) as process:
        try:
            for line in process.stdout:
                output.write(line)
                if not line.startswith(b"RESULT ") or line.startswith(SUPPLEMENTAL):
                    continue
                result = re.search(rb" is (true|false)\.$", line.rstrip(b"\r\n"))
                actual = result[1].decode("ascii") if result else "unknown"
                if count == len(run.expected) or actual != run.expected[count]:
                    raise ValueError(f"{log}: unexpected result for query {run.first + count}: {actual}")
                count += 1
                if run.stop_after_prefix and count == len(run.expected):
                    # Later auth queries from this input were not used as evidence.
                    if process.poll() is None:
                        process.terminate()
                        stopped = True
                    break
            code = process.wait()
        finally:
            if process.poll() is None:
                process.kill()
    if code != 0 and not (stopped and code == -signal.SIGTERM):
        raise ValueError(f"{log}: ProVerif exited with status {code}")
    if count != len(run.expected):
        raise ValueError(f"{log}: expected {len(run.expected)} primary results, read {count}")
    print(f"ok {filename}: {' '.join(run.expected)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-plan", action="store_true",
                        help="verify and emit the recorded TSV rows without running ProVerif")
    args = parser.parse_args()
    sources = checked_sources()
    runs = list(plan(sources))
    library_digest = sha256(sources["ake.pvl"]).hexdigest()
    replay_digest = sha256(sources["replay.py"]).hexdigest()
    rows = [row for run in runs for row in run.rows(library_digest, replay_digest)]
    tsv = "".join(rows).encode("ascii")
    digest = sha256(tsv).hexdigest()
    if digest != recorded_digest("replay plan"):
        raise ValueError(f"replay plan differs from recorded evidence: {len(rows)} rows, SHA-256 {digest}")
    if args.check_plan:
        sys.stdout.buffer.write(tsv)
        return
    binary = shutil.which(os.environ.get("PROVERIF", "proverif"))
    if not binary:
        raise ValueError("install ProVerif 2.05 on PATH or set PROVERIF to its executable")
    binary = Path(binary).resolve()
    if sha256(binary.read_bytes()).hexdigest() not in PROVERIF_BINARIES:
        raise ValueError(f"{binary}: executable SHA-256 is outside the recorded ProVerif builds")
    help_text = subprocess.check_output([binary, "-help"], stderr=subprocess.STDOUT)
    if not re.match(rb"Proverif 2\.05\. Cryptographic protocol verifier,", help_text):
        raise ValueError(f"{binary}: expected the ProVerif 2.05 version banner")
    root = Path(tempfile.mkdtemp(prefix="proverif-replay-"))
    print(f"inputs and logs: {root}", flush=True)
    (root / "ake.pvl").write_bytes(sources["ake.pvl"])
    (root / "plan.tsv").write_bytes(tsv)
    for run in runs:
        replay(binary, root, run)
    print(f"{len(rows)} primary results matched")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
