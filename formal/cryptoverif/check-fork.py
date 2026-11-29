#!/usr/bin/env python3
"""Check the bounded Link fork games and their semantic controls."""
import argparse
import concurrent.futures
import hashlib
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent
SCHEDULE = "link-fork-schedule.ocvl"
LIB = "link-replay.ocvl"
# Each control changes one shared semantic operation before m4 expansion.
# Targets with cv_bit check a computational interface. The other controls
# compare the mutated schedule to the unchanged independent reference.
CONTROLS = [
    ("changed-info-alias", "leaf", LIB,
     "ciphertext, $1) in", "ciphertext, selected_fields) in"),
    ("split-clone", "leaf", SCHEDULE,
     "let second_base = if challenge_bit then ordinary else replacement in",
     "split_replacement <-R leaf_t;\n    let second_base = if challenge_bit then ordinary else split_replacement in"),
    ("first-reveal-forgotten", "witness", SCHEDULE, "Disclosure(info, reveal_first)", "Disclosure(info, false)"),
    ("second-reveal-forgotten", "witness", SCHEDULE, "Disclosure(info, reveal_second)", "Disclosure(info, false)"),
    ("initiator-reveal-forgotten", "witness", SCHEDULE, "Disclosure(info, reveal_init)", "Disclosure(info, false)"),
    ("pre-fork-reveal-forgotten", "witness", SCHEDULE, "PQHistory(pre_disclose)", "PQHistory(false)"),
    ("dead-birth", "witness", SCHEDULE, "if claim_wins then ($1) else $2", "if false then ($1) else $2"),
    ("publish-after-lost-claim", "witness", SCHEDULE, "if claim_wins then ($1) else $2", "if true then ($1) else $2"),
    ("target-mismatch", "witness", SCHEDULE, "if target_fields = selected_fields then", "if true then"),
    ("repeated-salt", "witness", SCHEDULE, "define(`ROUND2',`PROBES($1)')", "define(`ROUND2',`PROBES(salt2)')"),
    ("second-take-on-wrong-life", "witness", SCHEDULE, "TAKE(next_image, presented_second, Life2, second_shared)", "TAKE(next_image, presented_second, Life1, second_shared)"),
    ("admission-skips-open", "predicates", SCHEDULE, "($1 && $2 && $3 && $4)", "(true && $2 && $3 && $4)"),
    ("admission-skips-tag", "predicates", SCHEDULE, "($1 && $2 && $3 && $4)", "($1 && $2 && $3 && true)"),
    ("post-take-resurrection", "witness", SCHEDULE, "insert Image(after_image, false)", "insert Image(after_image, true)"),
    ("final-route-loss-forgotten", "witness", SCHEDULE, "PQHistory(final_disclose)", "PQHistory(false)"),
    ("all-scores-zero", "witness", SCHEDULE, "else $1) else $2", "else $2) else $2"),
    ("off-family-root-alias-untracked", "predicates", SCHEDULE, "other = root ||", "false ||"),
    ("ordinary-base-alias-untracked", "predicates", SCHEDULE, "|| other_base = ordinary ||", "|| false ||"),
    ("effective-base-alias-untracked", "predicates", SCHEDULE, "|| other_base = effective.", "|| false."),
    ("changed-info-kills-selected", "witness", SCHEDULE, "Disclosure(other_info, true)", "Disclosure(info, true)"),
    ("wrong-revealed-base-input", "witness", SCHEDULE, "let other_base = SessionExpand(other_root, BaseLabel)", "let other_base = SessionExpand(other_root, RefusalLabel)"),
    ("ignore-all-derived-aliases", "witness", SCHEDULE, "Determines(second_root, ordinary, second_base, r, z) in $2", "Determines(second_root, ordinary, second_base, r, z) in $1"),
]

CONSUMER_BOUND = (
    "<=(NUsers*NQueries*AdvExpand(time+NUsers*NQueries*time(CoreExpand),1+NQueries)"
    "+AdvOuter(time+NUsers*NQueries*time(CoreExpand),NUsers*NQueries)"
    "+NUsers*AdvInner(time+NUsers*NQueries*(time(InnerDPRF)+time(OuterDPRF)+time(CoreExpand)),NQueries))=>"
)

def check_consumer(text):
    _, _, equivalence = text.partition("equiv(chaining_kdf)\n")
    match = re.search(r"<=\(.*?\)=>", equivalence, re.S)
    if not match:
        raise ValueError("missing chaining consumer probability")
    clause = match.group()
    for marker in ("BEGIN", "END"):
        clause = clause.replace("(* AKE_CHAINING_CONSUMER_BOUND_" + marker + " *)", "")
    if "".join(clause.split()) != CONSUMER_BOUND:
        raise ValueError("chaining consumer probability differs from producer substitution")

def check_order(text):
    """Check source order before CV simplifies side-effect-free operations."""
    process = text.split("\nprocess\n", 1)[1]
    steps = (
        "return(KEMPublic(key_seed))", "Initiate(claim_wins", "let init_root = DeriveCore",
        "insert Born(info)", "replacement <-R leaf_t", "if claim_wins", "return(Published(ciphertext))",
        "insert Spent(AuxiliaryLife)", "DecapSome(other_shared", "let other_root = DeriveCore",
        "insert Returned(other_root, other_base)", "return(other_root)", "return(TagPrefix(",
        "insert Spent(Life1)", "DecapSome(first_shared", "let first_root = DeriveCore",
        "if (open1 && opts1 && admit1 && tag1) then", "salt1 <-R", "return((salt1,",
        "insert Image(after_image, false)", "insert Spent(Life2)", "DecapSome(second_shared",
        "let second_root = DeriveCore", "if (open2 && opts2 && admit2 && tag2) then",
        "salt2 <-R", "return((salt2,", "Score(target_fields", "return(NoMessage)",
    )
    cursor = 0
    for step in steps:
        index = process.find(step, cursor)
        if index == -1:
            raise ValueError("missing or out-of-order process step " + step)
        cursor = index + len(step)
    if process.count("= Decap(") != 3 or process.count("= DeriveCore(") != 4:
        raise ValueError("unexpected count of core computations")

def run(task, binary, default_library, pq_library, work):
    name, model, library, change = task
    folder = work / name
    folder.mkdir(parents=True, exist_ok=True)
    includes = folder / "assumptions"
    shutil.copytree(ROOT / "assumptions", includes, dirs_exist_ok=True)
    if change:
        interface, old, new = change
        path = includes / interface
        source = path.read_text()
        if source.count(old) != 1:
            raise RuntimeError(f"{name}: control did not match exactly once")
        path.write_text(source.replace(old, new))
    model_src = (ROOT / "core-pq-kdf-chaining.m4.ocv" if model == "producer"
                 else ROOT / f"core-link-fork-{model}.m4.ocv")
    rendered = folder / "model.ocv"
    rendered.write_bytes(subprocess.check_output(["m4", "-I", ".", str(model_src)], cwd=folder))
    if not change and model in {"leaf", "reach"}:
        check_consumer(rendered.read_text())
    if not change and model == "leaf":
        check_order(rendered.read_text())
    command = [str(binary)]
    if library == "default":
        command.extend(["-lib", str(default_library)])
    elif library == "pq":
        command.extend(["-lib", str(pq_library)])
    command.append(str(rendered))
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = result.stdout.decode()
    (folder / "result.log").write_text(output)
    results = [line for line in output.splitlines() if line.startswith("RESULT ")]
    wanted = "bit secrecy of challenge_bit" if model == "leaf" else "indistinguishability between game 1 and game 2"
    proved = [line for line in results if line.startswith("RESULT Proved ")]
    unproved = [line for line in results if line.startswith("RESULT Could not prove ")]
    verdict = unproved if change else proved
    if change:
        ok = (result.returncode == 0 and unproved == ["RESULT Could not prove " + wanted + "."]
              and not proved and output.rstrip().endswith(unproved[0])
              and "All queries proved." not in output)
    else:
        expected = (ROOT / "pins" / (model + ".txt")).read_text().splitlines()
        ok = (result.returncode == 0 and results == expected
              and output.rstrip().endswith("All queries proved."))
    return name, ok, verdict[0] if verdict else output[-440:]

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--binary", type=Path, required=True)
    p.add_argument("--default-library", type=Path, required=True)
    p.add_argument("--pq-library", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    binary = a.binary.resolve()
    default_library = a.default_library.resolve()
    pq_library = a.pq_library.resolve()
    banner = subprocess.run([binary, "-help"], capture_output=True)
    if b"Cryptoverif 2.13." not in (banner.stdout + banner.stderr).splitlines()[0]:
        p.error("CryptoVerif 2.13 is required")
    for library, digest in (
        (default_library, "39dd24bad19b25f1e5f19433e3f96680abdb53f4d55b3643b258dce5bb850dc9"),
        (pq_library, "0f08ac6754b6d14f01901d3ecc61374e8da11a8212166c8e50b824829372a73a"),
    ):
        if hashlib.sha256(library.read_bytes()).hexdigest() != digest:
            p.error(str(library) + " differs from the tested 2.13 library")
    positives = [(f"{model}-{lib}", model, lib, None)
                 for model in ("leaf", "witness", "reach", "predicates", "producer")
                 for lib in ("default", "pq")]
    controls = [(name, model, "pq", (interface, old, new))
                for name, model, interface, old, new in CONTROLS]
    if len(positives) != 10 or len(controls) != 22:
        p.error("unexpected bounded Link fork task population")
    tasks = positives + controls
    names = [task[0] for task in tasks]
    if len(names) != len(set(names)):
        p.error("duplicate bounded Link fork task name")
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        futures = [pool.submit(run, task, binary, default_library, pq_library,
                               a.output) for task in tasks]
        rows = [f.result() for f in concurrent.futures.as_completed(futures)]
    for name, ok, detail in sorted(rows):
        print("PASS" if ok else "FAIL", name, detail)
    if any(not ok for _, ok, _ in rows):
        raise SystemExit(1)
    print("SUMMARY 10 positive-or-producer checks; 22 controls")

if __name__ == "__main__":
    main()
