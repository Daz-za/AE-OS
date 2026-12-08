"""A trail cut back to an older genuine checkpoint checks out on its own; a checkpoint kept
from outside the trail (a witness's latest, an action record, an earlier audit) catches it."""
import json
import shutil

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aeos import ActionLog, audit, fulldemo, witness
from aeos.cli import main
from aeos.log import load_kept, make_record

AGENT = "spiffe://example.org/agent"


def _cut(path, records, checkpoints):
    """Keep only the first lines of records.jsonl and checkpoints.jsonl, as an insider would."""
    for name, keep in (("records.jsonl", records), ("checkpoints.jsonl", checkpoints)):
        p = path / name
        p.write_bytes(b"".join(p.read_bytes().splitlines(keepends=True)[:keep]))


def _trail(tmp_path):
    log = ActionLog.create(tmp_path / "log", log_id="urn:example:k", key_path=tmp_path / "k")
    w = witness.Witness("w", Ed25519PrivateKey.generate(), tmp_path / "w.json")
    for i in range(4):
        log.append(make_record("note", AGENT, body={"i": i}))
    first = log.checkpoint()
    witness.request_cosignatures(log, first, [w])
    for i in range(4, 9):
        log.append(make_record("note", AGENT, body={"i": i}))
    second = log.checkpoint()
    witness.request_cosignatures(log, second, [w])
    return log, w, first, second


def test_a_cut_back_trail_passes_alone_and_fails_against_the_witness_checkpoint(tmp_path):
    log, w, first, second = _trail(tmp_path)
    assert w.latest(log.log_id) == second
    assert log.verify([first, second]).ok
    _cut(log.path, first.size, 1)
    cut = ActionLog.open(log.path, read_only=True)
    assert cut.verify().ok                       # every line left is genuine
    assert cut.verify([w.latest(log.log_id)]).problems == [
        f"kept checkpoint size {second.size}: the trail holds only {first.size} records "
        "(records were removed from the end)"]


def test_verify_reads_every_kind_of_kept_file(tmp_path, capsys):
    log, w, first, second = _trail(tmp_path)
    record = tmp_path / "record.json"
    record.write_text(json.dumps(log.action_record(log.entries()[-1], second)))
    proof = tmp_path / "proof.json"
    proof.write_text(json.dumps(log.consistency(first, second)))
    earlier = tmp_path / "checkpoints.jsonl"
    shutil.copy(log.path / "checkpoints.jsonl", earlier)
    single = tmp_path / "checkpoint.json"
    single.write_text(json.dumps(second.to_json()))
    files = [tmp_path / "w.json", record, proof, earlier, single]
    for f in files:
        assert max(cp.size for cp in load_kept(f)) == second.size, f

    assert main(["verify", str(log.path)] + [a for f in files
                                              for a in ("--kept-checkpoint", str(f))]) == 0
    _cut(log.path, first.size, 1)
    for f in files:
        assert main(["verify", str(log.path), "--kept-checkpoint", str(f)]) == 1, f
    assert "records were removed from the end" in capsys.readouterr().out
    (tmp_path / "junk.json").write_text('{"nothing": 1}')
    assert main(["verify", str(log.path), "--kept-checkpoint",
                 str(tmp_path / "junk.json")]) == 2


def test_audit_catches_evidence_cut_back_against_the_witness(tmp_path):
    folder = tmp_path / "full"
    assert fulldemo.run(folder, out=lambda s: None) == 0
    held = load_kept(folder / "private" / "witness-external-auditor.json")
    findings, problems = audit.run(folder, kept=held)
    assert problems == []
    assert any("no records were cut from its end" in f for f in findings)

    cut = tmp_path / "cut"
    shutil.copytree(folder, cut)
    _cut(cut / "log", held[0].size - 3, 0)
    (cut / "log" / "cosignatures.jsonl").write_text("")
    assert any("records were removed from the end" in p
               for p in audit.run(cut, kept=held)[1])
