"""Command line for AE-OS.

    aeos init LOG [--log-id ID] [--key PATH]
    aeos append LOG --agent ID --kind KIND [--subject S] [--body JSON] [--parent CID]...
    aeos checkpoint LOG
    aeos action-record LOG REF [-o FILE]       (old name: receipt)
    aeos verify-action-record FILE --public-key HEX   (old name: verify-receipt)
    aeos consistency LOG --old N [--new M] [-o FILE]
    aeos verify-consistency FILE --public-key HEX
    aeos verify LOG
    aeos show LOG [REF]
    aeos mcp-proxy LOG --agent ID [--on-behalf-of ID] [--allow-tool T]... -- CMD...
    aeos sink LOG --agent ID [--listen HOST:PORT] [--token-file FILE]
    aeos ingest LOG FILE --agent ID [--format events|otlp]
    aeos hook LOG --agent ID [--allow-tool T]...      (Claude Agent SDK / Claude Code)
    aeos agents FOLDER | aeos decisions FOLDER [--all] | aeos books FOLDER   [--json]
    aeos trace FOLDER REF [--json]
    aeos new FOLDER [--example kestrel|acme] | aeos check FOLDER
    aeos build FOLDER [STEP] | aeos up FOLDER [--port N]
    aeos call FOLDER --as AGENT TOOL [key=value]... [--approve-as PERSON] [--json]
    aeos period FOLDER YYYY-MM open|close --as PERSON [--entity E] | aeos seal FOLDER
    aeos authenticator-trust BLOB --root CERT [-o FILE]   (from the FIDO Metadata Service)
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from pathlib import Path
from typing import List, Optional

from . import (__version__, audit, demo, fulldemo, hooks, mcp_proxy, mds, report, setup, sink,
               status, ui, workspace)
from .canon import cid_parse, cid_str
from .keys import is_small_order
from .log import (ISSUER_SIGNED, ActionLog, load_kept, make_record, now_ms, to_view,
                  verify_action_record, verify_action_record_detail, verify_consistency_doc)
from .recorder import Recorder
from .status import MEANING


def _public_key(value: str) -> bytes:
    """Accept a hex key, a file holding one, or a log.json file."""
    p = Path(value)
    if p.is_file():
        text = p.read_text().strip()
        key = bytes.fromhex(json.loads(text)["public_key"] if text.startswith("{") else text)
    else:
        key = bytes.fromhex(value)
    if is_small_order(key):
        raise SystemExit("aeos: this is not a usable public key: it is a point of small order, "
                         "which makes forged signatures possible")
    return key


def _write(doc: dict, out: Optional[str]) -> None:
    text = json.dumps(doc, indent=2) + "\n"
    if out:
        Path(out).write_text(text)
    else:
        sys.stdout.write(text)


def _report(problems: List[str], ok_message: str, kind: str = "") -> int:
    good, bad = MEANING.get(kind, ("", ""))
    if problems:
        print("INVALID")
        for p in problems:
            print(f"  - {p}")
        if bad:
            print(f"What to do: {bad}")
        return 1
    print(f"VALID: {ok_message}")
    if good:
        print(f"What this means: {good}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="aeos",
                                 description="AE-OS on one computer: agent identities, delegated "
                                 "authority, an MCP gateway, rules, books of account, "
                                 "witnesses and an action record for every action.",
                                 epilog="New here? Run 'aeos ui' to work in your web browser, or "
                                        "'aeos demo' to see an example here.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="create a new log")
    p.add_argument("log")
    p.add_argument("--log-id")
    p.add_argument("--key", help="signing key path (created if missing); "
                                 "keep it outside the log directory in production")

    p = sub.add_parser("append", help="append a record by hand")
    p.add_argument("log")
    p.add_argument("--key")
    p.add_argument("--agent", required=True)
    p.add_argument("--on-behalf-of")
    p.add_argument("--kind", required=True)
    p.add_argument("--subject")
    p.add_argument("--body", default="{}", help="JSON object of strings, integers, booleans")
    p.add_argument("--parent", action="append", default=[], help="CID of a causing record")

    p = sub.add_parser("checkpoint", help="sign the current state of the log")
    p.add_argument("log")
    p.add_argument("--key")

    p = sub.add_parser("action-record", aliases=["receipt"],
                       help="export an action record with its proof of inclusion")
    p.add_argument("log")
    p.add_argument("ref", help="record number (as listed by 'show') or CID")
    p.add_argument("--key", help="signing key file, used to sign a fresh checkpoint if the "
                                 "latest one does not yet cover the record")
    p.add_argument("-o", "--out")

    p = sub.add_parser("verify-action-record", aliases=["verify-receipt"],
                       help="verify an action record offline")
    p.add_argument("file")
    p.add_argument("--public-key", required=True, help="hex, a file holding hex, or log.json")

    p = sub.add_parser("consistency", help="prove a newer checkpoint extends an older one")
    p.add_argument("log")
    p.add_argument("--old", type=int, required=True, help="size of the older checkpoint")
    p.add_argument("--new", type=int, help="size of the newer checkpoint (default: latest)")
    p.add_argument("-o", "--out")

    p = sub.add_parser("verify-consistency", help="check a consistency proof offline")
    p.add_argument("file")
    p.add_argument("--public-key", required=True)

    p = sub.add_parser("verify", help="recompute and check an entire log")
    p.add_argument("log")
    p.add_argument("--kept-checkpoint", action="append", default=[], metavar="FILE",
                   help="a checkpoint you kept from outside the trail: a checkpoint, action record, "
                   "consistency proof, witness state file or checkpoints.jsonl from an earlier "
                   "audit; the trail must reach and match it (repeatable)")

    p = sub.add_parser("show", help="print records as readable JSON")
    p.add_argument("log")
    p.add_argument("ref", nargs="?")

    p = sub.add_parser("mcp-proxy", help="record the tool calls of an MCP stdio server")
    p.add_argument("log")
    p.add_argument("--key")
    p.add_argument("--agent", required=True, help="the agent's identity, e.g. a SPIFFE ID")
    p.add_argument("--on-behalf-of", help="the person or organization the agent acts for")
    p.add_argument("--allow-tool", action="append", help="permit only these tools")
    p.add_argument("--store-content", action="store_true",
                   help="also keep full arguments and results under content/")
    p.add_argument("--checkpoint-every", type=int, default=100)

    def recorder_options(p: argparse.ArgumentParser, checkpoint_every: int) -> None:
        p.add_argument("log")
        p.add_argument("--key")
        p.add_argument("--agent", required=True,
                       help="identity recorded when an event names none, e.g. a SPIFFE ID")
        p.add_argument("--on-behalf-of", help="the person or organization the agent acts for")
        p.add_argument("--allow-tool", action="append", help="permit only these tools")
        p.add_argument("--store-content", action="store_true",
                       help="also keep full arguments and results under content/")
        p.add_argument("--checkpoint-every", type=int, default=checkpoint_every)

    p = sub.add_parser("sink", help="receive tool-call events from gateways over HTTP")
    recorder_options(p, 100)
    p.add_argument("--listen", default="127.0.0.1:4318", help="host:port (default %(default)s)")
    p.add_argument("--token-file", help="file holding the bearer token callers must send "
                   "(default: the AEOS_SINK_TOKEN environment variable)")

    p = sub.add_parser("ingest", help="record tool-call events from a file of JSON lines")
    recorder_options(p, 100)
    p.add_argument("file", help="JSON lines file, or - for standard input")
    p.add_argument("--format", choices=["events", "otlp"], default="events")

    p = sub.add_parser("hook", help="record one Claude Agent SDK or Claude Code hook event")
    recorder_options(p, 0)
    p.add_argument("--fail-open", action="store_true",
                   help="let a tool run even if its call could not be recorded")

    p = sub.add_parser("demo", help="walk through an example: an agent pays an invoice and "
                       "an auditor checks the evidence")
    p.add_argument("folder", nargs="?",
                   help="where to leave the example files (default aeos-demo, or "
                        "aeos-full-demo with --full)")
    p.add_argument("--full", action="store_true",
                   help="also run SPIFFE identities, delegated authority, policy, books of "
                   "account, mutual TLS, the MCP gateway and witnesses")

    p = sub.add_parser("audit", help="check an evidence folder: log, agent identities, "
                       "delegated authority, policy decisions, books and witness cosignatures")
    p.add_argument("folder")
    p.add_argument("--bundle", help="trust bundle (root certificates) you trust")
    p.add_argument("--public-key", help="the log's public key (hex) you trust")
    p.add_argument("--witnesses", help="witnesses.json with the witness keys you trust")
    p.add_argument("--authority-key", help="the authorization service's public key (hex) "
                   "you trust")
    p.add_argument("--principals", help="principals.json with the people's keys you trust")
    p.add_argument("--kept-checkpoint", action="append", default=[], metavar="FILE",
                   help="a checkpoint you kept from outside the trail: a checkpoint, action record, "
                   "consistency proof, witness state file or checkpoints.jsonl from an earlier "
                   "audit; the trail must reach and match it (repeatable)")
    p.add_argument("--demo", action="store_true", help="accept a passkey made for http://localhost "
                   "(for trying AE-OS out; reported as a note)")
    p.add_argument("--authenticators", help="the authenticator trust file you trust, which "
                   "decides which passkeys are hardware security keys")
    p.add_argument("--accept-folder-authenticators", action="store_true",
                   help="use the authenticator trust file in the folder under review when you "
                   "give none (then a hardware key rests on the word of whoever wrote it)")

    p = sub.add_parser("authenticator-trust", help="make an authenticator trust file from a "
                       "FIDO Metadata Service BLOB you downloaded")
    p.add_argument("blob", help="the MDS3 BLOB (a JSON Web Token) from mds3.fidoalliance.org")
    p.add_argument("--root", required=True, help="the FIDO Alliance root certificate that "
                   "signs the BLOB (PEM or DER)")
    p.add_argument("-o", "--out", help="where to write the trust file (default: print it); "
                   "a trust file already there is replaced only by one from a newer BLOB")
    p.add_argument("--allow-stale", action="store_true", help="use a BLOB whose next update "
                   "date has passed")

    p = sub.add_parser("setup", help="answer a few questions and create a ready-to-use log")
    p.add_argument("--name", help="short name for the log")
    p.add_argument("--log", help="folder for the log")
    p.add_argument("--key", help="where to keep the signing key")
    p.add_argument("--agent", help="the agent's identity")
    p.add_argument("--mode", choices=list(setup.MODES), help="how tool calls reach the log")
    p.add_argument("--yes", action="store_true", help="accept the suggestion for any "
                   "question not answered by an option")

    p = sub.add_parser("ui", help="open a point-and-click view in the web browser")
    p.add_argument("log", nargs="?", help="log folder or evidence folder to open (optional)")
    p.add_argument("--key", help="signing key file (found automatically when setup made it)")
    p.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: any free)")
    p.add_argument("--no-browser", action="store_true", help="print the address only")

    p = sub.add_parser("status", help="summarize a log in plain language")
    p.add_argument("log")
    p.add_argument("--key")

    for name, text in (("agents", "list who acted: people, agents and services, and what each did"),
                       ("decisions", "list what was refused or sent to a person, and why"),
                       ("books", "show the books of account: periods, journal and trial balance")):
        p = sub.add_parser(name, help=text)
        p.add_argument("folder", help="a log folder, or an evidence folder from demo --full")
        p.add_argument("--json", action="store_true", help="print JSON instead of text")
        if name == "decisions":
            p.add_argument("--all", action="store_true", help="include the calls that were "
                           "allowed")

    p = sub.add_parser("trace", help="show each check one tool call passed or failed")
    p.add_argument("folder", help="a log folder, an evidence folder or a workspace")
    p.add_argument("ref", help="the call's record number or CID (see aeos decisions --all)")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")

    p = sub.add_parser("new", help="create a workspace: one file describing your company's "
                       "people, agents, tools, rules and books")
    p.add_argument("folder")
    p.add_argument("--example", choices=["kestrel", "acme"], default="kestrel",
                   help="Kestrel Foods' quarter-end close, from the film on ae-os.org "
                   "(default), or Acme's supplier payments")
    p = sub.add_parser("build", help="set a workspace up step by step, the way the "
                       "architecture builds it, and show what each step made")
    p.add_argument("folder")
    p.add_argument("step", nargs="?", choices=workspace.STEP_IDS[:-1], default="instruction",
                   help="run the steps up to and including this one (default: all of "
                   "them except starting the gateway, which aeos up does)")
    p = sub.add_parser("check", help="find mistakes in a workspace's workspace.json")
    p.add_argument("folder")
    p = sub.add_parser("up", help="run a workspace: identities, gateway, rules, books and log")
    p.add_argument("folder")
    p.add_argument("--port", type=int, default=0, help="the gateway's port on 127.0.0.1 "
                   "(default: any free)")
    p = sub.add_parser("call", help="make one tool call as one of a workspace's agents and "
                       "show each check")
    p.add_argument("folder")
    p.add_argument("--as", dest="agent", required=True, help="the agent's id")
    p.add_argument("tool")
    p.add_argument("args", nargs="*", help="arguments as key=value, such as invoice=INV-1001")
    p.add_argument("--approve-as", help="if the call is sent for approval, approve it as "
                   "this person and repeat it")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p = sub.add_parser("period", help="open or close a month in the books, signed by a "
                       "controller")
    p.add_argument("folder")
    p.add_argument("period", help="the month, as YYYY-MM")
    p.add_argument("state", choices=["open", "close"])
    p.add_argument("--as", dest="person", required=True, help="the controller's id")
    p.add_argument("--entity", help="the entity whose books to change (default: the first)")
    p = sub.add_parser("seal", help="sign a checkpoint of a workspace's log and have the "
                       "witnesses cosign it")
    p.add_argument("folder")

    argv = list(sys.argv[1:] if argv is None else argv)
    server_cmd: List[str] = []
    if "--" in argv:                       # everything after -- is the MCP server command
        cut = argv.index("--")
        argv, server_cmd = argv[:cut], argv[cut + 1:]
    a = ap.parse_args(argv)

    if a.cmd == "ui":
        return ui.serve(Path(a.log) if a.log else None, Path(a.key) if a.key else None,
                        port=a.port, open_browser=not a.no_browser)
    if a.cmd == "demo":
        if a.full:
            return fulldemo.run(Path(a.folder or "aeos-full-demo"))
        return demo.run(Path(a.folder or "aeos-demo"))
    if a.cmd == "audit":
        try:
            kept = [cp for f in a.kept_checkpoint for cp in load_kept(Path(f))]
        except (OSError, KeyError, ValueError, TypeError) as e:
            print(f"aeos audit: {e}", file=sys.stderr)
            return 2
        findings, problems = audit.run(Path(a.folder), bundle=a.bundle,
                                       public_key=a.public_key, witnesses=a.witnesses,
                                       authority_key=a.authority_key, principals=a.principals,
                                       demo=a.demo, authenticators=a.authenticators,
                                       accept_folder_authenticators=a.accept_folder_authenticators,
                                       kept=kept)
        for f in findings:
            print(f"  - {f}")
        return _report(problems, "the evidence holds together", "audit")
    if a.cmd == "authenticator-trust":
        try:
            previous = None
            if a.out and Path(a.out).exists():
                try:
                    previous = json.loads(Path(a.out).read_text())
                except ValueError:
                    raise mds.MetadataError(f"{a.out} is not an authenticator trust file; "
                                            "move it or write somewhere else") from None
            doc, counts, warning = mds.import_blob(
                Path(a.blob).read_bytes(), Path(a.root).read_bytes(), now_ms(),
                allow_stale=a.allow_stale, previous=previous)
        except (OSError, mds.MetadataError) as e:
            print(f"aeos: {e}", file=sys.stderr)
            return 1
        _write(doc, a.out)
        print(f"{counts['kept']} authenticator models, {counts['device_bound']} of them "
              f"device-bound ({counts['not_certified']} more have a secure element but no "
              f"current FIDO certification); left out {counts['withdrawn']} whose trust was "
              f"withdrawn and {counts['unusable']} with no model or root", file=sys.stderr)
        if warning:
            print(f"warning: {warning}", file=sys.stderr)
        return 0
    if a.cmd in ("agents", "decisions", "books"):
        folder, evidence = report.locate(Path(a.folder))
        if not (folder / "log.json").exists():
            print(f"There is no audit trail in {a.folder}. Give the folder that holds "
                  "log.json, or an evidence folder.", file=sys.stderr)
            return 2
        log = ActionLog.open(folder, read_only=True)
        if a.cmd == "agents":
            view, lines = report.agents(log), report.lines_agents
        elif a.cmd == "decisions":
            view, lines = report.decisions(log, everything=a.all), report.lines_decisions
        else:
            view, lines = report.books_view(log, report.chart(evidence)), report.lines_books
        if a.json:
            _write(view, None)
        else:
            print("\n".join(lines(view)))
        return 0
    if a.cmd in ("new", "build", "check", "up", "call", "period", "seal"):
        try:
            return _workspace(a)
        except workspace.WorkspaceError as e:
            print(f"aeos {a.cmd}: {e}", file=sys.stderr)
            return 2
    if a.cmd == "trace":
        folder, evidence = report.locate(Path(a.folder))
        log = ActionLog.open(folder, read_only=True)
        names = workspace.names_of(evidence) if evidence else {}
        try:
            view = report.trace(log, a.ref, names)
        except (IndexError, KeyError, ValueError) as e:
            print(f"aeos trace: {e}", file=sys.stderr)
            return 2
        if a.json:
            _write(view, None)
        else:
            print("\n".join(report.lines_trace(view)))
        return 0
    if a.cmd == "setup":
        wizard = setup.Wizard(assume_defaults=a.yes)
        try:
            return setup.run(wizard, log=a.log, name=a.name, key=a.key, agent=a.agent,
                             mode=a.mode)
        except (KeyboardInterrupt, EOFError):
            print("\nSetup cancelled; nothing was created.")
            return 130
    if a.cmd == "init":
        log = ActionLog.create(Path(a.log), log_id=a.log_id,
                                key_path=Path(a.key) if a.key else None)
        print(json.dumps({"log_id": log.log_id, "public_key": log.public_key.hex(),
                          "key_id": log.meta["key_id"]}, indent=2))
        return 0

    if a.cmd in ("verify-action-record", "verify-receipt"):
        doc = json.loads(Path(a.file).read_text())
        problems, state = verify_action_record_detail(doc, _public_key(a.public_key))
        size = doc["checkpoint"]["size"] if isinstance(doc.get("checkpoint"), dict) else "?"
        how = ("signed by its issuer and sealed in the audit trail"
               if state == ISSUER_SIGNED else
               "log-signed only: it carries no issuer signature, only the audit trail's "
               "checkpoint vouches for it")
        return _report(problems,
                       f"action record {doc.get('index')} ({doc.get('cid')}) is verified "
                       f"({how}): it is in audit trail {doc.get('log_id')} at checkpoint "
                       f"size {size}",
                       "action-record")

    if a.cmd == "verify-consistency":
        doc = json.loads(Path(a.file).read_text())
        return _report(verify_consistency_doc(doc, _public_key(a.public_key)),
                       f"checkpoint size {doc['new']['size']} extends checkpoint size "
                       f"{doc['old']['size']}", "consistency")

    key = Path(a.key) if getattr(a, "key", None) else None

    def recorder() -> Recorder:
        # raises PermissionError, naming where the key was looked for, if it is missing
        return Recorder(ActionLog.open(Path(a.log), key_path=key), agent=a.agent,
                        on_behalf_of=a.on_behalf_of, allow_tools=a.allow_tool,
                        store_content=a.store_content, checkpoint_every=a.checkpoint_every)

    if a.cmd == "hook":
        code, out, err = hooks.run(recorder, sys.stdin.read(), fail_open=a.fail_open)
        sys.stdout.write(out)
        sys.stderr.write(err)
        return code
    if a.cmd == "ingest":
        try:
            rec = recorder()
        except PermissionError as e:
            print(f"aeos ingest: {e}", file=sys.stderr)
            return 2
        f = sys.stdin if a.file == "-" else open(a.file, encoding="utf-8")
        with f:
            count, problems = sink.ingest(rec, f, a.format)
        if count:
            rec.log.checkpoint()
        for p in problems:
            print(f"skipped {p}", file=sys.stderr)
        print(f"recorded {count} events" + (f", skipped {len(problems)}" if problems else ""))
        return 1 if problems else 0
    if a.cmd == "sink":
        host, _, port = a.listen.rpartition(":")
        token = Path(a.token_file).read_text().strip() if a.token_file else \
            os.environ.get("AEOS_SINK_TOKEN")
        try:
            sink.serve(recorder(), host or "127.0.0.1", int(port), token or None)
        except PermissionError as e:
            print(f"aeos sink: {e}", file=sys.stderr)
            return 2
        except ValueError as e:
            print(f"aeos sink: {e}", file=sys.stderr)
            return 2
        return 0

    read_only = a.cmd in ("verify", "show", "consistency")
    log = ActionLog.open(Path(a.log), key_path=key, read_only=read_only)
    if a.cmd in ("append", "checkpoint", "mcp-proxy"):
        try:
            log.require_signing()
        except PermissionError as e:
            print(f"aeos {a.cmd}: {e}", file=sys.stderr)
            return 2

    if a.cmd == "append":
        body = json.loads(a.body)
        rec = make_record(a.kind, a.agent, on_behalf_of=a.on_behalf_of, subject=a.subject,
                          body=body, parents=[cid_parse(c) for c in a.parent])
        try:
            e = log.append(rec)
        except ValueError as err:             # a kind only the recorder may write
            print(f"aeos append: {err}", file=sys.stderr)
            return 2
        print(json.dumps({"index": e.index, "cid": cid_str(e.cid)}))
        return 0
    if a.cmd == "checkpoint":
        print(json.dumps(log.checkpoint().to_json(), indent=2))
        return 0
    if a.cmd in ("action-record", "receipt"):
        try:
            e = log.entry(a.ref)
        except (IndexError, KeyError, ValueError):
            print(f"No record {a.ref} in this log ({len(log)} records). "
                  f"See the record numbers with: aeos show {a.log}", file=sys.stderr)
            return 1
        try:
            doc = log.action_record(e)
        except PermissionError as err:
            print(f"aeos {a.cmd}: no signed checkpoint covers record {a.ref} yet, and "
                  f"signing one needs the key. {err}", file=sys.stderr)
            return 2
        _write(doc, a.out)
        return 0
    if a.cmd == "consistency":
        cps = log.checkpoints()
        old = next((c for c in cps if c.size == a.old), None)
        new = cps[-1] if a.new is None else next((c for c in cps if c.size == a.new), None)
        if old is None or new is None:
            print("no signed checkpoint with that size", file=sys.stderr)
            return 2
        _write(log.consistency(old, new), a.out)
        return 0
    if a.cmd == "verify":
        try:
            kept = [cp for f in a.kept_checkpoint for cp in load_kept(Path(f))]
        except (OSError, KeyError, ValueError, TypeError) as e:
            print(f"aeos verify: {e}", file=sys.stderr)
            return 2
        rep = log.verify(kept)
        unsigned = rep.records - rep.issuer_signed
        note = (f", {unsigned} of them log-signed only (no issuer signature)"
                if unsigned and rep.issuer_signed != rep.records else "")
        return _report(rep.problems, f"{rep.records} records{note} and {rep.checkpoints} "
                                     f"signed checkpoints in {log.log_id}", "log")
    if a.cmd == "status":
        print("\n".join(status.describe(status.summary(log), a.log)))
        return 0
    if a.cmd == "show":
        entries = [log.entry(a.ref)] if a.ref else log.entries()
        for e in entries:
            try:
                view = to_view(log.record(e))
            except ValueError as ex:        # a record that cannot be read is shown as such
                view = {"unreadable": str(ex)}
            print(json.dumps({"index": e.index, "cid": cid_str(e.cid), "record": view}))
        return 0
    if a.cmd == "mcp-proxy":
        if not server_cmd:
            ap.error("mcp-proxy needs the server command after --")
        return mcp_proxy.run(log, server_cmd, agent=a.agent, on_behalf_of=a.on_behalf_of,
                             allow_tools=a.allow_tool, store_content=a.store_content,
                             checkpoint_every=a.checkpoint_every)
    return 2


def _workspace(a: argparse.Namespace) -> int:
    folder = Path(a.folder)
    if a.cmd == "new":
        doc = workspace.example(a.example)
        workspace.create(folder, doc)
        print(f"Created {folder / workspace.FILE} for {doc['organization']['name']}, an "
              "example company with people, agents, systems, rules and books.\nNext:")
        print(f"  aeos ui {folder}      set it up and try it in your web browser")
        print(f"  aeos build {folder}   set it up here, step by step")
        print(f"  aeos up {folder}      run it here, for agents to connect to")
        return 0
    if a.cmd == "build":
        if workspace.running(folder):
            print(f"{folder} is running; stop it before setting it up again.", file=sys.stderr)
            return 2
        p = workspace.Platform(folder)
        try:
            for step in workspace.STEP_IDS[:workspace.STEP_IDS.index(a.step) + 1]:
                print("\n".join(workspace.describe_lines(p.run(step))))
        finally:
            p.stop(seal=False)
        print(f"\nNext:  aeos up {folder}")
        return 0
    if a.cmd == "check":
        problems = workspace.check(workspace.load(folder), folder)
        if problems:
            print("Fix these in workspace.json:")
            for p in problems:
                print(f"  - {p}")
            return 1
        print("Ready: the workspace can run.")
        return 0
    if a.cmd == "up":
        if workspace.running(folder):
            print(f"{folder} is already running.", file=sys.stderr)
            return 2
        p = workspace.Platform(folder)
        port = p.start(port=a.port)
        print(f"{p.doc['organization']['name']} is running. The gateway listens on "
              f"127.0.0.1:{port} as {p.gateway_id}.")
        print("Each agent connects with the files in "
              f"{p.private / 'connect'}/<agent>/ (certificate, key, token, gateway.json):")
        for ag in p.doc["agents"]:
            print(f"  {ag['id']:<20} {', '.join(ag.get('tools') or [])}")
        print(f"Try it from another terminal:  aeos call {folder} --as "
              f"{p.doc['agents'][0]['id']} TOOL key=value")
        print("Press Ctrl+C to stop; the log is then sealed and cosigned.")

        def interrupt(*_: object) -> None:
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, interrupt)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
        p.stop()
        print("Stopped. Check the evidence with:  aeos audit " + str(folder))
        return 0
    p, started = workspace.connect(folder)
    try:
        if a.cmd == "seal":
            got = p.seal()
            print(f"Sealed {got['size']} records; cosigned by {', '.join(got['witnesses'])}.")
            return 0
        if a.cmd == "period":
            state = "open" if a.state == "open" else "closed"
            got = p.change_period(a.period, state, a.person, entity=a.entity)
            print(f"{a.period} is {state} for {got['entity']}, signed by {a.person}.")
            return 0
        out = p.call(a.agent, a.tool, workspace.parse_args(a.args))
        answers = [out]
        esc = (out.get("trace") or {}).get("escalation")
        if esc and a.approve_as and (out.get("trace") or {}).get("outcome") == "waiting":
            answers.append(p.approve(esc, a.approve_as))
        if a.json:
            _write({"answers": answers}, None)
            return 0 if answers[-1]["ok"] else 1
        for ans in answers:
            if ans.get("trace"):
                print("\n".join(report.lines_trace(ans["trace"])))
            print("Answer: " + (json.dumps(ans["result"]) if ans.get("result") is not None
                                else ans["text"]))
        if esc and not a.approve_as:
            print("To approve it, repeat the call with --approve-as PERSON.")
        return 0 if answers[-1]["ok"] else 1
    finally:
        if started:
            p.stop()


if __name__ == "__main__":
    sys.exit(main())
