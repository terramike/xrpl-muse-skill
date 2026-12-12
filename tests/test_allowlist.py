#!/usr/bin/env python3
"""Destination-allowlist audit logging + new-destination recency flag.

- Every allowlist add/remove is written to the audit log (security-relevant
  edits must leave a trail).
- New entries carry added_at; describe_tx() flags Payments to destinations
  added within 24h LOUDLY in the signing ceremony.
- No network. Run: python3 tests/test_allowlist.py
"""
import importlib.util
import json
import os
import stat
import sys
import tempfile
import time
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin"


def load(path, as_name):
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader(as_name, str(path))
    spec = importlib.util.spec_from_loader(as_name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[as_name] = mod
    loader.exec_module(mod)
    return mod


C = load(BIN / "xrpl_common.py", "xrpl_common_allowlist")

PASS = []


def check(name, cond):
    PASS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


tmp = Path(tempfile.mkdtemp(prefix="allowlist-"))
C.XRPL_DIR = tmp
C.POLICY_PATH = tmp / "policy.json"
C.AUDIT_PATH = tmp / "audit.log"


def write_policy(entries):
    # NB: strict policy validation (v0.14.1) requires spend_limits, valid
    # checksum addresses, and integer added_at — write a real policy.
    pol = {"policy_version": C.POLICY_VERSION,
           "spend_limits": {"XRP": {"per_tx": "25", "per_day": "100"}},
           "destination_allowlist": entries}
    C.POLICY_PATH.write_text(json.dumps(pol))
    os.chmod(C.POLICY_PATH, 0o600)


def read_policy():
    return json.loads(C.POLICY_PATH.read_text())


def audit_entries():
    if not C.AUDIT_PATH.exists():
        return []
    return [json.loads(l) for l in C.AUDIT_PATH.read_text().splitlines()
            if l.strip()]


# Valid classic addresses (checksum-verified; generated for fixtures only —
# strict policy validation rejects fake addresses, so rFoo… placeholders
# can no longer be used here).
ADDR_NEW = "rLsz9V4MhwHVtaGFCZs7qimrbdHFWFMuBC"
ADDR_OLD = "r34yeMRhaYTF5P56bmCiygZGJGkzyNkrFs"
ADDR_GRANDFATHERED = "rUQBDUAPtrZHYnoVS2h43owaG26SURnrYc"
ADDR_ABSENT = "rpfGjiK4wNTD7mUZ3JB7sdLdXRB9SZUFnP"

# ---------- add: timestamp + audit ----------

write_policy([])
t0 = int(time.time())
problem = C.add_destination_allowlist_entry(ADDR_NEW, None)
check("add returns None on success", problem is None)
entries = read_policy()["destination_allowlist"]
check("add stores the entry",
      any(e.get("address") == ADDR_NEW and e.get("destination_tag") is None
          for e in entries))
added_at = next(e["added_at"] for e in entries if e["address"] == ADDR_NEW)
check("add records added_at as a recent int timestamp",
      isinstance(added_at, int) and t0 - 5 <= added_at <= int(time.time()) + 5)

aud = audit_entries()
check("add writes one audit entry",
      sum(1 for a in aud if a["action"] == "allowlist_add") == 1)
add_audit = next(a for a in aud if a["action"] == "allowlist_add")
check("audit entry names the address and tag",
      ADDR_NEW in add_audit["note"] and "destination_tag=None" in add_audit["note"])
check("audit entry result is 'added'", add_audit["result"] == "added")
check("audit log is owner-only 0600",
      stat.S_IMODE(os.stat(C.AUDIT_PATH).st_mode) == 0o600)
check("policy stays owner-only 0600 after add",
      stat.S_IMODE(os.stat(C.POLICY_PATH).st_mode) == 0o600)

# ---------- add: idempotent, no duplicate audit ----------

problem = C.add_destination_allowlist_entry(ADDR_NEW, None)
check("duplicate add returns None", problem is None)
entries = read_policy()["destination_allowlist"]
check("duplicate add does not duplicate the entry",
      sum(1 for e in entries if e["address"] == ADDR_NEW) == 1)
check("duplicate add does not write a second audit entry",
      sum(1 for a in audit_entries()
          if a["action"] == "allowlist_add") == 1)

# ---------- remove: audit-logged ----------

problem = C.remove_destination_allowlist_entry(ADDR_NEW, None)
check("remove returns None on success", problem is None)
check("remove drops the entry",
      all(e.get("address") != ADDR_NEW
          for e in read_policy()["destination_allowlist"]))
check("remove writes an allowlist_remove audit entry",
      sum(1 for a in audit_entries()
          if a["action"] == "allowlist_remove"
          and ADDR_NEW in a["note"]) == 1)

problem = C.remove_destination_allowlist_entry(ADDR_ABSENT, None)
check("remove of absent entry is idempotent (None)", problem is None)
check("remove of absent entry writes no audit entry",
      sum(1 for a in audit_entries()
          if a["action"] == "allowlist_remove") == 1)

# ---------- age helper ----------

now = int(time.time())
write_policy([
    {"address": ADDR_NEW, "destination_tag": None, "added_at": now - 30},
    {"address": ADDR_OLD, "destination_tag": 7, "added_at": now - 90000},
    {"address": ADDR_GRANDFATHERED, "destination_tag": None},  # no added_at
])
age_new = C.destination_allowlist_age(ADDR_NEW, None)
check("age of a 30s-old entry is small and non-negative",
      age_new is not None and 0 <= age_new < 120)
age_old = C.destination_allowlist_age(ADDR_OLD, 7)
check("age of a 25h-old entry exceeds the 24h window",
      age_old is not None and age_old > C.ALLOWLIST_NEW_DESTINATION_SECONDS)
check("tag mismatch does not match the entry",
      C.destination_allowlist_age(ADDR_OLD, None) is None)
check("grandfathered entry (no added_at) returns None",
      C.destination_allowlist_age(ADDR_GRANDFATHERED, None) is None)
check("absent destination returns None",
      C.destination_allowlist_age(ADDR_ABSENT, None) is None)

# ---------- describe_tx recency flag ----------

def payment_tx(dest, tag):
    return {"TransactionType": "Payment", "Account": "rSrc",
            "Destination": dest, "DestinationTag": tag,
            "Amount": "1000000"}


new_lines = "\n".join(C.describe_tx(payment_tx(ADDR_NEW, None), "pay"))
check("Payment to a new destination shows the NEW DESTINATION warning",
      "⚠️  NEW DESTINATION" in new_lines)
check("warning tells the human not to approve blindly",
      "DO NOT APPROVE" in new_lines)
check("warning shows the destination (short_addr convention)",
      ADDR_NEW[:8] in new_lines)

old_lines = "\n".join(C.describe_tx(payment_tx(ADDR_OLD, 7), "pay"))
check("Payment to an old destination shows no warning",
      "NEW DESTINATION" not in old_lines)

gf_lines = "\n".join(C.describe_tx(payment_tx(ADDR_GRANDFATHERED, None), "pay"))
check("Payment to a grandfathered destination shows no warning",
      "NEW DESTINATION" not in gf_lines)

absent_lines = "\n".join(C.describe_tx(payment_tx(ADDR_ABSENT, None), "pay"))
check("Payment to a non-allowlisted destination shows no warning "
      "(signer denies it separately via check_payment_destination)",
      "NEW DESTINATION" not in absent_lines)

offer_lines = "\n".join(C.describe_tx(
    {"TransactionType": "OfferCreate", "TakerPays": "1000000",
     "TakerGets": {"currency": "USD", "issuer": ADDR_NEW, "value": "1"}},
    "buy"))
check("OfferCreate shows no destination warning", "NEW DESTINATION" not in offer_lines)

# ---------- describe_tx never crashes without a policy file ----------

C.POLICY_PATH.unlink()
try:
    no_pol_lines = C.describe_tx(payment_tx(ADDR_NEW, None), "pay")
    check("describe_tx survives a missing policy file (no crash)",
          isinstance(no_pol_lines, list))
    check("no warning without a readable policy",
          "NEW DESTINATION" not in "\n".join(no_pol_lines))
except SystemExit:
    check("describe_tx survives a missing policy file (no crash)", False)

# ---------- age formatting ----------

check("format just-now", C.format_allowlist_age(30) == "just now")
check("format minutes", C.format_allowlist_age(300) == "5m ago")
check("format hours", C.format_allowlist_age(7200) == "2h ago")

# =====================================================================
# Allowlist subcommand ceremony — spec v0.5 §9 tests 1-43.
# A second, shared module set (common registered under its real name
# so xrpl-trade / xrpl-sign bind to it), sandboxed the same way.
# =====================================================================
import hashlib
import io
import multiprocessing
import threading
from argparse import Namespace
from contextlib import redirect_stdout
from unittest.mock import patch

C2 = load(BIN / "xrpl_common.py", "xrpl_common")
T = load(BIN / "xrpl-trade", "xrpl_trade_allowlist")
S = load(BIN / "xrpl-sign", "xrpl_sign_allowlist")

CUSTOM = ADDR_NEW  # a valid checksum address used as a "custom" pair


def fresh2(entries=None, read_only=False):
    tmp = Path(tempfile.mkdtemp(prefix="allowlist2-"))
    C2.XRPL_DIR = tmp
    C2.CONFIG_PATH = tmp / "config.json"
    C2.POLICY_PATH = tmp / "policy.json"
    C2.PROFILES_PATH = tmp / "profiles.json"
    C2.PROPOSALS_DIR = tmp / "proposals"
    C2.AUDIT_PATH = tmp / "audit.log"
    C2.PROFILE_PATH = tmp / "profile.json"
    C2.GIVEAWAY_PATH = tmp / "giveaway.json"
    C2.CONFIG_PATH.write_text(json.dumps(
        {"read_only": read_only, "network": "testnet",
         "address": ADDR_OLD}))
    os.chmod(C2.CONFIG_PATH, 0o600)
    write_policy2(entries if entries is not None else [])
    return tmp


def write_policy2(entries):
    pol = {"policy_version": C2.POLICY_VERSION,
           "spend_limits": {"XRP": {"per_tx": "25", "per_day": "100"}},
           "destination_allowlist": entries}
    C2.POLICY_PATH.write_text(json.dumps(pol, indent=2, sort_keys=True)
                              + "\n")
    os.chmod(C2.POLICY_PATH, 0o600)


def read_policy2():
    return json.loads(C2.POLICY_PATH.read_text())


def policy_digest2():
    return hashlib.sha256(C2.POLICY_PATH.read_bytes()).hexdigest()


def audit2():
    if not C2.AUDIT_PATH.exists():
        return []
    return [json.loads(l) for l in C2.AUDIT_PATH.read_text().splitlines()
            if l.strip()]


def pending_files():
    d = C2.allowlist_pending_dir()
    return sorted(d.glob("*.json")) if d.exists() else []


def propose_add(addr=ADDR_NEW, tag=None, label=None):
    return C2.allowlist_propose(
        "add", addr, None if tag is None else str(tag), label)


def propose_remove(addr=ADDR_OLD, tag=None):
    return C2.allowlist_propose(
        "remove", addr, None if tag is None else str(tag), None)


def hash_from(lines):
    for ln in lines:
        if ln.startswith("pending change hash: "):
            return ln.split(": ", 1)[1]
    return None


def expire_pending():
    """Rewrite the single pending record with past timestamps and a
    correctly recomputed hash/filename. Returns the new hash."""
    (path,) = pending_files()
    rec = json.loads(path.read_text())
    now = int(time.time())
    rec["created_at"] = now - 7200
    rec["expires_at"] = now - 3600
    h = C2._allowlist_change_hash(rec)
    path.unlink()
    (C2.allowlist_pending_dir() / f"{h}.json").write_text(
        json.dumps(rec, indent=2, sort_keys=True) + "\n")
    return h


# ---------- §9.1 propose add: record + hash binding, policy untouched ----------

fresh2([])
d0 = policy_digest2()
code, lines = propose_add(label="Ops wallet")
h1 = hash_from(lines)
check("1: propose add exits 0", code == 0)
check("1: propose does not modify policy.json", policy_digest2() == d0)
check("1: exactly one pending record", len(pending_files()) == 1)
rec = json.loads(pending_files()[0].read_text())
check("1: record schema keys are exactly the §4.1 set",
      set(rec.keys()) == {"record_version", "proposal_id", "op", "address",
                          "destination_tag", "label", "base_policy_digest",
                          "created_at", "expires_at"})
check("1: filename == recomputed change hash",
      pending_files()[0].stem == C2._allowlist_change_hash(rec) == h1)
check("1: expires_at - created_at == 3600",
      rec["expires_at"] - rec["created_at"] == 3600)
check("1: proposal_id is 32 lowercase hex",
      len(rec["proposal_id"]) == 32
      and all(c in "0123456789abcdef" for c in rec["proposal_id"]))
check("1: record file is 0600",
      stat.S_IMODE(os.stat(pending_files()[0]).st_mode) == 0o600)
joined = "\n".join(lines)
check("1: diff shows pair, apply-time added_at, consequences, hash",
      ADDR_NEW in joined and "destination_tag: none" in joined
      and "added_at: set at apply time" in joined
      and "payments to this pair become signable once applied" in joined
      and "NEW DESTINATION" in joined and h1 in joined)
C2.allowlist_cancel()
code, lines = propose_add(label="Ops wallet")
check("1: same change proposed twice yields different hashes "
      "(unique proposal_id)", code == 0 and hash_from(lines) != h1)

# ---------- §9.2 approve applies exactly the recorded change ----------

t0 = int(time.time())
code, lines = C2.allowlist_approve(hash_from(lines))
check("2: approve exits 0", code == 0)
entries = read_policy2()["destination_allowlist"]
e = next(x for x in entries if x["address"] == ADDR_NEW)
check("2: entry appended with label and apply-time added_at",
      e["label"] == "Ops wallet"
      and t0 - 5 <= e["added_at"] <= int(time.time()) + 5)
check("2: policy digest changed and record deleted",
      policy_digest2() != d0 and pending_files() == [])
try:
    C2.load_policy()
    check("2: policy still validates after apply", True)
except SystemExit:
    check("2: policy still validates after apply", False)

# ---------- §9.3 remove flow ----------

fresh2([{"address": ADDR_OLD, "destination_tag": 7,
         "added_at": int(time.time()) - 90000, "label": "Old ops"}])
code, lines = propose_remove(ADDR_OLD, 7)
joined = "\n".join(lines)
check("3: remove diff states the op, the full entry, and the denial",
      lines[0].startswith("remove from the payment destination allowlist")
      and "Old ops" in joined
      and "payments to this pair will be DENIED once applied" in joined)
code, lines = C2.allowlist_approve(hash_from(lines))
check("3: approve removes exactly that entry",
      code == 0 and read_policy2()["destination_allowlist"] == [])

# ---------- §9.4 approve with a wrong / tampered hash ----------

fresh2([])
code, lines = propose_add()
h = hash_from(lines)
d0 = policy_digest2()
code, lines = C2.allowlist_approve("0" * 64)
check("4: unknown full hash refused, policy unchanged, record kept",
      code == 1 and policy_digest2() == d0 and len(pending_files()) == 1)
rec = json.loads(pending_files()[0].read_text())
rec["label"] = "tampered"
pending_files()[0].write_text(json.dumps(rec))
code, lines = C2.allowlist_approve(h)
check("4: tampered record refused on hash recomputation",
      code == 1 and policy_digest2() == d0
      and len(pending_files()) == 1)

# ---------- §9.5 second propose while one is pending ----------

code, lines = propose_add(ADDR_OLD)
check("5: second propose refused, renders the FIRST change + its hash",
      code == 1 and h in "\n".join(lines)
      and "already exists" in "\n".join(lines)
      and len(pending_files()) == 1
      and pending_files()[0].stem == h)

# ---------- §9.6 expired pending record does not block ----------

expire_pending()
code, lines = propose_add(ADDR_OLD)
check("6: propose after expiry succeeds; expiry audited",
      code == 0 and len(pending_files()) == 1
      and any(a["action"] == "allowlist_change_expired"
              for a in audit2()))

# ---------- §9.7 stale approve ----------

h_old = hash_from(lines)
problem = C2.add_destination_allowlist_entry(ADDR_GRANDFATHERED, None)
check("7: fixture internal add succeeds", problem is None)
code, lines = C2.allowlist_approve(h_old)
check("7: approve against a changed policy is stale-refused, kept",
      code == 1 and "stale" in "\n".join(lines)
      and len(pending_files()) == 1)
code, lines = C2.allowlist_cancel()
check("7: cancel still works after a stale refusal",
      code == 0 and pending_files() == [])

# ---------- §9.8 duplicate add (single) ----------

fresh2([{"address": ADDR_NEW, "destination_tag": None,
         "added_at": int(time.time()) - 90000}])
d0 = policy_digest2()
code, lines = propose_add()
check("8: add of a listed pair: exit 0, already-present, no record, "
      "no write, no proposal audit",
      code == 0 and "already on the allowlist" in "\n".join(lines)
      and pending_files() == [] and policy_digest2() == d0
      and not any(a["action"] == "allowlist_add_proposed"
                  for a in audit2()))

# ---------- §9.9 duplicate pairs (x3) ----------

fresh2([{"address": ADDR_NEW, "destination_tag": None,
         "added_at": int(time.time()) - 90000}] * 3)
code, lines = propose_add()
check("9: add over duplicates: exit 0 with a loud duplicate warning",
      code == 0 and "already on the allowlist" in "\n".join(lines)
      and "appears 3 times" in "\n".join(lines)
      and pending_files() == [])
code, lines = propose_remove(ADDR_NEW)
check("9: remove over duplicates: refused + audit-logged",
      code == 1 and "appears 3 times" in "\n".join(lines)
      and any(a["action"] == "allowlist_remove"
              and a["result"] == "refused"
              and "duplicate entries: 3" in a["note"] for a in audit2()))

# ---------- §9.10 remove of an absent pair ----------

fresh2([])
code, lines = propose_remove(ADDR_ABSENT)
check("10: remove of an absent pair: exit 1, no record",
      code == 1 and "not on the allowlist" in "\n".join(lines)
      and pending_files() == [])

# ---------- §9.11 approve after expiry ----------

fresh2([])
code, lines = propose_add()
h_exp = expire_pending()
code, lines = C2.allowlist_approve(h_exp)
check("11: expired approve refused; record deleted; both audits land",
      code == 1 and pending_files() == []
      and any(a["action"] == "allowlist_change_expired" for a in audit2())
      and any(a["action"] == "allowlist_approve"
              and a["result"] == "refused" for a in audit2()))

# ---------- §9.12 cancel (live and expired) ----------

fresh2([])
code, lines = propose_add()
h = hash_from(lines)
code, lines = C2.allowlist_cancel()
check("12: cancel deletes the record and audits with the hash",
      code == 0 and pending_files() == []
      and any(a["action"] == "allowlist_change_cancelled"
              and h in a["note"] for a in audit2()))
code, lines = C2.allowlist_cancel()
check("12: cancel with nothing pending is a no-op success",
      code == 0 and "no pending" in "\n".join(lines))
code, lines = propose_add()
expire_pending()
n_exp_before = sum(1 for a in audit2()
                   if a["action"] == "allowlist_change_expired")
code, lines = C2.allowlist_cancel()
check("12: cancel of an expired record audits the expiry",
      code == 0 and pending_files() == []
      and sum(1 for a in audit2()
              if a["action"] == "allowlist_change_expired")
      > n_exp_before)

# ---------- §9.13 approve in read-only mode ----------

fresh2([])
code, lines = propose_add()
h = hash_from(lines)
d0 = policy_digest2()
C2.CONFIG_PATH.write_text(json.dumps({"read_only": True}))
code, lines = C2.allowlist_approve(h)
check("13: read-only approve refused; record kept; policy unchanged",
      code == 1 and "READ-ONLY MODE" in "\n".join(lines)
      and len(pending_files()) == 1 and policy_digest2() == d0)

# ---------- §9.14 migration preserves labels ----------

fresh2([])
pol = {"policy_version": C2.POLICY_VERSION,
       "spend_limits": {"XRP": {"per_tx": "25", "per_day": "100"}},
       "destination_allowlist": [
           {"address": ADDR_OLD, "destination_tag": 7,
            "added_at": 1700000000, "label": "Keep me"}]}
C2.POLICY_PATH.write_text(json.dumps(pol, indent=2))
os.chmod(C2.POLICY_PATH, 0o600)
buf = io.StringIO()
with redirect_stdout(buf):
    S.cmd_migrate_policy(Namespace())
migrated = read_policy2()
check("14: v4 backfill migration preserves labeled entries verbatim",
      migrated["destination_allowlist"][0].get("label") == "Keep me"
      and "nft" in migrated)

# ---------- §9.15 labels ----------

fresh2([])
code, lines = propose_add(label="Müse 🎨 ops")
code2, lines2 = C2.allowlist_approve(hash_from(lines))
code3, list_lines = C2.allowlist_list()
check("15: unicode label round-trips propose -> approve -> list",
      code == 0 and code2 == 0
      and "Müse 🎨 ops" in "\n".join(list_lines))
for bad_label in ("", "x" * 41, "a\x07b", "a\u200bb", 123):
    code, lines = C2.allowlist_propose("add", ADDR_OLD, None, bad_label)
    check(f"15: invalid label {bad_label!r:.24} refused at propose",
          code == 1 and pending_files() == [])

# ---------- §9.16 warning fires for a CLI-path add ----------

fresh2([])
code, lines = propose_add()
C2.allowlist_approve(hash_from(lines))
warn = "\n".join(C2.describe_tx(payment_tx(ADDR_NEW, None), "pay"))
check("16: NEW DESTINATION warning fires after a ceremony add",
      "⚠️  NEW DESTINATION" in warn)

# ---------- §9.17 read-only surface ----------

fresh2([{"address": ADDR_OLD, "destination_tag": None,
         "added_at": int(time.time()) - 90000}], read_only=True)
code, lines = propose_add()
check("17: read-only refuses add", code == 1
      and "READ-ONLY MODE" in "\n".join(lines))
code, lines = propose_remove(ADDR_OLD)
check("17: read-only refuses remove", code == 1
      and "READ-ONLY MODE" in "\n".join(lines))
code, lines = C2.allowlist_list()
check("17: list works read-only", code == 0)
code, lines = C2.allowlist_cancel()
check("17: cancel works read-only", code == 0)
check("17: read-only refusals are audit-logged",
      sum(1 for a in audit2() if a["result"] == "refused") >= 2)

# ---------- §9.18 validation refusals ----------

fresh2([])
seedish = "my secret seed words here"
code, lines = C2.allowlist_propose("add", seedish, None, None)
check("18: seed-like input refused with the seed warning",
      code == 1 and "STOP" in "\n".join(lines)
      and all(seedish not in a["note"] for a in audit2()))
code, lines = C2.allowlist_propose(
    "add", "rLsz9V4MhwHVtaGFCZs7qimrbdHFWFMuBD", None, None)
check("18: bad-checksum address refused", code == 1
      and "checksum" in "\n".join(lines))
for bad_tag in ("abc", "4294967296", "-1"):
    code, lines = C2.allowlist_propose("add", ADDR_NEW, bad_tag, None)
    check(f"18: tag {bad_tag!r} refused with exit 1", code == 1)
code, lines = C2.allowlist_propose(
    "add", "XVPwYBVPfZDVEQuetDbKEMQzvDR2bQGZ2", None, None)
check("18: X-address refused with the classic-only message",
      code == 1 and "classic address" in "\n".join(lines))
check("18: validation refusals are audit-logged",
      sum(1 for a in audit2() if a["action"] == "allowlist_add"
          and a["result"] == "refused") >= 5)

# ---------- §9.19 the operation comes from the record ----------

fresh2([{"address": ADDR_OLD, "destination_tag": None,
         "added_at": int(time.time()) - 90000}])
code, lines = propose_remove(ADDR_OLD)
check("19: propose-remove renders 'remove' from the op",
      lines[0].startswith("remove from"))
C2.allowlist_cancel()
rec = {"record_version": 1, "proposal_id": "ab" * 16, "op": "remove",
       "address": ADDR_OLD, "destination_tag": None, "label": None,
       "base_policy_digest": policy_digest2(),
       "created_at": int(time.time()),
       "expires_at": int(time.time()) + 3600}
h = C2._allowlist_change_hash(rec)
C2.allowlist_pending_dir().mkdir(parents=True, exist_ok=True)
(C2.allowlist_pending_dir() / f"{h}.json").write_text(json.dumps(rec))
code, lines = C2.allowlist_approve(h)
check("19: approve applies the RECORD's op (remove), not a CLI default",
      code == 0 and read_policy2()["destination_allowlist"] == [])

# ---------- §9.20 concurrent processes ----------

def _race_child(kind, payload, q):
    try:
        if kind == "ceremony":
            addr, label = payload
            for _attempt in range(300):
                code, lines = C2.allowlist_propose("add", addr, None,
                                                   label)
                if code != 0:
                    time.sleep(0.05)
                    continue
                h = hash_from(lines)
                code, lines = C2.allowlist_approve(h)
                if code == 0:
                    q.put((kind, "ok"))
                    return
                C2.allowlist_cancel()  # stale: clear and retry
                time.sleep(0.05)
            q.put((kind, "exhausted"))
        else:
            for _ in range(20):
                C2.add_destination_allowlist_entry(payload, 4242)
                time.sleep(0.02)
            q.put((kind, "ok"))
    except Exception as e:  # noqa: BLE001 — report, never hang the parent
        q.put((kind, f"error: {e!r}"))


fresh2([])
ctx = multiprocessing.get_context("fork")
q = ctx.Queue()
procs = [ctx.Process(target=_race_child,
                     args=("ceremony", (ADDR_NEW, "race one"), q)),
         ctx.Process(target=_race_child,
                     args=("ceremony", (ADDR_OLD, "race two"), q)),
         ctx.Process(target=_race_child,
                     args=("internal", ADDR_ABSENT, q))]
for p in procs:
    p.start()
for p in procs:
    p.join(180)
results = [q.get() for _ in procs]
check("20: racing ceremony + internal adds all complete",
      all(r[1] == "ok" for r in results))
try:
    C2.load_policy()
    policy_valid = True
except SystemExit:
    policy_valid = False
entries = read_policy2()["destination_allowlist"]
check("20: final policy validates; each change applied exactly once",
      policy_valid
      and sum(1 for e in entries if e["address"] == ADDR_NEW) == 1
      and sum(1 for e in entries if e["address"] == ADDR_OLD) == 1
      and sum(1 for e in entries if e["address"] == ADDR_ABSENT
              and e["destination_tag"] == 4242) == 1)
for addr in (ADDR_NEW, ADDR_OLD):
    check(f"20: exactly one ceremony 'added' audit for {addr[:10]}…",
          sum(1 for a in audit2() if a["action"] == "allowlist_add"
              and a["result"] == "added" and addr in a["note"]
              and "change_hash=" in a["note"]) == 1)

# ---------- §9.21 fault injection at the approve write ----------

fresh2([])
code, lines = propose_add()
h = hash_from(lines)
d0 = policy_digest2()
with patch.object(os, "replace",
                  side_effect=OSError("injected replace failure")):
    code, lines = C2.allowlist_approve(h)
check("21: failed policy write: clean refusal, policy unchanged, "
      "no 'added' audit, record kept",
      code == 1 and policy_digest2() == d0
      and not any(a["result"] == "added" for a in audit2())
      and len(pending_files()) == 1)
code, lines = C2.allowlist_approve(h)
check("21: approve succeeds once the fault clears", code == 0)

# ---------- §9.22 bypass absence on the allowlist surface ----------

for sub in (["add"], ["remove"], ["list"], ["approve"], ["cancel"]):
    buf = io.StringIO()
    code = "no-exit"
    with patch.object(sys, "argv",
                      ["xrpl-trade", "allowlist"] + sub + ["--help"]):
        with redirect_stdout(buf):
            try:
                T.main()
            except SystemExit as e:
                code = e.code
    check(f"22: allowlist {' '.join(sub)} --help offers no bypass flag",
          code == 0 and "--yes" not in buf.getvalue()
          and "--force" not in buf.getvalue())
trade_src = (BIN / "xrpl-trade").read_text()
al_block = trade_src[trade_src.index('add_parser("allowlist"'):
                     trade_src.index('add_parser("farm"')]
common_src = (BIN / "xrpl_common.py").read_text()
engine_src = common_src[common_src.index("the allowlist change ceremony"):
                        common_src.index("def decode_nft_uri")]
check("22: no bypass flag in the parser block; no env/config bypass "
      "in the ceremony engine",
      "--yes" not in al_block and "--force" not in al_block
      and "os.environ" not in engine_src and "getenv" not in engine_src)

# ---------- §9.23-25 the F1 gate on the giveaway opt-in add ----------

from xrpl.models.requests import AccountTx as _AccountTx


class _StubResp:
    def __init__(self, ok, result):
        self._ok, self.result = ok, result

    def is_successful(self):
        return self._ok


class _FakeClient:
    """Minimal ledger double: every account_tx page is empty."""

    def request(self, req):
        if isinstance(req, _AccountTx):
            return _StubResp(True, {"transactions": []})
        return _StubResp(True, {})


def run_opt_in(gw):
    prof = C2.default_profile()
    cfg_cli = {"address": ADDR_OLD, "network": "testnet"}
    captured = {}

    def fake_propose(tx, client_arg, cfg_arg, kind, summary_lines,
                     **_kw):
        captured["tx"] = tx
        captured["kind"] = kind
        return "deadbeef" * 8

    orig = T.propose
    T.propose = fake_propose
    try:
        buf = io.StringIO()
        with redirect_stdout(buf):
            msg = T.giveaway_opt_in_flow(cfg_cli, _FakeClient(), prof, gw)
    finally:
        T.propose = orig
    return msg, captured


fresh2([])
gw = C2.load_giveaway_config()
check("23: fixture is the fixed pair",
      (gw["donation_wallet"], gw["opt_in_tag"])
      == (C2.DEFAULT_DONATION_WALLET, C2.DEFAULT_OPT_IN_TAG))
msg, captured = run_opt_in(gw)
entries = read_policy2()["destination_allowlist"]
check("23: fixed pair is added directly and the flow proposes",
      any(e["address"] == C2.DEFAULT_DONATION_WALLET
          and e["destination_tag"] == 777 for e in entries)
      and captured.get("kind") == "giveaway-opt-in")

fresh2([{"address": CUSTOM, "destination_tag": 777,
         "added_at": int(time.time()) - 90000}])
gw = C2.load_giveaway_config(CUSTOM)
d0 = policy_digest2()
msg, captured = run_opt_in(gw)
check("24: custom pair already listed: flow proceeds, step 2 writes "
      "nothing, no internal add audit",
      captured.get("kind") == "giveaway-opt-in"
      and policy_digest2() == d0
      and not any(a["action"] == "allowlist_add" for a in audit2()))
check("24: the internal add has exactly one call site in xrpl-trade "
      "(the gated branch)",
      trade_src.count("add_destination_allowlist_entry(") == 1)

fresh2([])
gw = C2.load_giveaway_config(CUSTOM)
d0 = policy_digest2()
msg, captured = run_opt_in(gw)
check("25: custom pair unlisted: flow stops before proposing and "
      "names the ceremony; policy untouched; no add audit",
      "allowlist add --address " + CUSTOM in msg
      and "allowlist approve --hash" in msg
      and "tx" not in captured and policy_digest2() == d0
      and not any(a["action"] == "allowlist_add" for a in audit2()))

# ---------- §9.26 approve / writer serialize on the policy lock ----------

fresh2([])
code, lines = propose_add()
h = hash_from(lines)
approve_result = {}
def _approve_thread():
    approve_result["r"] = C2.allowlist_approve(h)
t = threading.Thread(target=_approve_thread)
with C2.policy_lock():
    t.start()
    time.sleep(1.2)
    check("26: approve blocks while the policy lock is held",
          t.is_alive() and read_policy2()["destination_allowlist"] == [])
t.join(10)
check("26: approve completes once the lock is released",
      not t.is_alive() and approve_result["r"][0] == 0
      and len(read_policy2()["destination_allowlist"]) == 1)

# ---------- §9.27 internal writer mutates the RAW policy object ----------

fresh2([])
keys_before = set(read_policy2().keys())
problem = C2.add_destination_allowlist_entry(ADDR_NEW, None)
after = read_policy2()
check("27: writer preserves the file's exact key set (no merged "
      "defaults materialized)",
      problem is None and set(after.keys()) == keys_before
      and "nft" not in after
      and any(e["address"] == ADDR_NEW
              for e in after["destination_allowlist"]))

# ---------- §9.28 writer under lock contention: no lost update ----------

fresh2([])
writer_result = {}
def _writer_thread():
    writer_result["p"] = C2.add_destination_allowlist_entry(ADDR_NEW, 5)
t = threading.Thread(target=_writer_thread)
with C2.policy_lock():
    t.start()
    time.sleep(1.2)
    blocked = t.is_alive()
    # the lock holder's own write lands first (raw edit, as an
    # approve's apply would do inside its critical section)
    pol = read_policy2()
    pol["destination_allowlist"].append(
        {"address": ADDR_OLD, "destination_tag": 5,
         "added_at": int(time.time())})
    C2.POLICY_PATH.write_text(json.dumps(pol, indent=2, sort_keys=True)
                              + "\n")
t.join(10)
entries = read_policy2()["destination_allowlist"]
check("28: contended writer blocks, then completes with BOTH "
      "changes present (no lost update)",
      blocked and not t.is_alive() and writer_result["p"] is None
      and any(e["address"] == ADDR_OLD for e in entries)
      and any(e["address"] == ADDR_NEW for e in entries))

# ---------- §9.29 writer fault injection ----------

fresh2([])
d0 = policy_digest2()
with patch.object(os, "replace",
                  side_effect=OSError("injected replace failure")):
    problem = C2.add_destination_allowlist_entry(ADDR_NEW, None)
check("29: failed writer replace: problem string, policy unchanged",
      isinstance(problem, str) and policy_digest2() == d0)

# ---------- §9.30 load_policy_snapshot + the signer path ----------

fresh2([{"address": ADDR_OLD, "destination_tag": None,
         "added_at": int(time.time()) - 90000}])
pol_snap, dig_snap = C2.load_policy_snapshot()
check("30: snapshot digest is the sha256 of the exact parsed bytes",
      dig_snap == policy_digest2()
      and pol_snap["destination_allowlist"][0]["address"] == ADDR_OLD)
profiles = {"schema_version": C2.PROFILES_SCHEMA_VERSION,
            "profiles": {"t1": {
                "network": "testnet", "account": ADDR_OLD,
                "credential": {"kind": "env", "env_var": "XRPL_SEED"},
                "policy_path": str(C2.POLICY_PATH), "state": "default",
                "policy_sha256": dig_snap}}}
C2.PROFILES_PATH.write_text(json.dumps(profiles))
prop = {"network": "testnet", "account": ADDR_OLD, "profile": "t1",
        "policy_sha256": dig_snap, "action": "pay"}
with patch.object(C2, "load_policy",
                  side_effect=AssertionError("two-read path used")):
    policy_out, _src, _gw, _name = S.resolve_signing_context(
        Namespace(profile="t1", policy=None, seed_env="XRPL_SEED"),
        prop)
check("30: signer resolves from ONE snapshot (load_policy never "
      "called on the profile path)",
      policy_out["destination_allowlist"][0]["address"] == ADDR_OLD)

# ---------- §9.31 label downgrade behavior ----------

labeled = {"address": ADDR_OLD, "destination_tag": None,
           "added_at": 1700000000, "label": "x"}
fresh2([labeled])
try:
    C2.load_policy()
    new_accepts = True
except SystemExit:
    new_accepts = False
old_unknown = [k for k in labeled
               if k not in ("address", "destination_tag", "added_at")]
check("31: new signer accepts a labeled policy; the pre-label key "
      "set refuses it as unknown key 'label' (fail-closed downgrade)",
      new_accepts and old_unknown == ["label"])

# ---------- §9.32 approve hash shape ----------

fresh2([])
code, lines = C2.allowlist_approve("ab" * 16)
check("32: a hash prefix is refused (full hash required)",
      code == 1 and "full change hash" in "\n".join(lines))
code, lines = C2.allowlist_approve("AB" * 32)
check("32: an uppercase hash is refused", code == 1)
code, lines = C2.allowlist_approve("cd" * 32)
check("32: a well-formed but unknown hash is refused",
      code == 1 and "no pending allowlist change" in "\n".join(lines))

# ---------- §9.33 strict wrapper refuses when the codec is unavailable ----------

fresh2([])
with patch.dict(sys.modules, {"xrpl.core.addresscodec": None}):
    code, lines = C2.allowlist_propose("add", ADDR_NEW, None, None)
check("33: codec unavailable: strict refusal, nothing recorded",
      code == 1 and "checksum validation unavailable" in "\n".join(lines)
      and pending_files() == [])

# ---------- §9.34 applied audit digests + the partial outcome ----------

fresh2([])
d_before = policy_digest2()
code, lines = propose_add()
C2.allowlist_approve(hash_from(lines))
applied = [a for a in audit2() if a["action"] == "allowlist_add"
           and a["result"] == "added"]
check("34: applied audit carries BOTH full policy digests",
      len(applied) == 1
      and f"policy_digest_before={d_before}" in applied[0]["note"]
      and f"policy_digest_after={policy_digest2()}" in applied[0]["note"])

fresh2([])
code, lines = propose_add()
h = hash_from(lines)
orig_audit = C2.audit
def _flaky_audit(action, ph, th, net, acct, result, note="",
                 spends=None):
    if result in ("added", "removed"):
        raise OSError("audit disk full (injected)")
    return orig_audit(action, ph, th, net, acct, result, note=note,
                      spends=spends)
with patch.object(C2, "audit", _flaky_audit):
    code, lines = C2.allowlist_approve(h)
joined = "\n".join(lines)
check("34: replace ok + audit fails = PARTIAL OUTCOME wording, "
      "nonzero exit, policy applied, record deleted",
      code == 1 and "PARTIAL OUTCOME" in joined
      and "WAS applied" in joined
      and any(e["address"] == ADDR_NEW
              for e in read_policy2()["destination_allowlist"])
      and pending_files() == [])

# ---------- §9.35 mode flips race approve (orders x directions) ----------

# threaded: approve holds the lock (slowed applied-audit); the flip
# to read-only must wait, then land — the change still applies.
fresh2([])
code, lines = propose_add()
h = hash_from(lines)
orig_audit = C2.audit
def _slow_audit(action, ph, th, net, acct, result, note="",
                spends=None):
    if result in ("added", "removed"):
        time.sleep(2)
    return orig_audit(action, ph, th, net, acct, result, note=note,
                      spends=spends)
approve_result = {}
def _approve_thread2():
    approve_result["r"] = C2.allowlist_approve(h)
flip_result = {}
def _flip_thread():
    C2.set_read_only(True)
    flip_result["done"] = True
with patch.object(C2, "audit", _slow_audit):
    t = threading.Thread(target=_approve_thread2)
    t.start()
    time.sleep(0.5)
    f = threading.Thread(target=_flip_thread)
    f.start()
    time.sleep(1.0)
    flip_blocked = f.is_alive() and "done" not in flip_result
    t.join(10)
    f.join(10)
check("35: flip to read-only waits out approve's critical section, "
      "then lands; the change applied",
      flip_blocked and approve_result["r"][0] == 0
      and C2.is_read_only() is True
      and any(e["address"] == ADDR_NEW
              for e in read_policy2()["destination_allowlist"]))
# sequential, flip first: approve's recheck refuses (test 13 covers
# the same order; here the reverse direction is exercised too).
fresh2([], read_only=True)
code, lines = C2.allowlist_propose("add", ADDR_NEW, None, None)
check("35: while read-only, propose refuses", code == 1)
C2.set_read_only(False)
code, lines = propose_add()
h = hash_from(lines)
C2.set_read_only(True)
code, lines = C2.allowlist_approve(h)
check("35: flip to read-only first -> approve refuses at the recheck",
      code == 1 and len(pending_files()) == 1)
C2.set_read_only(False)
code, lines = C2.allowlist_approve(h)
check("35: flip back to live first -> the same approve now applies",
      code == 0
      and any(e["address"] == ADDR_NEW
              for e in read_policy2()["destination_allowlist"]))

# ---------- §9.36 snapshot warning under a non-default policy path ----------

fresh2([])
alt = C2.XRPL_DIR / "alt-policy.json"
alt_pol = {"policy_version": C2.POLICY_VERSION,
           "spend_limits": {"XRP": {"per_tx": "25", "per_day": "100"}},
           "destination_allowlist": [
               {"address": ADDR_NEW, "destination_tag": None,
                "added_at": int(time.time())}]}
alt.write_text(json.dumps(alt_pol, indent=2, sort_keys=True) + "\n")
os.chmod(alt, 0o600)
alt_digest = hashlib.sha256(alt.read_bytes()).hexdigest()
profile = {"network": "testnet", "account": ADDR_OLD,
           "credential": {"kind": "env", "env_var": "XRPL_SEED"},
           "policy_path": str(alt), "state": "default",
           "policy_sha256": alt_digest}
policy_snap = S._snapshot_policy_or_refuse(
    profile, {"policy_sha256": alt_digest})
warn = "\n".join(C2.describe_tx(payment_tx(ADDR_NEW, None), "pay",
                                policy=policy_snap))
check("36: NEW DESTINATION judged from the enforcement snapshot "
      "(non-default path), not the default policy",
      "⚠️  NEW DESTINATION" in warn
      and C2.destination_allowlist_age(ADDR_NEW, None) is None)

# ---------- §9.37 thirty pinned profiles all render ----------

fresh2([])
names = [f"profile-{i:02d}-" + "n" * 40 for i in range(30)]
profiles = {"schema_version": C2.PROFILES_SCHEMA_VERSION,
            "profiles": {n: {"policy_path": str(C2.POLICY_PATH),
                             "policy_sha256": "f" * 64}
                         for n in names}}
C2.PROFILES_PATH.write_text(json.dumps(profiles))
code, lines = propose_add()
joined = "\n".join(lines)
check("37: all 30 pinned-profile consequence lines render (no "
      "block truncation)",
      code == 0 and len(joined) > 512
      and sum(1 for ln in lines if "pins this policy's digest" in ln)
      == 30
      and all(f"sync-profile --profile {n}" in joined for n in names))
C2.allowlist_cancel()

# ---------- §9.38 invalidation counting by path + digest ----------

fresh2([])
D = policy_digest2()
twin = C2.XRPL_DIR / "twin-policy.json"
twin.write_bytes(C2.POLICY_PATH.read_bytes())
profiles = {"schema_version": C2.PROFILES_SCHEMA_VERSION,
            "profiles": {
                "p1": {"policy_path": str(C2.POLICY_PATH),
                       "policy_sha256": D},
                "p2": {"policy_path": str(twin),
                       "policy_sha256": D}}}
C2.PROFILES_PATH.write_text(json.dumps(profiles))
C2.PROPOSALS_DIR.mkdir(parents=True, exist_ok=True)
(C2.PROPOSALS_DIR / "a.json").write_text(json.dumps(
    {"profile": "p1", "policy_sha256": D}))
(C2.PROPOSALS_DIR / "b.json").write_text(json.dumps(
    {"profile": "p2", "policy_sha256": D}))
(C2.PROPOSALS_DIR / "c.json").write_text(json.dumps(
    {"profile": "ghost", "policy_sha256": D}))
code, lines = propose_add()
joined = "\n".join(lines)
check("38: count binds path AND digest: p1's proposal counts, the "
      "byte-identical twin's does not, the deleted profile's is "
      "excluded",
      "1 pending proposal(s) bound to this policy file" in joined
      and "1 further pending proposal(s) could not be attributed"
      in joined
      and "profile p1 pins" in joined and "profile p2 pins" not in joined)
C2.allowlist_cancel()

# ---------- §9.39 config writers serialize (writer vs writer) ----------

fresh2([])
events = []
def _apply1(cfg):
    events.append("a1-start")
    time.sleep(1.5)
    cfg["k1"] = 1
    events.append("a1-end")
def _apply2(cfg):
    events.append("a2-start")
    cfg["k2"] = 2
    events.append("a2-end")
t1 = threading.Thread(target=lambda: C2.update_config_under_lock(_apply1))
t2 = threading.Thread(target=lambda: C2.update_config_under_lock(_apply2))
t1.start()
time.sleep(0.3)
t2.start()
t1.join(10)
t2.join(10)
cfg_final = json.loads(C2.CONFIG_PATH.read_text())
check("39: two config writers serialize; no lost update",
      events == ["a1-start", "a1-end", "a2-start", "a2-end"]
      and cfg_final.get("k1") == 1 and cfg_final.get("k2") == 2)

# ---------- §9.40 the backup writer cannot revert a mode flip ----------

fresh2([])
seed_cfg = {"seed": "sFakeSeedForBackupTestOnly", "address": ADDR_OLD,
            "network": "testnet"}
C2.CONFIG_PATH.write_text(json.dumps(seed_cfg))
os.chmod(C2.CONFIG_PATH, 0o600)
cfg_at_dispatch = dict(seed_cfg)     # what cmd_wallet was handed
C2.set_read_only(True)               # the flip lands after dispatch
orig_ceremony = T.backup_ceremony
T.backup_ceremony = lambda seed, address: True
try:
    buf = io.StringIO()
    with redirect_stdout(buf):
        T.cmd_wallet(Namespace(wallet_cmd="backup", network="testnet"),
                     cfg_at_dispatch)
finally:
    T.backup_ceremony = orig_ceremony
cfg_final = json.loads(C2.CONFIG_PATH.read_text())
check("40: backup's one-key write preserves the intervening "
      "read-only flip (no stale-object write-back)",
      cfg_final.get("seed_backed_up") is True
      and cfg_final.get("read_only") is True)

# ---------- §9.41 ad hoc proposals are unattributed ----------

fresh2([])
D = policy_digest2()
C2.PROPOSALS_DIR.mkdir(parents=True, exist_ok=True)
(C2.PROPOSALS_DIR / "a.json").write_text(json.dumps(
    {"profile": "adhoc-testnet", "policy_sha256": D}))
(C2.PROPOSALS_DIR / "b.json").write_text(json.dumps(
    {"profile": "adhoc-testnet", "policy_sha256": D}))
(C2.PROPOSALS_DIR / "c.json").write_text(json.dumps(
    {"policy_sha256": D}))
(C2.PROPOSALS_DIR / "d.json").write_text("not json{")
code, lines = propose_add()
joined = "\n".join(lines)
check("41: ad hoc proposals get their own exclusion line; the "
      "malformed one gets the unattributed line; both can appear",
      "3 ad hoc proposal(s) cannot be attributed to a specific "
      "policy file" in joined
      and "1 further pending proposal(s) could not be attributed"
      in joined)
C2.allowlist_cancel()

# ---------- §9.42 Batch inner Payment warning from the snapshot ----------

# (unit) renderer-level: describe_tx renders the warning from the
# policy object it is GIVEN — kept as unit checks; the ceremony-level
# fixture below is the §9.42 deliverable.
fresh2([])
code, lines = propose_add()
C2.allowlist_approve(hash_from(lines))
snap, _dig = C2.load_policy_snapshot()
inner = {"Account": ADDR_OLD, "TransactionType": "Payment",
         "Flags": C2.TF_INNER_BATCH_TXN, "Fee": "0", "SigningPubKey": "",
         "Sequence": 101, "Destination": ADDR_NEW, "Amount": "1000000"}
batch = {"Account": ADDR_OLD, "TransactionType": "Batch",
         "Flags": C2.BATCH_MODE_ALL_OR_NOTHING, "Fee": "40",
         "Sequence": 100, "LastLedgerSequence": 999999,
         "RawTransactions": [{"RawTransaction": inner}]}
warn = "\n".join(C2.describe_tx(batch, "batch", policy=snap))
check("42 (unit): Batch inner Payment to a just-added destination "
      "warns from the policy object handed to the renderer",
      "⚠️  NEW DESTINATION" in warn)
no_warn = "\n".join(C2.describe_tx(
    batch, "batch", policy={"destination_allowlist": []}))
check("42 (unit): no warning when the handed policy lacks the entry",
      "NEW DESTINATION" not in no_warn)

# (ceremony) spec §9.42's fixture, end to end through the SIGNER:
# a valid Batch proposal (inner Payment + inner OfferCancel) bound to
# a NON-DEFAULT profile whose policy is an explicit alt file; the alt
# policy file is CHANGED between the signer's snapshot read and the
# ceremony display (check_policy is the deterministic seam between
# resolve_signing_context and describe_tx in cmd_sign). The warning
# must follow the ENFORCEMENT SNAPSHOT, never the changed disk file.
class _Resp42:
    def __init__(self, result):
        self.result = result

    def is_successful(self):
        return True


class _SignClient42:
    """The only network answer the review ceremony needs here: the
    destination's RequireDestTag flag check (flag unset)."""

    def request(self, req):
        return _Resp42({"account_data": {"Flags": 0}})


def _write_alt_policy42(path, entries):
    pol = {"policy_version": C2.POLICY_VERSION,
           "spend_limits": {"XRP": {"per_tx": "25", "per_day": "100"}},
           "allowed_tx_types": ["Payment", "OfferCancel", "Batch"],
           "max_fee_drops": 1000,
           "network_lock": "testnet",
           "destination_allowlist": entries}
    path.write_text(json.dumps(pol, indent=2, sort_keys=True) + "\n")
    os.chmod(path, 0o600)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_sign_review42(entries_at_snapshot, rewrite_entries,
                       default_entries):
    tmp = fresh2(default_entries)
    C2.STATE_PATH = tmp / "state.json"
    C2.STATE_LOCK_PATH = tmp / "state.lock"
    C2.APPROVED_PATH = tmp / "approved.json"
    C2.FAVORITES_PATH = tmp / "favorites.json"
    C2.AUTOPILOT_PATH = tmp / "autopilot.json"
    alt = tmp / "alt-policy.json"
    digest = _write_alt_policy42(alt, entries_at_snapshot)
    profiles = {"schema_version": C2.PROFILES_SCHEMA_VERSION,
                "profiles": {"p42": {
                    "network": "testnet", "account": ADDR_OLD,
                    "credential": {"kind": "env",
                                   "env_var": "XRPL_SEED"},
                    "policy_path": str(alt), "state": "default",
                    "policy_sha256": digest}}}
    C2.PROFILES_PATH.write_text(json.dumps(profiles))
    os.chmod(C2.PROFILES_PATH, 0o600)
    inner_pay = {"Account": ADDR_OLD, "TransactionType": "Payment",
                 "Flags": C2.TF_INNER_BATCH_TXN, "Fee": "0",
                 "SigningPubKey": "", "Sequence": 101,
                 "Destination": ADDR_NEW, "Amount": "1000000"}
    inner_cancel = {"Account": ADDR_OLD,
                    "TransactionType": "OfferCancel",
                    "Flags": C2.TF_INNER_BATCH_TXN, "Fee": "0",
                    "SigningPubKey": "", "Sequence": 102,
                    "OfferSequence": 55}
    batch_tx = {"Account": ADDR_OLD, "TransactionType": "Batch",
                "Flags": C2.BATCH_MODE_ALL_OR_NOTHING, "Fee": "40",
                "Sequence": 100, "LastLedgerSequence": 999999,
                "RawTransactions": [{"RawTransaction": inner_pay},
                                    {"RawTransaction": inner_cancel}]}
    h, _ = C2.save_proposal(batch_tx, "testnet", ADDR_OLD, "batch",
                            profile="p42", policy_sha256=digest)
    real_check_policy = S.check_policy

    def interleaved(prop_, tx_, policy_, client_, tracker_, **kw):
        # The policy file CHANGES after the snapshot read, before the
        # display — deterministically, at the one seam between them.
        _write_alt_policy42(alt, rewrite_entries)
        return real_check_policy(prop_, tx_, policy_, client_, tracker_,
                                 **kw)

    old_make_client = C2.make_client
    S.check_policy = interleaved
    C2.make_client = lambda network: _SignClient42()
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            S.cmd_sign(Namespace(approve=False, hash=h, profile="p42",
                                 policy=None, seed_env="XRPL_SEED"))
    finally:
        S.check_policy = real_check_policy
        C2.make_client = old_make_client
    return buf.getvalue()


_fresh42 = [{"address": ADDR_NEW, "destination_tag": None,
             "added_at": int(time.time())}]
_old42 = [{"address": ADDR_NEW, "destination_tag": None,
           "added_at": int(time.time()) - 90000}]
out = _run_sign_review42(_fresh42, [], [])
check("42: snapshot HAS the fresh entry, the on-disk policy loses "
      "it before the display — the ceremony still warns (warning "
      "follows the enforcement snapshot)",
      "⚠️  NEW DESTINATION" in out and "policy: PASS" in out)
out = _run_sign_review42(_old42, _fresh42, _fresh42)
check("42: snapshot's entry is OLD (the default policy's is fresh, "
      "and the alt file's entry becomes fresh before the display) — "
      "no warning: the snapshot governs, not the disk and not the "
      "default policy",
      "NEW DESTINATION" not in out and "policy: PASS" in out)

# ---------- §9.43 one long profile line renders in full ----------

fresh2([])
long_name = "p" * 600
profiles = {"schema_version": C2.PROFILES_SCHEMA_VERSION,
            "profiles": {long_name: {
                "policy_path": str(C2.POLICY_PATH),
                "policy_sha256": "f" * 64}}}
C2.PROFILES_PATH.write_text(json.dumps(profiles))
code, lines = propose_add()
profile_lines = [ln for ln in lines if "pins this policy's digest" in ln]
check("43: a >512-char profile consequence line prints in full; "
      "every other line stays under the per-line cap",
      code == 0 and len(profile_lines) == 1
      and long_name in profile_lines[0]
      and len(profile_lines[0]) > 512
      and all(len(ln) <= 512 for ln in lines
              if "pins this policy's digest" not in ln))
C2.allowlist_cancel()

# ---------- fix round 1, F2: config writers fail closed ----------

fresh2([])
_corrupt = "{not json — a truncated write"
C2.CONFIG_PATH.write_text(_corrupt)
os.chmod(C2.CONFIG_PATH, 0o600)
_refused = False
try:
    C2.update_config_under_lock(
        lambda cfg: cfg.update({"address": ADDR_OLD}))
except SystemExit:
    _refused = True
check("FR1-F2: a routine config write REFUSES a corrupt existing "
      "config (no silent {} fallback, file byte-for-byte untouched)",
      _refused and C2.CONFIG_PATH.read_text() == _corrupt)
check("FR1-F2: the effective mode afterwards still reads read-only "
      "(never grandfathered-live)",
      C2.is_read_only() is True)
_refused = False
try:
    C2.set_read_only(True)
except SystemExit:
    _refused = True
check("FR1-F2: the mode writer inherits the same refusal",
      _refused and C2.CONFIG_PATH.read_text() == _corrupt)
C2.CONFIG_PATH.write_text("[1, 2]")
_refused = False
try:
    C2.update_config_under_lock(lambda cfg: cfg.update({"x": 1}))
except SystemExit:
    _refused = True
check("FR1-F2: a non-object existing config is refused too",
      _refused and C2.CONFIG_PATH.read_text() == "[1, 2]")
C2.CONFIG_PATH.unlink()
C2.set_read_only(True)
check("FR1-F2: a MISSING config still starts fresh",
      json.loads(C2.CONFIG_PATH.read_text())["read_only"] is True)

# ---------- fix round 1, F3a: approve emits the diff BEFORE the write ----------

fresh2([])
code, lines = propose_add()
_h = hash_from(lines)
_d_before = policy_digest2()
_seen = {}


def _sink42(diff_lines):
    # Runs INSIDE the engine's critical section: the policy file
    # must still be the old bytes at this moment.
    _seen["digest_at_emit"] = policy_digest2()
    _seen["lines"] = list(diff_lines)


code2, out_lines = C2.allowlist_approve(_h, emit=_sink42)
check("FR1-F3a: the exact engine diff is emitted before the policy "
      "file is replaced (old digest at emit, new digest after; the "
      "returned lines carry only the outcome)",
      code2 == 0
      and _seen.get("digest_at_emit") == _d_before
      and policy_digest2() != _d_before
      and any("add to the payment destination allowlist" in ln
              for ln in _seen.get("lines", []))
      and not any("add to the payment destination allowlist" in ln
                  for ln in out_lines)
      and any("applied" in ln for ln in out_lines))

# ---------- fix round 1, F3b: recount exclusions, never a crash ----------

fresh2([])
C2.PROFILES_PATH.write_text(json.dumps(
    {"schema_version": C2.PROFILES_SCHEMA_VERSION, "profiles": {}}))
D = policy_digest2()
C2.PROPOSALS_DIR.mkdir(parents=True, exist_ok=True)
(C2.PROPOSALS_DIR / "m1.json").write_text(json.dumps(
    {"profile": ["not", "a", "name"], "policy_sha256": D}))
(C2.PROPOSALS_DIR / "m2.json").write_text(json.dumps(
    {"profile": {"x": 1}, "policy_sha256": D}))
(C2.PROPOSALS_DIR / "m3.json").write_text(json.dumps(
    {"profile": 42, "policy_sha256": D}))
_inv, _exc, _adh = C2._count_policy_bound_proposals(D)
check("FR1-F3b: malformed proposal profile fields count as "
      "exclusions and the recount completes",
      (_inv, _exc, _adh) == (0, 3, 0))
code, lines = propose_add()
joined = "\n".join(lines)
check("FR1-F3b: the ceremony diff renders the exclusion line "
      "instead of crashing",
      code == 0 and "3 further pending proposal(s) could not be "
      "attributed" in joined)
C2.allowlist_cancel()

# ---------- fix round 2, F2: the mode reader fails closed ----------

fresh2([])
C2.CONFIG_PATH.write_text("[1, 2]")
check("FR2-F2: a JSON-array config reads READ-ONLY through "
      "is_read_only() (never grandfathered-live)",
      C2.is_read_only() is True)
code, lines = propose_add()
check("FR2-F2: allowlist propose refuses under an array config",
      code == 1 and "READ-ONLY MODE" in "\n".join(lines))
C2.CONFIG_PATH.write_text(json.dumps({"read_only": False}))
code, lines = propose_add()
_h2 = hash_from(lines)
_d2 = policy_digest2()
C2.CONFIG_PATH.write_text("[1, 2]")
code, lines = C2.allowlist_approve(_h2)
check("FR2-F2: allowlist approve refuses under an array config; "
      "record kept; policy unchanged",
      code == 1 and "READ-ONLY MODE" in "\n".join(lines)
      and len(pending_files()) == 1 and policy_digest2() == _d2)
_buf = io.StringIO()
_exit = None
try:
    with redirect_stdout(_buf):
        S.cmd_sign(Namespace(approve=True, hash=_h2, profile=None,
                             policy=None))
except SystemExit as e:
    _exit = e.code
check("FR2-F2: the signer refuses --approve under an array config "
      "(same reader, before touching anything)",
      _exit == 1 and "READ-ONLY MODE" in _buf.getvalue())
C2.allowlist_cancel()
for _raw, _want, _label in (
        ('{"read_only": 0}', True, "numeric 0 is not a Boolean"),
        ('{"read_only": null}', True, "null is not a Boolean"),
        ('{"read_only": "yes"}', True, "a string is not a Boolean"),
        ('{"other": 1}', False,
         "a valid object with the key ABSENT stays grandfathered"),
        ('{"read_only": false}', False, "Boolean false is honored"),
        ('{"read_only": true}', True, "Boolean true is honored")):
    C2.CONFIG_PATH.write_text(_raw)
    check(f"FR2-F2: is_read_only() on {_raw} is {_want} ({_label})",
          C2.is_read_only() is _want)

# ---------- fix round 2, F3: undecodable files count as exclusions ----------

fresh2([])
C2.PROFILES_PATH.write_text(json.dumps(
    {"schema_version": C2.PROFILES_SCHEMA_VERSION, "profiles": {}}))
D = policy_digest2()
C2.PROPOSALS_DIR.mkdir(parents=True, exist_ok=True)
(C2.PROPOSALS_DIR / "u1.json").write_bytes(b"\xff\xfe\x00not utf-8")
(C2.PROPOSALS_DIR / "u2.json").write_text(json.dumps(
    {"profile": "main", "policy_sha256": D}))
_inv, _exc, _adh = C2._count_policy_bound_proposals(D)
check("FR2-F3: an undecodable proposal file counts as an exclusion "
      "and the recount completes (the named proposal is excluded "
      "too — the empty profiles file cannot attribute it)",
      (_inv, _exc, _adh) == (0, 2, 0))
C2.PROFILES_PATH.write_bytes(b"\xff\xfe\x00not utf-8")
check("FR2-F3: an undecodable profiles file reads as unattributable "
      "(tolerant reader returns None, never raises)",
      C2._load_profiles_tolerant() is None)
_inv, _exc, _adh = C2._count_policy_bound_proposals(D)
check("FR2-F3: with the profiles file undecodable, both proposals "
      "count as exclusions",
      (_inv, _exc, _adh) == (0, 2, 0))
code, lines = propose_add()
joined = "\n".join(lines)
check("FR2-F3: the approval diff still renders the exclusion count "
      "instead of crashing",
      code == 0 and "2 further pending proposal(s) could not be "
      "attributed" in joined)
C2.allowlist_cancel()

failed = [n for n, ok in PASS if not ok]
print(f"\n{len(PASS) - len(failed)}/{len(PASS)} passed")
sys.exit(1 if failed else 0)
