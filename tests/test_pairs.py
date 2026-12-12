#!/usr/bin/env python3
"""Pairs ceremony tests — pairs spec v0.7 §13, tests 1-34.

Every numbered test in the spec's test plan maps to the test method
of the same number below (test_01 .. test_34; test 32 is the
full-suite regression, exercised by the suite harness — this file
carries its snapshot-specific half, the Batch pair gate). All state
lives in per-test temp dirs: XRPL_DIR and every state path are
rebound, so the real ~/.xrpl is never touched.

Run: python3 -m unittest tests.test_pairs
"""
import hashlib
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

BIN = Path(__file__).resolve().parent.parent / "bin"
sys.path.insert(0, str(BIN))


def load(path, as_name):
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader(as_name, str(path))
    spec = importlib.util.spec_from_loader(as_name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[as_name] = mod
    loader.exec_module(mod)
    return mod


C = load(BIN / "xrpl_common.py", "xrpl_common")
T = load(BIN / "xrpl-trade", "xrpl_trade_pairs")
S = load(BIN / "xrpl-sign", "xrpl_sign_pairs")

# Checksum-valid fixture addresses (strict validation rejects
# placeholders). ACCT/DEST mirror test_batch's testnet fixtures.
ACCT = "rMVqSsFX3XtpzMe2bdm4XT3q75SiUyajqg"
DEST = "rKUVHUxMZigZZihAyYBxByrFn7Cm4m6xAb"
ISSUER_A = "rLsz9V4MhwHVtaGFCZs7qimrbdHFWFMuBC"
ISSUER_B = "r34yeMRhaYTF5P56bmCiygZGJGkzyNkrFs"
ISSUER_C = "rUQBDUAPtrZHYnoVS2h43owaG26SURnrYc"

FUZZY = {"base": "FUZZY", "base_issuer": ISSUER_A,
         "quote": "XRP", "quote_issuer": None}
RLUSD_PAIR = {"base": "XRP", "base_issuer": None,
              "quote": "RLUSD", "quote_issuer": ISSUER_B}
BASE_PAIRS = {"FUZZY/XRP": dict(FUZZY), "XRP/RLUSD": dict(RLUSD_PAIR)}

# The serialized (wire) currency for the FUZZY alias: raw tx dicts
# must carry this form — the codec rejects a 5-char code, which is
# exactly why the builder converts via pair_currency_value first.
FUZZY_HEX = C.pair_currency_value("FUZZY")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Resp:
    def __init__(self, result, ok=True):
        self.result = result
        self._ok = ok

    def is_successful(self):
        return self._ok


class BookClient:
    """Ledger pin + two canned book sides (first BookOffers call is
    the asks side, second the bids side — the test_p15_book shape)."""

    def __init__(self, asks, bids, ledger_index=1000):
        self.asks = asks
        self.bids = bids
        self.ledger_index = ledger_index
        self.book_calls = 0

    def request(self, req):
        name = type(req).__name__
        if name == "Ledger":
            return Resp({"ledger_index": self.ledger_index,
                         "complete_ledgers": "1-2000"})
        if name == "BookOffers":
            self.book_calls += 1
            offers = self.asks if self.book_calls == 1 else self.bids
            return Resp({"offers": list(offers),
                         "ledger_index": req.ledger_index})
        if name == "AccountInfo":
            return Resp({"account_data": {"Flags": 0}})
        raise AssertionError(f"unexpected request {req!r}")


def xrp_amt(xrp):
    return str(int(Decimal(str(xrp)) * 1_000_000))


def iou(ccy, issuer, value):
    return {"currency": ccy, "issuer": issuer, "value": str(value)}


class PairsCase(unittest.TestCase):
    """Temp-dir sandbox: every state path rebound; config is live
    (read_only=false) unless a test rewrites it."""

    PATH_KEYS = ("XRPL_DIR", "CONFIG_PATH", "POLICY_PATH",
                 "APPROVED_PATH", "AUDIT_PATH", "PROPOSALS_DIR",
                 "PROFILES_PATH", "STATE_PATH", "STATE_LOCK_PATH",
                 "FAVORITES_PATH", "TEMPLATES_PATH", "PROFILE_PATH")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pairs-test-"))
        self._saved = {}
        names = {"XRPL_DIR": "", "CONFIG_PATH": "config.json",
                 "POLICY_PATH": "policy.json",
                 "APPROVED_PATH": "approved.json",
                 "AUDIT_PATH": "audit.log",
                 "PROPOSALS_DIR": "proposals",
                 "PROFILES_PATH": "profiles.json",
                 "STATE_PATH": "state.json",
                 "STATE_LOCK_PATH": "state.lock",
                 "FAVORITES_PATH": "favorites.json",
                 "TEMPLATES_PATH": "templates.json",
                 "PROFILE_PATH": "profile.json"}
        for k in self.PATH_KEYS:
            self._saved[k] = getattr(C, k)
            setattr(C, k, self.tmp / names[k] if names[k] else self.tmp)
        self.write_config({"read_only": False, "network": "testnet",
                           "address": ACCT})
        self.write_policy()
        self._patches = []

    def tearDown(self):
        for mod, name, old in reversed(self._patches):
            setattr(mod, name, old)
        for k, v in self._saved.items():
            setattr(C, k, v)

    def patch(self, mod, name, fn):
        self._patches.append((mod, name, getattr(mod, name)))
        setattr(mod, name, fn)

    def unpatch_all(self):
        for mod, name, old in reversed(self._patches):
            setattr(mod, name, old)
        self._patches.clear()

    # ----- fixture writers -----

    def write_config(self, cfg):
        C.CONFIG_PATH.write_text(json.dumps(cfg))
        os.chmod(C.CONFIG_PATH, 0o600)

    def write_policy(self):
        pol = {"policy_version": C.POLICY_VERSION,
               "spend_limits": {
                   "XRP": {"per_tx": "1000000", "per_day": "1000000"},
                   "RLUSD": {"per_tx": "1000000", "per_day": "1000000"},
                   "FUZZY": {"per_tx": "1000000", "per_day": "1000000"}},
               "allowed_tx_types": ["Payment", "OfferCreate",
                                    "OfferCancel", "Batch", "TrustSet"],
               "max_fee_drops": 1000,
               "network_lock": "testnet",
               "proposal_ttl_seconds": 86400,
               "max_deviation_bps": 1000,
               "max_spread_bps": 1000,
               "min_book_depth": "5",
               "destination_allowlist": [
                   {"address": DEST, "destination_tag": None,
                    "added_at": int(time.time()) - 90000}]}
        C.POLICY_PATH.write_text(json.dumps(pol, indent=2,
                                            sort_keys=True) + "\n")
        os.chmod(C.POLICY_PATH, 0o600)
        return sha256_hex(C.POLICY_PATH.read_bytes())

    def write_approved(self, pairs, revision=None, raw=None):
        """Write approved.json in the ceremony's canonical bytes."""
        if raw is not None:
            data = raw if isinstance(raw, bytes) else raw.encode()
            C.APPROVED_PATH.write_bytes(data)
        else:
            doc = {"pairs": pairs}
            if revision is not None:
                doc["pairs_revision"] = revision
            data = C._approved_bytes(doc)
            C.APPROVED_PATH.write_bytes(data)
        os.chmod(C.APPROVED_PATH, 0o600)
        return C.APPROVED_PATH.read_bytes()

    def approved_bytes(self):
        return C.APPROVED_PATH.read_bytes() \
            if C.APPROVED_PATH.exists() else None

    def commit_record(self):
        p = C.pairs_commit_path()
        return json.loads(p.read_text()) if p.exists() else None

    def audit_entries(self):
        if not C.AUDIT_PATH.exists():
            return []
        return [json.loads(l) for l in
                C.AUDIT_PATH.read_text().splitlines() if l.strip()]

    def audit_actions(self):
        return [e["action"] for e in self.audit_entries()]

    # ----- ceremony drivers -----

    def propose_add(self, name="USD/XRP", base="USD", base_issuer=ISSUER_A,
                    quote="XRP", quote_issuer=None, label=None):
        return C.pairs_propose("add", name, base=base,
                               base_issuer=base_issuer, quote=quote,
                               quote_issuer=quote_issuer, label=label)

    def hash_from(self, lines):
        for ln in lines:
            if "pending change hash:" in ln:
                return ln.split("pending change hash:")[1].strip()
        self.fail(f"no pending hash in lines: {lines}")

    def apply_add(self, **kw):
        code, lines = self.propose_add(**kw)
        self.assertEqual(code, 0, lines)
        h = self.hash_from(lines)
        code, lines = C.pairs_approve(h)
        self.assertEqual(code, 0, lines)
        return h

    def snapshot(self):
        return C.load_approved_snapshot()

    def make_proposal(self, tx, action, snapshot=None):
        h, path = C.save_proposal(tx, "testnet", ACCT, action,
                                  profile=None, policy_sha256=None,
                                  snapshot=snapshot)
        return json.loads(path.read_text())

    def make_signable_proposal(self, tx, action, snapshot=None):
        """A proposal bound to profile p1 + the current policy digest,
        so the REAL cmd_sign context resolution accepts it."""
        digest = sha256_hex(C.POLICY_PATH.read_bytes())
        h, path = C.save_proposal(tx, "testnet", ACCT, action,
                                  profile="p1", policy_sha256=digest,
                                  snapshot=snapshot)
        return json.loads(path.read_text())

    def offer_tx(self, gets, pays, seq=7):
        now_r = int(time.time()) - C.RIPPLE_EPOCH
        return {"Account": ACCT, "TransactionType": "OfferCreate",
                "TakerGets": gets, "TakerPays": pays, "Fee": "12",
                "Sequence": seq, "LastLedgerSequence": 999999,
                "Expiration": now_r + 3600}

    def run_sign_review(self, prop):
        """The REAL cmd_sign in review mode (the test_allowlist §42
        harness shape): real signing-context resolution against a
        bound profile, fake client, check_policy recorded. Returns
        (output, check_policy_calls)."""
        digest = sha256_hex(C.POLICY_PATH.read_bytes())
        profiles = {"schema_version": C.PROFILES_SCHEMA_VERSION,
                    "profiles": {"p1": {
                        "network": "testnet", "account": ACCT,
                        "credential": {"kind": "env",
                                       "env_var": "XRPL_SEED"},
                        "policy_path": str(C.POLICY_PATH),
                        "state": "default",
                        "policy_sha256": digest}}}
        C.PROFILES_PATH.write_text(json.dumps(profiles))
        os.chmod(C.PROFILES_PATH, 0o600)
        calls = []

        def recording_check_policy(prop_, tx_, policy_, client_,
                                   tracker_, **kw):
            calls.append((prop_, tx_))
            return [], {}

        self.patch(S, "check_policy", recording_check_policy)
        self.patch(C, "make_client", lambda net: BookClient([], []))
        buf = io.StringIO()
        with redirect_stdout(buf):
            S.cmd_sign(SimpleNamespace(
                approve=False, hash=prop["proposal_hash"],
                profile="p1", policy=None, seed_env="XRPL_SEED"))
        return buf.getvalue(), calls


class CeremonyFlow(PairsCase):
    """Spec §13 tests 1-7: the two-step ceremony itself."""

    def test_01_add_records_pending_file_byte_identical(self):
        before = self.write_approved(BASE_PAIRS)
        code, lines = self.propose_add()
        self.assertEqual(code, 0, lines)
        self.assertEqual(self.approved_bytes(), before)
        h = self.hash_from(lines)
        rec_path = C.pairs_pending_dir() / f"{h}.json"
        self.assertTrue(rec_path.exists())
        self.assertEqual(stat.S_IMODE(os.stat(rec_path).st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(os.stat(C.pairs_pending_dir()).st_mode), 0o700)
        rec = json.loads(rec_path.read_text())
        self.assertEqual(rec["op"], "add")
        self.assertEqual(rec["stored_key"], "USD/XRP")
        self.assertEqual(C._pairs_change_hash(rec), h)
        self.assertIn("pairs_add_proposed", self.audit_actions())

    def test_02_approve_applies_exactly_the_rendered_change(self):
        self.write_approved(BASE_PAIRS)
        snap0 = self.snapshot()
        code, lines = self.propose_add(label="dollar pair")
        self.assertEqual(code, 0, lines)
        h = self.hash_from(lines)
        joined = "\n".join(lines)
        self.assertIn("pair: USD/XRP", joined)
        self.assertIn(f"base: USD (issuer {ISSUER_A})", joined)
        self.assertIn("label: dollar pair", joined)
        self.assertIn("pairs: 2 → 3", joined)
        code, out = C.pairs_approve(h)
        self.assertEqual(code, 0, out)
        doc = json.loads(self.approved_bytes())
        self.assertEqual(doc["pairs"]["USD/XRP"],
                         {"base": "USD", "base_issuer": ISSUER_A,
                          "quote": "XRP", "quote_issuer": None,
                          "label": "dollar pair"})
        self.assertEqual(doc["pairs"]["FUZZY/XRP"], FUZZY)
        self.assertEqual(doc["pairs_revision"], snap0["revision"] + 1)
        self.assertEqual(stat.S_IMODE(os.stat(C.APPROVED_PATH).st_mode),
                         0o600)
        rec = self.commit_record()
        self.assertEqual(rec["status"], "committed")
        self.assertEqual(rec["epoch"], snap0["epoch"] + 1)
        self.assertEqual(rec["revision"], snap0["revision"] + 1)
        self.assertEqual(rec["digest"],
                         sha256_hex(self.approved_bytes()))
        self.assertIsNone(rec["pending"])
        applied = [e for e in self.audit_entries()
                   if e["action"] == "pairs_applied"]
        self.assertEqual(len(applied), 1)
        self.assertIn(f"after_digest={rec['digest']}",
                      applied[0]["note"])
        self.assertIn(f"after_epoch={rec['epoch']}", applied[0]["note"])
        self.assertFalse((C.pairs_pending_dir() / f"{h}.json").exists())

    def test_03_approve_unknown_partial_expired_refuses(self):
        before = self.write_approved(BASE_PAIRS)
        code, lines = C.pairs_approve("f" * 64)
        self.assertEqual(code, 1)
        self.assertIn("no pending pairs change with that hash",
                      "\n".join(lines))
        code, lines = C.pairs_approve("f" * 32)
        self.assertEqual(code, 1)
        self.assertIn("not a full change hash", "\n".join(lines))
        self.assertEqual(self.approved_bytes(), before)
        # Expired: forge the record's expiry into the past and rename
        # it to its recomputed hash (the allowlist expiry rules).
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        rec_path = C.pairs_pending_dir() / f"{h}.json"
        rec = json.loads(rec_path.read_text())
        rec["expires_at"] = int(time.time()) - 5
        rec["created_at"] = rec["expires_at"] - 3600
        new_h = C._pairs_change_hash(rec)
        rec_path.unlink()
        (C.pairs_pending_dir() / f"{new_h}.json").write_text(
            json.dumps(rec, indent=2, sort_keys=True) + "\n")
        code, lines = C.pairs_approve(new_h)
        self.assertEqual(code, 1)
        self.assertIn("expired", "\n".join(lines))
        self.assertEqual(self.approved_bytes(), before)
        self.assertFalse(
            (C.pairs_pending_dir() / f"{new_h}.json").exists())
        self.assertIn("pairs_change_expired", self.audit_actions())

    def test_04_cancel_discards_approve_after_cancel_refuses(self):
        before = self.write_approved(BASE_PAIRS)
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        code, lines = C.pairs_cancel()
        self.assertEqual(code, 0)
        self.assertIn("cancelled", "\n".join(lines))
        self.assertIn("pairs_change_cancelled", self.audit_actions())
        code, lines = C.pairs_approve(h)
        self.assertEqual(code, 1)
        self.assertEqual(self.approved_bytes(), before)

    def test_05_second_add_refused_names_pending_hash(self):
        self.write_approved(BASE_PAIRS)
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        code, lines = self.propose_add(name="EUR/XRP", base="EUR")
        self.assertEqual(code, 1)
        joined = "\n".join(lines)
        self.assertIn("a pending pairs change already exists", joined)
        self.assertIn(h, joined)

    def test_06_list_renders_state_and_bare_pairs_is_list(self):
        self.write_approved(BASE_PAIRS)
        snap = self.snapshot()
        code, lines = self.propose_add()
        self.assertEqual(code, 0, lines)
        code, lines = C.pairs_list()
        self.assertEqual(code, 0)
        joined = "\n".join(lines)
        self.assertIn("FUZZY/XRP", joined)
        self.assertIn("XRP/RLUSD", joined)
        self.assertIn(snap["sha256"], joined)
        self.assertIn(f"pairs_revision: {snap['revision']}", joined)
        self.assertIn(f"epoch (revocation generation): {snap['epoch']}",
                      joined)
        self.assertIn("pending pairs change:", joined)
        self.assertIn("USD/XRP", joined)
        # Bare `xrpl-trade pairs` == `xrpl-trade pairs list`.
        buf1, buf2 = io.StringIO(), io.StringIO()
        with redirect_stdout(buf1):
            T.cmd_pairs(SimpleNamespace(pairs_cmd=None))
        with redirect_stdout(buf2):
            T.cmd_pairs(SimpleNamespace(pairs_cmd="list"))
        self.assertEqual(buf1.getvalue(), buf2.getvalue())

    def test_07_first_add_on_missing_file(self):
        self.assertFalse(C.APPROVED_PATH.exists())
        # A proposal bound to the MISSING state is admitted...
        pay = {"Account": ACCT, "TransactionType": "Payment",
               "Destination": DEST, "Amount": "1000000", "Fee": "12",
               "Sequence": 3, "LastLedgerSequence": 999999}
        prop_missing = self.make_proposal(pay, "send")
        self.assertEqual(prop_missing["approved_sha256"],
                         C.PAIRS_MISSING_SHA256)
        snap, problems = C.pairs_admission(prop_missing)
        self.assertEqual(problems, [])
        # ...the first add renders the creation notice...
        code, lines = self.propose_add()
        self.assertEqual(code, 0, lines)
        self.assertIn("approved.json will be CREATED", "\n".join(lines))
        h = self.hash_from(lines)
        code, lines = C.pairs_approve(h)
        self.assertEqual(code, 0, lines)
        # ...and creates the file: 0600, revision 1, epoch 0 -> 1.
        self.assertTrue(C.APPROVED_PATH.exists())
        self.assertEqual(stat.S_IMODE(os.stat(C.APPROVED_PATH).st_mode),
                         0o600)
        doc = json.loads(self.approved_bytes())
        self.assertEqual(doc["pairs_revision"], 1)
        rec = self.commit_record()
        self.assertEqual((rec["revision"], rec["epoch"]), (1, 1))
        # The missing-bound proposal is now refused (binding changed).
        snap, problems = C.pairs_admission(prop_missing)
        self.assertTrue(problems)
        # Vice versa: a proposal bound to the created state is refused
        # once the file is deleted out-of-band.
        prop_created = self.make_proposal(pay, "send")
        snap, problems = C.pairs_admission(prop_created)
        self.assertEqual(problems, [])
        C.APPROVED_PATH.unlink()
        snap, problems = C.pairs_admission(prop_created)
        self.assertTrue(problems)


class HashBindingAndDrift(PairsCase):
    """Spec §13 tests 8-14: binding, commit record, restore."""

    def test_08_edit_between_propose_and_approve_invalidates(self):
        self.write_approved(BASE_PAIRS)
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        edited = dict(BASE_PAIRS)
        edited["EUR/XRP"] = {"base": "EUR", "base_issuer": ISSUER_C,
                             "quote": "XRP", "quote_issuer": None}
        self.write_approved(edited)
        code, lines = C.pairs_approve(h)
        self.assertEqual(code, 1)
        self.assertIn("does not match the pairs commit record",
                      "\n".join(lines))
        doc = json.loads(self.approved_bytes())
        self.assertNotIn("USD/XRP", doc["pairs"])

    def test_09_pending_record_tampering_invalidates(self):
        self.write_approved(BASE_PAIRS)
        tampers = {
            "op": "remove",
            "stored_key": "EUR/XRP",
            "entry": {"base": "EUR", "base_issuer": ISSUER_C,
                      "quote": "XRP", "quote_issuer": None},
            "label": "forged",
            "base_approved_sha256": "0" * 64,
            "base_pairs_revision": 99,
            "base_pairs_epoch": 99,
            "expires_at": int(time.time()) + 99999,
            "proposal_id": "0" * 32,
            "schema": 2,
        }
        for field, value in tampers.items():
            with self.subTest(field=field):
                code, lines = self.propose_add()
                self.assertEqual(code, 0, lines)
                h = self.hash_from(lines)
                rec_path = C.pairs_pending_dir() / f"{h}.json"
                rec = json.loads(rec_path.read_text())
                rec[field] = value
                rec_path.write_text(json.dumps(rec, indent=2,
                                               sort_keys=True) + "\n")
                before = self.approved_bytes()
                code, lines = C.pairs_approve(h)
                self.assertEqual(code, 1, (field, lines))
                self.assertEqual(self.approved_bytes(), before)
                C.pairs_cancel()

    def test_10_proposals_revoked_by_any_pairs_change(self):
        self.write_approved(BASE_PAIRS)
        offer = self.offer_tx(xrp_amt(5),
                              iou(FUZZY_HEX, ISSUER_A, "10"))
        # Standalone, add case — through the REAL signer entry point.
        prop1 = self.make_signable_proposal(offer, "buy")
        out, calls = self.run_sign_review(prop1)
        self.assertEqual(len(calls), 1)  # admitted: checks ran
        self.apply_add()  # unrelated pair, still revokes (D3)
        with self.assertRaises(SystemExit) as cm:
            self.run_sign_review(prop1)
        self.assertIn("pairs admission", str(cm.exception))
        # A proposal created after the change signs normally.
        prop2 = self.make_signable_proposal(offer, "buy")
        out, calls = self.run_sign_review(prop2)
        self.assertEqual(len(calls), 1)
        # Remove case.
        code, lines = C.pairs_propose("remove", "USD/XRP")
        self.assertEqual(code, 0, lines)
        code, lines = C.pairs_approve(self.hash_from(lines))
        self.assertEqual(code, 0, lines)
        snap, problems = C.pairs_admission(prop2)
        self.assertTrue(problems)
        prop3 = self.make_proposal(offer, "buy")
        snap, problems = C.pairs_admission(prop3)
        self.assertEqual(problems, [])
        # Batch case: a Batch envelope binds the same way.
        inner_pay = {"Account": ACCT, "TransactionType": "Payment",
                     "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
                     "SigningPubKey": "", "Sequence": 101,
                     "Destination": DEST, "Amount": "1000000"}
        inner_offer = dict(offer)
        inner_offer.update({"Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
                            "SigningPubKey": "", "Sequence": 102})
        del inner_offer["LastLedgerSequence"]
        batch = {"Account": ACCT, "TransactionType": "Batch",
                 "Flags": C.BATCH_MODE_ALL_OR_NOTHING, "Fee": "40",
                 "Sequence": 100, "LastLedgerSequence": 999999,
                 "RawTransactions": [{"RawTransaction": inner_pay},
                                     {"RawTransaction": inner_offer}]}
        prop_batch = self.make_proposal(batch, "batch")
        snap, problems = C.pairs_admission(prop_batch)
        self.assertEqual(problems, [])
        self.apply_add(name="EUR/XRP", base="EUR")
        snap, problems = C.pairs_admission(prop_batch)
        self.assertTrue(problems)
        # Format-4 envelopes are refused with the rebuild instruction.
        env4 = dict(prop3)
        env4["format"] = "xrpl-proposal/4"
        with self.assertRaises(C.ProposalError) as cm:
            C.verify_proposal(env4, Path("x.json"))
        self.assertIn("does not bind the approved-pairs state",
                      str(cm.exception))
        self.assertIn("rebuild this proposal", str(cm.exception))

    def test_11_profiles_untouched_by_pairs_change(self):
        self.write_approved(BASE_PAIRS)
        profiles = {"schema_version": C.PROFILES_SCHEMA_VERSION,
                    "profiles": {"p1": {"network": "testnet"}}}
        C.PROFILES_PATH.write_text(json.dumps(profiles))
        before = C.PROFILES_PATH.read_bytes()
        self.apply_add()
        self.assertEqual(C.PROFILES_PATH.read_bytes(), before)

    # -- test 12 helpers: crash simulation at the phase seams --

    def _kill_between_phases(self, phase):
        """Patch the phase writers so approve dies at the seam:
        phase 1 = after the pending commit record, before the file
        replacement; phase 2 = after the replacement, before the
        finalized commit record."""
        if phase == 1:
            real = C._durable_write_bytes

            def boom(path, data):
                if Path(path) == C.APPROVED_PATH:
                    raise RuntimeError("simulated crash")
                return real(path, data)

            self.patch(C, "_durable_write_bytes", boom)
        else:
            real = C._write_pairs_commit
            calls = {"n": 0}

            def flaky(record):
                calls["n"] += 1
                if calls["n"] == 2:
                    raise RuntimeError("simulated crash")
                return real(record)

            self.patch(C, "_write_pairs_commit", flaky)

    def test_12_incomplete_commit_recovery(self):
        self.write_approved(BASE_PAIRS)
        for phase, (nm, bs) in ((1, ("EUR/XRP", "EUR")),
                                (2, ("GBP/XRP", "GBP"))):
            with self.subTest(phase=phase):
                base_snap = self.snapshot()
                code, lines = self.propose_add(name=nm, base=bs)
                self.assertEqual(code, 0, lines)
                h = self.hash_from(lines)
                pre_bytes = self.approved_bytes()
                self._kill_between_phases(phase)
                with self.assertRaises(RuntimeError):
                    C.pairs_approve(h)
                self.unpatch_all()
                rec = self.commit_record()
                self.assertEqual(rec["status"], "pending")
                self.assertEqual(rec["pending"]["epoch"],
                                 base_snap["epoch"] + 1)
                # Signer admission refuses; ceremony refuses.
                snap, problems = C.pairs_admission(
                    {"approved_sha256": rec["digest"],
                     "pairs_revision": rec["revision"],
                     "pairs_epoch": rec["epoch"]})
                self.assertTrue(any("incomplete" in p
                                    for p in problems))
                code, lines = self.propose_add(name="JPY/XRP",
                                               base="JPY")
                self.assertEqual(code, 1)
                self.assertIn("pairs recover", "\n".join(lines))
                # Recovery finalizes correctly per side; the pending
                # epoch is preserved in BOTH outcomes.
                code, lines = C.pairs_recover()
                self.assertEqual(code, 0, lines)
                rec = self.commit_record()
                self.assertEqual(rec["status"], "committed")
                self.assertEqual(rec["epoch"], base_snap["epoch"] + 1)
                if phase == 1:
                    self.assertEqual(self.approved_bytes(), pre_bytes)
                    self.assertIn("finalized-rolled-back",
                                  "\n".join(lines))
                else:
                    self.assertNotEqual(self.approved_bytes(), pre_bytes)
                    self.assertIn("finalized-landed", "\n".join(lines))
                self.assertIn("pairs_recovery", self.audit_actions())
                # Recovery resolves the COMMIT; the crashed change's
                # pending record remains (now stale) for the operator
                # to cancel — clear it before the next phase.
                C.pairs_cancel()
        # A live state matching NEITHER side: recovery refuses and
        # the record stays pending.
        code, lines = self.propose_add(name="CHF/XRP", base="CHF")
        self.assertEqual(code, 0, lines)
        h = self.hash_from(lines)
        self._kill_between_phases(2)
        with self.assertRaises(RuntimeError):
            C.pairs_approve(h)
        self.unpatch_all()
        third = dict(BASE_PAIRS)
        third["SEK/XRP"] = {"base": "SEK", "base_issuer": ISSUER_C,
                            "quote": "XRP", "quote_issuer": None}
        # write a third state (revision differs from both sides)
        doc = json.loads(self.approved_bytes())
        doc["pairs"] = third
        doc["pairs_revision"] = doc.get("pairs_revision", 0) + 50
        self.write_approved_raw_doc(doc)
        code, lines = C.pairs_recover()
        self.assertEqual(code, 1)
        self.assertIn("matches neither side", "\n".join(lines))
        self.assertEqual(self.commit_record()["status"], "pending")

    def write_approved_raw_doc(self, doc):
        data = C._approved_bytes(doc)
        C.APPROVED_PATH.write_bytes(data)
        os.chmod(C.APPROVED_PATH, 0o600)
        return data

    def test_13_genesis(self):
        # Present-file genesis.
        self.write_approved(BASE_PAIRS)
        self.assertIsNone(self.commit_record())
        snap = self.snapshot()
        rec = self.commit_record()
        self.assertIsNotNone(rec)
        self.assertEqual(rec["status"], "committed")
        self.assertEqual(rec["epoch"], 0)
        self.assertEqual(rec["digest"], sha256_hex(self.approved_bytes()))
        self.assertEqual(snap["epoch"], 0)
        self.assertIn("pairs_genesis", self.audit_actions())
        # Missing-file genesis binds the domain-separated marker.
        tmp2 = Path(tempfile.mkdtemp(prefix="pairs-genesis-"))
        saved = {k: getattr(C, k) for k in ("XRPL_DIR", "AUDIT_PATH",
                                            "APPROVED_PATH")}
        try:
            C.XRPL_DIR = tmp2
            C.AUDIT_PATH = tmp2 / "audit.log"
            C.APPROVED_PATH = tmp2 / "approved.json"
            snap2 = C.load_approved_snapshot()
            self.assertEqual(snap2["state"], "missing")
            self.assertEqual(snap2["sha256"], C.PAIRS_MISSING_SHA256)
            rec2 = json.loads((tmp2 / "pairs-commit.json").read_text())
            self.assertEqual(rec2["digest"], C.PAIRS_MISSING_SHA256)
            self.assertEqual(rec2["epoch"], 0)
        finally:
            for k, v in saved.items():
                setattr(C, k, v)
        # A corrupted commit record refuses loads; only deliberate
        # deletion + reload re-genesises (audit-logged).
        C.pairs_commit_path().write_text("{corrupt")
        with self.assertRaises(C.PairsError):
            C.load_approved_snapshot()
        C.pairs_commit_path().unlink()
        n_genesis = self.audit_actions().count("pairs_genesis")
        snap = self.snapshot()
        self.assertEqual(self.audit_actions().count("pairs_genesis"),
                         n_genesis + 1)

    def test_14_restore_revocation(self):
        pre = self.write_approved(BASE_PAIRS)
        snap0 = self.snapshot()
        offer = self.offer_tx(xrp_amt(5),
                              iou(FUZZY_HEX, ISSUER_A, "10"))
        prop = self.make_proposal(offer, "buy")
        self.apply_add()
        # Restore the pre-change bytes with NO signer invocation
        # between apply and restore; admission must still refuse:
        # invariant (b) live != record AND (c) bound != record.
        C.APPROVED_PATH.write_bytes(pre)
        os.chmod(C.APPROVED_PATH, 0o600)
        snap, problems = C.pairs_admission(prop)
        self.assertTrue(problems)
        self.assertTrue(any("does not match the pairs commit record"
                            in p for p in problems), problems)
        self.assertTrue(any("different pairs state" in p
                            for p in problems), problems)
        # Missing-file case: proposal bound to the missing state,
        # first-add applies, file deleted out-of-band -> refused.
        tmp3 = Path(tempfile.mkdtemp(prefix="pairs-restore-"))
        saved = {k: getattr(C, k) for k in
                 ("XRPL_DIR", "AUDIT_PATH", "APPROVED_PATH",
                  "PROPOSALS_DIR", "CONFIG_PATH")}
        try:
            C.XRPL_DIR = tmp3
            C.AUDIT_PATH = tmp3 / "audit.log"
            C.APPROVED_PATH = tmp3 / "approved.json"
            C.PROPOSALS_DIR = tmp3 / "proposals"
            C.CONFIG_PATH = tmp3 / "config.json"
            self.write_config({"read_only": False,
                               "network": "testnet", "address": ACCT})
            pay = {"Account": ACCT, "TransactionType": "Payment",
                   "Destination": DEST, "Amount": "1000000",
                   "Fee": "12", "Sequence": 3,
                   "LastLedgerSequence": 999999}
            prop_m = self.make_proposal(pay, "send")
            code, lines = self.propose_add()
            self.assertEqual(code, 0, lines)
            code, lines = C.pairs_approve(self.hash_from(lines))
            self.assertEqual(code, 0, lines)
            created_bytes = C.APPROVED_PATH.read_bytes()
            C.APPROVED_PATH.unlink()
            snap, problems = C.pairs_admission(prop_m)
            self.assertTrue(problems)
            # Verdict-3 extension: restore lands WHILE the commit is
            # pending; recover finalizes rolled-back WITH the pending
            # epoch; the pre-change proposal stays revoked. First
            # restore the created state so the ceremony is coherent
            # again (live == record).
            C.APPROVED_PATH.write_bytes(created_bytes)
            os.chmod(C.APPROVED_PATH, 0o600)
            pre2 = created_bytes
            snap_b = self.snapshot()
            prop_b = self.make_proposal(pay, "send")
            code, lines = self.propose_add(name="EUR/XRP", base="EUR")
            h = self.hash_from(lines)
            real = C._write_pairs_commit
            calls = {"n": 0}

            def flaky(record):
                calls["n"] += 1
                if calls["n"] == 2:
                    raise RuntimeError("simulated crash")
                return real(record)

            self.patch(C, "_write_pairs_commit", flaky)
            with self.assertRaises(RuntimeError):
                C.pairs_approve(h)
            C.APPROVED_PATH.write_bytes(pre2)
            os.chmod(C.APPROVED_PATH, 0o600)
            code, lines = C.pairs_recover()
            self.assertEqual(code, 0, lines)
            rec = self.commit_record()
            self.assertEqual(rec["epoch"], snap_b["epoch"] + 1)
            self.assertEqual(rec["digest"], sha256_hex(pre2))
            snap, problems = C.pairs_admission(prop_b)
            self.assertTrue(problems)
            self.assertTrue(any("different pairs state" in p
                                for p in problems), problems)
        finally:
            for k, v in saved.items():
                setattr(C, k, v)


class SnapshotDiscipline(PairsCase):
    """Spec §13 tests 15-17."""

    def test_15_save_binds_the_snapshot_not_the_live_file(self):
        self.write_approved(BASE_PAIRS)
        snap1 = self.snapshot()
        # The file is replaced AFTER the snapshot was taken.
        other = dict(BASE_PAIRS)
        other["EUR/XRP"] = {"base": "EUR", "base_issuer": ISSUER_C,
                            "quote": "XRP", "quote_issuer": None}
        self.write_approved(other)
        pay = {"Account": ACCT, "TransactionType": "Payment",
               "Destination": DEST, "Amount": "1000000", "Fee": "12",
               "Sequence": 3, "LastLedgerSequence": 999999}
        prop = self.make_proposal(pay, "send", snapshot=snap1)
        # The envelope binds the SNAPSHOT's state...
        self.assertEqual(prop["approved_sha256"], snap1["sha256"])
        self.assertEqual(prop["pairs_revision"], snap1["revision"])
        self.assertEqual(prop["pairs_epoch"], snap1["epoch"])
        # ...and signing is refused: the live state has moved on.
        snap, problems = C.pairs_admission(prop)
        self.assertTrue(problems)

    def test_16_signer_checks_read_the_admission_snapshot(self):
        self.write_approved(BASE_PAIRS)
        snap = self.snapshot()
        offer = self.offer_tx(xrp_amt(5),
                              iou(FUZZY_HEX, ISSUER_A, "10"))
        # Swap the file mid-flight: FUZZY pair gone from disk.
        self.write_approved({"XRP/RLUSD": dict(RLUSD_PAIR)})
        # Membership still reads the admission snapshot.
        self.assertEqual(S._allowlist_denials(offer, snap), [])
        # The legacy no-snapshot path reads the swapped file and
        # denies — the contrast is the instrumentation.
        self.assertTrue(S._allowlist_denials(offer))
        # Pricing: the quote asset resolves from the snapshot too.
        asks = [{"TakerGets": xrp_amt(100),
                 "TakerPays": iou(FUZZY_HEX, ISSUER_A, "1000")}]
        bids = [{"TakerGets": iou(FUZZY_HEX, ISSUER_A, "1000"),
                 "TakerPays": xrp_amt(100)}]
        client = BookClient(asks, bids)
        policy = {"max_deviation_bps": 1000, "max_spread_bps": 1000,
                  "min_book_depth": "5"}
        sell = self.offer_tx(iou(FUZZY_HEX, ISSUER_A, "100"),
                             xrp_amt(10))
        self.assertIsNone(S.check_deviation(client, sell, policy,
                                            snap))

    INVALID_STATES = {
        "malformed JSON": "{not json",
        "duplicate keys": '{"pairs": {}, "pairs": {}}',
        "array top level": "[]",
        "non-object pairs": '{"pairs": []}',
        "invalid UTF-8": b"\xff\xfe{}",
        "revision -1": {"pairs": {}, "pairs_revision": -1},
        "revision 1.5": {"pairs": {}, "pairs_revision": 1.5},
        "revision string": {"pairs": {}, "pairs_revision": "2"},
        "revision true": {"pairs": {}, "pairs_revision": True},
    }

    def _write_invalid(self, content):
        if isinstance(content, bytes):
            C.APPROVED_PATH.write_bytes(content)
        elif isinstance(content, str):
            C.APPROVED_PATH.write_text(content)
        else:
            C.APPROVED_PATH.write_text(json.dumps(content))
        os.chmod(C.APPROVED_PATH, 0o600)

    def test_17_strict_loader_refuses_proposer_and_signer(self):
        self.write_approved(BASE_PAIRS)
        offer = self.offer_tx(xrp_amt(5),
                              iou(FUZZY_HEX, ISSUER_A, "10"))
        prop = self.make_signable_proposal(offer, "buy")
        good_commit = C.pairs_commit_path().read_bytes()
        buy_args = SimpleNamespace(
            pair="FUZZY/XRP", base=None, quote=None, base_issuer=None,
            quote_issuer=None, amount="1", price="0.5",
            expires_in=3600, fee=None, max_fee=None)
        cfg = {"network": "testnet", "address": ACCT}
        for name, content in self.INVALID_STATES.items():
            with self.subTest(state=name):
                self._write_invalid(content)
                before = self.approved_bytes()
                n_props = len(list(C.PROPOSALS_DIR.glob("*.json")))
                # The REAL proposer entry point refuses to build.
                with self.assertRaises(SystemExit):
                    T.cmd_buy(buy_args, cfg, object())
                self.assertEqual(
                    len(list(C.PROPOSALS_DIR.glob("*.json"))), n_props)
                # The REAL signer entry point refuses to sign; the
                # policy checks never run.
                with self.assertRaises(SystemExit):
                    self.run_sign_review(prop)
                self.assertEqual(self.approved_bytes(), before)
                self.assertEqual(C.pairs_commit_path().read_bytes(),
                                 good_commit)
                # The diagnostic listing reports the damage without
                # crashing.
                code, lines = C.pairs_list()
                self.assertEqual(code, 0)
                self.assertTrue(any("⚠" in ln or "refus" in ln
                                    or "invalid" in ln
                                    for ln in lines), (name, lines))

    def test_24_malformed_approved_blocks_ceremony(self):
        # Spec test 24 (kept with the invalid-state family): the six
        # malformed-file cases refuse add/remove/approve; the file
        # stays byte-identical.
        six = {k: v for k, v in self.INVALID_STATES.items()
               if k in ("malformed JSON", "duplicate keys",
                        "array top level", "non-object pairs",
                        "invalid UTF-8", "revision -1")}
        self.write_approved(BASE_PAIRS)
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        C.pairs_cancel()
        for name, content in six.items():
            with self.subTest(state=name):
                code, lines = self.propose_add()
                self.assertEqual(code, 0, lines)
                h = self.hash_from(lines)
                self._write_invalid(content)
                before = self.approved_bytes()
                code, _ = C.pairs_propose("remove", "USD/XRP")
                self.assertEqual(code, 1)
                code, _ = C.pairs_propose(
                    "add", "EUR/XRP", base="EUR",
                    base_issuer=ISSUER_C, quote="XRP")
                self.assertEqual(code, 1)
                code, _ = C.pairs_approve(h)
                self.assertEqual(code, 1)
                self.assertEqual(self.approved_bytes(), before)
                # restore a valid file + clear the pending record
                self.write_approved(BASE_PAIRS)
                C.pairs_cancel()


class WireIdentity(PairsCase):
    """Spec §13 tests 18-23."""

    HEX_USD = "5553440000000000000000000000000000000000"
    HEX_KX7Q = "4B58375100000000000000000000000000000000"

    def test_18_wire_identity(self):
        # The three verified vectors are three DISTINCT wire values,
        # compared as wire bytes before any display normalization.
        w_std = C.currency_wire_bytes("USD")
        w_low = C.currency_wire_bytes("usd")
        w_hex = C.currency_wire_bytes(self.HEX_USD)
        self.assertEqual(len({w_std, w_low, w_hex}), 3)
        self.assertEqual(C.pair_display_form(self.HEX_USD), "USD")
        # `usd` is REFUSED at add, naming the name-path reason.
        self.write_approved(BASE_PAIRS)
        code, lines = self.propose_add(name="usd/XRP", base="usd")
        self.assertEqual(code, 1)
        self.assertIn("lowercase", "\n".join(lines))
        self.assertIn("USD", "\n".join(lines))
        # The display-colliding hex is REFUSED as deferred (D9).
        code, lines = self.propose_add(name="HUSD/XRP", base=self.HEX_USD)
        self.assertEqual(code, 1)
        self.assertIn("deferred", "\n".join(lines))
        # An opaque hex (non-ASCII / control decode) is REFUSED and
        # does not slip through display_currency's raw-hex fallback.
        opaque = "FFFE000000000000000000000000000000000000"
        code, lines = self.propose_add(name="OPQ/XRP", base=opaque)
        self.assertEqual(code, 1)
        self.assertIn("opaque", "\n".join(lines))
        # A non-colliding explicit hex is ACCEPTED, stored as hex,
        # its wire identity the exact bytes.
        code, lines = self.propose_add(name="KX7Q/XRP",
                                       base=self.HEX_KX7Q)
        self.assertEqual(code, 0, lines)
        code, lines = C.pairs_approve(self.hash_from(lines))
        self.assertEqual(code, 0, lines)
        doc = json.loads(self.approved_bytes())
        self.assertEqual(doc["pairs"]["KX7Q/XRP"]["base"], self.HEX_KX7Q)
        snap = self.snapshot()
        self.assertIn(frozenset(((self.HEX_KX7Q, ISSUER_A),
                                 ("XRP", None))),
                      C.approved_pair_set(snap))
        # Both spellings of the accepted hex produce ONE asset_key.
        amt_up = iou(self.HEX_KX7Q, ISSUER_A, "5")
        amt_lo = iou(self.HEX_KX7Q.lower(), ISSUER_A, "5")
        self.assertEqual(C.asset_key(amt_up), C.asset_key(amt_lo))
        self.assertNotEqual(C.asset_key(amt_up),
                            C.asset_key(iou("USD", ISSUER_A, "5")))
        # The collision rule fires in BOTH orders.
        # (i) hex against a stored standard code:
        self.apply_add(name="USD/XRP", base="USD")
        code, lines = self.propose_add(name="HUSD2/XRP",
                                       base=self.HEX_USD)
        self.assertEqual(code, 1)
        # (ii) standard code against a grandfathered stored hex:
        self.write_approved({
            "HUSD/XRP": {"base": self.HEX_USD,
                         "base_issuer": ISSUER_A,
                         "quote": "XRP", "quote_issuer": None}})
        self.snapshot()  # genesis/reconcile happens via ceremony only;
        # the snapshot load itself refuses (live != record), so drive
        # the validator directly against a hand-built snapshot:
        snap2 = {"pairs": json.loads(self.approved_bytes())["pairs"],
                 "state": "present", "sha256": "0" * 64,
                 "revision": 0, "epoch": 0, "record": None, "doc": None}
        entry, prob = C._validate_pair_add(
            "USD/XRP", "USD", ISSUER_A, "XRP", None, None, snap2)
        self.assertIsNone(entry)
        self.assertIn("displays as", prob)

    def test_18b_schmeckles_serialized_bytes(self):
        # Verdict 6: the collision label derives from the builder's
        # serialized currency (Schmeckles -> SCHMECKLES spend key).
        self.write_approved(BASE_PAIRS)
        self.apply_add(name="Schmeckles/XRP", base="Schmeckles")
        doc = json.loads(self.approved_bytes())
        stored = doc["pairs"]["SCHMECKLES/XRP"]
        self.assertEqual(stored["base"], "Schmeckles")
        # A REAL offer built by the proposer's own builder: its
        # serialized currency bytes equal pair_currency_value()'s
        # hex160 for the stored entry, byte for byte.
        tx = T.build_offer_tx(ACCT, stored["base"], ISSUER_A, "XRP",
                              None, Decimal("100"), Decimal("0.1"),
                              "sell", 3600)
        wire = tx.to_xrpl()
        self.assertEqual(wire["TakerGets"]["currency"],
                         C.pair_currency_value(stored["base"]))
        self.assertEqual(
            wire["TakerGets"]["currency"],
            "5343484D45434B4C455300000000000000000000")
        # The spend key is the verdict-6 projection.
        self.assertEqual(C.asset_key(wire["TakerGets"]),
                         f"SCHMECKLES.{ISSUER_A}")
        self.assertEqual(C.pair_display_form("Schmeckles"),
                         "SCHMECKLES")
        # The signer's pair set holds the same wire identity, and
        # membership/pricing compare wire values from the tx.
        snap = self.snapshot()
        self.assertIn(
            frozenset(((C.pair_currency_value("Schmeckles"), ISSUER_A),
                       ("XRP", None))),
            C.approved_pair_set(snap))
        self.assertEqual(S._allowlist_denials(wire, snap), [])
        asks = [{"TakerGets": xrp_amt(100),
                 "TakerPays": iou(wire["TakerGets"]["currency"],
                                  ISSUER_A, "1000")}]
        bids = [{"TakerGets": iou(wire["TakerGets"]["currency"],
                                  ISSUER_A, "1000"),
                 "TakerPays": xrp_amt(100)}]
        policy = {"max_deviation_bps": 1000, "max_spread_bps": 1000,
                  "min_book_depth": "5"}
        self.assertIsNone(S.check_deviation(
            BookClient(asks, bids), wire, policy, snap))

    def test_19_xrp_side_issuer_rules(self):
        self.write_approved(BASE_PAIRS)
        code, lines = C.pairs_propose(
            "add", "XRP/USD", base="XRP", base_issuer=ISSUER_A,
            quote="USD", quote_issuer=ISSUER_A)
        self.assertEqual(code, 1)
        self.assertIn("XRP (native)", "\n".join(lines))
        code, lines = C.pairs_propose(
            "add", "USD/XRP", base="USD", base_issuer=None,
            quote="XRP", quote_issuer=None)
        self.assertEqual(code, 1)
        self.assertIn("issuer is required", "\n".join(lines))

    def test_20_bad_checksum_issuer_refused_at_propose_and_approve(self):
        self.write_approved(BASE_PAIRS)
        bad = ISSUER_A[:-1] + ("C" if ISSUER_A[-1] != "C" else "D")
        self.assertIsNotNone(C._strict_classic_address_problem(bad))
        code, lines = self.propose_add(base_issuer=bad)
        self.assertEqual(code, 1)
        # Forged record: valid propose, then the entry's issuer is
        # swapped for the bad-checksum one and the record renamed to
        # its recomputed hash — approve must still refuse.
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        rec_path = C.pairs_pending_dir() / f"{h}.json"
        rec = json.loads(rec_path.read_text())
        rec["entry"]["base_issuer"] = bad
        new_h = C._pairs_change_hash(rec)
        rec_path.unlink()
        (C.pairs_pending_dir() / f"{new_h}.json").write_text(
            json.dumps(rec, indent=2, sort_keys=True) + "\n")
        before = self.approved_bytes()
        code, lines = C.pairs_approve(new_h)
        self.assertEqual(code, 1)
        self.assertEqual(self.approved_bytes(), before)

    def test_21_duplicate_and_orientation_refusals(self):
        self.write_approved(BASE_PAIRS)
        # Duplicate stored key.
        code, lines = self.propose_add(name="FUZZY/XRP", base="FUZZY")
        self.assertEqual(code, 1)
        self.assertIn("already exists", "\n".join(lines))
        # Same unordered wire set under a new name.
        code, lines = C.pairs_propose(
            "add", "FUZZY2/XRP", base="FUZZY", base_issuer=ISSUER_A,
            quote="XRP", quote_issuer=None)
        self.assertEqual(code, 1)
        self.assertIn("already an approved pair", "\n".join(lines))
        # Swapped orientation of an existing pair.
        code, lines = C.pairs_propose(
            "add", "XRP/FUZZY", base="XRP", base_issuer=None,
            quote="FUZZY", quote_issuer=ISSUER_A)
        self.assertEqual(code, 1)
        self.assertIn("already an approved pair", "\n".join(lines))
        # Same wire asset on both sides.
        code, lines = C.pairs_propose(
            "add", "USD/USD", base="USD", base_issuer=ISSUER_A,
            quote="USD", quote_issuer=ISSUER_A)
        self.assertEqual(code, 1)
        self.assertIn("same asset", "\n".join(lines))

    def test_22_remove_rules_and_mixed_case_repair(self):
        legacy = {"xSPECTAR/XRP": {"base": "xSPECTAR",
                                   "base_issuer": ISSUER_A,
                                   "quote": "XRP", "quote_issuer": None}}
        self.write_approved(legacy)
        self.snapshot()
        # Remove of a nonexistent pair: loud refusal.
        code, lines = C.pairs_propose("remove", "NOPE/XRP")
        self.assertEqual(code, 1)
        self.assertIn("not in the approved pairs", "\n".join(lines))
        # Add whose lookup form matches the legacy key: refused.
        code, lines = C.pairs_propose(
            "add", "XSPECTAR/XRP", base="XSPECTAR",
            base_issuer=ISSUER_B, quote="XRP", quote_issuer=None)
        self.assertEqual(code, 1)
        self.assertIn("collides under lookup", "\n".join(lines))
        # Remove by lookup form only: refuses, naming the exact key.
        code, lines = C.pairs_propose("remove", "XSPECTAR/XRP")
        self.assertEqual(code, 1)
        self.assertIn("xSPECTAR/XRP", "\n".join(lines))
        # Remove by the EXACT stored key: the repair path succeeds.
        code, lines = C.pairs_propose("remove", "xSPECTAR/XRP")
        self.assertEqual(code, 0, lines)
        code, lines = C.pairs_approve(self.hash_from(lines))
        self.assertEqual(code, 0, lines)
        doc = json.loads(self.approved_bytes())
        self.assertEqual(doc["pairs"], {})
        # Several lookup matches: refuses and lists the exact keys.
        multi = {"xSPECTAR/XRP": dict(legacy["xSPECTAR/XRP"]),
                 "Xspectar/XRP": {"base": "XSPECTAR",
                                  "base_issuer": ISSUER_B,
                                  "quote": "XRP", "quote_issuer": None}}
        self.write_approved(multi)
        # live file no longer matches the record: selection is a
        # pure function of the snapshot dict, so drive it directly.
        snap_like = {"pairs": multi, "state": "present",
                     "sha256": "0" * 64, "revision": 0, "epoch": 0,
                     "record": None, "doc": None}
        key, entry, prob = C._select_remove_key("XSPECTAR/XRP",
                                                snap_like)
        self.assertIsNone(key)
        self.assertIn("xSPECTAR/XRP", prob)
        self.assertIn("Xspectar/XRP", prob)

    def test_23_label_rules(self):
        self.write_approved(BASE_PAIRS)
        code, lines = self.propose_add(label="x" * 41)
        self.assertEqual(code, 1)
        self.assertIn("1-40", "\n".join(lines))
        code, lines = self.propose_add(label="bad\x1blabel")
        self.assertEqual(code, 1)
        self.assertIn("control", "\n".join(lines))
        # A valid label is stored, rendered, and ignored by readers.
        self.apply_add(label="dollar pair")
        doc = json.loads(self.approved_bytes())
        self.assertEqual(doc["pairs"]["USD/XRP"]["label"],
                         "dollar pair")
        snap = self.snapshot()
        args = SimpleNamespace(pair="USD/XRP", base=None, quote=None,
                               base_issuer=None, quote_issuer=None)
        base, bi, quote, qi = C.resolve_pair(args, snap)
        self.assertEqual((base, bi, quote, qi),
                         ("USD", ISSUER_A, "XRP", None))
        offer = self.offer_tx(xrp_amt(5), iou("USD", ISSUER_A, "10"))
        self.assertEqual(S._allowlist_denials(offer, snap), [])


class WriterDiscipline(PairsCase):
    """Spec §13 tests 25-27."""

    def test_25_commit_succeeds_audit_fails(self):
        self.write_approved(BASE_PAIRS)
        offer = self.offer_tx(xrp_amt(5),
                              iou(FUZZY_HEX, ISSUER_A, "10"))
        prop_old = self.make_proposal(offer, "buy")
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        real_audit = C.audit

        def flaky_audit(action, *a, **kw):
            if action == "pairs_applied":
                raise OSError("simulated audit failure")
            return real_audit(action, *a, **kw)

        self.patch(C, "audit", flaky_audit)
        code, lines = C.pairs_approve(h)
        self.unpatch_all()
        self.assertEqual(code, 1)
        joined = "\n".join(lines)
        self.assertIn("APPLIED, AUDIT FAILED", joined)
        # The change IS in effect; the record is committed, never
        # stranded at pending; the pending record is deleted.
        doc = json.loads(self.approved_bytes())
        self.assertIn("USD/XRP", doc["pairs"])
        rec = self.commit_record()
        self.assertEqual(rec["status"], "committed")
        self.assertEqual(rec["digest"],
                         sha256_hex(self.approved_bytes()))
        self.assertFalse((C.pairs_pending_dir() / f"{h}.json").exists())
        # Verdict-3 extension: a NEW proposal against the new binding
        # is usable; the OLD proposal stays revoked.
        prop_new = self.make_proposal(offer, "buy")
        snap, problems = C.pairs_admission(prop_new)
        self.assertEqual(problems, [])
        snap, problems = C.pairs_admission(prop_old)
        self.assertTrue(problems)

    def test_26_ceremonies_serialize_on_the_one_lock(self):
        self.write_approved(BASE_PAIRS)
        # A pairs propose blocks while the shared lock is held...
        started = threading.Event()
        done = []

        def propose_thread():
            started.set()
            done.append(C.pairs_propose(
                "add", "USD/XRP", base="USD", base_issuer=ISSUER_A,
                quote="XRP", quote_issuer=None))

        with C.policy_lock():
            t = threading.Thread(target=propose_thread)
            t.start()
            self.assertTrue(started.wait(5))
            time.sleep(0.4)
            self.assertEqual(done, [])  # still blocked on the lock
            self.assertFalse(C.pairs_pending_dir().exists()
                             and list(C.pairs_pending_dir().glob("*.json")))
        t.join(10)
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0][0], 0, done)
        # ...and two racing proposes produce exactly ONE pending
        # record; the loser is refused naming the pending hash.
        C.pairs_cancel()
        results = []

        def racer(name, base):
            results.append(C.pairs_propose(
                "add", name, base=base, base_issuer=ISSUER_B,
                quote="XRP", quote_issuer=None))

        t1 = threading.Thread(target=racer, args=("EUR/XRP", "EUR"))
        t2 = threading.Thread(target=racer, args=("GBP/XRP", "GBP"))
        t1.start(); t2.start(); t1.join(10); t2.join(10)
        codes = sorted(r[0] for r in results)
        self.assertEqual(codes, [0, 1])
        pending = list(C.pairs_pending_dir().glob("*.json"))
        self.assertEqual(len(pending), 1)
        loser = next(r for r in results if r[0] == 1)
        self.assertIn(pending[0].stem, "\n".join(loser[1]))

    def test_27_read_only_mode(self):
        self.write_approved(BASE_PAIRS)
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        # Flip to read-only AFTER proposing: approve rechecks inside
        # the lock and refuses; list/cancel/recover still work.
        self.write_config({"read_only": True, "network": "testnet",
                           "address": ACCT})
        code, lines = C.pairs_approve(h)
        self.assertEqual(code, 1)
        self.assertIn("READ-ONLY MODE", "\n".join(lines))
        code, lines = C.pairs_propose("add", "EUR/XRP", base="EUR",
                                      base_issuer=ISSUER_C,
                                      quote="XRP")
        self.assertEqual(code, 1)
        code, lines = C.pairs_propose("remove", "FUZZY/XRP")
        self.assertEqual(code, 1)
        code, lines = C.pairs_list()
        self.assertEqual(code, 0)
        code, lines = C.pairs_recover()
        self.assertEqual(code, 0)
        code, lines = C.pairs_cancel()
        self.assertEqual(code, 0)
        # Post-fix-round-2 is_read_only semantics: an array config
        # and a non-Boolean read_only both fail closed.
        C.CONFIG_PATH.write_text("[]")
        self.assertTrue(C.is_read_only())
        code, lines = self.propose_add()
        self.assertEqual(code, 1)
        self.write_config({"read_only": "yes", "network": "testnet",
                           "address": ACCT})
        self.assertTrue(C.is_read_only())
        code, lines = self.propose_add()
        self.assertEqual(code, 1)


class RenderingAndSafety(PairsCase):
    """Spec §13 tests 28-31 and 34."""

    def test_28_diff_before_replacement_writer_barrier(self):
        before = self.write_approved(BASE_PAIRS)
        old_digest = sha256_hex(before)
        code, lines = self.propose_add(
            name="EVIL\x1b[31m/XRP", base="USD")
        self.assertEqual(code, 0, lines)
        h = self.hash_from(lines)
        seen = {}

        def barrier(diff_lines):
            # The writer is held at its output boundary: the file on
            # disk must STILL be the old digest (no mtime evidence —
            # the hash is read while the writer is paused here).
            seen["digest"] = sha256_hex(self.approved_bytes())
            seen["lines"] = list(diff_lines)

        code, lines = C.pairs_approve(h, emit=barrier)
        self.assertEqual(code, 0, lines)
        self.assertEqual(seen["digest"], old_digest)
        self.assertNotEqual(sha256_hex(self.approved_bytes()),
                            old_digest)
        joined = "\n".join(seen["lines"])
        # Full issuer address, untruncated.
        self.assertIn(ISSUER_A, joined)
        # The hostile pair name renders escaped, never raw.
        self.assertNotIn("\x1b", joined)
        self.assertIn("\\x1b", joined)
        # A grandfathered hostile label renders escaped in list too.
        doc = json.loads(self.approved_bytes())
        key = next(iter(doc["pairs"]))
        doc["pairs"][key]["label"] = "evil\x1b[31mlabel"
        C.APPROVED_PATH.write_bytes(C._approved_bytes(doc))
        code, lines = C.pairs_list()
        joined = "\n".join(lines)
        self.assertNotIn("\x1b", joined)
        self.assertIn("\\x1b", joined)

    def test_29_removal_referenced_by_favorite_warns(self):
        self.write_approved(BASE_PAIRS)
        self.snapshot()
        C.FAVORITES_PATH.write_text(json.dumps(
            {"favorites": [{"pair": "FUZZY/XRP"}]}))
        code, lines = C.pairs_propose("remove", "FUZZY/XRP")
        self.assertEqual(code, 0, lines)
        self.assertIn("referenced by favorites", "\n".join(lines))
        code, lines = C.pairs_approve(self.hash_from(lines))
        self.assertEqual(code, 0, lines)
        doc = json.loads(self.approved_bytes())
        self.assertNotIn("FUZZY/XRP", doc["pairs"])

    def test_30_dual_orientation_listing(self):
        dual = {"AAA/XRP": {"base": "AAA", "base_issuer": ISSUER_A,
                            "quote": "XRP", "quote_issuer": None},
                "XRP/AAA": {"base": "XRP", "base_issuer": None,
                            "quote": "AAA", "quote_issuer": ISSUER_A}}
        self.write_approved(dual)
        code, lines = C.pairs_list()
        self.assertEqual(code, 0)
        self.assertIn("dual listing", "\n".join(lines))
        # An offer on the pair is refused at signing as ambiguous
        # (the existing book_reference denial, preserved).
        snap = self.snapshot()
        offer = self.offer_tx(iou("AAA", ISSUER_A, "10"), xrp_amt(5))
        policy = {"max_deviation_bps": 1000, "max_spread_bps": 1000,
                  "min_book_depth": "5"}
        denial = S.check_deviation(BookClient([], []), offer, policy,
                                   snap)
        self.assertIsNotNone(denial)
        self.assertIn("ambiguous", denial)

    def test_31_divergence_notes(self):
        # Pre-ceremony install: no commit record, no audit baseline.
        self.write_approved(BASE_PAIRS)
        code, lines = C.pairs_list()
        self.assertEqual(code, 0)
        self.assertIn(C.PAIRS_NO_BASELINE_LINE, lines)
        # After a ceremony apply, an out-of-band edit shows the
        # cause-free record-divergence note.
        self.apply_add()
        edited = dict(BASE_PAIRS)
        edited["USD/XRP"] = {"base": "USD", "base_issuer": ISSUER_A,
                             "quote": "XRP", "quote_issuer": None}
        edited["EUR/XRP"] = {"base": "EUR", "base_issuer": ISSUER_C,
                             "quote": "XRP", "quote_issuer": None}
        self.write_approved(edited)
        code, lines = C.pairs_list()
        self.assertIn(C.PAIRS_RECORD_DIVERGENCE_NOTE, lines)
        self.assertNotIn(C.PAIRS_DIVERGENCE_NOTE, lines)

    def test_34_recovery_audit_failure_epoch_note(self):
        pre = self.write_approved(BASE_PAIRS)
        base_snap = self.snapshot()
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        # Kill the approve between phases 2 and 3, restore the old
        # bytes, then recover with the audit append forced to fail.
        real = C._write_pairs_commit
        calls = {"n": 0}

        def flaky_commit(record):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("simulated crash")
            return real(record)

        self.patch(C, "_write_pairs_commit", flaky_commit)
        with self.assertRaises(RuntimeError):
            C.pairs_approve(h)
        self.unpatch_all()
        C.APPROVED_PATH.write_bytes(pre)
        os.chmod(C.APPROVED_PATH, 0o600)
        real_audit = C.audit

        def flaky_audit(action, *a, **kw):
            if action == "pairs_recovery":
                raise OSError("simulated audit failure")
            return real_audit(action, *a, **kw)

        self.patch(C, "audit", flaky_audit)
        code, lines = C.pairs_recover()
        self.unpatch_all()
        self.assertEqual(code, 1)
        self.assertIn("finalized", "\n".join(lines))
        rec = self.commit_record()
        self.assertEqual(rec["status"], "committed")
        self.assertEqual(rec["epoch"], base_snap["epoch"] + 1)
        self.assertEqual(rec["digest"], sha256_hex(pre))
        self.assertEqual(self.approved_bytes(), pre)
        # pairs list: the audited-binding NOTE appears — caught by
        # the EPOCH comparison, since the file digest matches the
        # last state-bearing event's after-digest — and there is NO
        # live-file-vs-record divergence (the file matches the
        # record).
        code, lines = C.pairs_list()
        self.assertEqual(code, 0)
        self.assertIn(C.PAIRS_DIVERGENCE_NOTE, lines)
        self.assertNotIn(C.PAIRS_RECORD_DIVERGENCE_NOTE, lines)
        # Signing against the new epoch works normally.
        pay = {"Account": ACCT, "TransactionType": "Payment",
               "Destination": DEST, "Amount": "1000000", "Fee": "12",
               "Sequence": 3, "LastLedgerSequence": 999999}
        prop = self.make_proposal(pay, "send")
        self.assertEqual(prop["pairs_epoch"], base_snap["epoch"] + 1)
        snap, problems = C.pairs_admission(prop)
        self.assertEqual(problems, [])


class BatchPairGateSnapshot(PairsCase):
    """Spec §13 test 32 (snapshot half): the Batch pair gate reads
    the signer's one snapshot. (The full-suite half of test 32 is
    the harness run in the build report.)"""

    def test_32_batch_pair_gate_against_snapshot(self):
        self.write_approved(BASE_PAIRS)
        snap = self.snapshot()
        inner_offer = {"Account": ACCT, "TransactionType": "OfferCreate",
                       "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
                       "SigningPubKey": "", "Sequence": 101,
                       "TakerGets": iou(FUZZY_HEX, ISSUER_A, "10"),
                       "TakerPays": xrp_amt(5),
                       "Expiration": int(time.time())
                       - C.RIPPLE_EPOCH + 3600}
        inner_pay = {"Account": ACCT, "TransactionType": "Payment",
                     "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
                     "SigningPubKey": "", "Sequence": 102,
                     "Destination": DEST, "Amount": "1000000"}
        batch = {"Account": ACCT, "TransactionType": "Batch",
                 "Flags": C.BATCH_MODE_ALL_OR_NOTHING, "Fee": "40",
                 "Sequence": 100, "LastLedgerSequence": 999999,
                 "RawTransactions": [{"RawTransaction": inner_offer},
                                     {"RawTransaction": inner_pay}]}
        policy = json.loads(C.POLICY_PATH.read_text())
        tracker = C.SpentTracker()
        asks = [{"TakerGets": xrp_amt(100),
                 "TakerPays": iou(FUZZY_HEX, ISSUER_A, "1000")}]
        bids = [{"TakerGets": iou(FUZZY_HEX, ISSUER_A, "1000"),
                 "TakerPays": xrp_amt(100)}]
        denials = S.check_batch_policy(batch, policy, tracker,
                                       BookClient(asks, bids), snap)
        self.assertFalse(any("exactly-approved pair" in d
                             for d in denials), denials)
        # Remove the pair (new snapshot): the same batch is denied.
        code, lines = C.pairs_propose("remove", "FUZZY/XRP")
        code, lines = C.pairs_approve(self.hash_from(lines))
        self.assertEqual(code, 0, lines)
        snap2 = self.snapshot()
        denials = S.check_batch_policy(batch, policy, tracker,
                                       BookClient(asks, bids), snap2)
        self.assertTrue(any("exactly-approved pair" in d
                            for d in denials), denials)


class NoInternalWriters(PairsCase):
    """Spec §13 test 33 / decision D8: no internal writer of the
    pairs state exists outside the ceremony. (The full grep
    evidence is in the build report; this is the executable core.)"""

    def test_33_no_internal_pair_writers(self):
        import re
        trade_src = (BIN / "xrpl-trade").read_text()
        sign_src = (BIN / "xrpl-sign").read_text()
        common_src = (BIN / "xrpl_common.py").read_text()
        # Neither CLI writes approved.json or the commit record.
        write_pat = re.compile(
            r"(APPROVED_PATH|pairs_commit_path|approved\.json)\S*"
            r"\.(write_text|write_bytes)|"
            r"_durable_write_(bytes|json)\(\s*(APPROVED_PATH|"
            r"pairs_commit_path)")
        self.assertIsNone(write_pat.search(trade_src))
        self.assertIsNone(write_pat.search(sign_src))
        # In xrpl_common the ONLY durable write to APPROVED_PATH is
        # the ceremony's phase-2 replacement inside pairs_approve.
        hits = [m.start() for m in re.finditer(
            r"_durable_write_bytes\(APPROVED_PATH", common_src)]
        self.assertEqual(len(hits), 1)
        approve_start = common_src.index("def pairs_approve")
        recover_start = common_src.index("def pairs_recover")
        self.assertTrue(approve_start < hits[0] < recover_start)
        # And the commit record is written only through its one
        # helper.
        self.assertNotIn("pairs-commit.json", trade_src)
        self.assertNotIn("pairs-commit.json", sign_src)


class FixRound1(PairsCase):
    """SOL package review of candidate d9752dd — fix round 1.
    Tests 35-40 map to the verdict's five findings (finding 1 -> 35,
    finding 2 -> 36, finding 3 -> 37, finding 4 -> 38/39,
    finding 5 -> 40). Test 35 also carries the fix-round-2
    extension (SOL verdict 8): ceremony refusal of the U$D alias
    pair at both add and approve."""

    HEX_USD = "5553440000000000000000000000000000000000"

    def test_35_signer_wire_identity_and_d9_refusal(self):
        # Finding 1 (P1): the signer derives a TRANSACTION amount's
        # wire identity with the SDK's conversion directly — a
        # standard code with permitted punctuation (U$D) keeps its
        # standard-layout wire, NOT the alias converter's hex160 form.
        from xrpl.core.binarycodec.types.currency import Currency
        amt = iou("U$D", ISSUER_A, "5")
        self.assertEqual(
            C.amount_wire_asset(amt),
            (Currency.from_value("U$D").to_hex().upper(), ISSUER_A))
        self.assertEqual(C.amount_wire_asset(amt)[0],
                         "0000000000000000000000005524440000000000")
        self.assertNotEqual(C.amount_wire_asset(amt)[0],
                            C.currency_wire_bytes("U$D"))
        # Fix round 2 (SOL verdict 8): the CEREMONY refuses the
        # "U$D" alias pair at BOTH steps. The wire asset the
        # builder produces from the alias is nonstandard with a
        # 3-char display — the exact asset the signer refusal
        # below denies — and spec §6.1 requires refusal during
        # the ceremony. (Fix round 1 applied the D9 check at add
        # only to explicit hex input, so the ceremony committed
        # this pair and advanced the epoch before the signer
        # refused it.)
        self.write_approved(BASE_PAIRS)
        self.snapshot()  # genesis: the committed record exists
        before_approved = self.approved_bytes()
        before_commit = C.pairs_commit_path().read_bytes()
        # Step 1: pairs add refuses and records nothing.
        code, lines = self.propose_add(name="U$D/XRP", base="U$D")
        self.assertEqual(code, 1, lines)
        self.assertIn("D9", "\n".join(lines))
        self.assertFalse(
            C.pairs_pending_dir().exists()
            and list(C.pairs_pending_dir().glob("*.json")))
        self.assertEqual(self.approved_bytes(), before_approved)
        self.assertEqual(C.pairs_commit_path().read_bytes(),
                         before_commit)
        # Step 2: a pending change constructed directly (bypassing
        # add — a valid USD/XRP propose whose record is rewritten
        # to the U$D pair and renamed to its recomputed hash) is
        # refused at pairs approve; the committed file AND the
        # commit record (epoch/revision) stay byte-for-byte
        # unchanged.
        code, lines = self.propose_add()
        h = self.hash_from(lines)
        rec_path = C.pairs_pending_dir() / f"{h}.json"
        rec = json.loads(rec_path.read_text())
        rec["stored_key"] = "U$D/XRP"
        rec["entry"]["base"] = "U$D"
        new_h = C._pairs_change_hash(rec)
        rec_path.unlink()
        (C.pairs_pending_dir() / f"{new_h}.json").write_text(
            json.dumps(rec, indent=2, sort_keys=True) + "\n")
        code, lines = C.pairs_approve(new_h)
        self.assertEqual(code, 1, lines)
        self.assertIn("D9", "\n".join(lines))
        self.assertEqual(self.approved_bytes(), before_approved)
        self.assertEqual(C.pairs_commit_path().read_bytes(),
                         before_commit)
        # The signer-side assertions from fix round 1 stand as
        # built, against a stored "U$D" pair written directly (a
        # grandfathered or hand-edited file can still hold one):
        # an offer BUILT from it carries the hex160 currency, so
        # pair membership passes — but the D9 signer refusal
        # denies it: the asset is nonstandard and displays as
        # exactly 3 chars.
        stored = dict(BASE_PAIRS)
        stored["U$D/XRP"] = {"base": "U$D", "base_issuer": ISSUER_A,
                             "quote": "XRP", "quote_issuer": None}
        self.write_approved(stored)
        snap = self.snapshot()
        built = iou(C.pair_currency_value("U$D"), ISSUER_A, "10")
        offer = self.offer_tx(xrp_amt(5), built)
        denials = S._allowlist_denials(offer, snap)
        self.assertTrue(any("D9" in d for d in denials), denials)
        self.assertFalse(any("exactly-approved pair" in d
                             for d in denials), denials)
        # The same offer carrying the literal "U$D" code trades the
        # standard-layout asset — a DIFFERENT asset from the stored
        # pair's, so the pair gate itself denies it.
        offer2 = self.offer_tx(xrp_amt(5), iou("U$D", ISSUER_A, "10"))
        denials2 = S._allowlist_denials(offer2, snap)
        self.assertTrue(any("exactly-approved pair" in d
                            for d in denials2), denials2)
        # A grandfathered display-colliding hex pair: membership
        # passes on wire identity; the D9 refusal still denies, in
        # the standalone check AND as a Batch inner.
        self.write_approved({
            "HUSD/XRP": {"base": self.HEX_USD,
                         "base_issuer": ISSUER_A,
                         "quote": "XRP", "quote_issuer": None}})
        snap = self.snapshot()
        offer = self.offer_tx(xrp_amt(5),
                              iou(self.HEX_USD, ISSUER_A, "10"))
        denials = S._allowlist_denials(offer, snap)
        self.assertTrue(any("D9" in d for d in denials), denials)
        self.assertFalse(any("exactly-approved pair" in d
                             for d in denials), denials)
        inner = {"Account": ACCT, "TransactionType": "OfferCreate",
                 "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
                 "SigningPubKey": "", "Sequence": 101,
                 "TakerGets": iou(self.HEX_USD, ISSUER_A, "10"),
                 "TakerPays": xrp_amt(5),
                 "Expiration": int(time.time())
                 - C.RIPPLE_EPOCH + 3600}
        inner_pay = {"Account": ACCT, "TransactionType": "Payment",
                     "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
                     "SigningPubKey": "", "Sequence": 102,
                     "Destination": DEST, "Amount": "1000000"}
        batch = {"Account": ACCT, "TransactionType": "Batch",
                 "Flags": C.BATCH_MODE_ALL_OR_NOTHING, "Fee": "40",
                 "Sequence": 100, "LastLedgerSequence": 999999,
                 "RawTransactions": [{"RawTransaction": inner},
                                     {"RawTransaction": inner_pay}]}
        policy = json.loads(C.POLICY_PATH.read_text())
        policy["spend_limits"]["USD"] = {
            "per_tx": "1000000", "per_day": "1000000"}
        asks = [{"TakerGets": xrp_amt(100),
                 "TakerPays": iou(self.HEX_USD, ISSUER_A, "1000")}]
        bids = [{"TakerGets": iou(self.HEX_USD, ISSUER_A, "1000"),
                 "TakerPays": xrp_amt(100)}]
        denials = S.check_batch_policy(batch, policy,
                                       C.SpentTracker(),
                                       BookClient(asks, bids), snap)
        self.assertTrue(any("D9" in d for d in denials), denials)
        # Funded book amounts compare by WIRE identity: a funded
        # field naming the same asset in its other representation
        # (the standard wire written out as 40-hex) counts; a funded
        # field naming a different asset counts as zero.
        offer = {"TakerGets": iou("U$D", ISSUER_A, "100"),
                 "taker_gets_funded": iou(
                     "0000000000000000000000005524440000000000",
                     ISSUER_A, "40")}
        self.assertEqual(S._funded_leg(offer, "TakerGets"),
                         Decimal(40))
        offer = {"TakerGets": iou("U$D", ISSUER_A, "100"),
                 "taker_gets_funded": iou("USD", ISSUER_A, "40")}
        self.assertEqual(S._funded_leg(offer, "TakerGets"),
                         Decimal(0))

    def test_36_recovery_rejects_stale_generation(self):
        # Finding 2 (P1): a well-formed pending record whose pending
        # revision/epoch are NOT the committed values plus one is
        # rejected by recovery, and BOTH state files are left
        # byte-for-byte untouched.
        self.write_approved(BASE_PAIRS)
        snap = self.snapshot()  # genesis: committed rev/epoch bound
        rec = self.commit_record()
        digest = snap["sha256"]
        for stale in ("epoch", "revision"):
            with self.subTest(stale=stale):
                pend = {"digest": digest,
                        "revision": rec["revision"] + 1,
                        "epoch": rec["epoch"] + 1}
                pend[stale] = rec[stale]  # stale: not committed + 1
                forged = {"schema": C.PAIRS_COMMIT_SCHEMA,
                          "status": "pending",
                          "digest": rec["digest"],
                          "revision": rec["revision"],
                          "epoch": rec["epoch"], "pending": pend}
                path = C.pairs_commit_path()
                path.write_text(json.dumps(forged, indent=2,
                                           sort_keys=True) + "\n")
                os.chmod(path, 0o600)
                before_commit = path.read_bytes()
                before_approved = self.approved_bytes()
                code, lines = C.pairs_recover()
                self.assertEqual(code, 1, lines)
                self.assertIn("plus one", "\n".join(lines))
                self.assertEqual(path.read_bytes(), before_commit)
                self.assertEqual(self.approved_bytes(),
                                 before_approved)
                # The strict snapshot path refuses it too.
                with self.assertRaises(C.PairsError):
                    C.load_approved_snapshot()
                self.assertEqual(path.read_bytes(), before_commit)
                self.assertEqual(self.approved_bytes(),
                                 before_approved)

    def test_37_durable_write_creates_temp_owner_only(self):
        # Finding 3 (P2): the durable writer creates the temp file
        # with mode 0600 BEFORE the first write. Observed at the
        # file's first fsync (the write boundary): under a permissive
        # umask, a create-then-chmod writer would still show the
        # umask default there; a born-0600 file shows 0600.
        target = self.tmp / "durable-target.json"
        seen = {}
        real_fsync = os.fsync
        real_umask = os.umask(0o022)

        def fsync_spy(fd):
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode):
                seen.setdefault("modes", []).append(
                    stat.S_IMODE(st.st_mode))
            return real_fsync(fd)

        try:
            os.fsync = fsync_spy
            digest = C._durable_write_bytes(target, b'{"x": 1}\n')
        finally:
            os.fsync = real_fsync
            os.umask(real_umask)
        self.assertEqual(seen.get("modes"), [0o600])
        self.assertEqual(digest, sha256_hex(b'{"x": 1}\n'))
        self.assertEqual(target.read_bytes(), b'{"x": 1}\n')
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
        # A stale temp from a crashed write does not wedge the
        # writer: the next durable write clears it and succeeds.
        stale = self.tmp / "durable-target.json.tmp"
        stale.write_bytes(b"torn")
        C._durable_write_bytes(target, b'{"x": 2}\n')
        self.assertEqual(target.read_bytes(), b'{"x": 2}\n')
        self.assertFalse(stale.exists())

    def test_38_audit_binding_from_structured_fields(self):
        # Finding 4a (P2): the §7 audited-binding baseline is read
        # from the audit event's dedicated pairs_after fields, never
        # by searching free-form note text — the notes also contain
        # operator-supplied pair text.
        self.write_approved(BASE_PAIRS)
        snap = self.snapshot()  # genesis event (structured fields)
        # A forged state-bearing event whose NOTE names a different
        # binding, and whose structured fields are malformed: both
        # are ignored, the baseline stays the genesis state, and the
        # listing shows no divergence note.
        forged = {"ts": int(time.time()), "action": "pairs_applied",
                  "proposal_hash": None, "tx_hash": None,
                  "network": "local", "account": "-",
                  "result": "applied",
                  "note": ("pair=EVIL after_digest=" + "0" * 64
                           + " after_revision=99 after_epoch=99"),
                  "pairs_after": {"digest": "0" * 64,
                                  "revision": "99", "epoch": 99}}
        with C.AUDIT_PATH.open("a") as f:
            f.write(json.dumps(forged) + "\n")
        self.assertEqual(
            C._pairs_audit_baseline(),
            (snap["sha256"], snap["revision"], snap["epoch"]))
        code, lines = C.pairs_list()
        self.assertEqual(code, 0)
        self.assertNotIn(C.PAIRS_DIVERGENCE_NOTE, lines)
        self.assertNotIn(C.PAIRS_RECORD_DIVERGENCE_NOTE, lines)
        # A state-bearing event with VALID structured fields does
        # move the baseline — the mechanism itself still works, and
        # the divergence note follows from the field comparison.
        moved = dict(forged)
        moved["note"] = "operator text, no binding here"
        moved["pairs_after"] = {"digest": "1" * 64, "revision": 7,
                                "epoch": 3}
        with C.AUDIT_PATH.open("a") as f:
            f.write(json.dumps(moved) + "\n")
        self.assertEqual(C._pairs_audit_baseline(), ("1" * 64, 7, 3))
        code, lines = C.pairs_list()
        self.assertIn(C.PAIRS_DIVERGENCE_NOTE, lines)

    def test_39_list_escapes_every_rendered_line(self):
        # Finding 4b (P2): a stored key carrying control characters
        # renders ESCAPED in every list output line — the entry lines
        # and the warning lines alike (the warnings interpolate raw
        # keys).
        pairs = {
            # The lowercase 'm' makes this key differ from its lookup
            # form, so the lookup-form warning names it raw.
            "EVIL\x1b[31m/XRP": {
                "base": "USD", "base_issuer": ISSUER_A,
                "quote": "XRP", "quote_issuer": None},
            # A lookup-form key whose currency is unusable, so the
            # unusable-currency warning names it raw.
            "BAD\x1bKEY/XRP": {
                "base": "Z" * 40, "base_issuer": ISSUER_A,
                "quote": "XRP", "quote_issuer": None},
        }
        self.write_approved(pairs)
        code, lines = C.pairs_list()
        self.assertEqual(code, 0)
        for ln in lines:
            self.assertNotIn("\x1b", ln)
        joined = "\n".join(lines)
        self.assertIn("\\x1b", joined)
        # Both warnings actually fired — the escaping is not vacuous.
        self.assertIn("not in lookup form", joined)
        self.assertIn("unusable currency", joined)

    def test_40_quote_and_plan_trade_ignore_pair_state(self):
        # Finding 5 (P2): quote and plan-trade with directly supplied
        # assets never load the proposer snapshot and never write
        # pairs state — they succeed while approved.json is malformed
        # and while the commit record is missing. The --pair path is
        # a read-only lookup (no genesis write either).
        asks = [{"TakerGets": iou(FUZZY_HEX, ISSUER_A, "100"),
                 "TakerPays": xrp_amt(10)}]
        bids = [{"TakerGets": xrp_amt(10),
                 "TakerPays": iou(FUZZY_HEX, ISSUER_A, "100")}]
        cfg = {"network": "testnet", "address": ACCT}
        direct = SimpleNamespace(
            pair=None, base="FUZZY", base_issuer=ISSUER_A,
            quote="XRP", quote_issuer=None, limit=5,
            amount="10", price="0.1", side="buy")
        # Malformed approved.json; no commit record; no audit log.
        C.APPROVED_PATH.write_bytes(b"{not json at all")
        os.chmod(C.APPROVED_PATH, 0o600)
        before = self.approved_bytes()
        self.assertFalse(C.pairs_commit_path().exists())
        buf = io.StringIO()
        with redirect_stdout(buf):
            T.cmd_quote(direct, cfg, BookClient(asks, bids))
        self.assertIn("FUZZY/XRP asks", buf.getvalue())
        buf = io.StringIO()
        with redirect_stdout(buf):
            T.cmd_plan_trade(direct, cfg, BookClient(asks, bids))
        self.assertIn("plan: buy", buf.getvalue())
        # No pairs-state writes of any kind: no genesis record, no
        # genesis audit event, the malformed file untouched.
        self.assertFalse(C.pairs_commit_path().exists())
        self.assertFalse(C.AUDIT_PATH.exists())
        self.assertEqual(self.approved_bytes(), before)
        # The --pair path resolves read-only against a valid file —
        # and still creates no commit record.
        self.write_approved(BASE_PAIRS)
        by_pair = SimpleNamespace(
            pair="FUZZY/XRP", base=None, base_issuer=None,
            quote=None, quote_issuer=None, limit=5,
            amount="10", price="0.1", side="buy")
        buf = io.StringIO()
        with redirect_stdout(buf):
            T.cmd_quote(by_pair, cfg, BookClient(asks, bids))
        self.assertIn("FUZZY/XRP asks", buf.getvalue())
        buf = io.StringIO()
        with redirect_stdout(buf):
            T.cmd_plan_trade(by_pair, cfg, BookClient(asks, bids))
        self.assertIn("plan: buy", buf.getvalue())
        self.assertFalse(C.pairs_commit_path().exists())
        self.assertFalse(C.AUDIT_PATH.exists())


if __name__ == "__main__":
    unittest.main()
