#!/usr/bin/env python3
"""Batch (XLS-56) Phase 1 tests — no network. Run: python3 tests/test_batch.py

Covers spec v0.5 §§3-5: wire-shape validation (mode flags, inner
schema, sequences, counts), the (N + 2) x B fee rule, inner-hash
derivation against the Phase 0 live vector, aggregate spend
accounting, signer parity checks, the §5 outcome taxonomy (fake
client), and batch-aware pending-sweep reconciliation. Plus the
v0.6 closeout items (SOL, 2026-12-04): proposer fee-cap
enforcement (no valid cap obtainable -> no proposal) and
charged-fee retention (tecINSUFF_FEE can charge less than the
specified Fee; retention reads the metadata balance delta).
Plus closeout round 2 (SOL REVISE, 2026-12-04): per-inner
bound-policy allowlist + Batch reservation semantics (finding 1),
verifier evidence strictness (finding 2), recovery durability —
durable Batch marker, audit-input merging, legacy fee-retained
recognition (finding 3), and full-identity rendering + verified
offer effects (finding 4).
Plus closeout round 3 (SOL REVISE, 2026-12-05): saved-record
validation + the verifier's inner-set boundary and tec-only
outer-failure settlement (finding 2), network binding in recovery
— every Batch verified on its saved network, reconstruction
preserves it (finding 3), and OfferCreate effect attribution —
resting/fill matched to this order's account + sequence and to
balance evidence, never to counterparty or expired-offer nodes
(finding 4).
Plus closeout round 4 (SOL REVISE, 2026-12-05): malformed record
FIELDS must never raise — types are validated before membership
tests and set constructions, hash identities compare without
regard to case, and the saved outer hash must match its lookup
key (finding 2); a Batch outcome applies before — and
independently of — the caller network's ledger-height gate in
the sweep (finding 3); issued-currency fill evidence reads the
real RippleState/Balance shape, and a trade with no resting
remainder is a complete fill only when the established exchange
exhausts a side (finding 4).
Plus closeout round 5 (SOL REVISE, 2026-12-06): the offer side
mapping is corrected — the creator SELLS TakerGets and BUYS
TakerPays, so paid is measured in the TakerGets asset and a
COMPLETE fill is established by the amount RECEIVED reaching
the full TakerPays target (it can arrive while paying less than
the full TakerGets); a trade short of that prints its known
amounts with completeness UNCLASSIFIED, never a guessed
"partial". And RippleState matching no longer reads
Balance.issuer — on real records it is the neutral ACCOUNT_ONE;
an issued asset is matched by currency plus the line's
LowLimit/HighLimit endpoint issuers (finding 4). All
RippleState fixtures below carry the real shape.
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from decimal import Decimal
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


C = load(BIN / "xrpl_common.py", "xrpl_common")
T = load(BIN / "xrpl-trade", "xrpl_trade_batch")
S = load(BIN / "xrpl-sign", "xrpl_sign_batch")

ACCT = "rMVqSsFX3XtpzMe2bdm4XT3q75SiUyajqg"   # testnet fixture (address only)
DEST = "rKUVHUxMZigZZihAyYBxByrFn7Cm4m6xAb"   # testnet fixture (address only)


def pay_inner(seq, amount="1000000", dest=DEST, **over):
    inner = {"Account": ACCT, "TransactionType": "Payment",
             "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
             "SigningPubKey": "", "Sequence": seq,
             "Destination": dest, "Amount": amount}
    inner.update(over)
    return inner


def make_batch(inners, seq=100, fee="40", flags=None, **over):
    tx = {"Account": ACCT, "TransactionType": "Batch",
          "Flags": C.BATCH_MODE_ALL_OR_NOTHING if flags is None else flags,
          "Fee": fee, "Sequence": seq, "LastLedgerSequence": 999999,
          "RawTransactions": [{"RawTransaction": i} for i in inners]}
    tx.update(over)
    return tx


def two_payments():
    return make_batch([pay_inner(101), pay_inner(102, "2000000")])


class WireValidation(unittest.TestCase):
    def test_valid_batch_passes(self):
        self.assertEqual(C.validate_batch_wire(two_payments()), [])

    def test_zero_mode_flags_denied(self):
        tx = make_batch([pay_inner(101), pay_inner(102)], flags=0)
        self.assertTrue(any("mode" in p for p in C.validate_batch_wire(tx)))

    def test_until_failure_denied_in_v1(self):
        tx = make_batch([pay_inner(101), pay_inner(102)],
                        flags=C.BATCH_MODE_UNTIL_FAILURE)
        self.assertTrue(C.validate_batch_wire(tx))

    def test_two_mode_flags_denied(self):
        tx = make_batch([pay_inner(101), pay_inner(102)],
                        flags=C.BATCH_MODE_ALL_OR_NOTHING
                        | C.BATCH_MODE_ONLY_ONE)
        self.assertTrue(C.validate_batch_wire(tx))

    def test_inner_count_bounds(self):
        self.assertTrue(C.validate_batch_wire(make_batch([pay_inner(101)])))
        five = [pay_inner(101 + i) for i in range(5)]
        self.assertTrue(C.validate_batch_wire(make_batch(five)))

    def test_nested_batch_denied(self):
        inner = {"Account": ACCT, "TransactionType": "Batch",
                 "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
                 "SigningPubKey": "", "Sequence": 101,
                 "RawTransactions": []}
        self.assertTrue(any("nested" in p
                            for p in C.validate_batch_wire(
                                make_batch([inner, pay_inner(102)]))))

    def test_non_v1_inner_type_denied(self):
        inner = pay_inner(101, TransactionType="TrustSet",
                          LimitAmount={"currency": "USD", "issuer": DEST,
                                       "value": "10"})
        del inner["Destination"], inner["Amount"]
        self.assertTrue(C.validate_batch_wire(
            make_batch([inner, pay_inner(102)])))

    def test_inner_account_mismatch_denied(self):
        bad = pay_inner(102, Account=DEST)
        self.assertTrue(any("Account" in p for p in
                            C.validate_batch_wire(
                                make_batch([pay_inner(101), bad]))))

    def test_inner_fee_must_be_zero(self):
        bad = pay_inner(102, Fee="10")
        self.assertTrue(any("Fee" in p for p in C.validate_batch_wire(
            make_batch([pay_inner(101), bad]))))

    def test_inner_signing_pubkey_must_be_empty(self):
        bad = pay_inner(102, SigningPubKey="ED00")
        self.assertTrue(C.validate_batch_wire(
            make_batch([pay_inner(101), bad])))
        missing = pay_inner(102)
        del missing["SigningPubKey"]
        self.assertTrue(C.validate_batch_wire(
            make_batch([pay_inner(101), missing])))

    def test_inner_flags_exactly_tf_inner(self):
        for flags in (0, C.TF_INNER_BATCH_TXN | 1, 2147483648):
            bad = pay_inner(102, Flags=flags)
            self.assertTrue(C.validate_batch_wire(
                make_batch([pay_inner(101), bad])), f"flags={flags}")

    def test_inner_last_ledger_sequence_denied(self):
        bad = pay_inner(102, LastLedgerSequence=999999)
        self.assertTrue(C.validate_batch_wire(
            make_batch([pay_inner(101), bad])))

    def test_inner_sequence_gap_denied(self):
        tx = make_batch([pay_inner(101), pay_inner(103)])
        self.assertTrue(any("Sequence" in p
                            for p in C.validate_batch_wire(tx)))

    def test_outer_smuggled_fields_denied(self):
        for field in ("BatchSigners", "Signers", "FeePayer",
                      "TicketSequence", "AccountTxnID"):
            tx = two_payments()
            tx[field] = [] if field.endswith("s") else 0
            self.assertTrue(C.validate_batch_wire(tx), field)

    def test_inner_smuggled_fields_denied(self):
        for field in ("Memos", "TicketSequence", "AccountTxnID", "Signers"):
            bad = pay_inner(102, **{field: [] if field != "TicketSequence"
                                    else 0})
            self.assertTrue(C.validate_batch_wire(
                make_batch([pay_inner(101), bad])), field)

    def test_malformed_wrapper_denied(self):
        tx = two_payments()
        tx["RawTransactions"][0] = {"RawTransaction": pay_inner(101),
                                    "Extra": 1}
        self.assertTrue(C.validate_batch_wire(tx))


class FeeRule(unittest.TestCase):
    def test_phase0_values(self):
        self.assertEqual(C.batch_fee_drops(2, "10", "10"), 40)
        self.assertEqual(C.batch_fee_drops(3, "10", "10"), 50)
        self.assertEqual(C.batch_fee_drops(4, "10", "10"), 60)

    def test_base_fee_floor(self):
        self.assertEqual(C.batch_fee_drops(2, "5", "10"), 40)

    def test_fractional_rounds_up(self):
        self.assertEqual(C.batch_fee_drops(2, "10.5", "10"), 42)
        self.assertEqual(C.batch_fee_drops(3, "10.01", "10"), 51)


# Phase 0 Batch A (testnet, ledger 205366): the signed wire's inners and
# their ledger-record hashes — the derivation must reproduce them.
PHASE0_INNERS = [
    {"Account": ACCT, "TransactionType": "Payment", "Fee": "0",
     "Sequence": 205339, "Flags": 1073741824, "SigningPubKey": "",
     "Amount": "2000000", "Destination": DEST},
    {"Account": ACCT, "TransactionType": "Payment", "Fee": "0",
     "Sequence": 205340, "Flags": 1073741824, "SigningPubKey": "",
     "Amount": "3000000", "Destination": DEST},
    {"Account": ACCT, "TransactionType": "Payment", "Fee": "0",
     "Sequence": 205341, "Flags": 1073741824, "SigningPubKey": "",
     "Amount": "4000000", "Destination": DEST},
]
PHASE0_HASHES = [
    "862220C433A3F3A1D079AD6DFB3B3610B706E477680984EA14E5A2B40A70C873",
    "6CE7C0143A022EAA2D8DFEFDCE09137ABB0ED65FF47C3DC356546CA7E1CF4A0D",
    "209062966FBF04E94A9F076529B6D407BC2E993CC976352859FF8993BE7557EB",
]


class HashDerivation(unittest.TestCase):
    def test_phase0_vector(self):
        tx = {"RawTransactions": [{"RawTransaction": i}
                                  for i in PHASE0_INNERS]}
        self.assertEqual(C.derive_inner_hashes(tx), PHASE0_HASHES)


class SpendAccounting(unittest.TestCase):
    def test_batch_spends_total_includes_fee_once(self):
        per_inner, total = C.batch_spends(two_payments())
        self.assertEqual(per_inner[0]["XRP"], Decimal("1"))
        self.assertEqual(per_inner[1]["XRP"], Decimal("2"))
        self.assertEqual(total["XRP"], Decimal("3.00004"))

    def test_tx_spends_batch_branch(self):
        self.assertEqual(C.tx_spends(two_payments())["XRP"],
                         Decimal("3.00004"))

    def _tracker(self, tmp):
        return C.SpentTracker(state_path=Path(tmp) / "state.json",
                              lock_path=Path(tmp) / "state.lock")

    def _policy(self, limits):
        return {"spend_limits": limits}

    def test_check_batch_passes_small(self):
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tracker(tmp)
            per_inner, total = C.batch_spends(two_payments())
            pol = self._policy({"XRP": {"per_tx": "25", "per_day": "100"}})
            self.assertEqual(tr.check_batch(per_inner, total, pol), [])

    def test_check_batch_xrp_aggregate_per_tx(self):
        # Each inner is under the cap; the TOTAL (inners + fee) is not.
        tx = make_batch([pay_inner(101, "20000000"),
                         pay_inner(102, "20000000")], fee="40")
        per_inner, total = C.batch_spends(tx)
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tracker(tmp)
            pol = self._policy({"XRP": {"per_tx": "25", "per_day": "1000"}})
            denials = tr.check_batch(per_inner, total, pol)
            self.assertTrue(any("total" in d for d in denials), denials)

    def test_check_batch_per_inner_token_limit(self):
        iou = {"currency": "TST", "issuer": DEST, "value": "6"}
        tx = make_batch([pay_inner(101, Amount=iou),
                         pay_inner(102, Amount=iou)])
        per_inner, total = C.batch_spends(tx)
        asset = next(k for k in total if k != "XRP")
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tracker(tmp)
            pol = self._policy({"XRP": {"per_tx": "25", "per_day": "100"},
                                asset: {"per_tx": "5", "per_day": "100"}})
            denials = tr.check_batch(per_inner, total, pol)
            self.assertTrue(any("inner #1" in d for d in denials), denials)

    def test_check_batch_unconfigured_asset_fails_closed(self):
        iou = {"currency": "TST", "issuer": DEST, "value": "1"}
        tx = make_batch([pay_inner(101, Amount=iou), pay_inner(102)])
        per_inner, total = C.batch_spends(tx)
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tracker(tmp)
            pol = self._policy({"XRP": {"per_tx": "25", "per_day": "100"}})
            denials = tr.check_batch(per_inner, total, pol)
            self.assertTrue(any("no spend limit" in d for d in denials))

    def test_check_batch_daily_aggregate(self):
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tracker(tmp)
            pol = self._policy({"XRP": {"per_tx": "100", "per_day": "100"}})
            d, rid = tr.try_reserve({"XRP": Decimal("90")}, pol)
            self.assertEqual(d, [])
            tr.bind_reservation(rid, "A" * 64, 1, 1)
            tr.confirm("A" * 64)
            per_inner, total = C.batch_spends(two_payments())
            denials = tr.check_batch(per_inner, total, pol)
            self.assertEqual(denials, [])  # 90 + 3.00004 <= 100
            big = make_batch([pay_inner(101, "20000000"),
                              pay_inner(102, "20000000")], fee="40")
            per_inner, total = C.batch_spends(big)
            denials = tr.check_batch(per_inner, total, pol)
            self.assertTrue(any("24h" in d for d in denials), denials)


class PolicyOptIn(unittest.TestCase):
    def test_batch_supported_but_not_default(self):
        self.assertNotIn("Batch", C.DEFAULT_ALLOWED_TX_TYPES)
        self.assertIn("Batch", C.SUPPORTED_TX_TYPES)

    def test_validate_policy_accepts_explicit_batch(self):
        pol = dict(C.DEFAULT_POLICY)
        pol["allowed_tx_types"] = ["OfferCreate", "OfferCancel",
                                   "Payment", "Batch"]
        C.validate_policy(pol)  # must not raise

    def test_validate_policy_rejects_unknown_type(self):
        pol = dict(C.DEFAULT_POLICY)
        pol["allowed_tx_types"] = ["Payment", "FooBar"]
        with self.assertRaises(C.PolicyError):
            C.validate_policy(pol)

    def test_default_policy_shape_rejects_batch(self):
        problems = C.validate_tx_shape(two_payments(),
                                       C.DEFAULT_ALLOWED_TX_TYPES)
        self.assertTrue(problems)


class EnvelopeAndDescribe(unittest.TestCase):
    def test_envelope_action_binding(self):
        prop = {"action": "batch", "network": "testnet", "account": ACCT}
        C.verify_envelope_invariants(prop, two_payments())  # no raise
        with self.assertRaises(C.ProposalError):
            C.verify_envelope_invariants(
                {"action": "send", "network": "testnet",
                 "account": ACCT}, two_payments())

    def test_describe_renders_inners_in_order(self):
        lines = C.describe_tx(two_payments(), "batch")
        text = "\n".join(lines)
        self.assertIn("inner 1 of 2", text)
        self.assertIn("inner 2 of 2", text)
        self.assertIn("rKUVHUxM", text)  # destination, display-truncated

    def test_describe_unrenderable_inner_raises(self):
        bad = pay_inner(102)
        del bad["Destination"]
        with self.assertRaises(C.ProposalError):
            C.describe_tx(make_batch([pay_inner(101), bad]), "batch")


class ProposerBuilders(unittest.TestCase):
    def test_inner_wire_send(self):
        wire = T._batch_inner_wire(
            {"action": "send", "to": DEST, "amount": "5", "ccy": "XRP"},
            ACCT)
        self.assertEqual(wire["Fee"], "0")
        self.assertEqual(wire["SigningPubKey"], "")
        self.assertEqual(wire["Flags"], C.TF_INNER_BATCH_TXN)
        self.assertEqual(wire["Amount"], "5000000")
        self.assertNotIn("Sequence", wire)
        self.assertNotIn("LastLedgerSequence", wire)

    def test_inner_wire_buy(self):
        wire = T._batch_inner_wire(
            {"action": "buy", "pair": "XRP/RLUSD", "amount": "10",
             "price": "0.9", "expires_in": 3600}, ACCT)
        self.assertEqual(wire["TransactionType"], "OfferCreate")
        self.assertIn("Expiration", wire)
        self.assertEqual(wire["Flags"], C.TF_INNER_BATCH_TXN)

    def test_inner_wire_cancel(self):
        wire = T._batch_inner_wire({"action": "cancel", "seq": 4242}, ACCT)
        self.assertEqual(wire["OfferSequence"], 4242)

    def test_sdk_roundtrip_byte_stable(self):
        from xrpl.models.transactions import Transaction
        tx = two_payments()
        back = Transaction.from_xrpl(tx).to_xrpl()
        back.pop("SigningPubKey", None)
        back.pop("TxnSignature", None)
        self.assertEqual(C.tx_binary(back), C.tx_binary(tx))


# ---- §5 outcome taxonomy with a fake client ----

class Resp:
    def __init__(self, result, ok=True):
        self.result = result
        self._ok = ok

    def is_successful(self):
        return self._ok


OUTER = "B" * 64
IH = ["C" * 64, "D" * 64]


class FakeClient:
    def __init__(self, txs=None, ledger_txs=None, validated=1000,
                 complete="1-2000"):
        self.txs = txs or {}
        self.ledger_txs = ledger_txs or {}
        self.validated = validated
        self.complete = complete

    def request(self, req):
        from xrpl.models.requests import Ledger as LedgerReq
        from xrpl.models.requests import Tx as TxReq
        if isinstance(req, TxReq):
            if req.transaction in self.txs:
                return Resp(self.txs[req.transaction])
            return Resp({"error": "txnNotFound"}, ok=False)
        if isinstance(req, LedgerReq):
            if req.transactions:
                # A real validated-ledger response carries the
                # validation flag; the round-2 verifier requires it
                # before treating the list as complete.
                return Resp({"validated": True,
                             "ledger": {
                                 "ledger_index": req.ledger_index,
                                 "transactions": self.ledger_txs.get(
                                     req.ledger_index, [])}})
            return Resp({"ledger_index": self.validated,
                         "complete_ledgers": self.complete})
        raise AssertionError(f"unexpected request {req!r}")


def outer_rec(result="tesSUCCESS", ledger=500, fee="40"):
    return {"validated": True, "ledger_index": ledger, "Fee": fee,
            "meta": {"TransactionResult": result}}


def inner_rec(ledger=500, parent=OUTER, result="tesSUCCESS"):
    return {"validated": True, "ledger_index": ledger,
            "meta": {"TransactionResult": result, "ParentBatchID": parent}}


class OutcomeTaxonomy(unittest.TestCase):
    def test_success(self):
        client = FakeClient(
            txs={OUTER: outer_rec(), IH[0]: inner_rec(),
                 IH[1]: inner_rec()},
            ledger_txs={500: [OUTER] + IH})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "success")

    def test_rollback_outer_failure(self):
        # Round 2 (finding 2): rollback settles only when the charged
        # fee is known from the record's metadata — so the record
        # carries a balance delta (charged_rec), like a real one.
        rec = charged_rec("tecUNFUNDED_PAYMENT", fee="40",
                          prev="1000000", new="999960")
        client = FakeClient(txs={OUTER: rec})
        status, det = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "rollback")
        self.assertEqual(det["outer_fee"], "40")

    def test_rollback_outer_success_inners_absent(self):
        rec = charged_rec("tesSUCCESS", fee="40", prev="1000000",
                          new="999960")
        client = FakeClient(txs={OUTER: rec},
                            ledger_txs={500: [OUTER]})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "rollback")

    def test_unresolved_wrong_parent(self):
        client = FakeClient(
            txs={OUTER: outer_rec(), IH[0]: inner_rec(parent="E" * 64),
                 IH[1]: inner_rec()},
            ledger_txs={500: [OUTER] + IH})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "unresolved")

    def test_unresolved_outer_unvalidated(self):
        rec = outer_rec()
        rec["validated"] = False
        client = FakeClient(txs={OUTER: rec})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "unresolved")

    def test_not_included_proven(self):
        client = FakeClient(txs={}, validated=1000, complete="1-2000")
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 100, 200)
        self.assertEqual(status, "not_included")

    def test_not_included_via_searched_all(self):
        # Nodes that publish no complete_ledgers: a ledger-scoped
        # lookup over the persisted range reporting searched_all is
        # the §7.2 complete-search evidence.
        class ScopedClient(FakeClient):
            def request(self, req):
                from xrpl.models.requests import Tx as TxReq
                if isinstance(req, TxReq) and req.min_ledger is not None:
                    return Resp({"error": "txnNotFound",
                                 "searched_all": True}, ok=False)
                return super().request(req)

        client = ScopedClient(txs={}, validated=1000, complete="")
        status, det = C.verify_batch_outcome(client, OUTER, IH, 100, 200)
        self.assertEqual(status, "not_included")
        self.assertEqual(det.get("absence"), "searched_all")

    def test_unresolved_when_history_incomplete(self):
        client = FakeClient(txs={}, validated=1000, complete="900-2000")
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 100, 200)
        self.assertEqual(status, "unresolved")

    def test_unresolved_before_last_ledger_passes(self):
        client = FakeClient(txs={}, validated=150, complete="1-2000")
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 100, 200)
        self.assertEqual(status, "unresolved")


class StubClient:
    """Answers AccountInfo with a flagless account (RequireDestTag off)."""

    def request(self, req):
        return Resp({"account_data": {"Flags": 0,
                                      "Account": DEST}})


class SignerBatchPolicy(unittest.TestCase):
    def _policy(self):
        return {
            "network_lock": "testnet",
            "max_fee_drops": 1000,
            "allowed_tx_types": ["OfferCreate", "OfferCancel", "Payment",
                                 "Batch"],
            "spend_limits": {"XRP": {"per_tx": "25", "per_day": "100"}},
            "destination_allowlist": [
                {"address": DEST, "label": "fixture",
                 "destination_tag": None, "added_at": 1}],
            "max_offer_lifetime_seconds": 86400,
        }

    def _tracker(self, tmp):
        return C.SpentTracker(state_path=Path(tmp) / "state.json",
                              lock_path=Path(tmp) / "state.lock")

    def test_valid_batch_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            denials = S.check_batch_policy(two_payments(), self._policy(),
                                           self._tracker(tmp), StubClient())
            self.assertEqual(denials, [])

    def test_fee_over_cap_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            denials = S.check_batch_policy(
                make_batch([pay_inner(101), pay_inner(102)], fee="2000"),
                self._policy(), self._tracker(tmp), StubClient())
            self.assertTrue(any("fee" in d for d in denials), denials)

    def test_wire_problem_short_circuits(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = make_batch([pay_inner(101, Fee="5"), pay_inner(102)])
            denials = S.check_batch_policy(bad, self._policy(),
                                           self._tracker(tmp), StubClient())
            self.assertTrue(denials)
            self.assertTrue(all(d.startswith("Batch wire:")
                                for d in denials), denials)

    def test_offer_inner_without_expiration_denied(self):
        offer = {"Account": ACCT, "TransactionType": "OfferCreate",
                 "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
                 "SigningPubKey": "", "Sequence": 101,
                 "TakerPays": {"currency": "RLUSD",
                               "issuer": "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De",
                               "value": "9"},
                 "TakerGets": "10000000"}
        with tempfile.TemporaryDirectory() as tmp:
            denials = S.check_batch_policy(
                make_batch([offer, pay_inner(102)]), self._policy(),
                self._tracker(tmp), StubClient())
            self.assertTrue(any("Expiration" in d for d in denials),
                            denials)

    def test_malformed_inner_never_crashes_check_policy(self):
        # Regression (found in §7 fixture 6): an inner missing its
        # Amount made the spends measurement throw TypeError. A refusal
        # must be a controlled denial with empty spends.
        bad = pay_inner(101)
        del bad["Amount"]
        tx = make_batch([bad, pay_inner(102)])
        with tempfile.TemporaryDirectory() as tmp:
            denials, spends = S.check_policy(
                {"network": "testnet"}, tx, self._policy(),
                StubClient(), self._tracker(tmp))
            self.assertTrue(denials)
            self.assertEqual(spends, {})

    def test_unallowlisted_destination_denied(self):
        bad = pay_inner(102, dest="rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh")
        with tempfile.TemporaryDirectory() as tmp:
            denials = S.check_batch_policy(
                make_batch([pay_inner(101), bad]), self._policy(),
                self._tracker(tmp), StubClient())
            self.assertTrue(denials)


class SweepBatchReconciliation(unittest.TestCase):
    def _setup(self, tmp):
        tr = C.SpentTracker(state_path=Path(tmp) / "state.json",
                            lock_path=Path(tmp) / "state.lock")
        pol = {"spend_limits": {"XRP": {"per_tx": "25", "per_day": "100"}}}
        per_inner, total = C.batch_spends(two_payments())
        d, rid = tr.try_reserve(total, pol)
        self.assertEqual(d, [])
        tr.bind_reservation(rid, OUTER, 520, 490)
        return tr

    def test_sweep_confirms_successful_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = self._setup(tmp)
                C.save_batch_record({
                    "outer_hash": OUTER, "proposal_hash": "p",
                    "network": "testnet", "account": ACCT,
                    "inner_hashes": IH, "submit_ledger": 490,
                    "last_ledger": 520, "created_at": 1})
                client = FakeClient(
                    txs={OUTER: outer_rec(), IH[0]: inner_rec(),
                         IH[1]: inner_rec()},
                    ledger_txs={500: [OUTER] + IH}, validated=1000)
                tr.sweep_pending(client, client_network="testnet")
                entries = tr._load()["entries"]
                self.assertTrue(entries)
                self.assertTrue(all(e["status"] == "confirmed"
                                    for e in entries), entries)
            finally:
                C.BATCH_RECORDS_DIR = old

    def test_sweep_rollback_retains_fee_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = self._setup(tmp)
                C.save_batch_record({
                    "outer_hash": OUTER, "proposal_hash": "p",
                    "network": "testnet", "account": ACCT,
                    "inner_hashes": IH, "submit_ledger": 490,
                    "last_ledger": 520, "created_at": 1})
                rec = charged_rec("tecUNFUNDED_PAYMENT", fee="40",
                                  prev="1000000", new="999960")
                client = FakeClient(txs={OUTER: rec}, validated=1000)
                tr.sweep_pending(client, client_network="testnet")
                entries = tr._load()["entries"]
                self.assertEqual(len(entries), 1, entries)
                self.assertEqual(entries[0]["asset"], "XRP")
                self.assertEqual(Decimal(entries[0]["amount"]),
                                 Decimal("0.00004"))
                self.assertEqual(entries[0]["status"], "confirmed")
            finally:
                C.BATCH_RECORDS_DIR = old


# ---- v0.6 closeout item 1: proposer fee-cap enforcement ----
# Spec §3 (SOL, 2026-12-04): the proposer must STOP when it cannot
# obtain a valid cap from the bound policy — unreadable, unparseable,
# missing, or invalid max_fee_drops all refuse the proposal. The
# signer's independent cap check is unchanged (SignerBatchPolicy).

class ProposerFeeCap(unittest.TestCase):
    def _cap(self, tmp, content):
        p = Path(tmp) / "policy.json"
        if content is not None:
            p.write_text(content)
        return p

    def test_valid_cap_returned(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._cap(tmp, json.dumps({"max_fee_drops": 1000}))
            self.assertEqual(T._bound_policy_fee_cap(str(p)), 1000)

    def test_unreadable_policy_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._cap(tmp, None)  # never written
            with self.assertRaises(SystemExit):
                T._bound_policy_fee_cap(str(p))

    def test_unparseable_policy_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._cap(tmp, "{not json")
            with self.assertRaises(SystemExit):
                T._bound_policy_fee_cap(str(p))

    def test_missing_cap_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._cap(tmp, json.dumps({"spend_limits": {}}))
            with self.assertRaises(SystemExit):
                T._bound_policy_fee_cap(str(p))

    def test_invalid_caps_refuse(self):
        for bad in ("1000", 0, -5, 40.5, True, None, 10**10):
            with tempfile.TemporaryDirectory() as tmp:
                p = self._cap(tmp, json.dumps({"max_fee_drops": bad}))
                with self.assertRaises(SystemExit, msg=f"cap {bad!r}"):
                    T._bound_policy_fee_cap(str(p))

    # -- cmd_batch end-to-end with a stub client/profile --
    class _Client:
        def request(self, req):
            from xrpl.models.requests import (AccountInfo,
                                              Fee as FeeReq,
                                              Ledger as LedgerReq)
            if isinstance(req, AccountInfo):
                return Resp({"account_data": {"Sequence": 100}})
            if isinstance(req, FeeReq):
                return Resp({"drops": {"open_ledger_fee": "10",
                                       "base_fee": "10"}})
            if isinstance(req, LedgerReq):
                return Resp({"ledger_index": 900})
            raise AssertionError(f"unexpected request {req!r}")

    def _run_batch(self, tmp, policy_content):
        from types import SimpleNamespace
        p = self._cap(tmp, policy_content)
        proposed = []
        old_rpp = C.resolve_proposal_profile
        old_pw = T.propose_wire
        C.resolve_proposal_profile = (
            lambda net, acct, act: ("adhoc-testnet",
                                    {"policy_path": str(p)},
                                    str(p), "d" * 64))
        T.propose_wire = lambda txd, cfg, action, lines, **kw: (
            proposed.append(txd), "h" * 64)[1]
        try:
            args = SimpleNamespace(inner=[
                json.dumps({"action": "send", "to": DEST,
                            "amount": "1", "ccy": "XRP"}),
                json.dumps({"action": "send", "to": DEST,
                            "amount": "2", "ccy": "XRP"})])
            cfg = {"network": "testnet", "address": ACCT}
            T.cmd_batch(args, cfg, self._Client())
        finally:
            C.resolve_proposal_profile = old_rpp
            T.propose_wire = old_pw
        return proposed

    def test_cmd_batch_normal_path_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            proposed = self._run_batch(
                tmp, json.dumps({"max_fee_drops": 1000}))
            self.assertEqual(len(proposed), 1)
            self.assertEqual(proposed[0]["Fee"], "40")  # (2+2) x 10

    def test_cmd_batch_fee_above_cap_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self._run_batch(tmp, json.dumps({"max_fee_drops": 30}))

    def test_cmd_batch_unreadable_policy_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self._run_batch(tmp, None)  # policy file never written

    def test_cmd_batch_missing_cap_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self._run_batch(tmp, json.dumps({"spend_limits": {}}))


# ---- v0.6 closeout item 2 (tec half): charged-fee retention ----
# The retained amount must be the fee ACTUALLY charged — the outer
# account's balance delta in the validated record's metadata — not
# tx_json.Fee (the specified fee). tecINSUFF_FEE charges less.

def charged_rec(result="tecINSUFF_FEE", fee="40", prev="1000000",
                new="999980", ledger=500):
    """A validated outer record (API v2 shape) whose metadata shows
    the account charged prev-new drops against a specified Fee."""
    return {"validated": True, "ledger_index": ledger,
            "tx_json": {"Account": ACCT, "Fee": fee,
                        "TransactionType": "Batch"},
            "meta": {"TransactionResult": result,
                     "AffectedNodes": [{
                         "ModifiedNode": {
                             "LedgerEntryType": "AccountRoot",
                             "FinalFields": {"Account": ACCT,
                                             "Balance": new},
                             "PreviousFields": {"Balance": prev}}}]}}


class ChargedFee(unittest.TestCase):
    def test_charged_fee_from_balance_delta(self):
        self.assertEqual(C.charged_fee_drops(charged_rec()), "20")

    def test_charged_fee_none_without_delta(self):
        self.assertIsNone(C.charged_fee_drops(outer_rec()))
        rec = charged_rec()
        rec["meta"]["AffectedNodes"] = []
        self.assertIsNone(C.charged_fee_drops(rec))

    def test_charged_fee_ignores_other_accounts(self):
        rec = charged_rec()
        node = rec["meta"]["AffectedNodes"][0]["ModifiedNode"]
        node["FinalFields"]["Account"] = DEST
        self.assertIsNone(C.charged_fee_drops(rec))

    def test_outcome_reports_charged_fee(self):
        client = FakeClient(txs={OUTER: charged_rec()})
        status, det = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "rollback")
        self.assertEqual(det["outer_fee"], "40")         # specified
        self.assertEqual(det["outer_fee_charged"], "20")  # charged

    def test_sweep_retains_charged_not_specified(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = SweepBatchReconciliation()._setup(tmp)
                C.save_batch_record({
                    "outer_hash": OUTER, "proposal_hash": "p",
                    "network": "testnet", "account": ACCT,
                    "inner_hashes": IH, "submit_ledger": 490,
                    "last_ledger": 520, "created_at": 1})
                client = FakeClient(txs={OUTER: charged_rec()},
                                    validated=1000)
                tr.sweep_pending(client, client_network="testnet")
                entries = tr._load()["entries"]
                self.assertEqual(len(entries), 1, entries)
                self.assertEqual(entries[0]["asset"], "XRP")
                # 20 drops charged — NOT the 40 specified.
                self.assertEqual(Decimal(entries[0]["amount"]),
                                 Decimal("0.00002"))
                self.assertEqual(entries[0]["status"], "confirmed")
            finally:
                C.BATCH_RECORDS_DIR = old


# ---- closeout round 2 (SOL REVISE, 2026-12-04) ----

def cancel_inner(seq, offer_seq=4242, **over):
    inner = {"Account": ACCT, "TransactionType": "OfferCancel",
             "Flags": C.TF_INNER_BATCH_TXN, "Fee": "0",
             "SigningPubKey": "", "Sequence": seq,
             "OfferSequence": offer_seq}
    inner.update(over)
    return inner


class InnerPolicyAllowlist(unittest.TestCase):
    """Finding 1 (policy half): each inner's type must pass BOTH the
    fixed v1 list (wire validation) AND the bound policy's own
    allowed_tx_types (check_batch_policy)."""

    def _policy(self, types):
        return {
            "network_lock": "testnet",
            "max_fee_drops": 1000,
            "allowed_tx_types": types,
            "spend_limits": {"XRP": {"per_tx": "25", "per_day": "100"}},
            "destination_allowlist": [
                {"address": DEST, "label": "fixture",
                 "destination_tag": None, "added_at": 1}],
            "max_offer_lifetime_seconds": 86400,
        }

    def _tracker(self, tmp):
        return C.SpentTracker(state_path=Path(tmp) / "state.json",
                              lock_path=Path(tmp) / "state.lock")

    def test_inner_type_missing_from_bound_policy_denied(self):
        # OfferCancel IS a v1 inner type — but this policy never
        # opted into it, so the batch is denied.
        pol = self._policy(["OfferCreate", "Payment", "Batch"])
        with tempfile.TemporaryDirectory() as tmp:
            denials = S.check_batch_policy(
                make_batch([cancel_inner(101), pay_inner(102)]), pol,
                self._tracker(tmp), StubClient())
            self.assertTrue(
                any("allowed_tx_types" in d for d in denials), denials)

    def test_payment_inner_missing_from_bound_policy_denied(self):
        pol = self._policy(["OfferCreate", "OfferCancel", "Batch"])
        with tempfile.TemporaryDirectory() as tmp:
            denials = S.check_batch_policy(
                two_payments(), pol, self._tracker(tmp), StubClient())
            self.assertTrue(
                any("allowed_tx_types" in d for d in denials), denials)

    def test_all_inner_types_in_bound_policy_passes(self):
        pol = self._policy(["OfferCreate", "OfferCancel", "Payment",
                            "Batch"])
        with tempfile.TemporaryDirectory() as tmp:
            denials = S.check_batch_policy(
                make_batch([cancel_inner(101), pay_inner(102)]), pol,
                self._tracker(tmp), StubClient())
            self.assertEqual(denials, [])


TST = f"TST.{DEST}"


class BatchReservationSemantics(unittest.TestCase):
    """Finding 1 (reservation half): try_reserve_batch reserves
    atomically with per-inner per-tx limits, the aggregate XRP
    per-tx cap, and aggregate rolling-24h caps. A non-XRP asset's
    per-tx cap is NEVER applied to the batch aggregate."""

    POL = {"spend_limits": {
        "XRP": {"per_tx": "25", "per_day": "100"},
        TST: {"per_tx": "100", "per_day": "1000"}}}

    def _tr(self, tmp):
        return C.SpentTracker(state_path=Path(tmp) / "state.json",
                              lock_path=Path(tmp) / "state.lock")

    def test_aggregate_over_per_tx_non_xrp_still_reserves(self):
        # 2 x 60 TST: each inner passes its own 100 per-tx cap; the
        # 120 aggregate exceeds the per-tx cap ONLY via aggregation,
        # which is not a §4 breach for a non-XRP asset.
        per_inner = [{TST: Decimal(60)}, {TST: Decimal(60)}]
        total = {TST: Decimal(120)}
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tr(tmp)
            self.assertEqual(tr.check_batch(per_inner, total,
                                            self.POL), [])
            denials, rid = tr.try_reserve_batch(per_inner, total,
                                                self.POL)
            self.assertEqual(denials, [])
            self.assertIsNotNone(rid)
            entries = tr._load()["entries"]
            self.assertEqual(len(entries), 1)
            self.assertEqual(Decimal(entries[0]["amount"]),
                             Decimal(120))

    def test_standalone_reserve_semantics_would_deny_that(self):
        # Contrast, for the record: the standalone try_reserve
        # applies the per-tx cap to the aggregate — the divergence
        # SOL flagged. Batches must not use it.
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tr(tmp)
            denials, rid = tr.try_reserve({TST: Decimal(120)},
                                          self.POL)
            self.assertTrue(denials)
            self.assertIsNone(rid)

    def test_per_inner_breach_denied_atomically(self):
        per_inner = [{TST: Decimal(150)}]
        total = {TST: Decimal(150)}
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tr(tmp)
            denials, rid = tr.try_reserve_batch(per_inner, total,
                                                self.POL)
            self.assertTrue(denials)
            self.assertIsNone(rid)
            self.assertEqual(tr._load()["entries"], [])  # atomic

    def test_xrp_aggregate_per_tx_cap_applies(self):
        # Inners 20 + 20 XRP (+ fee in the total) breach the 25 XRP
        # per-tx cap in aggregate — the ONE aggregate per-tx check.
        per_inner = [{"XRP": Decimal(20)}, {"XRP": Decimal(20)}]
        total = {"XRP": Decimal("40.00004")}
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tr(tmp)
            denials, rid = tr.try_reserve_batch(per_inner, total,
                                                self.POL)
            self.assertTrue(any("XRP total spend" in d
                                for d in denials), denials)
            self.assertIsNone(rid)

    def test_rolling_24h_applies_to_aggregate(self):
        pol = {"spend_limits": {
            "XRP": {"per_tx": "25", "per_day": "100"},
            TST: {"per_tx": "100", "per_day": "100"}}}
        per_inner = [{TST: Decimal(60)}, {TST: Decimal(60)}]
        total = {TST: Decimal(120)}
        with tempfile.TemporaryDirectory() as tmp:
            tr = self._tr(tmp)
            denials, rid = tr.try_reserve_batch(per_inner, total, pol)
            self.assertTrue(any("rolling-24h" in d for d in denials),
                            denials)
            self.assertIsNone(rid)


class VerifierStrictness(unittest.TestCase):
    """Finding 2: settlement only on the exact validated ledger with
    a complete transaction list, or a scoped txnNotFound with
    explicit complete-search evidence. Unknown result or unknown
    charged fee -> the hold stays (unresolved)."""

    def _outer_ok(self):
        return charged_rec("tesSUCCESS", fee="40", prev="1000000",
                           new="999960")

    def test_unvalidated_ledger_is_not_complete(self):
        class UnvalClient(FakeClient):
            def request(self, req):
                from xrpl.models.requests import Ledger as LR
                if isinstance(req, LR) and req.transactions:
                    # Successful response, but NO validation flag.
                    return Resp({"ledger": {
                        "ledger_index": req.ledger_index,
                        "transactions": [OUTER]}})
                return super().request(req)

        client = UnvalClient(txs={OUTER: self._outer_ok()})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "unresolved")

    def test_incomplete_tx_list_is_not_complete(self):
        class IncClient(FakeClient):
            def request(self, req):
                from xrpl.models.requests import Ledger as LR
                if isinstance(req, LR) and req.transactions:
                    # Validated, but an entry yields no hash.
                    return Resp({"validated": True, "ledger": {
                        "ledger_index": req.ledger_index,
                        "transactions": [{"metaData": {}}]}})
                return super().request(req)

        client = IncClient(txs={OUTER: self._outer_ok()})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "unresolved")

    def test_missing_transaction_result_is_unresolved(self):
        rec = {"validated": True, "ledger_index": 500, "meta": {}}
        client = FakeClient(txs={OUTER: rec})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "unresolved")

    def test_lookup_error_never_reaches_noninclusion(self):
        class BusyClient(FakeClient):
            def request(self, req):
                from xrpl.models.requests import Tx as TR
                if isinstance(req, TR):
                    return Resp({"error": "tooBusy"}, ok=False)
                return super().request(req)

        # complete_ledgers covers the range — but the lookup error is
        # not txnNotFound, so non-inclusion must NOT be claimed.
        client = BusyClient(txs={}, validated=1000, complete="1-2000")
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 100, 200)
        self.assertEqual(status, "unresolved")

    def test_rollback_unknown_charged_fee_is_unresolved(self):
        # Validated outer failure, but the metadata shows no balance
        # delta: the charged fee is unknown (the supplied Fee cannot
        # establish it) — the hold stays.
        client = FakeClient(txs={OUTER: outer_rec("tecUNFUNDED_PAYMENT")})
        status, det = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "unresolved")
        self.assertIsNone(det["outer_fee_charged"])

    def test_searched_all_counts_only_on_txnnotfound(self):
        class ScopedClient(FakeClient):
            def __init__(self, err, **kw):
                super().__init__(**kw)
                self.err = err

            def request(self, req):
                from xrpl.models.requests import Ledger as LR
                from xrpl.models.requests import Tx as TR
                if isinstance(req, LR) and req.transactions:
                    return Resp({"ledger": {"transactions": []}})
                if isinstance(req, TR) and req.min_ledger is not None:
                    return Resp({"error": self.err,
                                 "searched_all": True}, ok=False)
                return super().request(req)

        # tooBusy + searched_all: NOT complete-search evidence.
        client = ScopedClient("tooBusy", txs={OUTER: self._outer_ok()})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "unresolved")
        # txnNotFound + searched_all: absence proven -> rollback.
        client = ScopedClient("txnNotFound",
                              txs={OUTER: self._outer_ok()})
        status, det = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "rollback")
        self.assertEqual(det["inners"][IH[0]]["absence"], "searched_all")


# Recorded audit lines from the live closeout fixtures (qual sandbox
# audit log, verbatim) — fixture 9 (submission-error path) and
# fixture 10 (fee-only rollback). See the fixture records file.
F9_SIGNED = (r'{"ts": 1796380517, "action": "batch", "proposal_hash": '
             r'"98f4ae559cd59a2a49572bd5d2defdbf8927f4246d19d9356dc451'
             r'417da51a7e", "tx_hash": "99933295D36057294012959B01741'
             r'9B8E52C9D41BA71D4FD59CA78C6B379F8C0", "network": '
             r'"testnet", "account": "rMVqSsFX3XtpzMe2bdm4XT3q75SiUy'
             r'ajqg", "result": "signed", "note": "last_ledger=216867 '
             r'seed_source=env", "spends": {"XRP": "3.000040"}}')
F9_ERROR = (r'{"ts": 1796380518, "action": "batch", "proposal_hash": '
            r'"98f4ae559cd59a2a49572bd5d2defdbf8927f4246d19d9356dc451'
            r'417da51a7e", "tx_hash": "99933295D36057294012959B01741'
            r'9B8E52C9D41BA71D4FD59CA78C6B379F8C0", "network": '
            r'"testnet", "account": "rMVqSsFX3XtpzMe2bdm4XT3q75SiUy'
            r'ajqg", "result": "submit_error", "note": " \u2014 '
            r'reservation HELD pending reconciliation", "spends": '
            r'{"XRP": "3.000040"}}')
F10_SIGNED = (r'{"ts": 1796381544, "action": "batch", "proposal_hash": '
              r'"da68634b2729359770d4ee34a053e31375574cc053dc19740d0'
              r'6bf535e673723", "tx_hash": "E1A676EB9333EBBAFC19E589'
              r'4F51ACA0C7234DE01D101615FF165806C6A0514E", "network": '
              r'"testnet", "account": "rMVqSsFX3XtpzMe2bdm4XT3q75SiUy'
              r'ajqg", "result": "signed", "note": "last_ledger=217191 '
              r'seed_source=env", "spends": {"XRP": "1.000040", '
              r'"TST.rKUVHUxMZigZZihAyYBxByrFn7Cm4m6xAb": "99"}}')
F10_FAILED = (r'{"ts": 1796381550, "action": "batch", "proposal_hash": '
              r'"da68634b2729359770d4ee34a053e31375574cc053dc19740d0'
              r'6bf535e673723", "tx_hash": "E1A676EB9333EBBAFC19E589'
              r'4F51ACA0C7234DE01D101615FF165806C6A0514E", "network": '
              r'"testnet", "account": "rMVqSsFX3XtpzMe2bdm4XT3q75SiUy'
              r'ajqg", "result": "failed:tesSUCCESS", "note": "batch '
              r"rolled back (outer tesSUCCESS); attempted spends "
              r"{'XRP': Decimal('1.000040'), "
              r"'TST.rKUVHUxMZigZZihAyYBxByrFn7Cm4m6xAb': "
              r"Decimal('99')} released, consumed fee 0.000040 XRP "
              r'kept", "spends": {"XRP": "0.000040"}}')
F9_HASH = "99933295D36057294012959B017419B8E52C9D41BA71D4FD59CA78C6B379F8C0"
F10_HASH = "E1A676EB9333EBBAFC19E5894F51ACA0C7234DE01D101615FF165806C6A0514E"


class RecoveryDurability(unittest.TestCase):
    """Finding 3: Batch holds resolve only through Batch evidence;
    audit reconstruction preserves the hold, its inputs, and the
    retained fee."""

    def _rebuild(self, tmp, lines, now):
        audit = Path(tmp) / "audit.log"
        audit.write_text("\n".join(lines) + "\n")
        old = C.AUDIT_PATH
        C.AUDIT_PATH = audit
        try:
            return S._reconstruct_entries_from_audit_log(now)
        finally:
            C.AUDIT_PATH = old

    def test_rebuild_fixture9_hold_and_inputs_survive(self):
        # The submit_error entry (latest) carries NO last_ledger; the
        # signed entry does. Merging across events must preserve it —
        # and the rebuilt hold must stay Batch-owned.
        with tempfile.TemporaryDirectory() as tmp:
            entries, n = self._rebuild(tmp, [F9_SIGNED, F9_ERROR],
                                       now=1796380618)
            self.assertEqual(n, 1)
            self.assertEqual(len(entries), 1, entries)
            e = entries[0]
            self.assertEqual(e["status"], "pending")
            self.assertEqual(e["tx_hash"], F9_HASH)
            self.assertEqual(e["last_ledger"], 216867)
            self.assertEqual(e["batch"], F9_HASH)
            self.assertEqual(Decimal(e["amount"]), Decimal("3.000040"))

    def test_rebuild_fixture10_retained_fee_survives(self):
        # The recorded rollback entry predates the fee-retained:
        # marker fix (its note begins "batch rolled back") — the
        # rebuild must still reconstruct exactly the retained fee.
        with tempfile.TemporaryDirectory() as tmp:
            entries, n = self._rebuild(tmp, [F10_SIGNED, F10_FAILED],
                                       now=1796381650)
            self.assertEqual(len(entries), 1, entries)
            e = entries[0]
            self.assertEqual(e["status"], "confirmed")
            self.assertEqual(e["asset"], "XRP")
            self.assertEqual(Decimal(e["amount"]), Decimal("0.000040"))

    def test_rebuild_new_fee_retained_marker(self):
        line = json.dumps({
            "ts": 1796381550, "action": "batch", "proposal_hash": "p",
            "tx_hash": F10_HASH, "network": "testnet", "account": ACCT,
            "result": "failed:tesSUCCESS",
            "note": "fee-retained: batch rolled back (outer "
                    "tesSUCCESS); attempted spends {} released, "
                    "consumed fee 0.000040 XRP kept",
            "spends": {"XRP": "0.000040"}})
        with tempfile.TemporaryDirectory() as tmp:
            entries, _n = self._rebuild(tmp, [line], now=1796381650)
            self.assertEqual(len(entries), 1, entries)
            self.assertEqual(entries[0]["status"], "confirmed")
            self.assertEqual(Decimal(entries[0]["amount"]),
                             Decimal("0.000040"))

    def _marked_reservation(self, tmp):
        tr = C.SpentTracker(state_path=Path(tmp) / "state.json",
                            lock_path=Path(tmp) / "state.lock")
        pol = {"spend_limits": {"XRP": {"per_tx": "25",
                                        "per_day": "100"}}}
        per_inner, total = C.batch_spends(two_payments())
        d, rid = tr.try_reserve_batch(per_inner, total, pol)
        self.assertEqual(d, [])
        tr.bind_reservation(rid, OUTER, 520, 490)
        # Round 3: the marker carries the bound network, exactly as
        # cmd_sign stamps it from the proposal.
        tr.mark_batch(rid, OUTER, "testnet")
        return tr

    def test_missing_record_never_falls_through_to_standalone(self):
        # No batch record on disk; the node cannot find the outer,
        # and its complete_ledgers COVER the range — standalone
        # reconciliation would release the hold. A Batch-owned hold
        # must stay pending instead.
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = self._marked_reservation(tmp)
                client = FakeClient(txs={}, validated=1000,
                                    complete="1-2000")
                tr.sweep_pending(client, client_network="testnet")
                entries = tr._load()["entries"]
                self.assertTrue(entries)
                self.assertTrue(all(e["status"] == "pending"
                                    for e in entries), entries)
                self.assertFalse(
                    (Path(tmp) / "hidden"
                     / f"batch-{OUTER}.json").exists())
            finally:
                C.BATCH_RECORDS_DIR = old

    def test_missing_record_reconstructed_from_ledger(self):
        # No batch record on disk, but the validated outer IS on the
        # ledger: the sweep rebuilds the record from it and resolves
        # the hold through §5 — confirmed, record re-saved.
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = self._marked_reservation(tmp)
                tx = two_payments()
                ih = C.derive_inner_hashes(tx)
                outer = charged_rec("tesSUCCESS", fee="40",
                                    prev="1000000", new="999960")
                outer["tx_json"] = dict(tx)
                client = FakeClient(
                    txs={OUTER: outer, ih[0]: inner_rec(),
                         ih[1]: inner_rec()},
                    ledger_txs={500: [OUTER] + ih}, validated=1000)
                tr.sweep_pending(client, client_network="testnet")
                entries = tr._load()["entries"]
                self.assertTrue(entries)
                self.assertTrue(all(e["status"] == "confirmed"
                                    for e in entries), entries)
                rec = C.load_batch_record(OUTER)
                self.assertIsNotNone(rec)
                self.assertTrue(rec.get("reconstructed"))
                self.assertEqual(rec["inner_hashes"], ih)
            finally:
                C.BATCH_RECORDS_DIR = old


class FullIdentityAndEffects(unittest.TestCase):
    """Finding 4: Batch approval views show FULL destination and
    issuer identities; §5 verification derives the offer effects and
    the sequence effect from the validated records."""

    def test_batch_render_full_identities(self):
        token_pay = pay_inner(
            101, amount={"currency": "TST", "issuer": DEST,
                         "value": "5"})
        tx = make_batch([token_pay, pay_inner(102)])
        text = "\n".join(C.describe_tx(tx, "batch"))
        self.assertIn(DEST, text)  # full destination AND full issuer
        # Standalone rendering is unchanged (truncated).
        solo = "\n".join(C.describe_tx(pay_inner(101), "send"))
        self.assertNotIn(DEST, solo)

    def test_offer_effects_succeeded_no_deletion(self):
        # Fixture 3c's shape: the cancel inner's record shows NO
        # offer DeletedNode -> "succeeded, no deletion", verbatim.
        outer = charged_rec("tesSUCCESS", fee="40", prev="1000000",
                            new="999960")
        node = outer["meta"]["AffectedNodes"][0]["ModifiedNode"]
        node["PreviousFields"]["Sequence"] = 205385
        node["FinalFields"]["Sequence"] = 205386
        cancel_rec = {
            "validated": True, "ledger_index": 500,
            "tx_json": {"TransactionType": "OfferCancel",
                        "Account": ACCT, "OfferSequence": 205383},
            "meta": {"TransactionResult": "tesSUCCESS",
                     "ParentBatchID": OUTER, "AffectedNodes": []}}
        pay_rec = {
            "validated": True, "ledger_index": 500,
            # API v2 shape: the amount arrives as DeliverMax (the
            # live 3c record's actual shape, round-2 rerun).
            "tx_json": {"TransactionType": "Payment", "Account": ACCT,
                        "Destination": DEST, "DeliverMax": "1000000"},
            "meta": {"TransactionResult": "tesSUCCESS",
                     "ParentBatchID": OUTER, "AffectedNodes": []}}
        client = FakeClient(
            txs={OUTER: outer, IH[0]: cancel_rec, IH[1]: pay_rec},
            ledger_txs={500: [OUTER] + IH})
        status, det = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "success")
        effects = "\n".join(det["offer_effects"])
        self.assertIn("succeeded, no deletion", effects)
        self.assertIn(DEST, effects)  # full destination in the effect
        self.assertEqual(det["sequence_effect"],
                         {"before": 205385, "after": 205386})

    def test_offer_effects_resting_create(self):
        # Round-3 modeling correction: a real inner record carries
        # the inner's Sequence, and the created offer node carries
        # the submitting Account + that Sequence — the attribution
        # keys the round-3 renderer matches on.
        create_rec = {
            "validated": True, "ledger_index": 500,
            "tx_json": {"TransactionType": "OfferCreate",
                        "Account": ACCT, "Sequence": 777,
                        "TakerPays": "1000000",
                        "TakerGets": {"currency": "TST",
                                      "issuer": DEST, "value": "5"}},
            "meta": {"TransactionResult": "tesSUCCESS",
                     "ParentBatchID": OUTER,
                     "AffectedNodes": [{
                         "CreatedNode": {
                             "LedgerEntryType": "Offer",
                             "NewFields": {
                                 "Account": ACCT,
                                 "Sequence": 777,
                                 "TakerPays": "1000000",
                                 "TakerGets": {"currency": "TST",
                                               "issuer": DEST,
                                               "value": "5"}}}}]}}
        outer = charged_rec("tesSUCCESS", fee="40", prev="1000000",
                            new="999960")
        client = FakeClient(
            txs={OUTER: outer, IH[0]: create_rec,
                 IH[1]: inner_rec()},
            ledger_txs={500: [OUTER] + IH})
        status, det = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "success")
        effects = "\n".join(det["offer_effects"])
        self.assertIn("resting", effects)
        self.assertIn(DEST, effects)  # full issuer, untruncated


# ---- closeout round 3 (SOL REVISE, 2026-12-05) ----

class RecordValidation(unittest.TestCase):
    """Finding 2: a saved Batch record is validated before ANY use
    (a file parsing as {} is a MISSING record), and the verifier
    boundary itself requires 2–4 DISTINCT expected inner hashes —
    success over zero inners must be impossible. The outer-failure
    branch settles ONLY a validated tec with a known charge."""

    def _record(self, **over):
        rec = {"outer_hash": OUTER, "proposal_hash": "p",
               "network": "testnet", "account": ACCT,
               "inner_hashes": list(IH), "submit_ledger": 490,
               "last_ledger": 520, "created_at": 1}
        rec.update(over)
        return rec

    def _load_with(self, tmp, raw_text):
        old = C.BATCH_RECORDS_DIR
        C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
        try:
            C.BATCH_RECORDS_DIR.mkdir(parents=True, exist_ok=True)
            (C.BATCH_RECORDS_DIR
             / f"batch-{OUTER}.json").write_text(raw_text)
            return C.load_batch_record(OUTER)
        finally:
            C.BATCH_RECORDS_DIR = old

    def test_empty_object_record_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(self._load_with(tmp, "{}"))

    def test_valid_record_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNotNone(
                self._load_with(tmp, json.dumps(self._record())))

    def test_malformed_records_rejected(self):
        missing_range = self._record()
        del missing_range["last_ledger"]
        bad = [
            self._record(network=None),
            self._record(network="nowhere"),
            self._record(outer_hash="XYZ"),
            self._record(inner_hashes=[]),
            self._record(inner_hashes=IH[:1]),
            self._record(inner_hashes=IH + ["E" * 64, "F" * 64,
                                            "1" * 64]),
            self._record(inner_hashes=[IH[0], IH[0]]),  # duplicates
            self._record(inner_hashes=["nope", IH[1]]),
            self._record(submit_ledger="490"),
            self._record(last_ledger=True),
            missing_range,
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for rec in bad:
                self.assertIsNone(
                    self._load_with(tmp, json.dumps(rec)), rec)

    def _success_client(self):
        return FakeClient(
            txs={OUTER: outer_rec(), IH[0]: inner_rec(),
                 IH[1]: inner_rec()},
            ledger_txs={500: [OUTER] + IH})

    def test_verifier_rejects_degenerate_inner_sets(self):
        # The node would happily "confirm" the outer + inners — the
        # boundary must refuse before any of that matters.
        for ihs in ([], IH[:1], IH + ["E" * 64, "F" * 64, "1" * 64],
                    [IH[0], IH[0]], ["nope", IH[1]], None):
            status, _ = C.verify_batch_outcome(
                self._success_client(), OUTER, ihs, 490, 520)
            self.assertEqual(status, "unresolved", ihs)

    def test_empty_record_file_never_confirms_zero_inners(self):
        # The round-3 reproducer end to end: a record file that
        # parses as {} must not let the sweep confirm the hold over
        # an empty inner list. (Here the ledger's outer is not even
        # a Batch, so reconstruction cannot rescue it either — the
        # hold simply stays.)
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = RecoveryDurability()._marked_reservation(tmp)
                C.BATCH_RECORDS_DIR.mkdir(parents=True, exist_ok=True)
                path = C.BATCH_RECORDS_DIR / f"batch-{OUTER}.json"
                path.write_text("{}")
                client = FakeClient(
                    txs={OUTER: outer_rec(), IH[0]: inner_rec(),
                         IH[1]: inner_rec()},
                    ledger_txs={500: [OUTER] + IH}, validated=1000)
                tr.sweep_pending(client, client_network="testnet")
                entries = tr._load()["entries"]
                self.assertTrue(entries)
                self.assertTrue(all(e["status"] == "pending"
                                    for e in entries), entries)
                self.assertEqual(path.read_text(), "{}")
            finally:
                C.BATCH_RECORDS_DIR = old

    def test_outer_failure_non_tec_stays_unresolved(self):
        # A validated non-tec result with a KNOWN charge still does
        # not settle the outer-failure branch.
        rec = charged_rec("tefPAST_SEQ", fee="40", prev="1000000",
                          new="999960")
        client = FakeClient(txs={OUTER: rec})
        status, _ = C.verify_batch_outcome(client, OUTER, IH, 490, 520)
        self.assertEqual(status, "unresolved")

    def test_outer_failure_tec_unknown_charge_unresolved(self):
        rec = outer_rec("tecINSUFF_FEE")  # no metadata balance delta
        client = FakeClient(txs={OUTER: rec})
        status, det = C.verify_batch_outcome(client, OUTER, IH,
                                             490, 520)
        self.assertEqual(status, "unresolved")
        self.assertIsNone(det["outer_fee_charged"])

    def test_outer_failure_tec_known_charge_rolls_back(self):
        rec = charged_rec("tecINSUFF_FEE", fee="40", prev="1000000",
                          new="999980")
        client = FakeClient(txs={OUTER: rec})
        status, det = C.verify_batch_outcome(client, OUTER, IH,
                                             490, 520)
        self.assertEqual(status, "rollback")
        self.assertEqual(det["outer_fee_charged"], "20")

    # --- round 4: malformed field TYPES must never raise ---

    def test_network_field_wrong_types_never_raise(self):
        # A list/dict in the network field reached the membership
        # test against NETWORKS and raised TypeError; an int was
        # merely wrong. All are malformed records: load returns
        # None (hold preserved), never an exception.
        for bad_net in (["testnet"], {"n": "testnet"}, 7, True):
            with tempfile.TemporaryDirectory() as tmp:
                self.assertIsNone(
                    self._load_with(
                        tmp, json.dumps(self._record(
                            network=bad_net))),
                    bad_net)

    def test_inner_hash_entry_wrong_types_never_raise(self):
        # Unhashable entries (list/dict) reached the verifier's set
        # construction and raised. At BOTH boundaries the outcome
        # must be a preserved hold, not an exception.
        bad_sets = [[["C" * 64], IH[1]], [{"h": IH[0]}, IH[1]],
                    [7, IH[1]], [None, IH[1]], [True, IH[1]]]
        with tempfile.TemporaryDirectory() as tmp:
            for ihs in bad_sets:
                self.assertIsNone(
                    self._load_with(
                        tmp, json.dumps(self._record(
                            inner_hashes=ihs))),
                    ihs)
                status, _ = C.verify_batch_outcome(
                    self._success_client(), OUTER, ihs, 490, 520)
                self.assertEqual(status, "unresolved", ihs)

    def test_mixed_case_duplicates_are_duplicates(self):
        # Hash identities compare without regard to case: the same
        # hash in two cases is a DUPLICATE, at the loader and at
        # the verifier boundary (which must refuse before any RPC).
        dup = [IH[0], IH[0].lower()]
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(
                self._load_with(
                    tmp, json.dumps(self._record(inner_hashes=dup))))
        client = RecordingClient(
            txs={OUTER: outer_rec(), IH[0]: inner_rec(),
                 IH[1]: inner_rec()},
            ledger_txs={500: [OUTER] + IH})
        status, _ = C.verify_batch_outcome(client, OUTER, dup,
                                           490, 520)
        self.assertEqual(status, "unresolved")
        self.assertEqual(client.tx_queries, [])

    def test_saved_outer_hash_must_match_lookup_key(self):
        # A record naming a DIFFERENT outer hash — swapped or
        # misfiled content — is not a record for this Batch.
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(
                self._load_with(
                    tmp, json.dumps(self._record(
                        outer_hash="E" * 64))))
        # Case alone does not break the match.
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNotNone(
                self._load_with(
                    tmp, json.dumps(self._record(
                        outer_hash=OUTER.lower()))))


class RecordingClient(FakeClient):
    """FakeClient that records the hashes it was asked about."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.tx_queries = []

    def request(self, req):
        from xrpl.models.requests import Tx as TxReq
        if isinstance(req, TxReq):
            self.tx_queries.append(req.transaction)
        return super().request(req)


class NetworkBinding(unittest.TestCase):
    """Finding 3: every Batch verification and non-inclusion search
    runs on the network BOUND IN THE SAVED RECORD — the caller's
    current network is never substituted, and reconstruction
    preserves the bound network instead of writing None."""

    def _setup(self, tmp, network):
        tr = C.SpentTracker(state_path=Path(tmp) / "state.json",
                            lock_path=Path(tmp) / "state.lock")
        pol = {"spend_limits": {"XRP": {"per_tx": "25",
                                        "per_day": "100"}}}
        per_inner, total = C.batch_spends(two_payments())
        d, rid = tr.try_reserve(total, pol)
        self.assertEqual(d, [])
        tr.bind_reservation(rid, OUTER, 520, 490)
        C.save_batch_record({
            "outer_hash": OUTER, "proposal_hash": "p",
            "network": network, "account": ACCT,
            "inner_hashes": IH, "submit_ledger": 490,
            "last_ledger": 520, "created_at": 1})
        return tr

    def _success_client(self):
        return RecordingClient(
            txs={OUTER: outer_rec(), IH[0]: inner_rec(),
                 IH[1]: inner_rec()},
            ledger_txs={500: [OUTER] + IH}, validated=1000)

    def _sweep(self, tmp, network, context, factory):
        old = C.BATCH_RECORDS_DIR
        C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
        try:
            tr = self._setup(tmp, network)
            current = RecordingClient(txs={}, validated=1000,
                                      complete="1-2000")
            tr.sweep_pending(current, client_network=context,
                             client_factory=factory)
            return tr, current
        finally:
            C.BATCH_RECORDS_DIR = old

    def test_testnet_batch_verified_on_testnet_from_mainnet(self):
        with tempfile.TemporaryDirectory() as tmp:
            asked = []
            bound = self._success_client()

            def factory(net):
                asked.append(net)
                return {"testnet": bound}.get(net)

            tr, current = self._sweep(tmp, "testnet", "mainnet",
                                      factory)
            self.assertEqual(asked, ["testnet"])
            # The caller's mainnet client was never asked about the
            # Batch — its evidence cannot settle a testnet hold.
            self.assertNotIn(OUTER, current.tx_queries)
            entries = tr._load()["entries"]
            self.assertTrue(all(e["status"] == "confirmed"
                                for e in entries), entries)

    def test_mainnet_batch_verified_on_mainnet_from_testnet(self):
        with tempfile.TemporaryDirectory() as tmp:
            asked = []
            bound = self._success_client()

            def factory(net):
                asked.append(net)
                return {"mainnet": bound}.get(net)

            tr, current = self._sweep(tmp, "mainnet", "testnet",
                                      factory)
            self.assertEqual(asked, ["mainnet"])
            self.assertNotIn(OUTER, current.tx_queries)
            entries = tr._load()["entries"]
            self.assertTrue(all(e["status"] == "confirmed"
                                for e in entries), entries)

    def test_wrong_network_noninclusion_never_releases(self):
        # The caller's mainnet node "proves" non-inclusion (complete
        # coverage, hash absent). The bound testnet node cannot find
        # the Batch either but offers NO complete-search evidence.
        # A search on another network cannot prove non-inclusion:
        # the hold stays.
        with tempfile.TemporaryDirectory() as tmp:
            bound = RecordingClient(txs={}, validated=1000,
                                    complete="")
            tr, _cur = self._sweep(
                tmp, "testnet", "mainnet",
                lambda net: bound if net == "testnet" else None)
            entries = tr._load()["entries"]
            self.assertTrue(entries)
            self.assertTrue(all(e["status"] == "pending"
                                for e in entries), entries)

    def test_bound_network_unavailable_keeps_hold(self):
        with tempfile.TemporaryDirectory() as tmp:
            tr, _cur = self._sweep(tmp, "testnet", "mainnet",
                                   lambda net: None)
            entries = tr._load()["entries"]
            self.assertTrue(entries)
            self.assertTrue(all(e["status"] == "pending"
                                for e in entries), entries)

    def test_undeclared_context_cannot_resolve_batch(self):
        # Fail closed: a caller that does not declare its client's
        # network gets no Batch resolution from that client at all —
        # the sweep must go through the factory for the bound
        # network (here: unavailable) and never silently use the
        # undeclared client for the Batch.
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = self._setup(tmp, "testnet")
                client = self._success_client()
                tr.sweep_pending(client,
                                 client_factory=lambda net: None)
                self.assertNotIn(OUTER, client.tx_queries)
                entries = tr._load()["entries"]
                self.assertTrue(all(e["status"] == "pending"
                                    for e in entries), entries)
            finally:
                C.BATCH_RECORDS_DIR = old

    def test_reconstruction_preserves_bound_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = RecoveryDurability()._marked_reservation(tmp)
                tx = two_payments()
                ih = C.derive_inner_hashes(tx)
                outer = charged_rec("tesSUCCESS", fee="40",
                                    prev="1000000", new="999960")
                outer["tx_json"] = dict(tx)
                client = FakeClient(
                    txs={OUTER: outer, ih[0]: inner_rec(),
                         ih[1]: inner_rec()},
                    ledger_txs={500: [OUTER] + ih}, validated=1000)
                tr.sweep_pending(client, client_network="testnet")
                rec = C.load_batch_record(OUTER)
                self.assertIsNotNone(rec)
                self.assertEqual(rec["network"], "testnet")
                self.assertTrue(rec.get("reconstructed"))
            finally:
                C.BATCH_RECORDS_DIR = old

    def test_reconstruction_without_network_refuses(self):
        tx = two_payments()
        outer = charged_rec("tesSUCCESS", fee="40", prev="1000000",
                            new="999960")
        outer["tx_json"] = dict(tx)
        client = FakeClient(txs={OUTER: outer})
        self.assertIsNone(
            C.reconstruct_batch_record(client, OUTER, 490, 520))
        self.assertIsNone(
            C.reconstruct_batch_record(client, OUTER, 490, 520,
                                       network="nowhere"))

    def test_audit_rebuild_stamps_bound_network(self):
        # The recorded fixture-9 audit lines carry network=testnet;
        # the rebuilt pending entry must carry it as batch_network.
        with tempfile.TemporaryDirectory() as tmp:
            entries, _n = RecoveryDurability()._rebuild(
                tmp, [F9_SIGNED, F9_ERROR], now=1796380618)
            self.assertEqual(len(entries), 1, entries)
            self.assertEqual(entries[0]["batch"], F9_HASH)
            self.assertEqual(entries[0]["batch_network"], "testnet")


class SweepSettlementOrder(unittest.TestCase):
    """Round 4, finding 3: a Batch outcome computed from
    bound-network evidence is applied BEFORE — and independently
    of — the caller context's ledger-height gate. SOL's confirmed
    shape: the bound network returns the validated outer and both
    inners, but the CALLER's validated height is below the Batch's
    LastLedgerSequence; the reservation must still settle (the
    caller's height describes the caller's network, not the
    Batch's). The standalone path keeps its own gate."""

    def test_batch_settles_despite_low_caller_height(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = C.BATCH_RECORDS_DIR
            C.BATCH_RECORDS_DIR = Path(tmp) / "hidden"
            try:
                tr = C.SpentTracker(
                    state_path=Path(tmp) / "state.json",
                    lock_path=Path(tmp) / "state.lock")
                pol = {"spend_limits": {"XRP": {"per_tx": "25",
                                                "per_day": "100"}}}
                _per, total = C.batch_spends(two_payments())
                d, rid = tr.try_reserve(total, pol)
                self.assertEqual(d, [])
                tr.bind_reservation(rid, OUTER, 520, 490)
                C.save_batch_record({
                    "outer_hash": OUTER, "proposal_hash": "p",
                    "network": "testnet", "account": ACCT,
                    "inner_hashes": IH, "submit_ledger": 490,
                    "last_ledger": 520, "created_at": 1})
                # The bound (testnet) node has the complete §5
                # evidence at height 1000.
                bound = FakeClient(
                    txs={OUTER: outer_rec(), IH[0]: inner_rec(),
                         IH[1]: inner_rec()},
                    ledger_txs={500: [OUTER] + IH}, validated=1000)
                # The caller context is mainnet at height 500 —
                # BELOW the Batch's LastLedgerSequence (520).
                caller = FakeClient(txs={}, validated=500,
                                    complete="")
                tr.sweep_pending(
                    caller, client_network="mainnet",
                    client_factory=lambda net: bound
                    if net == "testnet" else None)
                entries = tr._load()["entries"]
                self.assertTrue(entries)
                self.assertTrue(
                    all(e["status"] == "confirmed" for e in entries),
                    entries)
            finally:
                C.BATCH_RECORDS_DIR = old


OTHER_ACCT = "r9e34ga9YxYHYoCe7UtWWpuLjp4iKs3gkB"  # counterparty
ACCOUNT_ONE = "rrrrrrrrrrrrrrrrrrrrBZbvji"  # neutral issuer


def _ripplestate_node(kind, prev_value, new_value, low=ACCT,
                      high=DEST, currency="TST"):
    """A RippleState node in the REAL ledger shape (round 5,
    finding 4): the amount object lives in Balance, whose issuer
    is the neutral ACCOUNT_ONE — never the asset issuer; the
    line's parties are the LowLimit / HighLimit issuers. The
    Balance is stated from the LOW party's side (the low party's
    holding is +value)."""
    limits = {
        "LowLimit": {"currency": currency, "issuer": low,
                     "value": "1000"},
        "HighLimit": {"currency": currency, "issuer": high,
                      "value": "0"}}
    bal = {"currency": currency, "issuer": ACCOUNT_ONE,
           "value": new_value}
    if kind == "CreatedNode":
        fields = dict(limits)
        fields["Balance"] = bal
        return {"CreatedNode": {"LedgerEntryType": "RippleState",
                                "NewFields": fields}}
    if kind == "DeletedNode":
        fields = dict(limits)
        fields["Balance"] = bal
        return {"DeletedNode": {"LedgerEntryType": "RippleState",
                                "FinalFields": fields}}
    fields = dict(limits)
    fields["Balance"] = bal
    return {"ModifiedNode": {
        "LedgerEntryType": "RippleState",
        "FinalFields": fields,
        "PreviousFields": {
            "Balance": {"currency": currency,
                        "issuer": ACCOUNT_ONE,
                        "value": prev_value}}}}


def _offer_node(kind, account, seq, pays="2000000", gets=None):
    if gets is None:
        gets = {"currency": "TST", "issuer": DEST, "value": "10"}
    fields = {"Account": account, "Sequence": seq,
              "TakerPays": pays, "TakerGets": gets}
    if kind == "CreatedNode":
        return {"CreatedNode": {"LedgerEntryType": "Offer",
                                "NewFields": fields}}
    if kind == "ModifiedNode":
        return {"ModifiedNode": {"LedgerEntryType": "Offer",
                                 "FinalFields": fields,
                                 "PreviousFields": {}}}
    return {"DeletedNode": {"LedgerEntryType": "Offer",
                            "FinalFields": fields}}


def _create_inner_rec(nodes, pays="2000000", gets=None, seq=101):
    if gets is None:
        gets = {"currency": "TST", "issuer": DEST, "value": "10"}
    return {"validated": True, "ledger_index": 500,
            "tx_json": {"TransactionType": "OfferCreate",
                        "Account": ACCT, "Sequence": seq,
                        "TakerPays": pays, "TakerGets": gets},
            "meta": {"TransactionResult": "tesSUCCESS",
                     "ParentBatchID": OUTER, "AffectedNodes": nodes}}


class OfferCreateAttribution(unittest.TestCase):
    """Finding 4: an OfferCreate effect is attributed to THIS order
    only — a resting remainder must be an offer node matching the
    submitting account AND the inner's sequence; a fill is reported
    only when the metadata establishes the exchange through the
    account's own balance movement. Counterparty nodes and
    expired/unfunded deletions prove neither. Round 5: the
    creator sells TakerGets and buys TakerPays — completeness is
    the received side reaching the full TakerPays target, and a
    lesser trade prints its amounts with completeness
    unclassified; trust lines are matched by currency plus their
    LowLimit/HighLimit endpoints, never by Balance.issuer."""

    def _effect(self, nodes, **kw):
        outer = charged_rec("tesSUCCESS", fee="40", prev="1000000",
                            new="999960")
        client = FakeClient(
            txs={OUTER: outer,
                 IH[0]: _create_inner_rec(nodes, **kw),
                 IH[1]: inner_rec()},
            ledger_txs={500: [OUTER] + IH})
        status, det = C.verify_batch_outcome(client, OUTER, IH,
                                             490, 520)
        self.assertEqual(status, "success")
        return det["offer_effects"][0]

    def test_counterparty_modified_offer_is_not_partial_fill(self):
        eff = self._effect([_offer_node("ModifiedNode", OTHER_ACCT,
                                        555)])
        self.assertIn("not established", eff)
        self.assertNotIn("partially filled", eff)

    def test_counterparty_deleted_offer_is_not_a_fill(self):
        # Also the expired/unfunded shape: an offer deleted during
        # processing with no exchange to this account.
        eff = self._effect([_offer_node("DeletedNode", OTHER_ACCT,
                                        555)])
        self.assertIn("not established", eff)
        self.assertNotIn("filled immediately", eff)

    def test_expired_deletion_ignored_when_own_offer_rests(self):
        eff = self._effect([
            _offer_node("DeletedNode", OTHER_ACCT, 556),
            _offer_node("CreatedNode", ACCT, 101)])
        self.assertIn("resting — new offer seq 101", eff)

    def test_own_offer_resting_in_full(self):
        eff = self._effect([_offer_node("CreatedNode", ACCT, 101)])
        self.assertIn("resting — new offer seq 101", eff)

    def test_own_offer_wrong_sequence_is_not_resting(self):
        eff = self._effect([_offer_node("CreatedNode", ACCT, 999)])
        self.assertIn("not established", eff)

    def test_partial_fill_resting_remainder(self):
        eff = self._effect([_offer_node("CreatedNode", ACCT, 101,
                                        pays="1000000")])
        self.assertIn("partially filled — resting remainder", eff)

    def test_own_modified_offer_is_resting_remainder(self):
        eff = self._effect([_offer_node("ModifiedNode", ACCT, 101,
                                        pays="1000000")])
        self.assertIn("partially filled — resting remainder", eff)

    def test_genuine_full_fill_from_balance_evidence(self):
        # The counterparty's offer was consumed AND this account
        # RECEIVED the full TakerPays: the default order sells
        # 10 TST (TakerGets) and buys 2 XRP (TakerPays), and the
        # AccountRoot balance rose by the full 2 XRP — the fill
        # is established on the received side (round 5 side
        # mapping; round 4 read this same XRP movement, in the
        # opposite direction, as the amount paid).
        delta = {"ModifiedNode": {
            "LedgerEntryType": "AccountRoot",
            "FinalFields": {"Account": ACCT, "Balance": "3000000"},
            "PreviousFields": {"Balance": "1000000"}}}
        eff = self._effect([_offer_node("DeletedNode", OTHER_ACCT,
                                        555), delta])
        self.assertIn("filled immediately", eff)

    def test_genuine_full_fill_iou_via_ripplestate(self):
        # Receiving TST (IOU) for XRP: this account's trust line
        # against the issuer was created by the trade — the
        # exchange is established even with no AccountRoot balance
        # change. The order sells 2 XRP (TakerGets) and buys 7 TST
        # (TakerPays); the created line gives ACCT (the LOW party,
        # so its holding is +Balance) the full 7 TST received, so
        # the fill is complete on the received side. MODELING
        # CORRECTIONS: round 4 — XRPL records trust lines as
        # RippleState entries whose amount object lives in
        # Balance (the round-3 fixture used a nonexistent
        # "TrustLine" entry type); round 5 — Balance.issuer on a
        # real record is the neutral ACCOUNT_ONE, not the asset
        # issuer (the round-4 fixture put DEST there, masking the
        # matcher), and the sides are the creator's: TakerGets is
        # sold, TakerPays is bought (the round-4 fixture read the
        # line's decrease as the amount paid toward TakerPays).
        rs = _ripplestate_node("CreatedNode", None, "7")
        eff = self._effect(
            [_offer_node("DeletedNode", OTHER_ACCT, 555), rs],
            pays={"currency": "TST", "issuer": DEST, "value": "7"},
            gets="2000000")
        self.assertIn("filled immediately", eff)

    def test_final_check_b_partial_trade_no_remainder_unclassified(
            self):
        # SOL's final offline check B (round 5, finding 4): a
        # PARTIAL trade with NO resting remainder. The default
        # order sells 10 TST (TakerGets) and buys 2 XRP
        # (TakerPays); the metadata establishes 4 TST paid (the
        # RippleState Balance, ACCT the low party: 10 -> 6) and
        # 0.8 XRP received, and NOTHING rests. The TakerPays
        # target was not met, so this is NOT reported as filled;
        # the established amounts print and completeness is left
        # UNCLASSIFIED — round 4 called this shape a "partial
        # fill established", which guesses a classification the
        # received-side test cannot make.
        rs = _ripplestate_node("ModifiedNode", "10", "6")
        delta = {"ModifiedNode": {
            "LedgerEntryType": "AccountRoot",
            "FinalFields": {"Account": ACCT, "Balance": "1800000"},
            "PreviousFields": {"Balance": "1000000"}}}
        eff = self._effect([_offer_node("DeletedNode", OTHER_ACCT,
                                        555), rs, delta])
        self.assertIn("traded", eff)
        self.assertIn("4 TST", eff)
        self.assertIn("0.800000 XRP", eff)
        self.assertIn("no resting remainder", eff)
        self.assertIn("unclassified", eff)
        self.assertNotIn("filled immediately", eff)
        self.assertNotIn("partial fill established", eff)

    def test_partial_trade_iou_side_reports_established_amount(self):
        # Selling 7 TST (TakerGets) for 2 XRP (TakerPays); only
        # 2 TST left the account (the RippleState Balance, ACCT
        # the low party: 10 -> 8, in the real ACCOUNT_ONE shape)
        # and nothing rests; the received side is not established
        # at all. The established PAID amount (2 TST) is what the
        # line reports, with completeness unclassified.
        rs = _ripplestate_node("ModifiedNode", "10", "8")
        eff = self._effect(
            [_offer_node("DeletedNode", OTHER_ACCT, 555), rs],
            pays="2000000",
            gets={"currency": "TST", "issuer": DEST, "value": "7"})
        self.assertIn("traded", eff)
        self.assertIn("2 TST", eff)
        self.assertIn("unclassified", eff)
        self.assertNotIn("filled immediately", eff)
        self.assertNotIn("partial fill established", eff)

    def test_final_check_a_complete_fill_received_target_less_paid(
            self):
        # SOL's final offline check A (round 5, finding 4): a
        # valid offer to sell up to 2 XRP for 10 TST — TakerGets
        # 2 XRP, TakerPays 10 TST. The metadata establishes
        # 1.5 XRP paid (the AccountRoot delta) and the FULL 10 TST
        # received (a trust line created at 10, ACCT the low
        # party, Balance.issuer the neutral ACCOUNT_ONE): the
        # crossing executed at a better price than the limit, so
        # the offer received everything it asked for while paying
        # less than the full TakerGets — a COMPLETE fill. (v4
        # reported this outcome unestablished: its sides were
        # reversed and its matcher read Balance.issuer.)
        delta = {"ModifiedNode": {
            "LedgerEntryType": "AccountRoot",
            "FinalFields": {"Account": ACCT, "Balance": "1500000"},
            "PreviousFields": {"Balance": "3000000"}}}
        rs = _ripplestate_node("CreatedNode", None, "10")
        eff = self._effect(
            [delta, rs],
            pays={"currency": "TST", "issuer": DEST, "value": "10"},
            gets="2000000")
        self.assertIn("filled immediately", eff)
        self.assertIn("1.500000 XRP", eff)
        self.assertIn("10 TST", eff)

    def test_ripplestate_line_with_other_issuer_does_not_match(self):
        # A TST line between this account and a DIFFERENT issuer
        # is not the (TST, DEST) asset: matched by currency plus
        # the line's endpoints, its movement establishes nothing
        # for this order even though the currency matches and the
        # Balance moved to zero.
        rs = _ripplestate_node("ModifiedNode", "10", "0",
                               high=OTHER_ACCT)
        eff = self._effect([rs])
        self.assertIn("not established", eff)
        self.assertNotIn("filled", eff)


if __name__ == "__main__":
    unittest.main(verbosity=2)
