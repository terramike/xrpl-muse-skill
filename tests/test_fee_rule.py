#!/usr/bin/env python3
"""Standalone fee rule tests — fee-estimation fix (design note
2026-12-07; §9 decisions locked by Mike the same day). No network.
Run: python3 tests/test_fee_rule.py

The standalone proposer must never use xrpl-py's autofill fee:
autofill derives it from the `fee` RPC's median_fee, a statistic
polluted by other people's high-fee traffic (2026-11-25: base/open
10 drops, median 5000, autofill returned 5985). The rule instead:
the proposer issues its own fee RPC and sets
Fee = 2 x max(open_ledger_fee, base_fee), whole drops, median never
read; the cap comes from the bound profile's policy (refuse — never
clamp — above it; stop if unobtainable); a failed or garbage fee
RPC stops the proposal with no fallback. --fee is an exact override
(bounded by base_fee below, the cap and --max-fee above; still
requires a working fee RPC); --max-fee is a pure ceiling.
"""
import argparse
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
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
T = load(BIN / "xrpl-trade", "xrpl_trade_fee")

ACCT = "rMVqSsFX3XtpzMe2bdm4XT3q75SiUyajqg"   # testnet fixture (address only)
DEST = "rKUVHUxMZigZZihAyYBxByrFn7Cm4m6xAb"   # testnet fixture (address only)

# The 2026-11-25 incident shape: base/open at 10, median polluted to
# 5000 — autofill returned 5985 from exactly this answer.
POLLUTED = {"base_fee": "10", "open_ledger_fee": "10",
            "median_fee": "5000", "minimum_fee": "10"}


class Resp:
    def __init__(self, result, ok=True):
        self.result = result
        self._ok = ok

    def is_successful(self):
        return self._ok


class TrackingDict(dict):
    """A dict that records every key read through __getitem__, so a
    test can prove median_fee was never read."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.accessed = []

    def __getitem__(self, k):
        self.accessed.append(k)
        return super().__getitem__(k)


class FeeClient:
    """Answers only the Fee request, with a recorded drops shape
    (or raises, simulating a down fee RPC)."""

    def __init__(self, drops=None, exc=None):
        self.drops = drops
        self.exc = exc

    def request(self, req):
        from xrpl.models.requests import Fee as FeeReq
        if isinstance(req, FeeReq):
            if self.exc is not None:
                raise self.exc
            return Resp({"drops": self.drops})
        raise AssertionError(f"unexpected request {req!r}")


class FilledTx:
    """What the stubbed autofill returns. Emulates xrpl-py 5.2.0
    faithfully: a transaction that already carries a fee KEEPS it
    (autofill computes a fee only when none is set); a transaction
    with no fee comes back carrying the polluted median-derived
    autofill fee 5985. If propose() ever stops presetting the rule
    fee before autofill, 5985 survives and these tests fail."""

    def __init__(self, fee=None):
        self._fee = fee

    def to_xrpl(self):
        return {"Account": ACCT, "TransactionType": "Payment",
                "Destination": DEST, "Amount": "1000000",
                "Fee": self._fee if self._fee is not None else "5985",
                "Sequence": 100,
                "LastLedgerSequence": 2000, "SigningPubKey": ""}


import dataclasses


@dataclasses.dataclass(frozen=True)
class StubTx:
    """A minimal stand-in for an xrpl-py transaction model: carries
    the builder-set account and a settable-by-replace fee, exactly
    the two things propose() touches before autofill."""

    fee: str = None

    def to_dict(self):
        return {"account": ACCT}


class RuleMath(unittest.TestCase):
    def test_ten_ten_gives_twenty(self):
        self.assertEqual(C.standalone_fee_drops("10", "10"), 20)

    def test_open_above_base(self):
        self.assertEqual(C.standalone_fee_drops("12", "10"), 24)

    def test_base_floors_via_max(self):
        self.assertEqual(C.standalone_fee_drops("8", "10"), 20)

    def test_fractional_inputs_round_up(self):
        self.assertEqual(C.standalone_fee_drops("10.5", "10"), 21)

    def test_int_inputs(self):
        self.assertEqual(C.standalone_fee_drops(10, 10), 20)

    def test_ceiling_boundary_accepted(self):
        self.assertEqual(C.standalone_fee_drops("100000", "10"), 200000)


class RuleInputRefusals(unittest.TestCase):
    def test_garbage_inputs_raise(self):
        for bad in (None, True, "abc", "", "0", "-5", "100001",
                    "2000000000"):
            with self.assertRaises(C.FeeInputError, msg=f"open={bad!r}"):
                C.standalone_fee_drops(bad, "10")
            with self.assertRaises(C.FeeInputError, msg=f"base={bad!r}"):
                C.standalone_fee_drops("10", bad)


class ProposeFee(unittest.TestCase):
    """propose() end-to-end with a stubbed autofill, a recorded fee
    RPC, and a captured save_proposal."""

    def run_propose(self, tmp, drops=POLLUTED, exc=None, cap=1000,
                    policy_exists=True, action="send", **fee_kw):
        ppath = Path(tmp) / "policy.json"
        if policy_exists:
            body = {} if cap is None else {"max_fee_drops": cap}
            ppath.write_text(json.dumps(body))
        tracked = TrackingDict(drops) if drops is not None else None
        client = FeeClient(drops=tracked, exc=exc)
        self.saved = []
        self.out = ""
        old = (T.autofill, C.resolve_proposal_profile, C.save_proposal)
        T.autofill = lambda tx, client_: FilledTx(fee=tx.fee)
        C.resolve_proposal_profile = lambda net, acct, act: (
            "adhoc-testnet", {"policy_path": str(ppath)}, ppath,
            "d" * 64)

        def fake_save(txd, network, account, act, profile=None,
                      policy_sha256=None):
            self.saved.append(dict(txd))
            return "h" * 64, Path(tmp) / "prop.json"

        C.save_proposal = fake_save
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                h = T.propose(StubTx(), client, {"network": "testnet"},
                              action, ["amount:   1 XRP"], **fee_kw)
        finally:
            self.out = buf.getvalue()
            (T.autofill, C.resolve_proposal_profile,
             C.save_proposal) = old
        return h, tracked

    def test_polluted_median_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            _h, tracked = self.run_propose(tmp)
            # The polluted autofill fee (5985) never survives; the
            # saved — hash-bound — proposal carries the rule fee.
            self.assertEqual(self.saved[0]["Fee"], "20")
            self.assertNotIn("median_fee", tracked.accessed)
            self.assertIn("fee rule: 2 x max(open 10, base 10) = 20 "
                          "drops", self.out)
            self.assertIn("fee:      0.000020 XRP", self.out)

    def test_median_variation_no_effect(self):
        for median in ("10", "5000", "500000"):
            with tempfile.TemporaryDirectory() as tmp:
                drops = dict(POLLUTED, median_fee=median)
                self.run_propose(tmp, drops=drops)
                self.assertEqual(self.saved[0]["Fee"], "20",
                                 msg=f"median {median}")

    def test_fee_rpc_down_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, exc=RuntimeError("down"))
            self.assertEqual(self.saved, [])

    def test_fee_rpc_garbage_refuses(self):
        garbage = [
            None,                                        # no drops
            {},                                          # missing both
            {"base_fee": "10"},                          # missing open
            {"open_ledger_fee": "10"},                   # missing base
            {"open_ledger_fee": "abc", "base_fee": "10"},
            {"open_ledger_fee": "0", "base_fee": "10"},
            {"open_ledger_fee": "-5", "base_fee": "10"},
            {"open_ledger_fee": "2000000000", "base_fee": "10"},
        ]
        for drops in garbage:
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(SystemExit, msg=f"drops={drops!r}"):
                    self.run_propose(tmp, drops=drops)
                self.assertEqual(self.saved, [])

    def test_rule_fee_above_cap_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, cap=15)  # rule fee is 20
            self.assertEqual(self.saved, [])

    def test_missing_policy_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, policy_exists=False)
            self.assertEqual(self.saved, [])

    def test_missing_cap_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, cap=None)  # policy without the cap
            self.assertEqual(self.saved, [])

    def test_cap_follows_the_bound_profile(self):
        # open/base 60 -> rule fee 120: fine under the main cap
        # (1000), refused under the giveaway cap (100) — the cap is
        # resolved from the profile the action binds to.
        drops = {"base_fee": "60", "open_ledger_fee": "60"}
        with tempfile.TemporaryDirectory() as tmp:
            self.run_propose(tmp, drops=drops, cap=1000, action="send")
            self.assertEqual(self.saved[0]["Fee"], "120")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, drops=drops, cap=100,
                                 action=C.GIFT_ACTION)
            self.assertEqual(self.saved, [])

    def test_max_fee_ceiling_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, max_fee=15)  # rule fee is 20
            self.assertEqual(self.saved, [])

    def test_max_fee_never_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.run_propose(tmp, max_fee=25)
            self.assertEqual(self.saved[0]["Fee"], "20")

    def test_fee_override_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.run_propose(tmp, fee_override=12)
            self.assertEqual(self.saved[0]["Fee"], "12")
            self.assertIn("--fee override 12 drops", self.out)
            self.assertIn("rule fee would be 20", self.out)

    def test_fee_override_below_base_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, fee_override=5)  # base fee is 10
            self.assertEqual(self.saved, [])

    def test_fee_override_above_cap_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, fee_override=2000)  # cap is 1000
            self.assertEqual(self.saved, [])

    def test_fee_override_max_fee_conflict_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, fee_override=30, max_fee=25)
            self.assertEqual(self.saved, [])

    def test_fee_override_still_needs_fee_rpc(self):
        # Locked decision 4: --fee is not an escape hatch — a down
        # fee RPC stops the proposal even with an explicit fee.
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                self.run_propose(tmp, exc=RuntimeError("down"),
                                 fee_override=12)
            self.assertEqual(self.saved, [])


class DualChannelClient:
    """A client speaking BOTH channels the normal path uses: the
    sync .request the skill's own code calls, and the async
    ._request_impl the xrpl-py SDK's autofill awaits internally.
    Every request is recorded with its channel, and Fee answers come
    from a queue — one entry per Fee request actually made — so a
    test can prove exactly how many fee quotes were consumed and
    which answer the bound fee came from."""

    def __init__(self, fee_answers):
        self.fee_answers = list(fee_answers)
        self.calls = []            # (channel, request-type-name)
        self.network_id = None     # autofill sets these from
        self.build_version = None  # ServerInfo, like the real client

    def _answer(self, req):
        from xrpl.models.requests import (
            AccountInfo as AIReq, Fee as FeeReq, Ledger as LedgerReq,
            ServerInfo as SIReq)
        if isinstance(req, FeeReq):
            return {"drops": self.fee_answers.pop(0)}
        if isinstance(req, AIReq):
            return {"account_data": {"Account": ACCT, "Sequence": 100,
                                     "Balance": "100000000"}}
        if isinstance(req, LedgerReq):
            return {"ledger_index": 2000,
                    "ledger": {"closed": True}, "validated": True}
        if isinstance(req, SIReq):
            return {"info": {"build_version": "2.4.0", "network_id": 1,
                             "validated_ledger": {"seq": 2000}}}
        raise AssertionError(f"unexpected request {req!r}")

    def request(self, req):
        self.calls.append(("skill", type(req).__name__))
        return Resp(self._answer(req))

    async def _request_impl(self, req, timeout=None):
        self.calls.append(("sdk", type(req).__name__))
        return Resp(self._answer(req))

    def fee_calls(self):
        return [c for c in self.calls if c[1] == "Fee"]


class RealSdkProposePath(unittest.TestCase):
    """Fix round 1, F4: the NORMAL propose() path with the REAL
    xrpl-py 5.2.0 autofill (nothing stubbed but the RPC transport,
    the profile resolver, and save_proposal's disk write). The fee
    must be validated and SET before autofill runs, so the bound fee
    comes from the single validated quote and the SDK never issues a
    fee request of its own."""

    def run_real_propose(self, tmp, fee_answers):
        from xrpl.models.transactions import Payment
        ppath = Path(tmp) / "policy.json"
        ppath.write_text(json.dumps({"max_fee_drops": 1000}))
        client = DualChannelClient(fee_answers)
        self.saved = []
        old = (C.resolve_proposal_profile, C.save_proposal)
        C.resolve_proposal_profile = lambda net, acct, act: (
            "adhoc-testnet", {"policy_path": str(ppath)}, ppath,
            "d" * 64)

        def fake_save(txd, network, account, act, profile=None,
                      policy_sha256=None):
            self.saved.append(dict(txd))
            return "h" * 64, Path(tmp) / "prop.json"

        C.save_proposal = fake_save
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                tx = Payment(account=ACCT, destination=DEST,
                             amount="1000000")
                T.propose(tx, client, {"network": "testnet"}, "send",
                          ["amount:   1 XRP"])
        finally:
            (C.resolve_proposal_profile, C.save_proposal) = old
        return client

    def test_one_validated_quote_feeds_the_bound_fee(self):
        with tempfile.TemporaryDirectory() as tmp:
            # First (and only) fee answer: the polluted incident
            # shape — rule fee 2 x max(10, 10) = 20. A second answer
            # (50/50 -> rule 200) sits in the queue: if anything in
            # the path consults the fee RPC twice, or autofill's own
            # quote leaks in, the bound fee or the call record shows
            # it.
            client = self.run_real_propose(tmp, [
                dict(POLLUTED),
                {"base_fee": "50", "open_ledger_fee": "50",
                 "median_fee": "50", "minimum_fee": "10"},
            ])
            self.assertEqual(self.saved[0]["Fee"], "20")
            # autofill still filled the remaining fields.
            self.assertEqual(self.saved[0]["Sequence"], 100)
            self.assertEqual(self.saved[0]["LastLedgerSequence"], 2020)
            # Exactly ONE fee quote was consumed, by the proposer's
            # own validated request — the SDK made none.
            self.assertEqual(client.fee_calls(), [("skill", "Fee")])
            self.assertEqual(len(client.fee_answers), 1)

    def test_changing_fee_answer_cannot_change_the_bound_fee(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = self.run_real_propose(tmp, [
                {"base_fee": "12", "open_ledger_fee": "12",
                 "median_fee": "9999", "minimum_fee": "10"},
                dict(POLLUTED),
            ])
            self.assertEqual(self.saved[0]["Fee"], "24")
            self.assertEqual(client.fee_calls(), [("skill", "Fee")])


class ParseLevelRefusals(unittest.TestCase):
    def test_positive_drops(self):
        self.assertEqual(T._positive_drops("12"), 12)
        for bad in ("0", "-3", "x", "1.5"):
            with self.assertRaises(argparse.ArgumentTypeError,
                                   msg=f"value {bad!r}"):
                T._positive_drops(bad)


if __name__ == "__main__":
    unittest.main()
