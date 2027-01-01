#!/usr/bin/env python3
"""Optional Dioptra lines — no network (the snapshot fetch is stubbed).
Run: python3 tests/test_dioptra.py
"""
import importlib.util
import os
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

BIN = Path(__file__).resolve().parent.parent / "bin"
sys.path.insert(0, str(BIN))


def load(path, as_name):
    loader = SourceFileLoader(as_name, str(path))
    spec = importlib.util.spec_from_loader(as_name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[as_name] = mod
    loader.exec_module(mod)
    return mod


D = load(BIN / "xrpl_dioptra.py", "xrpl_dioptra")
PASS = []


def check(name, cond):
    PASS.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + name)


FCX = "rwSgqza9DUzr8oPDkJz8xUbPbaxAyoeLus"
RLUSD_ISSUER = "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De"
SNAPSHOT = [
    {"code": "FCX", "currency": "FCX", "issuer": FCX, "risk_index": 60,
     "band": "high", "as_of": "2027-01-01T17:04:31Z",
     "url": "https://dioptraxrpl.com/tokens/fcx-" + FCX + "/",
     "reading": {"reasons": [
         {"finding": "At the $1,000 reference size the modelled slippage is 99.2%."},
         {"finding": "Second reason."},
         {"finding": "Third reason, not shown."}]}},
    {"code": "RLUSD", "currency": "524C555344000000000000000000000000000000",
     "issuer": RLUSD_ISSUER, "risk_index": 6, "band": "low",
     "as_of": "2027-01-01T16:25:00Z", "reading": {"reasons": []}},
]

calls = []


def stub(tokens):
    def fake(url, timeout=D.TIMEOUT_SECONDS):
        calls.append(url)
        return tokens
    D._fetch_index = fake
    D._cache.update(at=0.0, url=None, tokens=None)


# 1. off by default
os.environ.pop("DIOPTRA_CHECK", None)
stub(SNAPSHOT)
check("off by default: no lines, no fetch",
      D.check_pair_legs("XRP", None, "FCX", FCX) == [] and calls == [])

# 2. enabled: high band is marked, reasons limited to two
os.environ["DIOPTRA_CHECK"] = "1"
lines = D.check_pair_legs("XRP", None, "FCX", FCX)
text = "\n".join(lines)
check("enabled: FCX shows 60/100 (high) with a warning mark",
      "risk index 60/100 (high)" in text and "⚠️" in text)
check("enabled: at most two reasons",
      "Second reason." in text and "Third reason" not in text)
check("enabled: attribution present", D.ATTRIBUTION in text)

# 3. cache: second call does not fetch again
n = len(calls)
D.check_pair_legs("FCX", FCX, "XRP", None)
check("snapshot cached between proposals", len(calls) == n)

# 4. low band, hex currency in snapshot matched from a name
text = "\n".join(D.check_token("RLUSD", RLUSD_ISSUER))
check("RLUSD matched by name against hex currency, low band unmarked",
      "risk index 6/100 (low)" in text and "⚠️" not in text)

# 5. token not covered
text = "\n".join(D.check_token("ZZZ", FCX))
check("uncovered token says no reading, not clean",
      "not in Dioptra's daily snapshot" in text and "not a clean" in text)

# 6. issuer must match
check("same code, different issuer is not matched",
      D.find_token(SNAPSHOT, "FCX", RLUSD_ISSUER) is None)

# 7. snapshot unavailable
stub(None)
text = "\n".join(D.check_pair_legs("XRP", None, "FCX", FCX))
check("unavailable snapshot -> UNKNOWN line, never raises",
      "UNAVAILABLE" in text and "UNKNOWN" in text)

# 8. XRP-only pair has nothing to check
stub(SNAPSHOT)
check("XRP/XRP legs produce no lines",
      D.check_pair_legs("XRP", None, "XRP", None) == [])

# 9. wiring into xrpl-trade safety_lines
trade = load(BIN / "xrpl-trade", "xrpl_trade_dioptra_test")
trade.xrpl_to = SimpleNamespace(check_pair_legs=lambda *a: ["  stub line"])
os.environ.pop("DIOPTRA_CHECK", None)
args = SimpleNamespace(no_safety=False)
check("trade: default keeps xrpl.to lines only",
      trade.safety_lines(args, "XRP", None, "FCX", FCX) == ["  stub line"])
os.environ["DIOPTRA_CHECK"] = "1"
out = trade.safety_lines(args, "XRP", None, "FCX", FCX)
check("trade: enabled appends Dioptra lines after xrpl.to lines",
      out[0] == "  stub line" and any("dioptra [FCX." in ln for ln in out))
check("trade: --no-safety skips Dioptra too",
      trade.safety_lines(SimpleNamespace(no_safety=True), "XRP", None,
                         "FCX", FCX) == [])
trade.xrpl_to = None
out = trade.safety_lines(args, "XRP", None, "FCX", FCX)
check("trade: missing xrpl_to module still shows Dioptra when enabled",
      any("dioptra [FCX." in ln for ln in out))
trade.xrpl_dioptra = SimpleNamespace(
    check_pair_legs=lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
out = trade.safety_lines(args, "XRP", None, "FCX", FCX)
check("trade: Dioptra raising -> UNKNOWN line, never raises",
      any("Dioptra check errored" in ln for ln in out))


# 10. live mode (DIOPTRA_API_KEY) ---------------------------------------------
os.environ.pop("DIOPTRA_API_KEY", None)
LIVE = {
    "reading": {"risk_index": 60, "band": "high"},
    "drivers": [{"finding": "Live reason one."}, {"finding": "Live reason two."},
                 {"finding": "Live reason three, not shown."}],
    "proof": {"reading_id": "abc-123", "signature": "S" * 40, "ledger_index": 109390627},
}
live_calls = []


def live_stub(result):
    def fake(currency, issuer, key, timeout=D.TIMEOUT_SECONDS):
        live_calls.append((currency, issuer, key == "test-key"))
        return result
    D._fetch_live = fake
    D._live_cache.clear()


os.environ["DIOPTRA_CHECK"] = "1"
stub(SNAPSHOT)
live_stub((LIVE, None))
text = "\n".join(D.check_pair_legs("XRP", None, "FCX", FCX))
check("no key: snapshot mode, live endpoint not called",
      "daily snapshot" in text and live_calls == [])

os.environ["DIOPTRA_API_KEY"] = "test-key"
lines = D.check_pair_legs("XRP", None, "FCX", FCX)
text = "\n".join(lines)
check("key set: live reading shown with risk index and band",
      "risk index 60/100 (high), live reading at ledger 109390627" in text)
check("key set: top two live reasons",
      "Live reason two." in text and "Live reason three" not in text)
check("key set: signed reading id and signature prefix",
      "signed reading abc-123" in text and "S" * 16 in text and "S" * 17 not in text)
check("key set: key sent, and key never printed", live_calls and live_calls[0][2] and "test-key" not in text)
n = len(live_calls)
D.check_pair_legs("FCX", FCX, "XRP", None)
check("live reading cached between proposals", len(live_calls) == n)

for reason in ("HTTP 401", "HTTP 402", "network error"):
    live_stub((None, reason))
    text = "\n".join(D.check_pair_legs("XRP", None, "FCX", FCX))
    check(f"live {reason}: falls back to snapshot with a note",
          f"live Dioptra reading unavailable ({reason})" in text
          and "risk index 60/100 (high), daily snapshot" in text)

live_stub((None, "HTTP 402"))
stub(None)
text = "\n".join(D.check_pair_legs("XRP", None, "FCX", FCX))
check("live fails and snapshot unavailable: UNKNOWN, never raises",
      "live Dioptra reading unavailable" in text and "UNAVAILABLE" in text)

os.environ.pop("DIOPTRA_API_KEY", None)
os.environ.pop("DIOPTRA_CHECK", None)
live_calls.clear()
D.check_pair_legs("XRP", None, "FCX", FCX)
check("check disabled: key alone does nothing", live_calls == [])

print(f"\n{sum(PASS)}/{len(PASS)} passed")
sys.exit(0 if all(PASS) else 1)
