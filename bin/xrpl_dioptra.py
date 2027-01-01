#!/usr/bin/env python3
"""xrpl_dioptra — optional Dioptra token risk lines for trade proposals.

OFF by default. Set DIOPTRA_CHECK=1 to add Dioptra's daily token risk
snapshot next to the existing xrpl.to safety lines on buy, sell and
trustline proposals. Nothing changes unless the operator opts in.

Data source: https://dioptraxrpl.com/tokens/index.json — a free, public,
daily snapshot of about 200 XRPL tokens (risk index 0-100, band, top
reasons). No key, no wallet, no payment. If DIOPTRA_API_KEY is also
set, each leg is read live from the paid report instead (see below).

Security posture (same as the xrpl.to checks):
  - Read-only GET. Never signs, never submits, never reads a seed.
  - Pure stdlib (urllib) — no new dependencies.
  - Advisory and fail-open: a network error, bad JSON, or a token that is
    not in the snapshot prints an "unavailable" / "not covered" line and
    the proposal proceeds. It never blocks.
  - The snapshot is cached in memory for CACHE_SECONDS so a session that
    builds several proposals downloads it once.
  - Attribution: lines that show Dioptra data name Dioptra as the source.

Environment:
  DIOPTRA_CHECK=1            enable (also "true", "yes", "on")
  DIOPTRA_INDEX_URL=<url>    override the snapshot URL (tests, mirrors)
  DIOPTRA_API_KEY=<key>      optional prepaid key (https://dioptraxrpl.com/keys/).
                             When set, each leg is read live from
                             GET https://api.dioptraxrpl.com/v1/token/report
                             ($0.02 per call, sent as the X-API-Key header)
                             instead of the daily snapshot. On any error
                             (401, 402, network) the snapshot is used, with
                             a note. The key is never printed.
  DIOPTRA_API_URL=<url>      override the live API base URL (tests)
"""

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

INDEX_URL = "https://dioptraxrpl.com/tokens/index.json"
USER_AGENT = "xrpl-muse-skill (+https://github.com/terramike/xrpl-muse-skill)"
ATTRIBUTION = "Data by Dioptra (https://dioptraxrpl.com/tokens/)"
API_BASE = "https://api.dioptraxrpl.com"
LIVE_ATTRIBUTION = "Data by Dioptra (https://dioptraxrpl.com)"
TIMEOUT_SECONDS = 8
CACHE_SECONDS = 600
WARN_BANDS = ("elevated", "high", "severe")

_cache = {"at": 0.0, "url": None, "tokens": None}
_live_cache = {}  # (currency, issuer) -> (time, report); live reads cost credit


def enabled():
    """True when DIOPTRA_CHECK is set to 1/true/yes/on."""
    return os.environ.get("DIOPTRA_CHECK", "").strip().lower() in (
        "1", "true", "yes", "on")


def _index_url():
    return os.environ.get("DIOPTRA_INDEX_URL") or INDEX_URL


def _fetch_index(url, timeout=TIMEOUT_SECONDS):
    """GET the snapshot. Returns the token list, or None on any failure."""
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:  # noqa: BLE001 — fail-open by design
        return None
    tokens = data.get("tokens") if isinstance(data, dict) else None
    return tokens if isinstance(tokens, list) else None


def load_index(now=None):
    """Snapshot token list (cached), or None if unavailable."""
    now = time.time() if now is None else now
    url = _index_url()
    if (_cache["tokens"] is not None and _cache["url"] == url
            and now - _cache["at"] < CACHE_SECONDS):
        return _cache["tokens"]
    tokens = _fetch_index(url)
    if tokens is None:
        return None
    _cache.update(at=now, url=url, tokens=tokens)
    return tokens


def _hex_currency(code):
    """XRPL currency as a 40-char uppercase hex code, or None."""
    if not isinstance(code, str) or not code:
        return None
    if len(code) == 40:
        try:
            int(code, 16)
        except ValueError:
            return None
        return code.upper()
    raw = code.encode("ascii", "ignore")
    if not raw or len(raw) > 20:
        return None
    return raw.hex().upper().ljust(40, "0")


def find_token(tokens, currency, issuer):
    """Entry matching currency + issuer (code, name or hex), or None."""
    want = _hex_currency(currency)
    for t in tokens:
        if not isinstance(t, dict) or t.get("issuer") != issuer:
            continue
        if currency in (t.get("code"), t.get("currency")):
            return t
        if want and _hex_currency(t.get("currency")) == want:
            return t
    return None


def _short(issuer):
    return f"{issuer[:8]}…" if isinstance(issuer, str) else "?"


def format_token_lines(currency, issuer, tokens):
    """Proposal-ready Dioptra lines for one IOU leg. Never raises."""
    label = f"dioptra [{currency}.{_short(issuer)}]:"
    if tokens is None:
        return [label,
                "  ⚠️  Dioptra snapshot UNAVAILABLE (network error) — "
                "treat as UNKNOWN, not clean.",
                f"  {ATTRIBUTION}"]
    t = find_token(tokens, currency, issuer)
    if t is None:
        return [label,
                "  not in Dioptra's daily snapshot (about 200 tokens) — "
                "no reading, not a clean result.",
                f"  {ATTRIBUTION}"]
    idx, band = t.get("risk_index"), str(t.get("band") or "unknown")
    mark = "⚠️  " if band in WARN_BANDS else ""
    as_of = str(t.get("as_of") or "")[:10]
    lines = [label,
             f"  {mark}risk index {idx}/100 ({band}), daily snapshot"
             + (f" of {as_of}" if as_of else "")]
    reading = t.get("reading") if isinstance(t.get("reading"), dict) else {}
    reasons = reading.get("reasons") or []
    for r in reasons[:2]:
        finding = r.get("finding") if isinstance(r, dict) else None
        if finding:
            lines.append(f"  - {finding}")
    if t.get("url"):
        lines.append(f"  details: {t['url']}")
    lines.append(f"  {ATTRIBUTION}")
    return lines


# ---------------------------------------------------------------------------
# optional live mode (prepaid key)
# ---------------------------------------------------------------------------

def _api_key():
    return (os.environ.get("DIOPTRA_API_KEY") or "").strip() or None


def _fetch_live(currency, issuer, key, timeout=TIMEOUT_SECONDS):
    """GET /v1/token/report with the prepaid key.

    Returns (report, None) on success, or (None, reason) on any failure.
    The key is sent only in the X-API-Key header and never logged.
    """
    base = os.environ.get("DIOPTRA_API_URL") or API_BASE
    url = base.rstrip("/") + "/v1/token/report?" + urllib.parse.urlencode(
        {"currency": currency, "issuer": issuer})
    req = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT, "Accept": "application/json",
        "X-API-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception:  # noqa: BLE001 — fail-open by design
        return None, "network error"
    if not isinstance(data, dict) or not isinstance(data.get("reading"), dict):
        return None, "unexpected response"
    return data, None


def live_report(currency, issuer, now=None):
    """Live report for one token (cached 10 minutes), or (None, reason).

    Returns (None, None) when no key is configured.
    """
    key = _api_key()
    if not key:
        return None, None
    now = time.time() if now is None else now
    hit = _live_cache.get((currency, issuer))
    if hit and now - hit[0] < CACHE_SECONDS:
        return hit[1], None
    data, err = _fetch_live(currency, issuer, key)
    if data is not None:
        _live_cache[(currency, issuer)] = (now, data)
    return data, err


def format_live_lines(currency, issuer, report):
    """Proposal-ready lines from a live report. Never raises."""
    label = f"dioptra [{currency}.{_short(issuer)}]:"
    reading = report.get("reading") or {}
    idx, band = reading.get("risk_index"), str(reading.get("band") or "unknown")
    mark = "⚠️  " if band in WARN_BANDS else ""
    ledger = (report.get("proof") or {}).get("ledger_index")
    lines = [label,
             f"  {mark}risk index {idx}/100 ({band}), live reading"
             + (f" at ledger {ledger}" if ledger else "")]
    verdict = reading.get("decision") or reading.get("verdict") or report.get("decision")
    if verdict:
        lines.append(f"  verdict: {verdict}")
    for d in (report.get("drivers") or [])[:2]:
        finding = d.get("finding") if isinstance(d, dict) else None
        if finding:
            lines.append(f"  - {finding}")
    proof = report.get("proof") or {}
    if proof.get("reading_id"):
        sig = str(proof.get("signature") or "")
        lines.append(f"  signed reading {proof['reading_id']}"
                     + (f", signature {sig[:16]}…" if sig else ""))
    lines.append(f"  {LIVE_ATTRIBUTION}")
    return lines


def leg_lines(currency, issuer, tokens_loader):
    """Lines for one IOU leg: live when a key is set, else the snapshot."""
    report, err = live_report(currency, issuer)
    if report is not None:
        return format_live_lines(currency, issuer, report)
    lines = format_token_lines(currency, issuer, tokens_loader())
    if err:
        lines.insert(1, f"  live Dioptra reading unavailable ({err}); "
                        "showing the daily snapshot instead.")
    return lines


def check_pair_legs(base, base_issuer, quote, quote_issuer):
    """Dioptra lines for every non-XRP leg of a trade pair. Never raises."""
    if not enabled():
        return []
    legs = [(c, i) for c, i in ((base, base_issuer), (quote, quote_issuer))
            if i]
    if not legs:
        return []
    try:
        lines = []
        for ccy, iss in legs:
            lines.extend(leg_lines(ccy, iss, load_index))
        return lines
    except Exception:  # noqa: BLE001 — advisory only
        return ["  ⚠️  Dioptra check errored — treat as UNKNOWN, not clean."]


def check_token(currency, issuer):
    """Dioptra lines for one token (trustline proposals). Never raises."""
    if not enabled() or not issuer or currency == "XRP":
        return []
    return check_pair_legs(currency, issuer, "XRP", None)
