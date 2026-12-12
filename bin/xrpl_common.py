#!/usr/bin/env python3
"""xrpl_common v0.5: shared helpers for xrpl-trade (proposer) and xrpl-sign.

No network, no seeds here — parsing, encoding, hashing, summaries, policy
loading, and the concurrency-safe spend tracker.

v0.3 hardening (see SECURITY.md):
  - Proposals are hash-bound ENVELOPES (format/network/account/action/
    created_at/policy_version/tx_binary). The signer verifies the envelope
    and DERIVES every safety-critical value from the transaction itself —
    stored summaries/metadata are never trusted.
  - Strict transaction-type allowlist + per-type field schemas.
  - Per-asset spend limits and exact-pair allowlist enforcement.
  - Atomic daily-limit reservation (crash/race safe).

v0.4 hardening:
  - True rolling-24h spend window: timestamped entries, not one bucket.
  - Reservations stay PENDING through ambiguous submission outcomes;
    released only on proven failure / proven non-inclusion (sweep_pending).
  - Envelope invariants: account match, action<->type/orientation match,
    required fields, no signature material in unsigned proposals,
    created_at not from the future.
  - NaN/Infinity amounts rejected (they poison limit comparisons).
  - Signer refuses to run unless state files are owner-only.
  - Hardened price validation (both sides, spread cap, min depth,
    depth-weighted mid), fail-closed RequireDestTag.

v0.5 hardening (NFTs):
  - NFTokenMint / NFTokenCreateOffer (sell only) join the strict per-type
    schemas. Mint policy: URI hex <= max_uri_bytes, TransferFee <=
    min(policy cap, 50000 protocol max), flags restricted to a
    policy-gated set (default: transferable + burnable), mints per
    rolling 24h counted from the audit log.
  - NFTokenCreateOffer: XRP-only amounts (v1), tfSellNFToken required
    (buy offers need an Owner field, which the schema rejects outright),
    Expiration required and bounded like other offers. No book-deviation
    check — each NFTokenID is unique, there is no fungible book.

v0.5 buy side (NFTs, operator-opt-in via nft.allow_buy_offers):
  - NFTokenAcceptOffer joins the strict schemas (direct mode only:
    NFTokenSellOffer required; NFTokenBuyOffer / NFTokenBrokerFee are
    rejected). The spend lives in the referenced sell offer, not in the
    tx — the signer fetches the offer entry (fail closed) and reserves
    the XRP amount through the normal spend lifecycle.
  - Buy-side NFTokenCreateOffer (Owner set, no sell flag) is a bid: the
    bid XRP is locked like an OfferCreate's TakerGets and counts toward
    spend limits; policy caps it at nft.max_bid_xrp.
  - Anti-counterfeit is a reporting duty, not an authenticity claim: both
    proposer and signer surface the on-ledger seller, token URI, and
    taxon so the human verifies the minter. The skill never calls a
    token "authentic".
"""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import sys
import time
import unicodedata
import urllib.request
from decimal import Decimal, InvalidOperation
from pathlib import Path

XRPL_DIR = Path.home() / ".xrpl"
CONFIG_PATH = XRPL_DIR / "config.json"          # address+network only (proposer)
APPROVED_PATH = XRPL_DIR / "approved.json"
POLICY_PATH = XRPL_DIR / "policy.json"
PROPOSALS_DIR = XRPL_DIR / "proposals"
STATE_PATH = XRPL_DIR / "state.json"
STATE_LOCK_PATH = XRPL_DIR / "state.lock"
AUDIT_PATH = XRPL_DIR / "audit.log"
FAVORITES_PATH = XRPL_DIR / "favorites.json"    # named artist watchlist (read-only)
WATCH_SEEN_PATH = XRPL_DIR / "hidden_files" / "watch-seen.json"  # offer-watcher watermark
PROFILE_PATH = XRPL_DIR / "profile.json"      # local assistant profile (onboarding)
PROFILE_SCHEMA_VERSION = 1
STAGE_DIR = XRPL_DIR / "stage"  # nft-stage records: review before pinning
# P1-4: the ONLY directory artwork may be staged/pinned from. Overridable
# via the "media_dir" key in config.json (operator-owned, 0600); never via
# an environment variable (agent-settable). xrpl_pin.protected_media_dir()
# resolves the effective value.
NFT_MEDIA_DIR_DEFAULT = XRPL_DIR / "media"
# P1-1: named signing profiles binding account+network+credential+policy+state.
# The signer resolves EVERYTHING from the profile on mainnet; --policy and
# --seed-env are testnet-only escape hatches and are rejected on mainnet.
PROFILES_PATH = XRPL_DIR / "profiles.json"
PROFILES_SCHEMA_VERSION = 1
# Credential kinds. "env" = one-time injection (the only mainnet kind besides
# future hardware/xaman flows). "file" = seed stored in a local file —
# TESTNET ONLY, refused on mainnet.
CRED_KIND_ENV = "env"
CRED_KIND_FILE = "file"
# Autopilot (at-your-own-risk): the operator explicitly opts a single
# account into local mainnet signing (`xrpl-trade autopilot enable`). The
# seed lives in AUTOPILOT_PATH (owner-only 0600) and the signer may use it
# ONLY for the account named here. This is the documented
# "autonomous-experimental" deployment profile: it bounds the agent's
# mistakes with policy, but a same-user agent compromise is NOT defended
# against — the disclosure says so in plain words.
AUTOPILOT_PATH = XRPL_DIR / "autopilot.json"
AUTOPILOT_SCHEMA_VERSION = 1
# NFT collections + templates: local registries (agent-writable). A
# collection is the pair issuer + NFTokenTaxon — XRPL has no on-ledger
# collection object. Writes follow the policy.json rule (exact diff +
# explicit human yes, enforced by the assistant at runtime); the mint-time
# issuer/authorized-minter check is the backstop even if a registry is
# tampered with.
COLLECTIONS_PATH = XRPL_DIR / "collections.json"
TEMPLATES_PATH = XRPL_DIR / "nft-templates.json"
# Attribution injected into every mint's metadata JSON by default
# (--no-attribution opts out). Stable key names so indexers and
# marketplaces can recognize XRPL-Muse mints later.
MINTED_WITH_LABEL = "XRPL-Muse"
MINTED_WITH_URL = "https://github.com/terramike/xrpl-muse-skill"
NFT_METADATA_ATTRIBUTION = {"minted_with": MINTED_WITH_LABEL,
                            "minted_with_url": MINTED_WITH_URL}
# Metadata keys the minter may not override via template fields: the
# pinned base keys plus the attribution block.
NFT_METADATA_RESERVED = {"name", "description", "image",
                         "minted_with", "minted_with_url"}

NETWORKS = {
    "mainnet": ["https://s1.ripple.com:51234", "https://s2.ripple.com:51234"],
    "testnet": ["https://s.altnet.rippletest.net:51234"],
    "devnet": ["https://s.devnet.rippletest.net:51234"],
}
RIPPLE_EPOCH = 946684800  # unix seconds of 2000-01-01T00:00:00Z
REQUIRE_DEST_TAG_FLAG = 0x00020000  # lsfRequireDestTag

# ---------- read-only mode (v0.11.0) ----------
# The skill defaults to read-only: everything keyless works (balances,
# lookups, proposals, market reads), but the signing path refuses until the
# operator explicitly goes live (`xrpl-trade live`, a typed ceremony).
# Fresh installs (no config file yet) are read-only by default. Existing
# installs that predate the flag are grandfathered (signing stays enabled)
# so an upgrade never silently changes behavior; setup/wallet-create stamp
# read_only=true when they create a brand-new config file.
# The flag lives in config.json and can ONLY be flipped by the live/read-only
# ceremony commands — no CLI flag or environment variable overrides it, so a
# prompt injection cannot quietly re-enable signing.

def is_read_only():
    """True if the signing path must refuse. Fail closed on unreadable config."""
    if not CONFIG_PATH.exists():
        return True
    try:
        cfg = json.loads(CONFIG_PATH.read_text())
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return True
    if not isinstance(cfg, dict):
        # A non-object config (array, string, number) is not a
        # grandfathered install — fail closed (release fix round 2,
        # SOL F2: the writer already refuses these; the reader the
        # signer and the allowlist approval consult must too).
        return True
    if "read_only" not in cfg:
        return False  # grandfathered install: keep prior behavior
    value = cfg["read_only"]
    if not isinstance(value, bool):
        # Present but not a Boolean (0, "yes", null, ...) — never
        # coerce; fail closed.
        return True
    return value


def set_read_only(value):
    """Atomically flip the read_only flag, preserving every other key.

    The transition runs under the policy lock (allowlist spec §5.4):
    an allowlist approve's commit-time read-only recheck is a guarantee
    only if the flip cannot land inside its critical section. Both
    directions (`live` -> False, `read-only` -> True) take the lock."""
    def _apply(cfg):
        cfg["read_only"] = bool(value)
    update_config_under_lock(_apply)


def default_read_only_for_new_config(cfg):
    """Stamp read_only=true when creating a brand-new config file.

    Call with the config dict right before writing it. Configs written over
    an existing file keep their grandfathered state (key stays absent).
    """
    if "read_only" not in cfg and not CONFIG_PATH.exists():
        cfg["read_only"] = True
    return cfg


# ---------- the policy lock + config writer discipline (allowlist §5.4) ----------
# ONE lock — ~/.xrpl/policy.lock — serializes every policy.json write,
# the whole allowlist pending-change lifecycle, the read-only mode
# transition, and every built-in writer of config.json. Paths are
# derived from XRPL_DIR at call time (never frozen at import), so the
# sandboxed-state test discipline — point XRPL_DIR at a temp dir —
# keeps working exactly as it does for the other state paths.

def policy_lock_path():
    return XRPL_DIR / "policy.lock"


def allowlist_pending_dir():
    return XRPL_DIR / "allowlist-pending"


def pairs_pending_dir():
    return XRPL_DIR / "pairs-pending"


def pairs_commit_path():
    return XRPL_DIR / "pairs-commit.json"


@contextlib.contextmanager
def policy_lock():
    """Exclusive flock on ~/.xrpl/policy.lock (SpentTracker pattern)."""
    lock_path = policy_lock_path()
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    new_lock = not lock_path.exists()
    with open(lock_path, "w") as lf:
        if new_lock:
            os.chmod(lock_path, 0o600)
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lf, fcntl.LOCK_UN)


def update_config_under_lock(apply):
    """The ONE pattern for built-in config.json writers (allowlist §5.4).

    Callers collect every input FIRST — prompts, confirmations, and
    ceremonies complete OUTSIDE the lock, so it is never held across
    human think-time — then this helper takes the policy lock, RE-READS
    config.json fresh, hands the fresh dict to `apply` (which mutates
    only the writer's own keys and returns a result), and writes the
    object back atomically (tmp + chmod 0600 + os.replace). A writer
    landing after a read-only transition therefore preserves the new
    mode instead of restoring the value from its stale snapshot.
    Returns apply()'s result. `apply` may sys.exit on a failed
    re-check; the lock is released as the exception propagates."""
    with policy_lock():
        cfg = {}
        if CONFIG_PATH.exists():
            try:
                cfg = json.loads(CONFIG_PATH.read_text())
            except (json.JSONDecodeError, OSError) as e:
                # Fail CLOSED (fix round 1, F2): an existing config
                # that cannot be read or parsed must never be treated
                # as {} — a writer starting from {} can produce a file
                # with no "read_only" key, which is_read_only() reads
                # as a grandfathered LIVE install, silently flipping a
                # read-only install live. Refuse the write; the file
                # is left byte-for-byte untouched. Deliberate manual
                # removal (a missing file) is the only fresh start.
                sys.exit(
                    f"refusing to write config: {CONFIG_PATH} exists "
                    f"but cannot be read or parsed ({e}); no change "
                    f"was made — repair it by hand or remove it "
                    f"deliberately to start fresh")
            if not isinstance(cfg, dict):
                sys.exit(
                    f"refusing to write config: {CONFIG_PATH} does "
                    f"not contain a JSON object; no change was made — "
                    f"repair it by hand or remove it deliberately to "
                    f"start fresh")
        result = apply(cfg)
        XRPL_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_PATH.with_name(CONFIG_PATH.name + ".tmp")
        tmp.write_text(json.dumps(cfg, indent=2) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)
        return result

__version__ = "0.7.0"
POLICY_VERSION = 4
# Envelope v4 (P1-1 approval binding): adds the bound signing profile name
# and the sha256 of the exact policy file the human reviewed against.
# v3 and older proposals are REJECTED — regenerate them.
# Envelope v5 (pairs ceremony, spec v0.7 §9.2): adds the bound
# approved-pairs state — approved_sha256 (or the §9.3 missing-state
# marker), pairs_revision, pairs_epoch — so ANY change to
# approved.json between propose and sign invalidates the proposal.
# v4 proposals are REJECTED with a rebuild instruction.
ENVELOPE_FORMAT = "xrpl-proposal/5"
# Fields covered by the proposal hash. Everything safety-critical lives here.
# Notably: network, creation time, policy version, the bound profile, the
# policy digest, the bound pairs state, and the canonical binary
# transaction. Summaries are NOT stored and NOT trusted — the signer
# derives them from the transaction.
ENVELOPE_HASH_KEYS = ("format", "network", "account", "action",
                      "created_at", "policy_version", "profile",
                      "policy_sha256", "approved_sha256", "pairs_revision",
                      "pairs_epoch", "tx_binary")
# Rolling spend window, seconds.
ROLLING_WINDOW = 86400
# Max allowed clock skew for proposal created_at (seconds in the future).
MAX_FUTURE_SKEW = 300


def _sanitize_proxy_env():
    for var in ("no_proxy", "NO_PROXY"):
        val = os.environ.get(var)
        if val:
            os.environ[var] = ",".join(
                p for p in val.split(",") if "[" not in p and "]" not in p)


_sanitize_proxy_env()


class ProposalError(Exception):
    """Envelope verification failed — tampered or stale proposal."""


# ---------- amounts / currencies ----------

def dec(s, name):
    try:
        d = Decimal(str(s))
    except (InvalidOperation, ValueError):
        sys.exit(f"Bad {name}: {s!r}")
    if not d.is_finite():
        sys.exit(f"{name} must be a finite number, got {s!r}.")
    if d <= 0:
        sys.exit(f"{name} must be positive.")
    return d


def currency_code(code: str) -> str:
    """3-char codes pass through; longer ones hex160-encode (grid-wizard style)."""
    code = code.upper()
    if len(code) == 3 and code.isascii() and code.isalnum():
        return code
    raw = code.encode("ascii")
    if len(raw) > 20:
        sys.exit(f"currency code too long: {code!r}")
    return (raw + b"\x00" * (20 - len(raw))).hex().upper()


def display_currency(code: str) -> str:
    if isinstance(code, str) and len(code) == 40:
        try:
            raw = bytes.fromhex(code).rstrip(b"\x00")
            if raw.isascii():
                return raw.decode()
        except ValueError:
            pass
    return code


class PairsError(Exception):
    """An approved-pairs problem: invalid pairs state, an invalid commit
    record, or a currency the pairs rules refuse. Callers decide how to
    surface it (the ceremony returns it as lines; the proposer/signer
    paths turn it into a refusal)."""


def pair_currency_value(code) -> str:
    """The ONE conversion from a pair currency input/stored form to the
    value placed in an IssuedCurrencyAmount (pairs spec v0.7 §6.1):

    1. A 40-character hexadecimal string passes through, normalized to
       uppercase (currency_code() cannot do this — it re-encodes and
       fails on an already-encoded value).
    2. A standard code — exactly 3 ASCII alphanumeric characters, not
       XRP — passes through AS ENTERED, case preserved.
    3. Any other plain alias (<= 20 ASCII bytes) converts via
       currency_code()'s hex160 encoding.
    "XRP" itself passes through as the native marker. Raises PairsError
    on anything unusable. xrpl-py REJECTS a plain alias as a currency
    value and ACCEPTS its encoded form, which is why this exists."""
    if not isinstance(code, str) or not code:
        raise PairsError(f"invalid currency code {code!r}")
    if code == "XRP":
        return "XRP"
    if len(code) == 40 and all(c in "0123456789abcdefABCDEF"
                               for c in code):
        return code.upper()
    if len(code) == 3 and code.isascii() and code.isalnum():
        return code
    try:
        raw = code.encode("ascii")
    except UnicodeEncodeError:
        raise PairsError(f"currency code {code!r} is not ASCII")
    if len(raw) > 20:
        raise PairsError(f"currency code too long: {code!r}")
    return currency_code(code)


def currency_wire_bytes(value) -> str:
    """The 20 currency bytes (uppercase hex) the pinned xrpl-py
    serializer produces for a converted currency value — the WIRE
    identity of a currency (pairs spec §6.1). Standard USD, standard
    usd, and a nonstandard code displaying as USD are three DISTINCT
    values here. Native XRP has no issued-currency wire form."""
    v = pair_currency_value(value)
    if v == "XRP":
        raise PairsError("XRP has no issued-currency wire form")
    from xrpl.core.binarycodec.types.currency import Currency
    return Currency.from_value(v).to_hex().upper()


def entry_wire_asset(currency, issuer):
    """Wire identity of a stored pair side: (wire-hex, issuer), or
    ("XRP", None) for the native asset."""
    if currency == "XRP":
        return ("XRP", None)
    return (currency_wire_bytes(currency), issuer)


def amount_wire_asset(amount):
    """Wire identity of a TRANSACTION amount (fix round 1, SOL finding
    1): the SDK's wire conversion applied DIRECTLY to the currency
    value as it appears in the transaction — never the operator alias
    converter. pair_currency_value() is the conversion for OPERATOR
    inputs and STORED pair entries; a transaction amount is already in
    serialized value form (a standard code or a 40-hex code), and
    routing it through the alias converter misidentifies it: a
    standard code containing permitted punctuation (e.g. U$D) would be
    hex160-encoded by the alias path, producing a different wire
    identity from the one the signed transaction actually carries.
    Native XRP is determined by the amount TYPE (a drops string),
    never by a currency string. Raises the codec's exception on a
    currency value the serializer itself cannot encode — such a
    transaction can never serialize, so every caller is on a path
    where the transaction was already required to encode."""
    if isinstance(amount, str):
        return ("XRP", None)
    from xrpl.core.binarycodec.types.currency import Currency
    return (Currency.from_value(amount["currency"]).to_hex().upper(),
            amount.get("issuer"))


def wire_currency_form(wire_hex):
    """(display_form, is_standard) for a WIRE currency (20 bytes as
    uppercase hex), classified by the pinned codec itself: the wire
    value is in standard form when the codec reads an ISO code out of
    it AND re-encoding that code reproduces the exact bytes (a code
    sitting in bytes 12-14 amid nonzero reserved bytes is NOT the
    standard encoding of that code). A standard asset displays as its
    code; a nonstandard one displays per display_currency() — the
    decoded name, or the raw hex text for opaque codes."""
    from xrpl.core.binarycodec.types.currency import Currency
    cur = Currency(bytes.fromhex(wire_hex))
    json_form = cur.to_json()
    if json_form != wire_hex and \
            Currency.from_value(json_form).to_hex().upper() == wire_hex:
        return json_form, True
    return display_currency(wire_hex), False


def wire_asset_refusal(asset):
    """D9's three-character display refusal, enforced at the signer
    (fix round 1, SOL finding 1): a NONSTANDARD wire asset whose
    display form is exactly 3 characters presents as a standard code
    it is not — the signer's spend keys and trade preview are
    display-derived, so it would share a cap and a rendering with the
    real standard code. Refused however the asset was entered:
    explicit hex, or a plain alias the builder hex-encoded (a stored
    "U$D" entry's builder form is exactly such an asset). Returns a
    denial string, or None."""
    wire_hex, _issuer = asset
    if wire_hex == "XRP":
        return None
    display, standard = wire_currency_form(wire_hex)
    if not standard and len(display) == 3:
        return (f"asset displaying as {display!r} is a nonstandard "
                f"currency code presented as a standard code — "
                f"display-colliding currencies are refused at "
                f"signing (D9)")
    return None


def pair_display_form(code) -> str:
    """The display label the spend key and the trade preview derive
    from a pair currency (SOL verdict 6): display_currency() of the
    builder's serialized currency — so the plain alias Schmeckles
    projects to SCHMECKLES, exactly as asset_key() renders it."""
    return display_currency(pair_currency_value(code))


# Terminal-injection guard for the approval ceremony.
#
# NFT URIs, 160-bit currency codes, and other ledger/proposal fields are
# attacker-controlled bytes. Printed raw, an ANSI clear-screen / cursor-
# move sequence (or a bidirectional override) can hide or reorder the
# lines a human reviews before approving. Every untrusted field shown
# during review passes through safe_terminal_text() below (escape-style:
# hostile bytes render as visible \x / \u sequences so an attack attempt
# stays on screen instead of hiding).


def norm_token(currency: str, issuer):
    """Canonical (CURRENCY, issuer-or-None) with XRP native."""
    c = display_currency(currency).upper()
    if c == "XRP":
        return ("XRP", None)
    return (c, issuer)


def asset_key(amount) -> str:
    """Spend-limit key for an amount: 'XRP' or 'CUR.issuer'."""
    if isinstance(amount, str):  # XRP, in drops
        return "XRP"
    return f"{display_currency(amount['currency'])}.{amount['issuer']}"


def amount_value(amount) -> Decimal:
    """Decimal value of an amount in its own units (XRP, not drops)."""
    from xrpl.utils import drops_to_xrp
    if isinstance(amount, str):
        return Decimal(drops_to_xrp(amount))
    return Decimal(amount["value"])


def load_approved():
    try:
        return json.loads(APPROVED_PATH.read_text()).get("pairs", {})
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _pair_entries_wire(pairs):
    """Yield (key, wire_asset_a, wire_asset_b) for each well-formed
    stored pair entry, over WIRE identity (pairs spec §6.1). Malformed
    entries are skipped: they can match no transaction asset, and the
    tolerant listing path is where they are reported."""
    for key, p in (pairs or {}).items():
        if not isinstance(p, dict):
            continue
        base, quote = p.get("base"), p.get("quote")
        if not isinstance(base, str) or not isinstance(quote, str):
            continue
        try:
            a = entry_wire_asset(base, p.get("base_issuer"))
            b = entry_wire_asset(quote, p.get("quote_issuer"))
        except PairsError:
            continue
        yield key, a, b


def approved_token_set_from(pairs):
    """Wire-identity token set from a pairs mapping (snapshot path)."""
    toks = {("XRP", None)}
    for _key, a, b in _pair_entries_wire(pairs):
        toks.add(a)
        toks.add(b)
    return toks


def approved_pair_set_from(pairs):
    """Wire-identity exact-pair set from a pairs mapping (snapshot path)."""
    out = set()
    for _key, a, b in _pair_entries_wire(pairs):
        if a != b:
            out.add(frozenset((a, b)))
    return out


def approved_token_set(snapshot=None):
    """Set of (CURRENCY, issuer) allowed by the allowlist. XRP always allowed.
    Used for single-asset actions (TrustSet, Payment).

    With a snapshot (pairs spec §9.1 — every proposer/signer invocation
    passes its one snapshot), assets are WIRE identities; without one,
    the legacy display-normalized view over load_approved()."""
    if snapshot is not None:
        return approved_token_set_from(snapshot["pairs"])
    toks = {("XRP", None)}
    for p in load_approved().values():
        toks.add(norm_token(p["base"], p.get("base_issuer")))
        toks.add(norm_token(p["quote"], p.get("quote_issuer")))
    return toks


def approved_pair_set(snapshot=None):
    """Set of frozenset({asset_a, asset_b}) — the EXACT pairs approved.
    An offer's two assets must match one approved pair exactly; a union of
    tokens is NOT enough (blocks unlisted token/token offers).

    With a snapshot, assets are WIRE identities (pairs spec §9.1);
    without one, the legacy display-normalized view."""
    if snapshot is not None:
        return approved_pair_set_from(snapshot["pairs"])
    pairs = set()
    for p in load_approved().values():
        a = norm_token(p["base"], p.get("base_issuer"))
        b = norm_token(p["quote"], p.get("quote_issuer"))
        if a != b:
            pairs.add(frozenset((a, b)))
    return pairs


def _native_marker(value):
    """Normalize a stored currency to the native marker when it names
    XRP (a 160-bit code displaying as XRP is stored as hex, never as
    the string, so this cannot confuse the two)."""
    if isinstance(value, str) and value.upper() == "XRP":
        return "XRP"
    return value


def resolve_pair(args, snapshot=None):
    """Return (base, base_issuer, quote, quote_issuer).

    With a snapshot (pairs spec §9.1), a --pair lookup reads the
    snapshot and returns the STORED forms verbatim (no uppercasing —
    wire identity is case-sensitive); without one, the legacy
    load_approved() + uppercase behavior is unchanged."""
    if snapshot is not None and getattr(args, "pair", None):
        name = args.pair.upper()
        pairs = snapshot["pairs"]
        if name not in pairs:
            known = ", ".join(sorted(pairs)) or "none"
            sys.exit(f"unknown pair {name!r}. Approved: {known} (see {APPROVED_PATH})")
        p = pairs[name]
        return (_native_marker(p["base"]), p.get("base_issuer"),
                _native_marker(p["quote"]), p.get("quote_issuer"))
    if getattr(args, "pair", None):
        name = args.pair.upper()
        pairs = load_approved()
        if name not in pairs:
            known = ", ".join(sorted(pairs)) or "none"
            sys.exit(f"unknown pair {name!r}. Approved: {known} (see {APPROVED_PATH})")
        p = pairs[name]
        return p["base"].upper(), p.get("base_issuer"), p["quote"].upper(), p.get("quote_issuer")
    base = args.base.upper()
    quote = args.quote.upper()
    return base, getattr(args, "base_issuer", None), quote, getattr(args, "quote_issuer", None)


# ---------- hashing / proposal envelopes ----------

def canonical_hash(obj: dict) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      default=str).encode()
    return hashlib.sha256(blob).hexdigest()


def tx_binary(tx_dict: dict) -> str:
    """Canonical XRPL binary serialization (hex) of the transaction."""
    from xrpl.core.binarycodec import encode
    return encode(tx_dict).upper()


def ripple_time_from_now(seconds: int) -> int:
    return int(time.time()) - RIPPLE_EPOCH + seconds


def save_proposal(tx_dict, network, account, action, profile=None,
                policy_sha256=None, snapshot=None):
    """Build a hash-bound proposal envelope and save it. Returns (hash, path).

    The hash covers the envelope core (format, network, account, action,
    created_at, policy version, BOUND PROFILE, POLICY DIGEST, BOUND
    PAIRS STATE, tx_binary). No summary or price metadata is
    stored — the signer derives everything from the transaction.

    The pairs binding (pairs spec §9.2) is uniform: EVERY proposal —
    XRP-only payments and cancels included — binds the approved-pairs
    snapshot it was built against, so creating, editing, or deleting
    approved.json afterwards invalidates it. Callers that resolved
    pairs pass their one snapshot (§9.1); otherwise a snapshot is
    loaded here, at save time.
    """
    if snapshot is None:
        try:
            snapshot = load_approved_snapshot()
        except PairsError as e:
            sys.exit(str(e))
    PROPOSALS_DIR.mkdir(parents=True, exist_ok=True)
    envelope = {
        "format": ENVELOPE_FORMAT,
        "network": network,
        "account": account,
        "action": action,
        "created_at": int(time.time()),
        "policy_version": POLICY_VERSION,
        "profile": profile,
        "policy_sha256": policy_sha256,
        "approved_sha256": snapshot["sha256"],
        "pairs_revision": snapshot["revision"],
        "pairs_epoch": snapshot["epoch"],
        "tx": tx_dict,
        "tx_binary": tx_binary(tx_dict),
    }
    core = {k: envelope[k] for k in ENVELOPE_HASH_KEYS}
    h = canonical_hash(core)
    envelope["proposal_hash"] = h
    path = PROPOSALS_DIR / f"{h}.json"
    path.write_text(json.dumps(envelope, indent=2, default=str))
    return h, path


def verify_proposal(prop: dict, path) -> dict:
    """Verify the envelope and return the authoritative tx dict.

    Raises ProposalError on any tampering, format mismatch, or stale
    policy version. The transaction is the ONLY source of truth — anything
    else in the file is untrusted.
    """
    if prop.get("format") != ENVELOPE_FORMAT:
        if prop.get("format") == "xrpl-proposal/4":
            # Pairs spec §9.2: format-4 envelopes do not bind the
            # approved-pairs state, so they can never be admitted.
            raise ProposalError(
                "proposal format xrpl-proposal/4 does not bind the "
                "approved-pairs state — rebuild this proposal with the "
                "current xrpl-trade")
        raise ProposalError(
            f"unsupported proposal format {prop.get('format')!r} — rebuild "
            f"with xrpl-trade v{__version__} (old proposals are invalid)")
    if prop.get("policy_version") != POLICY_VERSION:
        raise ProposalError(
            f"proposal built for policy v{prop.get('policy_version')}, "
            f"signer requires v{POLICY_VERSION} — rebuild the proposal")
    core = {k: prop.get(k) for k in ENVELOPE_HASH_KEYS}
    if any(v is None for v in core.values()):
        raise ProposalError("proposal envelope is missing bound fields")
    if canonical_hash(core) != prop.get("proposal_hash"):
        raise ProposalError(
            "proposal hash mismatch — the file was modified after the human "
            "reviewed it. Refusing.")
    if Path(path).stem != prop["proposal_hash"]:
        raise ProposalError("proposal filename does not match its hash")
    tx = prop.get("tx")
    if not isinstance(tx, dict):
        raise ProposalError("proposal has no transaction")
    try:
        encoded = tx_binary(tx)
    except Exception as e:  # noqa: BLE001 — binary codec rejects NaN, etc.
        raise ProposalError(
            f"transaction cannot be canonically encoded ({e}) — refusing")
    if encoded != prop["tx_binary"]:
        raise ProposalError(
            "transaction does not match the hash-bound binary — tampered")
    return tx


def verify_envelope_invariants(prop: dict, tx: dict, snapshot=None):
    """Defense-in-depth checks on the envelope beyond the hash.

    Raises ProposalError when the envelope is internally inconsistent:
    account mismatch, action/type (or buy/sell orientation) mismatch,
    missing required fields, signature material in an unsigned proposal,
    or a created_at unreasonably far in the future.
    """
    if prop.get("account") != tx.get("Account"):
        raise ProposalError(
            f"envelope account {prop.get('account')!r} != transaction "
            f"Account {tx.get('Account')!r} — refusing")
    ttype = tx.get("TransactionType")
    action = prop.get("action")
    expected = {"OfferCreate": ("buy", "sell"), "TrustSet": ("trustline",),
                "OfferCancel": ("cancel",), "Payment": ("send", "giveaway-gift"),
                "NFTokenMint": ("nft-mint",),
                "NFTokenCreateOffer": ("nft-list", "nft-send", "nft-bid",
                                       "giveaway-gift"),
                "NFTokenAcceptOffer": ("nft-buy",),
                "Batch": ("batch",)}
    if action not in expected.get(ttype, ()):
        raise ProposalError(
            f"envelope action {action!r} does not match transaction type "
            f"{ttype!r} — refusing")
    for f in ("Account", "Fee", "Sequence", "LastLedgerSequence"):
        if f not in tx:
            raise ProposalError(
                f"transaction missing required field {f!r} — refusing")
    if "TxnSignature" in tx or "SigningPubKey" in tx:
        raise ProposalError(
            "unsigned proposal carries TxnSignature/SigningPubKey — refusing")
    now = int(time.time())
    if prop.get("created_at", 0) > now + MAX_FUTURE_SKEW:
        raise ProposalError(
            "proposal created_at is unreasonably far in the future — refusing")
    if ttype == "OfferCreate" and action in ("buy", "sell"):        # orientation: buy <=> TakerPays is BASE (creator buys base, sells quote); sell <=> TakerPays is QUOTE (creator buys quote, sells base)
        pays, gets = tx.get("TakerPays"), tx.get("TakerGets")
        if snapshot is not None:
            # Pairs spec §9.1: orientation reads the invocation's one
            # snapshot, over WIRE identity.
            pay_w = amount_wire_asset(pays)
            get_w = amount_wire_asset(gets)
            for _key, base, quote in _pair_entries_wire(snapshot["pairs"]):
                if base != quote and {base, quote} == {pay_w, get_w}:
                    want_buy = (pay_w == base and get_w == quote)
                    if action == "buy" and not want_buy:
                        raise ProposalError(
                            f"envelope says 'buy' but TakerPays is QUOTE "
                            f"({pair_display_form(quote[0]) if quote[0] != 'XRP' else 'XRP'}) "
                            f"— orientation mismatch, refusing")
                    if action == "sell" and want_buy:
                        raise ProposalError(
                            f"envelope says 'sell' but TakerPays is BASE "
                            f"({pair_display_form(base[0]) if base[0] != 'XRP' else 'XRP'}) "
                            f"— orientation mismatch, refusing")
                    break
        else:
            pay_tok = norm_token(pays["currency"] if isinstance(pays, dict) else "XRP",
                                 pays.get("issuer") if isinstance(pays, dict) else None)
            get_tok = norm_token(gets["currency"] if isinstance(gets, dict) else "XRP",
                                 gets.get("issuer") if isinstance(gets, dict) else None)
            for p in load_approved().values():
                base = norm_token(p["base"], p.get("base_issuer"))
                quote = norm_token(p["quote"], p.get("quote_issuer"))
                if base != quote and {base, quote} == {pay_tok, get_tok}:
                    want_buy = (pay_tok == base and get_tok == quote)
                    if action == "buy" and not want_buy:
                        raise ProposalError(
                            f"envelope says 'buy' but TakerPays is QUOTE "
                            f"({quote[0]}) — orientation mismatch, refusing")
                    if action == "sell" and want_buy:
                        raise ProposalError(
                            f"envelope says 'sell' but TakerPays is BASE "
                            f"({base[0]}) — orientation mismatch, refusing")
                    break
    if ttype == "NFTokenCreateOffer" and action in ("nft-list", "nft-send",
                                                    "nft-bid"):
        # orientation: nft-list <=> pure SELL offer (tfSellNFToken, no
        # Owner, positive XRP price); nft-send <=> TRANSFER (tfSellNFToken,
        # no Owner, Destination set, 0-drops Amount — a gift, not a sale);
        # nft-bid <=> buy offer (Owner set, no sell flag). A relabeled
        # envelope cannot smuggle one side past review, and a sale can
        # never be relabeled as a gift (or vice versa).
        is_sell = bool(int(tx.get("Flags", 0) or 0) & NFT_SELL_FLAG)
        has_owner = "Owner" in tx
        has_dest = bool(tx.get("Destination"))
        amt = tx.get("Amount")
        is_zero = isinstance(amt, str) and amt == "0"
        if action == "nft-list" and (not is_sell or has_owner or is_zero):
            raise ProposalError(
                "envelope says 'nft-list' but the offer is not a priced "
                "sell offer — refusing")
        if action == "nft-send" and (not is_sell or has_owner or not has_dest
                                    or not is_zero):
            raise ProposalError(
                "envelope says 'nft-send' but the offer is not a 0-XRP "
                "transfer (sell flag + Destination + 0 drops required) — "
                "refusing")
        if action == "nft-bid" and (is_sell or not has_owner):
            raise ProposalError(
                "envelope says 'nft-bid' but the offer is not a buy offer — "
                "refusing")


def is_full_proposal_hash(s) -> bool:
    """A complete proposal hash: exactly 64 hexadecimal characters."""
    return isinstance(s, str) and len(s) == 64 and all(
        c in "0123456789abcdefABCDEF" for c in s)


def load_proposal(prefix: str):
    """Load a proposal by filename PREFIX — inspection only.

    Prefix matching is a convenience for human review (`xrpl-sign --hash
    <prefix>` WITHOUT --approve). It must NEVER select the proposal that
    gets signed: the approval path uses load_proposal_exact().
    """
    # Never interpolate user input into a glob pattern: escape glob
    # metacharacters so '*', '?', '[' and ']' are literal, not wildcards.
    safe = "".join(f"[{c}]" if c in "*?[]" else c for c in prefix)
    matches = list(PROPOSALS_DIR.glob(f"{safe}*.json")) \
        if PROPOSALS_DIR.exists() else []
    if not matches:
        sys.exit(f"No proposal matching {prefix!r}. See `xrpl-sign --list`.")
    if len(matches) > 1:
        sys.exit(f"Ambiguous prefix {prefix!r}: {[m.stem[:12] for m in matches]}")
    return json.loads(matches[0].read_text()), matches[0]


def load_proposal_exact(proposal_hash: str):
    """Load a proposal by its EXACT 64-hex hash — the signing path.

    Refuses prefixes, short hashes, and non-hex input before touching
    the filesystem. The returned envelope is still verified by
    verify_proposal() (hash-bound, filename-bound) by the caller.
    """
    if not is_full_proposal_hash(proposal_hash):
        sys.exit("Approval requires the COMPLETE 64-character proposal "
                 f"hash — refusing {proposal_hash!r}. Copy the full hash "
                 f"from the review screen.")
    path = PROPOSALS_DIR / f"{proposal_hash.lower()}.json"
    if not path.exists():
        # Proposals are written lowercase; be liberal about case here —
        # the envelope hash comparison below is exact.
        alt = PROPOSALS_DIR / f"{proposal_hash.upper()}.json"
        path = alt if alt.exists() else path
    if not path.exists():
        sys.exit(f"No proposal with hash {proposal_hash}. "
                 f"See `xrpl-sign --list`.")
    return json.loads(path.read_text()), path


def require_full_hash_for_approve(hash_arg, prop):
    """Gate --approve on the FULL 64-character proposal hash.

    Prefixes are for read-only review only and can never select a
    signing target. Returns None when hash_arg is the complete hash
    matching the verified proposal envelope; otherwise exits with a
    re-runnable command carrying the full hash.
    """
    full = str((prop or {}).get("proposal_hash", ""))
    if not is_full_proposal_hash(hash_arg):
        sys.exit(
            f"--approve requires the FULL 64-character proposal hash, "
            f"not a prefix — refusing {hash_arg!r}. Re-run with the "
            f"complete hash: --hash {full} --approve")
    if hash_arg.lower() != full.lower():
        sys.exit(
            f"--hash {hash_arg} does not match the verified proposal "
            f"envelope hash {full} — refusing. Re-run with the complete "
            f"hash: --hash {full} --approve")
    return None


# ---------- signing profiles (P1-1) ----------
#
# A profile binds account + network + credential reference + policy file +
# spend-state selection into ONE named unit. The signer resolves everything
# from the profile on mainnet; independent --policy / --seed-env selection
# is rejected there. Cross-profile use (a proposal bound to profile A signed
# under profile B) is rejected BEFORE any credential is touched.

def _sha256_file(path) -> str:
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_profiles():
    """Load and validate profiles.json. Returns {name: profile}."""
    if not PROFILES_PATH.exists():
        return {}
    try:
        raw = json.loads(PROFILES_PATH.read_text())
    except (json.JSONDecodeError, OSError) as e:
        sys.exit(f"profiles: {PROFILES_PATH} unreadable: {e}")
    if not isinstance(raw, dict) or raw.get("schema_version") != PROFILES_SCHEMA_VERSION:
        sys.exit(f"profiles: {PROFILES_PATH} has wrong schema_version "
                 f"(want {PROFILES_SCHEMA_VERSION})")
    profiles = raw.get("profiles", {})
    if not isinstance(profiles, dict):
        sys.exit(f"profiles: {PROFILES_PATH} 'profiles' must be an object")
    for name, pf in profiles.items():
        for key in ("network", "account", "credential", "policy_path", "state"):
            if key not in pf:
                sys.exit(f"profiles: profile {name!r} missing {key!r}")
        if pf["network"] not in NETWORKS:
            sys.exit(f"profiles: profile {name!r} unknown network")
        if not is_valid_classic_address(pf["account"]):
            sys.exit(f"profiles: profile {name!r} has invalid account")
        cred = pf["credential"]
        if cred.get("kind") not in (CRED_KIND_ENV, CRED_KIND_FILE):
            sys.exit(f"profiles: profile {name!r} has unknown credential kind")
        if cred["kind"] == CRED_KIND_ENV and not cred.get("env_var"):
            sys.exit(f"profiles: profile {name!r} env credential needs env_var")
        if cred["kind"] == CRED_KIND_FILE and not cred.get("path"):
            sys.exit(f"profiles: profile {name!r} file credential needs path")
        if pf["state"] not in ("default", "giveaway"):
            sys.exit(f"profiles: profile {name!r} unknown state")
    return profiles


def get_profile(name):
    profiles = load_profiles()
    if name not in profiles:
        known = ", ".join(sorted(profiles)) or "(none defined)"
        sys.exit(f"unknown signing profile {name!r}. Known: {known}. "
                 f"Define profiles in {PROFILES_PATH}.")
    return profiles[name]


def profile_policy_digest(profile) -> str:
    """sha256 of the profile's policy file (tamper-evident binding)."""
    pp = Path(os.path.expanduser(profile["policy_path"]))
    if not pp.exists():
        sys.exit(f"profile policy file missing: {pp}")
    return _sha256_file(pp)


def check_profile_protected(profile):
    """The profile's policy file must be owner-only, like all signer state."""
    pp = Path(os.path.expanduser(profile["policy_path"]))
    st = os.stat(pp)
    if st.st_mode & 0o077:
        sys.exit(f"refusing: policy file {pp} is not owner-only "
                 f"(mode {oct(st.st_mode & 0o777)})")


def verify_profile_binding(profile_name, profile, prop):
    """Reject cross-profile use BEFORE credential access (P1-1).

    The proposal's bound profile, account, and network must all match the
    requested signing profile. A proposal built for one profile can never
    be signed under another.
    """
    if prop.get("profile") != profile_name:
        raise ProposalError(
            f"proposal is bound to profile {prop.get('profile')!r}, not "
            f"{profile_name!r} — refusing (cross-profile use)")
    if prop.get("account") != profile["account"]:
        raise ProposalError(
            f"proposal account {prop.get('account')} != profile account "
            f"{profile['account']} — refusing")
    if prop.get("network") != profile["network"]:
        raise ProposalError(
            f"proposal network {prop.get('network')!r} != profile network "
            f"{profile['network']!r} — refusing")


def verify_policy_digest_binding(profile, prop):
    """The policy file on disk must match the digest bound at proposal time
    AND the digest recorded in the profile. A modified policy invalidates
    old proposals — the human must re-review under the new policy."""
    current = profile_policy_digest(profile)
    if prop.get("policy_sha256") != current:
        raise ProposalError(
            "policy file changed since this proposal was built "
            f"(proposal binds {str(prop.get('policy_sha256'))[:16]}…, "
            f"disk has {current[:16]}…) — rebuild the proposal under the "
            "current policy")
    if profile.get("policy_sha256") and profile["policy_sha256"] != current:
        raise ProposalError(
            f"profile {profile!r} records policy digest "
            f"{str(profile.get('policy_sha256'))[:16]}… but the file on disk "
            f"is {current[:16]}… — update the profile after reviewing the "
            "policy change")


def resolve_proposal_profile(network, account, action):
    """Find the signing profile a proposal binds to (P1-1).

    Returns (profile_name, profile_or_None, policy_path, policy_digest).
    Mainnet REQUIRES a defined profile — otherwise the proposal is refused.
    Testnet/devnet without a defined profile bind an ephemeral "adhoc"
    profile; the signer only honors adhoc on non-mainnet with explicit
    --policy/--seed-env flags.
    """
    profiles = load_profiles()
    want_giveaway = (action == GIFT_ACTION)
    best = None
    for name, pf in profiles.items():
        if pf["network"] != network or pf["account"] != account:
            continue
        is_gw = (pf["state"] == "giveaway")
        if is_gw == want_giveaway:
            best = (name, pf)
            break
        if best is None:
            best = (name, pf)
    if best is not None:
        name, pf = best
        pp = Path(os.path.expanduser(pf["policy_path"]))
        return name, pf, pp, _sha256_file(pp)
    if network == "mainnet":
        sys.exit(
            f"no signing profile binds account {account} on mainnet. "
            f"Define one in {PROFILES_PATH} (see profiles.example.json) — "
            f"mainnet proposals require a named profile.")
    # testnet/devnet adhoc: bind the default (or giveaway) policy digest
    pp = GIVEAWAY_POLICY_PATH if want_giveaway else POLICY_PATH
    if not pp.exists():
        sys.exit(f"proposal needs a policy file at {pp} — run "
                 f"`xrpl-sign init-policy` first")
    return "adhoc-testnet", None, pp, _sha256_file(pp)


# ---------- legacy seed detection (P1-2) ----------

def _looks_like_seed(v) -> bool:
    return isinstance(v, str) and v.startswith("s") and 28 <= len(v) <= 35


def detect_legacy_seeds():
    """Return [(path, description)] for seed material in legacy locations.

    Mainnet signing is BLOCKED while any are present — the operator must
    migrate (vault-only) first. Never deletes anything; migration is
    operator-driven.
    """
    found = []
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text())
            if _looks_like_seed(cfg.get("seed")):
                found.append((str(CONFIG_PATH),
                              "config.json holds a seed (main-wallet seed)"))
        except (json.JSONDecodeError, OSError):
            pass
    if GIVEAWAY_PATH.exists():
        try:
            gw = json.loads(GIVEAWAY_PATH.read_text())
            if _looks_like_seed(gw.get("seed")):
                found.append((str(GIVEAWAY_PATH),
                              "giveaway.json holds the donation-wallet seed"))
        except (json.JSONDecodeError, OSError):
            pass
    for fp in XRPL_DIR.glob("faucet-*.json"):
        try:
            d = json.loads(fp.read_text())
            if _looks_like_seed(d.get("seed")):
                found.append((str(fp), "faucet file holds a testnet seed"))
        except (json.JSONDecodeError, OSError):
            pass
    return found


def block_mainnet_on_legacy_seeds():
    """P1-2: vault-only mainnet. Refuse mainnet signing while seed material
    sits in proposer-readable files, with migration guidance."""
    found = detect_legacy_seeds()
    # Faucet/testnet seeds are fine; only block on main-wallet material.
    blocking = [(p, d) for p, d in found if "faucet" not in p]
    if not blocking:
        return
    lines = ["MAINNET BLOCKED: seed material found in local files.",
             "Vault-only mainnet requires migrating these first — the signer",
             "will not read seeds from proposer-readable config on mainnet.",
             ""]
    for p, d in blocking:
        lines.append(f"  - {p}: {d}")
    lines += ["",
              "Migrate: store each seed in your password manager (the vault),",
              "then run `xrpl-trade wallet forget-seed --path <file>` to remove",
              "it from disk (after confirming the vault backup). Until then,",
              "mainnet signing stays blocked; testnet is unaffected."]
    sys.exit("\n".join(lines))


# ---------- autopilot (at-your-own-risk local mainnet signing) ----------

def autopilot_state():
    """Return the autopilot state dict, or None if absent/invalid.

    Never raises on a corrupt file — a broken autopilot.json is treated
    as disabled (fail closed), never as enabled.
    """
    try:
        data = json.loads(AUTOPILOT_PATH.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("schema_version") != AUTOPILOT_SCHEMA_VERSION:
        return None
    return data


def autopilot_enabled_for(account):
    """True only if autopilot was explicitly enabled for this account."""
    st = autopilot_state()
    return bool(st and st.get("enabled") and st.get("account") == account)


def read_autopilot_seed(account):
    """Return the autopilot seed for account, else None (fail closed).

    Disabled, missing, account-mismatched, wrongly-permissioned, or
    non-seed-looking state all yield None — the caller exits with
    guidance instead of signing.
    """
    try:
        if os.stat(AUTOPILOT_PATH).st_mode & 0o077:
            return None
    except OSError:
        return None
    st = autopilot_state()
    if not (st and st.get("enabled") and st.get("account") == account):
        return None
    seed = st.get("seed")
    return seed if _looks_like_seed(seed) else None


def write_autopilot_state(account, network, seed, seed_backed_up=False):
    """Atomically write autopilot.json, owner-only 0600. No seed in logs."""
    data = {
        "schema_version": AUTOPILOT_SCHEMA_VERSION,
        "enabled": True,
        "account": account,
        "network": network,
        "seed": seed,
        "enabled_at": int(time.time()),
        "risk_acknowledged": True,
        "seed_backed_up": bool(seed_backed_up),
    }
    XRPL_DIR.mkdir(parents=True, exist_ok=True)
    tmp = AUTOPILOT_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, AUTOPILOT_PATH)


# Disabled-master-key honor (P1-1): a seed that derives to the account
# address itself is the MASTER seed. If the ledger shows lsfDisableMaster,
# that seed is dead — refuse, even though the signature would be rejected
# by the ledger anyway (fail closed, with a clear reason).
LSF_DISABLE_MASTER = 0x00100000


def validated_regular_key(client, account):
    """Return the account's on-ledger RegularKey address (or None if unset).

    Returns the string "ERROR" if the ledger could not be queried — callers
    must fail closed on that, never treat it as "no regular key".
    """
    try:
        from xrpl.models.requests import AccountInfo
        r = client.request(AccountInfo(account=account, ledger_index="validated"))
    except Exception:
        return "ERROR"
    if not r.is_successful():
        return "ERROR"
    return r.result["account_data"].get("RegularKey")


def check_signer_authorization(client, account, derived_address):
    """Return a denial reason, or None if the seed may sign for the account.

    Accepts a seed deriving to the account itself (the master seed — the
    disabled-master check in check_ledger_key_authorization still applies)
    or to the account's on-ledger RegularKey (verified against the validated
    ledger here). Refuses anything else. Fails closed if the ledger can't be
    read — never submit a doomed transaction just to let the ledger refuse
    it (the fee would still be taken).
    """
    if derived_address == account:
        return None
    regkey = validated_regular_key(client, account)
    if regkey == "ERROR":
        return "could not verify RegularKey status (node error) — fail closed"
    if regkey is None or derived_address != regkey:
        return (f"Seed derives {derived_address}, but proposal is for {account} "
                f"(on-ledger RegularKey: {regkey or 'none'}) — refusing.")
    return None


def check_ledger_key_authorization(client, account, derived_address):
    """Return a denial reason or None. Refuses master seeds for accounts
    whose master key is disabled on-ledger."""
    if derived_address != account:
        return None  # regular key or foreign seed; ledger decides
    try:
        from xrpl.models.requests import AccountInfo
        r = client.request(AccountInfo(account=account, ledger_index="validated"))
    except Exception:
        return ("could not verify master-key status (node error) — fail closed")
    if not r.is_successful():
        return (f"could not verify master-key status "
                f"({r.result.get('error')}) — fail closed")
    flags = int(r.result["account_data"].get("Flags", 0))
    if flags & LSF_DISABLE_MASTER:
        return (f"account {account} has its master key DISABLED on-ledger; "
                f"the provided seed derives to the account itself (a master "
                f"seed) and can never sign — refusing")
    return None


# ---------- safe terminal output ----------

def _escape_terminal_char(ch):
    """Visible escape for one hostile character.

    Conventions: \\n \\r \\t keep their short names; other C0 controls
    and DEL use \\xhh; C1 controls and every other hostile character
    use \\uhhhh (or \\Uhhhhhhhh above the BMP).
    """
    o = ord(ch)
    if ch == "\n":
        return "\\n"
    if ch == "\r":
        return "\\r"
    if ch == "\t":
        return "\\t"
    if o < 0x20 or o == 0x7F:
        return f"\\x{o:02x}"
    if o < 0x10000:
        return f"\\u{o:04x}"
    return f"\\U{o:08x}"


def safe_terminal_text(s, max_len=120) -> str:
    """Escape control/format characters to VISIBLE sequences.

    Hostile bytes in on-ledger or proposal data (ANSI escapes, OSC
    clipboard sequences, C0/C1 controls, bidi overrides, line/paragraph
    separators) render as visible \\x / \\u escapes: they can neither
    act on the terminal nor hide invisibly, and the attack attempt stays
    on screen as evidence. Legit Unicode (emoji, CJK, accents) passes
    through untouched. Every untrusted field shown during review passes
    through this function.

    max_len=None disables truncation (escaping still applies in full) —
    used by the allowlist profile-consequence lines, whose content must
    never be cut (allowlist spec §4.2).
    """
    if s is None:
        return ""
    out = []
    for ch in str(s):
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            out.append(_escape_terminal_char(ch))
        else:
            out.append(ch)
    t = "".join(out)
    if max_len is not None and len(t) > max_len:
        t = t[:max_len - 1] + "…"
    return t


# ---------- derived summaries (never trust stored text) ----------

def fmt_amount(a, full=False) -> str:
    if isinstance(a, str):
        return f"{amount_value(a)} XRP"
    iss = a['issuer'] if full else f"{a['issuer'][:8]}…"
    return (f"{a['value']} "
            f"{display_currency(a['currency'])}.{iss}")


def short_addr(a: str) -> str:
    return a if len(a) <= 16 else f"{a[:8]}…{a[-4:]}"


def is_valid_classic_address(addr: str) -> bool:
    """Real XRPL base58-checksum validation, not startswith('r')."""
    try:
        from xrpl.core.addresscodec import is_valid_classic_address
        return is_valid_classic_address(addr)
    except ImportError:
        return isinstance(addr, str) and addr.startswith("r")


def describe_tx(tx: dict, action_hint: str = "?", full_ids=False,
                policy=None) -> list:
    """Human-readable ceremony lines DERIVED from the transaction JSON.
    This is what the signer shows — never a stored summary.

    full_ids=True renders FULL destination and issuer addresses (no
    truncation). Batch inners always render with full identities: one
    hash approves the whole batch, so the approval views must show
    every inner's complete destination/issuer (spec §3; SOL closeout
    round 2, finding 4). Standalone rendering is unchanged.

    policy=<snapshot> judges the NEW DESTINATION warning from that
    policy object (the signer's enforcement snapshot, allowlist spec
    §5.5.3); policy=None keeps the legacy behavior of loading the
    current default policy."""
    ttype = tx.get("TransactionType")
    lines = [f"type:     {ttype} (proposed as: {action_hint})"]
    if ttype == "OfferCreate":
        pays, gets = tx["TakerPays"], tx["TakerGets"]
        pv, gv = amount_value(pays), amount_value(gets)
        lines += [
            f"give:     {fmt_amount(gets, full_ids)}",
            f"receive:  {fmt_amount(pays, full_ids)}",
        ]
        if pv > 0:
            # rate quoted both ways; orientation is the proposer's claim only
            lines.append(f"rate:     {fmt_amount(pays, full_ids)} = "
                         f"{fmt_amount(gets, full_ids)}")
    elif ttype == "TrustSet":
        la = tx["LimitAmount"]
        lines += [f"token:    {safe_terminal_text(display_currency(la['currency']))}."
                  f"{la['issuer'] if full_ids else short_addr(la['issuer'])}",
                  f"limit:    {la['value']}"]
    elif ttype == "OfferCancel":
        lines += [f"offer seq: {tx.get('OfferSequence')}"]
    elif ttype == "Payment":
        lines += [f"amount:   {fmt_amount(tx['Amount'], full_ids)}",
                  f"to:       {tx['Destination'] if full_ids else short_addr(tx['Destination'])}"]
        tag = tx.get("DestinationTag")
        lines += [f"dest tag: {tag if tag is not None else 'NONE'}"]
        if policy is not None:
            age = destination_allowlist_age_in(policy, tx["Destination"],
                                                tag)
        else:
            age = destination_allowlist_age(tx["Destination"], tag)
        if age is not None and age < ALLOWLIST_NEW_DESTINATION_SECONDS:
            lines += ["⚠️  NEW DESTINATION — added to the allowlist "
                      f"{format_allowlist_age(age)}. If you did not add it "
                      "yourself just now, DO NOT APPROVE."]
    elif ttype == "NFTokenMint":
        uri_raw = tx.get("URI", "")
        try:
            uri_txt = bytes.fromhex(uri_raw).decode("utf-8", "replace")
        except (ValueError, TypeError):
            uri_txt = f"<invalid hex: {uri_raw[:32]}…>"
        uri_txt = safe_terminal_text(uri_txt, 120)
        fee = int(tx.get("TransferFee") or 0)
        flags = int(tx.get("Flags") or 0)
        flag_names = []
        for bit, name in ((1, "burnable"), (2, "only-xrp"),
                          (4, "trustline"), (8, "transferable"),
                          (16, "mutable")):
            if flags & bit:
                flag_names.append(name)
        lines += [f"uri:      {uri_txt}",
                  f"royalty:  {fee / 1000:.3f}% (transfer fee {fee}/50000)",
                  f"flags:    {', '.join(flag_names) or 'none'}",
                  f"taxon:    {tx.get('NFTokenTaxon')}"]
    elif ttype == "NFTokenCreateOffer":
        dest = tx.get("Destination")
        owner = tx.get("Owner")
        is_sell = bool(int(tx.get("Flags", 0) or 0) & NFT_SELL_FLAG)
        amt = tx.get("Amount")
        is_transfer = (is_sell and not owner and dest
                       and isinstance(amt, str) and amt == "0")
        if is_transfer:
            # A 0-drops sell offer aimed at a Destination is a GIFT
            # transfer — the ceremony must never describe it as a sale.
            lines += [f"token:    {tx.get('NFTokenID')}",
                      "action:   TRANSFER (gift — 0 XRP, NOT a sale)",
                      f"to:       {dest}",
                      "note:     recipient must accept before expiry — "
                      "nothing moves until they do"]
        else:
            side = "SELL" if is_sell else "BUY"
            lines += [f"token:    {tx.get('NFTokenID')}",
                      f"price:    {fmt_amount(tx['Amount'])} ({side} offer)"]
            if is_sell:
                lines.append(f"buyer:    {'anyone (public listing)' if not dest else short_addr(dest) + ' (private)'}")
            else:
                lines.append(f"seller:   {short_addr(owner) if owner else 'NONE'} "
                             f"(buy offer — only they can accept)")
    elif ttype == "NFTokenAcceptOffer":
        lines += [f"offer:    {tx.get('NFTokenSellOffer')} (sell-offer index)",
                  "note:     price / token / seller are re-verified from the",
                  "          ledger at signing — the index alone decides"]
    elif ttype == "Batch":
        # Render every inner FROM the bound transaction itself (spec §3/§4):
        # the human approves exactly what is rendered here. An inner that
        # cannot be rendered legibly is a hard stop (ProposalError) — the
        # signer signs nothing it cannot show.
        lines.append("mode:     tfAllOrNothing (v1)")
        raws = tx.get("RawTransactions")
        if not isinstance(raws, list) or not raws:
            raise ProposalError("Batch has no renderable RawTransactions — "
                                "refusing")
        for i, entry in enumerate(raws):
            if not isinstance(entry, dict) or set(entry) != {"RawTransaction"} \
                    or not isinstance(entry.get("RawTransaction"), dict):
                raise ProposalError(
                    f"Batch inner #{i + 1} has a malformed RawTransaction "
                    f"wrapper — cannot render, refusing")
            inner = entry["RawTransaction"]
            itype = inner.get("TransactionType")
            if itype not in BATCH_INNER_TYPES:
                raise ProposalError(
                    f"Batch inner #{i + 1} type {itype!r} cannot be "
                    f"rendered — refusing")
            missing = [f for f in REQUIRED_FIELDS.get(itype, ())
                       if f not in inner]
            if missing:
                raise ProposalError(
                    f"Batch inner #{i + 1} ({itype}) is missing "
                    f"{missing} — cannot render, refusing")
            lines.append(f"--- inner {i + 1} of {len(raws)} ---")
            for ln in describe_tx(inner, itype, full_ids=True,
                                  policy=policy):
                lines.append("  " + ln)
    else:
        lines += [f"(no describer for {ttype} — should have been rejected)"]
        lines += [f"(no describer for {ttype} — should have been rejected)"]
    from xrpl.utils import drops_to_xrp
    lines.append(f"fee:      {drops_to_xrp(tx.get('Fee', '0'))} XRP")
    lines.append(f"sequence: {tx.get('Sequence')}")
    lines.append(f"last_ledger: {tx.get('LastLedgerSequence', 'n/a')}")
    if "Expiration" in tx:
        exp = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                            time.gmtime(tx["Expiration"] + RIPPLE_EPOCH))
        lines.append(f"expires:  {exp}")
    return lines


# ---------- strict transaction shape ----------

COMMON_FIELDS = {"Account", "TransactionType", "Fee", "Sequence",
                 "LastLedgerSequence", "SigningPubKey", "TxnSignature"}
REQUIRED_FIELDS = {
    "OfferCreate": {"TakerPays", "TakerGets"},
    "OfferCancel": {"OfferSequence"},
    "TrustSet": {"LimitAmount"},
    "Payment": {"Destination", "Amount"},
    "NFTokenMint": {"NFTokenTaxon", "URI"},
    "NFTokenCreateOffer": {"NFTokenID", "Amount"},
    "NFTokenAcceptOffer": {"NFTokenSellOffer"},
    "Batch": {"Flags", "RawTransactions"},
}
ALLOWED_FIELDS = {
    "OfferCreate": COMMON_FIELDS | {"TakerPays", "TakerGets", "Expiration"},
    "OfferCancel": COMMON_FIELDS | {"OfferSequence"},
    "TrustSet": COMMON_FIELDS | {"LimitAmount"},
    "Payment": COMMON_FIELDS | {"Destination", "Amount", "DestinationTag"},
    # NOTE: "Issuer" on NFTokenMint is allowed ONLY for the authorized-minter
    # flow: the tx's Account (the signer) mints on behalf of Issuer. The
    # LEDGER enforces this — only the issuer itself or its on-ledger
    # authorized NFTokenMinter can submit such a mint (anything else fails
    # tecNO_PERMISSION) — and the CLI pre-checks the minter fail-closed
    # BEFORE staging. NFTokenCreateOffer allows "Owner" for buy offers
    # (bids); sell offers must NOT carry it (enforced in check_nft_offer).
    "NFTokenMint": COMMON_FIELDS | {"NFTokenTaxon", "URI", "TransferFee",
                                    "Flags", "Issuer"},
    "NFTokenCreateOffer": COMMON_FIELDS | {"NFTokenID", "Amount",
                                           "Expiration", "Destination",
                                           "Owner", "Flags"},
    # v1 is direct-mode only: NFTokenSellOffer required; NFTokenBuyOffer
    # (accepting someone's bid = selling into it) and NFTokenBrokerFee
    # (brokered mode) are unrepresentable here.
    "NFTokenAcceptOffer": COMMON_FIELDS | {"NFTokenSellOffer"},
    # Batch (XLS-56): the outer carries only the mode flag and the
    # RawTransactions array. BatchSigners / Signers / FeePayer /
    # TicketSequence / AccountTxnID are deliberately NOT in the schema —
    # multisign, delegation, and sponsorship are unrepresentable in v1.
    "Batch": COMMON_FIELDS | {"Flags", "RawTransactions"},
}
DEFAULT_ALLOWED_TX_TYPES = ["OfferCreate", "OfferCancel", "TrustSet",
                            "Payment", "NFTokenMint", "NFTokenCreateOffer",
                            "NFTokenAcceptOffer"]
# Transaction types a policy may EVER name in allowed_tx_types. "Batch"
# is supported but deliberately NOT in DEFAULT_ALLOWED_TX_TYPES: an
# operator opts in by listing it explicitly in a reviewed policy edit —
# it must never arrive silently through a default merge.
SUPPORTED_TX_TYPES = DEFAULT_ALLOWED_TX_TYPES + ["Batch"]

# ---------- Batch (XLS-56) constants — pinned in Phase 0 ----------
BATCH_MODE_ALL_OR_NOTHING = 65536        # tfAllOrNothing (0x00010000)
BATCH_MODE_ONLY_ONE = 131072             # tfOnlyOne      (0x00020000)
BATCH_MODE_UNTIL_FAILURE = 262144        # tfUntilFailure (0x00040000)
BATCH_MODE_INDEPENDENT = 524288          # tfIndependent  (0x00080000)
BATCH_MODE_FLAGS = (BATCH_MODE_ALL_OR_NOTHING, BATCH_MODE_ONLY_ONE,
                    BATCH_MODE_UNTIL_FAILURE, BATCH_MODE_INDEPENDENT)
TF_INNER_BATCH_TXN = 1073741824          # 0x40000000
BATCH_MIN_INNERS = 2                     # spec §9 / XLS-56 minimum
BATCH_MAX_INNERS = 4                     # spec §9 policy cap (protocol max 8)
BATCH_INNER_TYPES = ("OfferCreate", "OfferCancel", "Payment")
BATCH_RECORDS_DIR = XRPL_DIR / "hidden_files"

# NFTokenMint flag bits (xrpl-py NFTokenMintFlag).
NFT_MINT_FLAG_NAMES = {1: "burnable", 2: "only-xrp", 4: "trustline",
                       8: "transferable", 16: "mutable"}
# Absolute protocol ceiling for TransferFee (50000 = 50%). The policy cap
# can only tighten below this.
NFT_MAX_TRANSFER_FEE = 50000
# tfSellNFToken — the only NFTokenCreateOffer flag bit v1 supports.
NFT_SELL_FLAG = 1


def validate_tx_shape(tx: dict, allowed_types, allowed_override=None) -> list:
    """Strict schema check. Returns a list of problems (empty = valid).

    Unknown transaction types are rejected outright, and every field must
    be in the per-type schema — a Payment cannot smuggle Paths, SendMax,
    DeliverMin, memos, or a tfPartialPayment flag.

    `allowed_override` replaces the per-type allowed-field set (used for
    Batch inners, whose schema differs from the standalone schema by the
    documented inner adaptation: +Flags, -LastLedgerSequence).
    """
    problems = []
    ttype = tx.get("TransactionType")
    if ttype not in allowed_types:
        return [f"TransactionType {ttype!r} is not in the allowlist "
                f"{sorted(allowed_types)} — refusing"]
    allowed = allowed_override if allowed_override is not None \
        else ALLOWED_FIELDS.get(ttype, COMMON_FIELDS)
    for k in tx:
        if k not in allowed:
            problems.append(f"field {k!r} is not allowed for {ttype} — refusing")
    for k in REQUIRED_FIELDS.get(ttype, ()):
        if k not in tx:
            problems.append(f"field {k!r} is required for {ttype}")
    return problems


def validate_amounts(tx: dict) -> list:
    """Every amount/fee/sequence in the tx must be finite and sane.

    NaN or Infinity would poison limit comparisons (NaN > limit is False),
    so they are rejected outright — a fail-closed numeric boundary.
    """
    problems = []

    def num(a, label, positive=True):
        try:
            v = amount_value(a)
        except Exception:  # noqa: BLE001
            return f"{label} is not a valid amount"
        if not v.is_finite():
            return f"{label} is not finite — refusing"
        if positive and v <= 0:
            return f"{label} must be positive"
        return None

    ttype = tx.get("TransactionType")
    if ttype == "OfferCreate":
        for f in ("TakerPays", "TakerGets"):
            p = num(tx.get(f), f)
            if p:
                problems.append(p)
    elif ttype == "Payment":
        p = num(tx.get("Amount"), "Amount")
        if p:
            problems.append(p)
    elif ttype == "NFTokenCreateOffer":
        amt = tx.get("Amount")
        try:
            is_sell = bool(int(str(tx.get("Flags", 0))) & NFT_SELL_FLAG)
        except (ValueError, TypeError):
            is_sell = False
        if (is_sell and tx.get("Destination")
                and isinstance(amt, str) and amt == "0"):
            pass  # gift transfer (nft-send): 0 drops is the legitimate
            # amount. Shape enforcement (no Owner, valid destination)
            # lives in check_nft_offer + the envelope invariants.
        else:
            p = num(amt, "Amount")
            if p:
                problems.append(p)
    elif ttype == "TrustSet":
        la = tx.get("LimitAmount", {})
        try:
            v = Decimal(str(la.get("value", "")))
        except (InvalidOperation, ValueError, TypeError):
            problems.append("LimitAmount value is not a valid number")
            v = None
        if v is not None and (not v.is_finite() or v < 0):
            problems.append("LimitAmount must be a finite non-negative number")
    elif ttype == "NFTokenMint":
        try:
            ti = int(str(tx.get("NFTokenTaxon")))
            if not 0 <= ti <= 0xFFFFFFFF:
                problems.append("NFTokenTaxon out of uint32 range — refusing")
        except (ValueError, TypeError):
            problems.append("NFTokenTaxon must be an integer — refusing")
    for f in ("Fee", "Sequence", "LastLedgerSequence"):
        raw = tx.get(f)
        try:
            iv = int(str(raw))
            if iv <= 0:
                problems.append(f"{f} must be a positive integer")
        except (ValueError, TypeError):
            problems.append(f"{f} must be a positive integer")
    return problems


# ---------- NFT policy checks (v0.5) ----------

def nft_policy(policy: dict) -> dict:
    """The policy's nft section with v0.5 defaults. Never trust the
    operator's file to be complete — load_policy merges defaults, but
    check_policy can also be called with hand-built dicts in tests."""
    cfg = {
        "max_transfer_fee": 10000,    # out of 50000 = 10%
        "max_mints_per_day": 10,
        "allowed_mint_flags": [1, 8],  # tfBurnable + tfTransferable
        "max_uri_bytes": 256,
        # Buy side (nft-buy / nft-bid) is opt-in: accepting sell offers
        # spends XRP immediately and bids lock XRP, so the operator
        # enables it deliberately. max_bid_xrp caps a single bid.
        "allow_buy_offers": False,
        "max_bid_xrp": "10",
    }
    cfg.update(policy.get("nft") or {})
    return cfg


def check_nft_mint(tx: dict, policy: dict) -> list:
    """Policy denials for an NFTokenMint, derived from the tx + policy."""
    denials = []
    cfg = nft_policy(policy)

    uri = tx.get("URI", "")
    try:
        raw = bytes.fromhex(uri) if isinstance(uri, str) else None
    except (ValueError, TypeError):
        raw = None
    if raw is None:
        denials.append("NFTokenMint URI is not valid hex — refusing")
    elif len(raw) == 0:
        denials.append("NFTokenMint URI is empty — refusing")
    elif len(raw) > int(cfg["max_uri_bytes"]):
        denials.append(
            f"NFTokenMint URI is {len(raw)} bytes > max "
            f"{cfg['max_uri_bytes']} — refusing")

    try:
        fee = int(str(tx.get("TransferFee", 0)))
    except (ValueError, TypeError):
        denials.append("TransferFee must be an integer — refusing")
        fee = None
    if fee is not None:
        cap = min(int(cfg["max_transfer_fee"]), NFT_MAX_TRANSFER_FEE)
        if not 0 <= fee <= cap:
            denials.append(
                f"TransferFee {fee} outside [0, {cap}] "
                f"(policy cap {cfg['max_transfer_fee']}, protocol max "
                f"{NFT_MAX_TRANSFER_FEE}) — refusing")

    try:
        flags = int(str(tx.get("Flags", 0)))
    except (ValueError, TypeError):
        denials.append("Flags must be an integer — refusing")
        flags = None
    if flags is not None:
        allowed_bits = 0
        for b in cfg["allowed_mint_flags"]:
            allowed_bits |= int(b)
        if flags & ~allowed_bits:
            names = ", ".join(
                NFT_MINT_FLAG_NAMES.get(b, f"bit{b}")
                for b in NFT_MINT_FLAG_NAMES if flags & b and not allowed_bits & b)
            denials.append(
                f"mint flags {flags} include disallowed bits ({names}) — "
                f"policy allows {sorted(cfg['allowed_mint_flags'])}; refusing")

    return denials


def check_nft_offer(tx: dict, policy: dict) -> list:
    """Policy denials for an NFTokenCreateOffer — sell offers AND buy
    offers (bids). A buy offer is identified by the Owner field."""
    denials = []
    cfg = nft_policy(policy)

    nid = tx.get("NFTokenID", "")
    if not (isinstance(nid, str) and len(nid) == 64
            and all(c in "0123456789abcdefABCDEF" for c in nid)):
        denials.append("NFTokenID must be 64 hex characters — refusing")

    try:
        flags = int(str(tx.get("Flags", 0)))
    except (ValueError, TypeError):
        denials.append("Flags must be an integer — refusing")
        flags = None

    owner = tx.get("Owner")
    is_buy = owner is not None

    if is_buy:
        # ---- buy offer (bid) ----
        if not cfg.get("allow_buy_offers", False):
            denials.append(
                "nft buy side is disabled by policy "
                "(nft.allow_buy_offers=false) — refusing")
        if flags is not None:
            if flags & NFT_SELL_FLAG:
                denials.append(
                    "buy offer must not set tfSellNFToken — refusing")
            if flags & ~NFT_SELL_FLAG:
                denials.append(
                    f"unknown NFTokenCreateOffer flag bits in {flags} — "
                    f"refusing")
        amt = tx.get("Amount")
        if not isinstance(amt, str):
            denials.append("v1 bids are XRP-only (Amount must be drops) — "
                           "refusing")
        else:
            try:
                from xrpl.utils import drops_to_xrp
                bid = Decimal(drops_to_xrp(amt))
            except Exception:  # noqa: BLE001
                denials.append("bid Amount is not valid drops — refusing")
                bid = None
            if bid is not None:
                if bid <= 0:
                    denials.append("bid Amount must be positive — refusing")
                cap = Decimal(str(cfg.get("max_bid_xrp", "10")))
                if bid > cap:
                    denials.append(
                        f"bid {bid} XRP > policy max_bid_xrp {cap} — refusing")
        if not is_valid_classic_address(owner):
            denials.append("Owner is not a valid classic address — refusing")
    else:
        # ---- sell offer ----
        if flags is not None:
            if not flags & NFT_SELL_FLAG:
                denials.append(
                    "only SELL offers are supported (tfSellNFToken required) "
                    "— refusing")
            if flags & ~NFT_SELL_FLAG:
                denials.append(
                    f"unknown NFTokenCreateOffer flag bits in {flags} — "
                    f"refusing")
        if not isinstance(tx.get("Amount"), str):
            denials.append("v1 listings are XRP-only (Amount must be drops) — "
                           "refusing")
        elif tx.get("Amount") == "0" and tx.get("Destination") is None:
            # 0-drops carve-out: a gift TRANSFER is allowed only as a sell
            # offer aimed at a Destination (nft-send). A 0-XRP offer with
            # no destination is a meaningless public listing — refused.
            denials.append(
                "0-XRP NFTokenCreateOffer without a Destination — "
                "refusing (use nft-send for transfers)")

    dest = tx.get("Destination")
    if dest is not None and not is_valid_classic_address(dest):
        denials.append("Destination is not a valid classic address — refusing")

    return denials


# Synthetic asset key for the rolling NFT mint quota. Mint counts are not
# currency spends, but they reserve through the same atomic SpentTracker
# lifecycle so parallel signers cannot overshoot the cap.
NFT_MINT_ASSET = "NFT_MINT"


def check_mint_rate(policy: dict, tracker) -> list:
    """Provisional (non-mutating) rolling-24h mint check.

    Pending reservations count, so a second concurrent signer sees the
    first signer's in-flight mint. The atomic reservation happens at
    signing time in xrpl-sign.
    """
    cfg = nft_policy(policy)
    cap = int(cfg["max_mints_per_day"])
    return tracker.check_count(NFT_MINT_ASSET, 1, cap)


def _refuse_unvalidated(result, what):
    """Refuse data the node explicitly marks unvalidated.

    The ledger_index echo alone is not provenance: a node serving stale
    or forged data can echo any index. An explicit validated:false is a
    hard refusal. (A missing flag is tolerated — some rippled builds omit
    it on certain methods.)
    """
    if (result or {}).get("validated") is False:
        return f"{what}: the node served unvalidated data — refusing"
    return None


def _check_pinned_ledger(result, pinned, what):
    """Provenance check: the node must answer from the pinned ledger."""
    got = (result or {}).get("ledger_index")
    if got is None or str(got) != str(pinned):
        return (f"{what}: the ledger answered from ledger {got}, not the "
                f"pinned validated ledger {pinned} — refusing")
    return None


def fetch_nft_offer_entry(client, offer_index: str, ledger_index=None):
    """Fetch an NFTokenOffer ledger entry by its index. Returns
    (entry_dict, problem). problem is None on success. Fail closed:
    any lookup failure is a problem, never an assumption.

    ledger_index pins the read: the offer and the token metadata must
    come from ONE validated ledger, or a ledger boundary between the two
    reads could show an inconsistent picture."""
    from xrpl.models.requests import LedgerEntry
    if not (isinstance(offer_index, str) and len(offer_index) == 64
            and all(c in "0123456789abcdefABCDEF" for c in offer_index)):
        return None, ("offer index must be 64 hex characters — refusing")
    try:
        r = client.request(LedgerEntry(index=offer_index.upper(),
                                       ledger_index=ledger_index
                                       or "validated"))
    except Exception as e:  # noqa: BLE001
        return None, (f"could not read the offer from the ledger: {e} — "
                       f"refusing")
    if not r.is_successful():
        return None, (f"offer not on ledger (entryNotFound or node error) — "
                       f"refusing")
    problem = _refuse_unvalidated(r.result, "offer entry")
    if problem:
        return None, problem
    if ledger_index is not None:
        problem = _check_pinned_ledger(r.result, ledger_index,
                                       "offer entry")
        if problem:
            return None, problem
    node = (r.result or {}).get("node")
    if not isinstance(node, dict):
        return None, "ledger returned a malformed offer entry — refusing"
    return node, None


def fetch_nft_meta(client, owner: str, nftoken_id: str,
                   ledger_index=None):
    """On-ledger NFT metadata (URI text, taxon, issuer) for one token.

    Returns (uri_text, taxon, issuer, problem). issuer is the token's
    on-ledger Issuer field — the minter, a SEPARATE identity from the
    current seller on any resale. A missing token is a problem — this is
    the counterfeit check: the seller must actually own the token on
    the ledger right now. ledger_index pins the read (see
    fetch_nft_offer_entry).
    """
    from xrpl.models.requests import AccountNFTs
    marker = None
    while True:
        try:
            r = client.request(AccountNFTs(account=owner, limit=400,
                                           marker=marker,
                                           ledger_index=ledger_index
                                           or "validated"))
        except Exception as e:  # noqa: BLE001
            return None, None, None, (f"could not read the seller's NFTs: "
                                      f"{e} — refusing")
        if not r.is_successful():
            return None, None, None, ("could not read the seller's NFTs "
                                      "(node error) — refusing")
        problem = _refuse_unvalidated(r.result, "NFT inventory")
        if problem:
            return None, None, None, problem
        if ledger_index is not None:
            problem = _check_pinned_ledger(r.result, ledger_index,
                                           "NFT inventory")
            if problem:
                return None, None, None, problem
        for n in (r.result or {}).get("account_nfts", []):
            if n.get("NFTokenID") == nftoken_id:
                uri_txt = decode_nft_uri(n.get("URI", ""), 120)
                return uri_txt, n.get("NFTokenTaxon"), n.get("Issuer"), None
        marker = (r.result or {}).get("marker")
        if not marker:
            break
    return None, None, None, ("token not found in the seller's inventory — "
                              "the seller may no longer own it — refusing")


def nft_sell_offer_report(client, offer_index: str):
    """Full verification of an NFT sell offer from the ledger.

    Returns (report_lines, denials, xrp_amount_or_None). The report is
    the anti-counterfeit ceremony: seller, token id, price, on-ledger
    URI and taxon — facts for the human to judge, never an authenticity
    claim."""
    from xrpl.utils import drops_to_xrp
    lines = []
    # Pin ONE validated ledger for both reads: the offer and the seller's
    # token inventory must come from the same ledger, or a boundary
    # between the two reads could show an inconsistent picture.
    from xrpl.models.requests import Ledger as _LedgerReq
    try:
        pinned = int(client.request(
            _LedgerReq(ledger_index="validated")).result["ledger_index"])
    except Exception as e:  # noqa: BLE001
        return [], [f"could not pin a validated ledger: {e} — refusing"], None
    entry, problem = fetch_nft_offer_entry(client, offer_index,
                                           ledger_index=pinned)
    if problem:
        return [], [problem], None
    if entry.get("LedgerEntryType") != "NFTokenOffer":
        return [], [f"ledger entry is {entry.get('LedgerEntryType')}, not an "
                    f"NFT offer — refusing"], None
    flags = int(entry.get("Flags", 0) or 0)
    if not flags & NFT_SELL_FLAG:
        return [], ["the offer is a BUY offer, not a sell offer — "
                    "nft-buy only accepts sell offers — refusing"], None
    amount = entry.get("Amount")
    if not isinstance(amount, str):
        return [], ["sell offer is denominated in an IOU — v1 nft-buy is "
                    "XRP-only — refusing"], None
    try:
        price = Decimal(drops_to_xrp(amount))
    except Exception:  # noqa: BLE001
        return [], ["sell offer amount is not valid drops — refusing"], None
    seller = entry.get("Owner", "?")
    nid = entry.get("NFTokenID", "?")
    uri_txt, taxon, issuer, meta_problem = fetch_nft_meta(
        client, seller, nid, ledger_index=pinned)
    lines.append(f"offer:    {offer_index.upper()}")
    lines.append(f"seller:   {seller} (current owner)")
    # Issuer is the minter and is a SEPARATE identity from the seller on
    # any resale. Judge the token by the issuer, not by who is selling
    # it: anyone can mint the same artwork.
    lines.append(f"issuer:   {issuer or '?'} (minter)")
    if issuer and issuer != seller:
        lines.append("note:     seller is NOT the minter — this is a resale")
    lines.append(f"token:    {nid}")
    lines.append(f"price:    {price} XRP")
    if meta_problem:
        return lines, [meta_problem], None
    lines.append(f"uri:      {uri_txt}")
    lines.append(f"taxon:    {taxon}")
    expiry = entry.get("Expiration")
    if expiry is not None:
        import datetime as _dt
        unix = expiry + 946684800
        lines.append(
            "expires:  " + _dt.datetime.fromtimestamp(
                unix, tz=_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    return lines, [], price


# ---------- artist favorites (read-only watchlist) ----------

class FavoritesError(ValueError):
    """The favorites file is corrupt or an operation is invalid."""


FAVORITE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
XRP_CAFE_NFT_URL = "https://xrp.cafe/nft/{}"
# account_tx pages per favorite per nft-new run (newest-first, so a few
# pages cover any sane artist wallet; the window stop-condition usually
# fires long before the cap).
NFT_NEW_MAX_PAGES = 5
NFT_NEW_PAGE_LIMIT = 200


def load_favorites(path=None):
    """Load the named watchlist. {} when absent. Raises FavoritesError
    on corrupt JSON — fail loud, never silently empty."""
    p = Path(path) if path else FAVORITES_PATH
    if not p.exists():
        return {}
    try:
        favs = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError) as e:
        raise FavoritesError(
            f"favorites file is unreadable ({p}): {e} — fix or delete it")
    if not isinstance(favs, dict):
        raise FavoritesError(f"favorites file is not a JSON object ({p})")
    return favs


def save_favorites(favs, path=None):
    """Persist the watchlist atomically, owner-only 0600."""
    p = Path(path) if path else FAVORITES_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(favs, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def validate_favorite_name(name):
    """Returns a problem string, or None when the name is usable."""
    if not isinstance(name, str) or not FAVORITE_NAME_RE.match(name):
        return (f"favorite name {name!r} is invalid — use 1-32 chars: "
                "lowercase letters, digits, '-' or '_'")
    return None


FAVORITE_LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _\-.'(),&]{0,47}")


def validate_favorite_label(label):
    """Display labels stay plain: ASCII letters, digits, spaces and basic
    punctuation only (1-48 chars, must start alphanumeric). No emoji or
    stylized unicode — 'Jenna X', not 'Jenna 𝕏'. Returns a problem
    string, or None when the label is usable."""
    if not isinstance(label, str):
        return "label must be text"
    if not label or len(label) > 48 or not FAVORITE_LABEL_RE.fullmatch(label):
        return ("label must be 1-48 plain characters (letters, numbers, "
                "spaces, -_.'(),&) starting with a letter or digit — "
                "no emoji or stylized unicode")
    try:
        label.encode("ascii")
    except (UnicodeEncodeError, ValueError):
        return ("label must be plain ASCII — no emoji or stylized unicode")
    if not label.strip():
        return "label cannot be blank"
    return None


def display_address(addr, favs=None):
    """Human rendering of a classic address.

    Favorite with a label -> 'Jenna X (rABC…WXYZ)'; favorite without a
    label -> 'name (rABC…WXYZ)'; anything else -> 'rABC…WXYZ'.
    Labels are the user's own local notes, never identity proof.
    Never raises."""
    try:
        if not addr or not isinstance(addr, str):
            return "?"
        short = f"{addr[:4]}…{addr[-4:]}" if len(addr) > 12 else addr
        if favs:
            for name, fav in favs.items():
                if isinstance(fav, dict) and fav.get("address") == addr:
                    shown = fav.get("label") or name
                    return f"{shown} ({short})"
        return short
    except Exception:
        return "?"


def resolve_fav_or_addr(token, favs):
    """Resolve a favorite name or classic address for READ commands.
    Returns (address, problem). Favorites take precedence; anything
    else is a problem, never a guess. Writes never use this — exact
    addresses only."""
    if isinstance(token, str) and token in favs \
            and isinstance(favs[token], dict):
        return favs[token].get("address"), None
    if is_valid_classic_address(token):
        return token, None
    return None, (f"{token!r} is neither a favorite name nor a valid "
                  "classic address (base58 checksum failed)")


# ---------- NFT collections + templates (local registries) ----------
#
# A collection is the pair issuer + NFTokenTaxon (XRPL has no on-ledger
# collection object; taxon alone is not unique across issuers). A
# template is a named metadata field schema (labels only, v1 strings).
# Both files are agent-writable local state: the assistant shows the
# exact diff and gets an explicit human yes before any write (the
# policy.json rule). The mint-time issuer/authorized-minter check is the
# backstop — it passes or fails on ledger facts, never on these files.

class RegistryError(ValueError):
    """A collections/templates registry file is corrupt or invalid."""


REGISTRY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def validate_registry_name(name, kind):
    """Returns a problem string, or None when the name is usable."""
    if not isinstance(name, str) or not REGISTRY_NAME_RE.match(name):
        return (f"{kind} name {name!r} is invalid — use 1-32 chars: "
                "lowercase letters, digits, '-' or '_'")
    return None


def _load_registry(path, kind):
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as e:
        raise RegistryError(
            f"{kind} registry is unreadable ({path}): {e} — fix or delete it")
    if not isinstance(data, dict):
        raise RegistryError(f"{kind} registry is not a JSON object ({path})")
    return data


def _save_registry(data, path):
    """Persist a registry atomically, owner-only 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def load_collections(path=None):
    p = Path(path) if path else COLLECTIONS_PATH
    return _load_registry(p, "collections")


def save_collections(data, path=None):
    p = Path(path) if path else COLLECTIONS_PATH
    _save_registry(data, p)


def load_templates(path=None):
    p = Path(path) if path else TEMPLATES_PATH
    return _load_registry(p, "templates")


def save_templates(data, path=None):
    p = Path(path) if path else TEMPLATES_PATH
    _save_registry(data, p)


def validate_taxon(value):
    """NFTokenTaxon must be an integer fitting in a uint32. Returns
    (taxon_int, problem)."""
    if isinstance(value, bool):
        return None, "taxon must be an integer 0..4294967295"
    try:
        t = int(str(value).strip())
    except (TypeError, ValueError, AttributeError):
        return None, f"taxon {value!r} is not an integer"
    if not 0 <= t <= 0xFFFFFFFF:
        return None, f"taxon {value!r} must fit in a uint32 (0..4294967295)"
    return t, None


def validate_template_label(label):
    """A template field label: non-empty, <=64 chars, no control chars,
    and never one of the reserved metadata keys. Returns a problem
    string, or None when usable."""
    if not isinstance(label, str) or not label.strip():
        return "field label must be a non-empty string"
    label = label.strip()
    if len(label) > 64:
        return f"field label {label!r} exceeds 64 characters"
    if any(ord(c) < 32 or ord(c) == 127 for c in label):
        return f"field label {label!r} contains control characters"
    if label in NFT_METADATA_RESERVED:
        return (f"field label {label!r} is reserved "
                "(name, description, image, minted_with, minted_with_url)")
    return None


def parse_template_field(spec):
    """'label' | 'label:required' | 'label:optional' -> (label, required,
    problem). A trailing ':required'/':optional' is only treated as a
    marker when it is exactly that suffix; anything else stays part of
    the label."""
    if not isinstance(spec, str) or not spec.strip():
        return None, None, "template field must be a non-empty string"
    s = spec.strip()
    label, required = s, False
    if ":" in s:
        maybe_label, maybe_req = s.rsplit(":", 1)
        if maybe_req.lower() in ("required", "optional"):
            label, required = maybe_label.strip(), maybe_req.lower() == "required"
    problem = validate_template_label(label)
    if problem:
        return None, None, problem
    return label, required, None


def check_nft_mint_authorization(client, issuer, signer):
    """Fail-closed authorization for minting into a collection.

    Returns None when `signer` may mint for `issuer`: the signer IS the
    issuer, or the issuer's on-ledger authorized NFTokenMinter (read from
    the VALIDATED ledger). Returns a problem string otherwise — including
    on ANY lookup failure. The ledger is the authority; a tampered local
    registry can never pass this check.
    """
    if signer == issuer:
        return None
    from xrpl.models.requests import AccountInfo
    try:
        r = client.request(AccountInfo(account=issuer,
                                       ledger_index="validated"))
    except Exception as e:  # noqa: BLE001
        return (f"could not verify NFTokenMinter for {short_addr(issuer)}: "
                f"{e} — refusing")
    if not r.is_successful():
        return (f"could not verify NFTokenMinter for {short_addr(issuer)} "
                "(node error) — refusing")
    res = r.result or {}
    # ledger_index="validated" is a request, not a guarantee — refuse the
    # data unless the node confirms it.
    if res.get("validated") is not True:
        return ("NFTokenMinter lookup returned unvalidated ledger data — "
                "refusing")
    minter = (res.get("account_data") or {}).get("NFTokenMinter")
    if minter == signer:
        return None
    return (f"{short_addr(signer)} is not {short_addr(issuer)} and is not "
            "its authorized NFTokenMinter — refusing")


def count_collection_tokens(client, issuer, taxon, max_pages=25):
    """Read-only: (count, recent_ids, problem). Pages the issuer's NFTs on
    the validated ledger and counts those with NFTokenTaxon == taxon
    (client-side filter — the ledger has no taxon filter). recent_ids
    holds up to 10 token IDs, newest page first."""
    from xrpl.models.requests import AccountNFTs
    count = 0
    recent = []
    marker = None
    for _ in range(max_pages):
        kw = {"account": issuer, "limit": 400, "ledger_index": "validated"}
        if marker:
            kw["marker"] = marker
        try:
            r = client.request(AccountNFTs(**kw))
        except Exception as e:  # noqa: BLE001
            return None, None, f"could not read the issuer's NFTs: {e} — refusing"
        if not r.is_successful():
            return None, None, ("could not read the issuer's NFTs "
                                "(node error) — refusing")
        res = r.result or {}
        if res.get("validated") is not True:
            return None, None, ("issuer NFT lookup returned unvalidated "
                                "ledger data — refusing")
        for n in res.get("account_nfts", []):
            try:
                t = int(n.get("NFTokenTaxon"))
            except (TypeError, ValueError):
                continue
            if t == taxon:
                count += 1
                if len(recent) < 10:
                    recent.append(n.get("NFTokenID"))
        marker = res.get("marker")
        if not marker:
            break
    return count, recent, None


# ---------- assistant profile (onboarding) ----------

class ProfileError(Exception):
    """Profile file unreadable or from a newer skill version."""


# Membership / interest tags: lowercase, 1-40 chars.
PROFILE_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9 _-]{0,39}$")
# XRPL family seeds are base58 starting with 's' (secp256k1 ~29 chars,
# ed25519 'sEd…' longer). Classic addresses start with 'r' — a valid
# address never matches this.
SEED_LIKE_RE = re.compile(r"^s[1-9A-HJ-NP-Za-km-z]{27,60}$")
PROFILE_BOOL_TRUE = {"true", "yes", "y", "1", "on"}
PROFILE_BOOL_FALSE = {"false", "no", "n", "0", "off"}
# Conventional interest tags the assistant may suggest. Free-form tags
# are also accepted — this list only seeds suggestions.
SUGGESTED_INTERESTS = ["trading", "nfts", "dao-governance", "discovery",
                       "defi", "gaming"]


def looks_like_secret(s):
    """Heuristic: does this look like a wallet seed/secret, not an address?

    Never used to *detect* a real secret for storage — only to REFUSE
    one. False positives are safe (the user just retypes); a false
    negative still fails classic-address validation downstream.
    """
    if not isinstance(s, str):
        return False
    t = s.strip()
    if SEED_LIKE_RE.match(t):
        return True
    low = t.lower()
    return "seed" in low or "secret" in low


SEED_WARNING = (
    "STOP — that looks like a wallet SEED/secret, not an address. "
    "NEVER share your seed with anyone or anything, including this skill. "
    "Your watch-only XRPL address starts with 'r'. Nothing was saved."
)


def validate_watch_address(addr):
    """Returns a problem string, or None when the address is a usable
    watch-only classic address. Seed-like input gets the loud refusal."""
    if not isinstance(addr, str) or not addr.strip():
        return "address is empty"
    a = addr.strip()
    if looks_like_secret(a):
        return SEED_WARNING
    if not is_valid_classic_address(a):
        return ("address is not a valid classic address "
                "(base58 checksum failed) — it must start with 'r'")
    return None


def default_profile():
    now = int(time.time())
    return {
        "schema_version": PROFILE_SCHEMA_VERSION,
        "display_name": "",
        "xrpl_addresses": [],
        "memberships": [],
        "interests": [],
        "alerts": {"price_moves": False, "threshold_pct": 3.0},
        "created_at": now,
        "updated_at": now,
        # giveaway: community opt-in state. Managed ONLY by the giveaway
        # opt-in flow — `opt_in` flips to true only after the 1-drop entry
        # payment is validated on-ledger, never at proposal time.
        "giveaway": {"opt_in": False, "opt_in_tx": None},
    }


def normalize_profile(prof):
    """Fill defaults for missing keys so `show` always renders the full
    shape. Returns the normalized dict (mutates the input)."""
    base = default_profile()
    for key, val in base.items():
        if key not in prof:
            prof[key] = val
    if not isinstance(prof.get("alerts"), dict):
        prof["alerts"] = {"price_moves": False, "threshold_pct": 3.0}
    else:
        for key, val in base["alerts"].items():
            if key not in prof["alerts"]:
                prof["alerts"][key] = val
    if not isinstance(prof.get("giveaway"), dict):
        prof["giveaway"] = {"opt_in": False, "opt_in_tx": None}
    else:
        # schema-v1 profiles written before the giveaway feature get the
        # default (not opted in); never let a stray key break readers.
        for key, val in base["giveaway"].items():
            if key not in prof["giveaway"]:
                prof["giveaway"][key] = val
    for key in ("xrpl_addresses", "memberships", "interests"):
        if not isinstance(prof.get(key), list):
            prof[key] = []
    return prof


def load_profile(path=None):
    """Load the assistant profile. {} when absent (not onboarded yet).
    Raises ProfileError on corrupt JSON or a newer schema — fail loud,
    never silently empty."""
    p = Path(path) if path else PROFILE_PATH
    if not p.exists():
        return {}
    try:
        prof = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError) as e:
        raise ProfileError(
            f"profile file is unreadable ({p}): {e} — fix or delete it")
    if not isinstance(prof, dict):
        raise ProfileError(f"profile file is not a JSON object ({p})")
    ver = prof.get("schema_version", 1)
    if ver > PROFILE_SCHEMA_VERSION:
        raise ProfileError(
            f"profile schema v{ver} is newer than this skill "
            f"(v{PROFILE_SCHEMA_VERSION}) — upgrade the skill")
    return normalize_profile(prof)


def save_profile(prof, path=None):
    """Persist the profile atomically, owner-only 0600. Stamps updated_at."""
    p = Path(path) if path else PROFILE_PATH
    prof = dict(prof)
    prof["schema_version"] = PROFILE_SCHEMA_VERSION
    prof["updated_at"] = int(time.time())
    if "created_at" not in prof:
        prof["created_at"] = prof["updated_at"]
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(prof, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def set_profile_field(prof, field, value):
    """Set a scalar profile field. Returns a problem string, or None."""
    if field == "display_name":
        name = (value or "").strip()
        if not name:
            return "display_name must not be empty"
        if len(name) > 40:
            return "display_name is too long (max 40 chars)"
        prof["display_name"] = name
        return None
    if field == "alerts.price_moves":
        v = (value or "").strip().lower()
        if v in PROFILE_BOOL_TRUE:
            prof["alerts"]["price_moves"] = True
            return None
        if v in PROFILE_BOOL_FALSE:
            prof["alerts"]["price_moves"] = False
            return None
        return (f"alerts.price_moves must be true/false (got {value!r})")
    if field == "alerts.threshold_pct":
        try:
            pct = float(value)
        except (TypeError, ValueError):
            return (f"alerts.threshold_pct must be a number (got {value!r})")
        if not 0.5 <= pct <= 50:
            return "alerts.threshold_pct must be between 0.5 and 50"
        prof["alerts"]["threshold_pct"] = pct
        return None
    return (f"unknown profile field {field!r} — settable: display_name, "
            "alerts.price_moves, alerts.threshold_pct "
            "(addresses/memberships/interests use add-*/remove-*)")


def normalize_tag(name):
    """Lowercase/strip a membership or interest tag. Returns (tag, problem)."""
    if not isinstance(name, str):
        return None, "tag must be text"
    tag = name.strip().lower()
    if not PROFILE_TAG_RE.match(tag):
        return None, (f"tag {name!r} is invalid — use 1-40 chars: lowercase "
                       "letters, digits, space, '-' or '_'")
    return tag, None


def add_profile_list_item(prof, key, value):
    """Add to xrpl_addresses/memberships/interests. Returns problem or None."""
    if key == "xrpl_addresses":
        problem = validate_watch_address(value)
        if problem:
            return problem
        addr = value.strip()
        if addr in prof["xrpl_addresses"]:
            return f"address {addr} is already in your profile"
        prof["xrpl_addresses"].append(addr)
        return None
    tag, problem = normalize_tag(value)
    if problem:
        return problem
    if tag in prof[key]:
        return f"{key[:-1]} {tag!r} is already in your profile"
    prof[key].append(tag)
    return None


def remove_profile_list_item(prof, key, value):
    """Remove from xrpl_addresses/memberships/interests. Returns problem/None."""
    if key == "xrpl_addresses":
        addr = (value or "").strip()
        if addr not in prof["xrpl_addresses"]:
            return f"address {addr} is not in your profile"
        prof["xrpl_addresses"].remove(addr)
        return None
    tag = (value or "").strip().lower()
    if tag not in prof[key]:
        return f"{key[:-1]} {tag!r} is not in your profile"
    prof[key].remove(tag)
    return None


# ---------- friday community giveaway ----------
#
# Design: anyone can donate to the donation wallet; entrants opt in with a
# single 1-drop (0.000001 XRP) Payment to the donation wallet carrying the
# opt-in destination tag. One marker-paged account_tx scan of the donation
# wallet finds every entrant — no server, no registration list. The Friday
# draw selects a winner deterministically from a FUTURE ledger hash, so the
# outcome is independently verifiable by anyone. The draw only SELECTS; it
# never builds or submits a gift transaction (that stays human-approved).
#
# The donation wallet below ("Musegives") is public by design — publishing
# it is how people find the pot. Never put a seed anywhere near this file.

GIVEAWAY_PATH = XRPL_DIR / "giveaway.json"
GIVEAWAY_SCHEMA_VERSION = 1
DEFAULT_DONATION_WALLET = "rnkt27oqgJiRfsuwCogqrLwYx4NNooMFdB"  # "Musegives"
DEFAULT_OPT_IN_TAG = 777
OPT_IN_DROPS = "1"  # exactly 1 drop = 0.000001 XRP

# P2: the gift path. The donation wallet's seed is read ONLY from the
# XRPL_GIVEAWAY_SEED environment variable (vault-injected in production,
# exactly like XRPL_SEED) — with one deliberate fallback: `giveaway setup`
# may store it in giveaway.json (owner-only 0600), which ONLY the signer
# ever reads. It never touches chat, logs, or proposals.
GIVEAWAY_SEED_ENV = "XRPL_GIVEAWAY_SEED"
GIVEAWAY_POLICY_PATH = XRPL_DIR / "giveaway_policy.json"
GIVEAWAY_STATE_PATH = XRPL_DIR / "giveaway_state.json"
GIVEAWAY_STATE_LOCK_PATH = XRPL_DIR / "giveaway_state.lock"
GIVEAWAY_LAST_DRAW_PATH = XRPL_DIR / "giveaway_last_draw.json"
GIFT_ACTION = "giveaway-gift"
DEFAULT_MAX_GIFT_XRP = "10"  # per-gift XRP cap; raise deliberately, not by accident

# Transaction types that count as "wallet activity" for giveaway eligibility.
# The 1-drop opt-in Payment itself is explicitly NOT activity.
WALLET_ACTION_TYPES = {
    "Payment",            # any payment that is not the opt-in itself
    "OfferCreate",
    "OfferCancel",
    "TrustSet",
    "NFTokenMint",
    "NFTokenCreateOffer",
    "NFTokenAcceptOffer",
    "NFTokenCancelOffer",
}


def default_giveaway_config():
    return {
        "schema_version": GIVEAWAY_SCHEMA_VERSION,
        "donation_wallet": DEFAULT_DONATION_WALLET,
        "opt_in_tag": DEFAULT_OPT_IN_TAG,
        "max_gift_xrp": DEFAULT_MAX_GIFT_XRP,
        "network": "mainnet",
    }


def ensure_giveaway_config():
    """Write ~/.xrpl/giveaway.json with defaults when missing (owner-only
    0600, atomic)."""
    if not GIVEAWAY_PATH.exists():
        GIVEAWAY_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = GIVEAWAY_PATH.with_name(GIVEAWAY_PATH.name + ".tmp")
        tmp.write_text(json.dumps(default_giveaway_config(), indent=2,
                                  sort_keys=True) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, GIVEAWAY_PATH)


def load_giveaway_config(donation_wallet_override=None):
    """Config for the giveaway commands. `--donation-wallet r…` lets any
    community leader point the same machinery at their own wallet with no
    code changes. Exits on an invalid wallet/tag — an invalid config must
    never silently scan the wrong wallet."""
    ensure_giveaway_config()
    try:
        raw = json.loads(GIVEAWAY_PATH.read_text())
    except (json.JSONDecodeError, OSError) as e:
        sys.exit(f"giveaway: {GIVEAWAY_PATH} is unreadable: {e}")
    if not isinstance(raw, dict):
        sys.exit(f"giveaway: {GIVEAWAY_PATH} is not a JSON object")
    cfg = default_giveaway_config()
    cfg.update(raw)
    if donation_wallet_override:
        wallet = donation_wallet_override.strip()
        if not is_valid_classic_address(wallet):
            sys.exit(f"giveaway: --donation-wallet {wallet!r} is not a "
                     f"valid classic address")
        cfg["donation_wallet"] = wallet
    wallet = cfg.get("donation_wallet", "")
    if not is_valid_classic_address(wallet):
        sys.exit(f"giveaway: donation_wallet {wallet!r} in {GIVEAWAY_PATH} "
                 f"is not a valid classic address — fix the file")
    tag = cfg.get("opt_in_tag", DEFAULT_OPT_IN_TAG)
    if not isinstance(tag, int) or not (0 <= tag <= 0xFFFFFFFF):
        sys.exit(f"giveaway: opt_in_tag {tag!r} in {GIVEAWAY_PATH} must be "
                 f"an integer 0..4294967295")
    cfg["donation_wallet"] = wallet
    cfg["opt_in_tag"] = tag
    mgx = cfg.get("max_gift_xrp", DEFAULT_MAX_GIFT_XRP)
    try:
        mgx_d = Decimal(str(mgx))
    except Exception:  # noqa: BLE001
        sys.exit(f"giveaway: max_gift_xrp {mgx!r} in {GIVEAWAY_PATH} "
                 f"is not a number")
    if not mgx_d.is_finite() or mgx_d <= 0:
        sys.exit(f"giveaway: max_gift_xrp {mgx!r} in {GIVEAWAY_PATH} "
                 f"must be a positive number")
    cfg["max_gift_xrp"] = mgx_d
    net = cfg.get("network", "mainnet")
    if net not in NETWORKS:
        sys.exit(f"giveaway: network {net!r} in {GIVEAWAY_PATH} is not one of "
                 f"{sorted(NETWORKS)}")
    cfg["network"] = net
    return cfg


def is_opt_in_payment(entry, donation_wallet, opt_in_tag):
    """Pure check: is this account_tx entry a valid giveaway opt-in?

    All five must hold: validated, Payment, FROM someone else (never the
    donation wallet paying itself), TO the donation wallet, exactly
    OPT_IN_DROPS with the exact opt-in destination tag, successful result.
    """
    if not entry.get("validated"):
        return False
    tx = entry.get("tx") or {}
    if tx.get("TransactionType") != "Payment":
        return False
    meta = entry.get("meta") or entry.get("metaData") or {}
    if meta.get("TransactionResult") != "tesSUCCESS":
        return False
    if tx.get("Account") == donation_wallet:
        return False
    if tx.get("Destination") != donation_wallet:
        return False
    if tx.get("DestinationTag") != opt_in_tag:
        return False
    if str(tx.get("Amount")) != OPT_IN_DROPS:
        return False
    return True


def _account_tx_all(client, account, page_limit=200, max_pages=25):
    """Marker-page account_tx, newest first. Returns (entries, problem)."""
    from xrpl.models.requests import AccountTx
    entries, marker, pages = [], None, 0
    while True:
        kw = {"account": account, "limit": page_limit}
        if marker is not None:
            kw["marker"] = marker
        try:
            resp = client.request(AccountTx(**kw))
        except Exception as e:
            return None, f"account_tx for {account[:10]}… failed: {e}"
        if not resp.is_successful():
            return None, (f"account_tx for {account[:10]}… failed: "
                          f"{(resp.result or {}).get('error', resp.result)}")
        res = resp.result or {}
        entries.extend(res.get("transactions") or [])
        marker = res.get("marker")
        pages += 1
        if not marker or pages >= max_pages:
            break
    return entries, None


def scan_opt_ins(client, donation_wallet, opt_in_tag):
    """Scan the donation wallet's incoming txs for valid opt-ins.
    Returns ({address: earliest_opt_in_hash}, problem)."""
    entries, problem = _account_tx_all(client, donation_wallet)
    if problem:
        return None, problem
    found = {}
    for entry in entries:
        if is_opt_in_payment(entry, donation_wallet, opt_in_tag):
            # newest-first scan: later overwrites keep the earliest tx.
            found[entry["tx"]["Account"]] = entry.get("hash")
    return found, None


def find_opt_in_tx(client, account, donation_wallet, opt_in_tag):
    """The account's own opt-in payment to the donation wallet, if any.
    Returns (hash | None, problem). Scans the account's history, so the
    donation wallet doesn't even need to have received it yet."""
    entries, problem = _account_tx_all(client, account, max_pages=10)
    if problem:
        return None, problem
    best = None
    for entry in reversed(entries):  # oldest first -> keep the earliest
        if is_opt_in_payment(entry, donation_wallet, opt_in_tag) \
                and entry["tx"]["Account"] == account:
            if best is None:
                best = entry.get("hash")
    return best, None


def count_wallet_actions(client, account, exclude_hashes=()):
    """Count the account's qualifying wallet actions (opt-in txs excluded).
    Returns (count, problem). Only successful, validated txs count."""
    excluded = set(exclude_hashes or ())
    entries, problem = _account_tx_all(client, account, max_pages=10)
    if problem:
        return None, problem
    n = 0
    for entry in entries:
        if entry.get("hash") in excluded:
            continue
        if not entry.get("validated"):
            continue
        meta = entry.get("meta") or entry.get("metaData") or {}
        if meta.get("TransactionResult") != "tesSUCCESS":
            continue
        tx = entry.get("tx") or {}
        if tx.get("Account") != account:
            continue  # inbound noise (e.g. someone paying them) isn't activity
        if tx.get("TransactionType") in WALLET_ACTION_TYPES:
            n += 1
    return n, None


def eligible_entrants(client, donation_wallet, opt_in_tag):
    """Everyone who opted in, annotated with eligibility.
    Returns (list of {address, opt_in_tx, action_count, eligible}, problem).
    Sorted by address so the draw order is canonical."""
    opt_ins, problem = scan_opt_ins(client, donation_wallet, opt_in_tag)
    if problem:
        return None, problem
    entrants = []
    for address in sorted(opt_ins):
        opt_in_hash = opt_ins[address]
        actions, problem = count_wallet_actions(client, address,
                                                exclude_hashes=(opt_in_hash,))
        if problem:
            return None, problem
        entrants.append({
            "address": address,
            "opt_in_tx": opt_in_hash,
            "action_count": actions,
            "eligible": actions >= 1,
        })
    return entrants, None


def pick_giveaway_winner(eligible, ledger_hash):
    """Pure, deterministic draw. `eligible` is the sorted-by-address list of
    {address, opt_in_tx} dicts (exactly as eligible_entrants returns).
    seed = ledger_hash + ":" + comma-joined opt-in hashes in address order;
    index = sha256(seed) mod len(eligible).
    Returns (index, digest_hex, seed_string). Raises on empty input."""
    if not eligible:
        raise ValueError("pick_giveaway_winner: no eligible entrants")
    ordered = sorted(eligible, key=lambda e: e["address"])
    seed = ledger_hash + ":" + ",".join(e["opt_in_tx"] for e in ordered)
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return int(digest, 16) % len(ordered), digest, seed


def wait_for_ledger_hash(client, target_index, timeout=600, poll=5):
    """Wait until target_index is validated, then return its hash.
    Returns (ledger_hash, problem). The draw uses a FUTURE ledger hash so
    the outcome can't be known (or rigged) before the drawing time."""
    from xrpl.models.requests import Ledger
    deadline = time.time() + timeout
    while True:
        idx, problem = get_validated_ledger(client)
        if problem:
            return None, problem
        if idx >= target_index:
            break
        if time.time() > deadline:
            return None, (f"timed out waiting for ledger {target_index} "
                          f"(validated at {idx})")
        time.sleep(poll)
    try:
        resp = client.request(Ledger(ledger_index=target_index))
    except Exception as e:
        return None, f"ledger {target_index} fetch failed: {e}"
    if not resp.is_successful():
        return None, (f"ledger {target_index} fetch failed: "
                      f"{(resp.result or {}).get('error', resp.result)}")
    res = resp.result or {}
    h = res.get("ledger_hash") or (res.get("ledger") or {}).get("ledger_hash")
    if not h:
        return None, f"ledger {target_index} response had no hash"
    return h, None


# ---------- giveaway gifts (P2) ----------
#
# `giveaway gift` PROPOSES a prize payment from the donation wallet. It is
# proposed exactly like any other write (full ceremony, hash-bound
# envelope) and signed only after independent human approval of that
# exact hash — there is no auto-send path anywhere in this flow.
#
# Signing uses the donation wallet's OWN key under the giveaway policy
# (~/.xrpl/giveaway_policy.json), not the main wallet's policy:
#   xrpl-sign --hash <h> --approve \
#       --seed-env XRPL_GIVEAWAY_SEED --policy ~/.xrpl/giveaway_policy.json
# The vault injects XRPL_GIVEAWAY_SEED after human approval (same pattern
# as XRPL_SEED); `giveaway setup` is the deliberate local-storage fallback.

def check_payment_destination(tx, policy):
    """Denial reasons for a Payment's destination (pure — no network).

    Default: exact (address, destination-tag) allowlist match. Giveaway
    mode (`allow_any_payment_destination`): winners are arbitrary
    addresses — the human approved this exact destination in the proposal
    ceremony, so the signer only re-validates the shape (valid classic
    address, never seed-like)."""
    denials = []
    dest, tag = tx.get("Destination", ""), tx.get("DestinationTag")
    if policy.get("allow_any_payment_destination"):
        if not is_valid_classic_address(dest):
            denials.append(
                f"destination {dest!r} is not a valid classic address")
        elif looks_like_secret(dest):
            denials.append("destination looks like a seed/secret — refusing")
        return denials
    allowlist = policy.get("destination_allowlist", [])
    ok = any(e.get("address") == dest and e.get("destination_tag") == tag
             for e in allowlist)
    if not ok:
        denials.append(
            f"destination ({str(dest)[:12]}…, tag {tag}) not in "
            f"destination_allowlist ({len(allowlist)} entries)")
    return denials


def validate_gift_destination(to, donation_wallet):
    """Problem string, or None when `to` is a usable gift destination.

    Seed-like input gets the loud STOP refusal (same as profile
    add-address); anything that isn't a valid classic address is refused;
    the donation wallet itself is refused (a gift to yourself is pointless).
    """
    if not isinstance(to, str) or not to.strip():
        return "winner address is empty"
    t = to.strip()
    if looks_like_secret(t):
        return SEED_WARNING
    if not is_valid_classic_address(t):
        return ("winner address is not a valid classic address "
                "(base58 checksum failed) — it must start with 'r'")
    if t == donation_wallet:
        return ("winner is the donation wallet itself — "
                "a gift to yourself is pointless")
    return None


def check_gift_cap(amount: Decimal, ccy: str, max_gift_xrp: Decimal):
    """Refuse XRP gifts above the deliberate per-gift cap.

    IOU gifts are NOT comparable to an XRP cap without a price feed, so
    they are bounded instead by the giveaway policy's per-asset
    spend_limits, enforced fail-closed by the signer at signing time.
    """
    if ccy == "XRP" and amount > max_gift_xrp:
        return (f"gift of {amount} XRP exceeds max_gift_xrp={max_gift_xrp} — "
                f"raise the cap deliberately in {GIVEAWAY_PATH} (and the "
                f"giveaway policy's XRP per-tx limit) if you mean it")
    return None


def read_giveaway_seed():
    """Return the donation-wallet seed from giveaway.json, or None.

    ONLY the signer calls this (as a fallback when XRPL_GIVEAWAY_SEED is
    unset). The value is never printed, logged, or put in a proposal.
    """
    try:
        raw = json.loads(GIVEAWAY_PATH.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    seed = raw.get("seed") if isinstance(raw, dict) else None
    return seed if isinstance(seed, str) and seed.strip() else None


def write_giveaway_seed(seed):
    """Atomically store the seed in giveaway.json (owner-only 0600).

    Called ONLY by the interactive `giveaway setup` (getpass, never
    echoed). Never prints the seed."""
    ensure_giveaway_config()
    raw = json.loads(GIVEAWAY_PATH.read_text())
    if not isinstance(raw, dict):
        raw = {}
    raw["seed"] = seed
    tmp = GIVEAWAY_PATH.with_name(GIVEAWAY_PATH.name + ".tmp")
    tmp.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, GIVEAWAY_PATH)


def default_giveaway_policy(max_gift_xrp, network):
    """The signer policy for donation-wallet gifts. Written once by
    `giveaway setup`; the leader edits it directly after that.

    Deliberately narrow: only Payment and NFTokenCreateOffer, only the
    giveaway network. Destinations are NOT allowlisted (winners are
    arbitrary addresses) — the human approves each exact destination in
    the proposal ceremony, the signer re-validates the address shape, and
    max_gift_xrp bounds every XRP gift."""
    mgx = str(max_gift_xrp)
    return {
        "policy_version": POLICY_VERSION,
        "giveaway": True,
        "network_lock": network,
        "allowed_tx_types": ["Payment", "NFTokenCreateOffer"],
        "allow_any_payment_destination": True,
        "max_fee_drops": 100,
        "spend_limits": {
            "XRP": {"per_tx": mgx, "per_day": str(Decimal(mgx) * 2)},
        },
        "destination_allowlist": [],
        "max_deviation_bps": 1000,
        "max_spread_bps": 1000,
        "min_book_depth": "5",
        "max_offer_lifetime_seconds": 86400,
        "proposal_ttl_seconds": 86400,
        "nft": json.loads(json.dumps(DEFAULT_POLICY["nft"])),
    }


def write_giveaway_policy(max_gift_xrp, network):
    """Write ~/.xrpl/giveaway_policy.json (0600, atomic). Refuses to
    overwrite an existing policy — the leader edits it directly."""
    if GIVEAWAY_POLICY_PATH.exists():
        return False
    GIVEAWAY_POLICY_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = GIVEAWAY_POLICY_PATH.with_name(GIVEAWAY_POLICY_PATH.name + ".tmp")
    tmp.write_text(json.dumps(default_giveaway_policy(max_gift_xrp, network),
                              indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, GIVEAWAY_POLICY_PATH)
    return True


def giveaway_sign_command(proposal_hash, profile_name="adhoc-testnet"):
    """The exact signer invocation for a giveaway-gift proposal."""
    if profile_name == "adhoc-testnet":
        return (f"xrpl-sign --hash {proposal_hash} --approve "
                f"--seed-env {GIVEAWAY_SEED_ENV} --policy {GIVEAWAY_POLICY_PATH}")
    return (f"xrpl-sign --profile {profile_name} "
            f"--hash {proposal_hash} --approve")


def save_last_draw(record):
    """Persist the public draw result for `giveaway announce` (0600,
    atomic). No secrets — the draw is public by design."""
    GIVEAWAY_LAST_DRAW_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = GIVEAWAY_LAST_DRAW_PATH.with_name(
        GIVEAWAY_LAST_DRAW_PATH.name + ".tmp")
    tmp.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, GIVEAWAY_LAST_DRAW_PATH)


def load_last_draw():
    """Return the last draw record dict, or None when no draw is on record."""
    try:
        raw = json.loads(GIVEAWAY_LAST_DRAW_PATH.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    return raw if isinstance(raw, dict) else None


class AllowlistError(Exception):
    """A policy-file problem on the raw write path. The message carries
    load_policy's user-facing text; callers decide how to surface it
    (the internal writers return it as a problem string; the ceremony
    prints it and exits 1)."""


def validate_allowlist_label(label):
    """The label rules (allowlist spec §5.1/§5.3): a string of 1-40
    characters with no Unicode control (Cc) or format (Cf) characters.
    Returns a problem string, or None when the label is acceptable."""
    if not isinstance(label, str):
        return "label must be a string"
    if not 1 <= len(label) <= 40:
        return "label must be 1-40 characters"
    for ch in label:
        if unicodedata.category(ch) in ("Cc", "Cf"):
            return "label must not contain control or format characters"
    return None


def _load_policy_raw_for_write(path=None):
    """Read the policy file as the RAW parsed object (never merged with
    DEFAULT_POLICY) plus the SHA-256 of its exact bytes.

    The write path mutates and rewrites THIS object, so keys the file
    does not carry are never materialized into it (allowlist spec §5.4:
    merging first would silently rewrite the whole file on every edit).
    Raises AllowlistError with load_policy's message texts."""
    p = Path(path) if path else POLICY_PATH
    if not p.exists():
        raise AllowlistError(
            f"No policy file. Run `xrpl-sign init-policy` first ({p}).")
    raw_bytes = p.read_bytes()
    try:
        pol = json.loads(raw_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise AllowlistError(f"Policy file is not valid JSON: {p}")
    if not isinstance(pol, dict):
        raise AllowlistError(f"Policy file is not valid JSON: {p}")
    if pol.get("policy_version") != POLICY_VERSION:
        raise AllowlistError(
            f"Policy is v{pol.get('policy_version')}, signer requires "
            f"v{POLICY_VERSION} — run `xrpl-sign migrate-policy`.")
    try:
        validate_policy(pol)
    except PolicyError as ex:
        raise AllowlistError(f"policy schema violation: {ex}")
    return pol, hashlib.sha256(raw_bytes).hexdigest()


def _write_policy_raw(pol, path=None):
    """Validate, then atomically write the raw policy object (tmp +
    chmod 0600 + os.replace; canonical serialization). Returns the
    SHA-256 hex digest of the bytes written."""
    p = Path(path) if path else POLICY_PATH
    try:
        validate_policy(pol)
    except PolicyError as ex:
        raise AllowlistError(f"policy schema violation: {ex}")
    data = (json.dumps(pol, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    return hashlib.sha256(data).hexdigest()


def _allowlist_pair_matches(entry, address, destination_tag):
    return (isinstance(entry, dict)
            and entry.get("address") == address
            and entry.get("destination_tag") == destination_tag)


def add_destination_allowlist_entry(address, destination_tag, label=None):
    """Add an exact (address, destination_tag) pair to ~/.xrpl/policy.json's
    destination_allowlist. Owner-only 0600, atomic. No duplicates.
    New entries are timestamped (added_at) and the addition is written to
    the audit log — allowlist edits are security-relevant and must leave
    a trail.
    Returns a problem string, or None on success. Never exits: the caller
    (the opt-in flow) turns problems into text so onboarding can't be
    derailed.

    Allowlist spec §5.4: the whole read-check-write runs under the
    policy lock and mutates the RAW parsed policy object — never the
    load_policy-merged object — and the mutated object is validated
    before it is written. The audit append happens after the lock is
    released."""
    added = False
    try:
        with policy_lock():
            policy, _digest = _load_policy_raw_for_write()
            for existing in policy.get("destination_allowlist", []):
                if _allowlist_pair_matches(existing, address,
                                           destination_tag):
                    return None  # already there
            entry = {"address": address,
                     "destination_tag": destination_tag,
                     "added_at": int(time.time())}
            if label is not None:
                entry["label"] = label
            policy.setdefault("destination_allowlist", []).append(entry)
            _write_policy_raw(policy)
            added = True
    except (AllowlistError, OSError) as e:
        return str(e)
    if added:
        audit("allowlist_add", None, None, "local", "-", "added",
              note=f"address={address} destination_tag={destination_tag}")
    return None


def remove_destination_allowlist_entry(address, destination_tag):
    """Remove an exact (address, destination_tag) pair from the destination
    allowlist. The removal is written to the audit log. Returns a problem
    string, or None on success (including "not present" — idempotent).

    Allowlist spec §5.4: policy lock + raw-object mutation + pre-write
    validation, same as the add path."""
    removed = False
    try:
        with policy_lock():
            policy, _digest = _load_policy_raw_for_write()
            entries = policy.get("destination_allowlist", [])
            kept = [e for e in entries
                    if not _allowlist_pair_matches(e, address,
                                                   destination_tag)]
            if len(kept) == len(entries):
                return None  # not present — nothing to do
            policy["destination_allowlist"] = kept
            _write_policy_raw(policy)
            removed = True
    except (AllowlistError, OSError) as e:
        return str(e)
    if removed:
        audit("allowlist_remove", None, None, "local", "-", "removed",
              note=f"address={address} destination_tag={destination_tag}")
    return None


# A destination added to the allowlist within this window is flagged LOUDLY
# in the signing ceremony — a prompt-injected allowlist add followed by a
# quick-tapped proposal is the attack this is built to catch.
ALLOWLIST_NEW_DESTINATION_SECONDS = 24 * 3600


def destination_allowlist_age_in(policy, address, destination_tag):
    """Age in seconds of a destination-allowlist entry IN THE GIVEN
    policy object, or None (allowlist spec §5.5.3 — the pure snapshot
    variant: the signing path judges the NEW DESTINATION warning from
    the exact snapshot it enforces).

    None means: not on the allowlist at all, or the entry predates
    timestamping (no added_at — grandfathered as long-standing, NOT
    flagged new). Never raises."""
    try:
        for e in (policy or {}).get("destination_allowlist", []):
            if (e.get("address") == address
                    and e.get("destination_tag") == destination_tag):
                added = e.get("added_at")
                if added is None:
                    return None  # grandfathered: no timestamp recorded
                try:
                    return max(0, int(time.time()) - int(added))
                except (TypeError, ValueError):
                    return None
        return None
    except Exception:  # noqa: BLE001 — ceremony display must not crash
        return None


def destination_allowlist_age(address, destination_tag):
    """Age in seconds of a destination-allowlist entry, or None.

    None means: not on the allowlist at all, the policy can't be read, or
    the entry predates timestamping (no added_at — grandfathered as
    long-standing, NOT flagged new). Never raises."""
    try:
        policy = load_policy()
    except SystemExit:
        return None
    except Exception:  # noqa: BLE001 — ceremony display must not crash
        return None
    return destination_allowlist_age_in(policy, address, destination_tag)


def format_allowlist_age(age_seconds):
    """Human 'Xm ago' / 'Xh ago' rendering for the ceremony warning."""
    if age_seconds < 90:
        return "just now"
    if age_seconds < 3600:
        return f"{age_seconds // 60}m ago"
    return f"{age_seconds // 3600}h ago"


def format_allowlist_age_long(age_seconds):
    """Long-form age for `allowlist list` (allowlist spec §3.2): like
    format_allowlist_age, plus a days form past 48 hours."""
    if age_seconds < 90:
        return "just now"
    if age_seconds < 3600:
        return f"{age_seconds // 60}m ago"
    if age_seconds < 2 * 86400:
        return f"{age_seconds // 3600}h ago"
    return f"{age_seconds // 86400}d ago"


# ---------- the allowlist change ceremony (allowlist spec v0.5) ----------
# `xrpl-trade allowlist add/remove` never writes policy.json. They
# validate, render the exact diff, and record ONE pending change under
# ~/.xrpl/allowlist-pending/<change-hash>.json. `allowlist approve
# --hash <full hash>` applies it in ONE critical section under the
# policy lock. There is NO bypass: no flag, environment variable, or
# config key records or applies a change without the two steps.
# The engine functions below return (exit_code, [lines]) and print
# nothing; xrpl-trade's cmd_allowlist prints the lines and exits with
# the code.

ALLOWLIST_PENDING_TTL_SECONDS = 3600
ALLOWLIST_RECORD_VERSION = 1
_PENDING_RECORD_KEYS = {"record_version", "proposal_id", "op", "address",
                        "destination_tag", "label", "base_policy_digest",
                        "created_at", "expires_at"}


def _strict_classic_address_problem(address):
    """Strict classic-address validation for the allowlist surface ONLY
    (spec §5.1.2). Unlike is_valid_classic_address's lenient fallback,
    this REFUSES when checksum validation is unavailable — the lenient
    startswith('r') fallback would let a typo'd address be recorded,
    and the signer would then deny every payment to it, indistinguish-
    able from an attack. Returns a problem string, or None."""
    if looks_like_secret(address):
        return SEED_WARNING
    try:
        from xrpl.core.addresscodec import (
            is_valid_classic_address as _codec_check)
    except ImportError:
        return ("address checksum validation unavailable — xrpl-py is "
                "not importable; refusing")
    if (isinstance(address, str) and address.startswith("X")
            and len(address) > 25):
        return ("X-addresses are not accepted here — this tool takes "
                "the classic address (starts with 'r'); convert it first")
    if not _codec_check(address):
        return (f"{address!r} is not a valid classic address "
                f"(checksum validation failed)")
    return None


def _parse_cli_tag(raw):
    """Parse the --destination-tag string. Returns (tag, problem).
    argparse deliberately takes the raw string so a non-integer or
    out-of-range tag refuses with exit 1 (spec §7), not argparse's 2."""
    if raw is None:
        return None, None
    if not re.fullmatch(r"[0-9]+", raw or ""):
        return None, (f"destination tag {raw!r} is not a valid "
                      f"destination tag — use an integer from 0 to "
                      f"4294967295, or omit --destination-tag")
    tag = int(raw)
    if tag > 2**32 - 1:
        return None, (f"destination tag {raw} is out of range — use an "
                      f"integer from 0 to 4294967295")
    return tag, None


def _allowlist_change_hash(record):
    """SHA-256 of the record's canonical JSON (spec §4.1): binds the
    operation, the exact pair, the label, the base policy digest, the
    creation time, and the unique proposal id."""
    blob = json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _validate_pending_record(record):
    """Schema validation for a pending-change record (spec §4.3 step 2).
    Returns a problem string, or None."""
    if not isinstance(record, dict):
        return "record is not a JSON object"
    if set(record.keys()) != _PENDING_RECORD_KEYS:
        return "record keys do not match the pending-change schema"
    if record["record_version"] != ALLOWLIST_RECORD_VERSION \
            or isinstance(record["record_version"], bool):
        return f"unsupported record_version {record['record_version']!r}"
    pid = record["proposal_id"]
    if not (isinstance(pid, str) and len(pid) == 32
            and all(c in "0123456789abcdef" for c in pid)):
        return "proposal_id is not 32 lowercase hex characters"
    if record["op"] not in ("add", "remove"):
        return f"unknown op {record['op']!r}"
    if not isinstance(record["address"], str):
        return "address is not a string"
    tag = record["destination_tag"]
    if tag is not None and (not isinstance(tag, int)
                            or isinstance(tag, bool)
                            or not 0 <= tag <= 2**32 - 1):
        return "destination_tag out of range"
    label = record["label"]
    if record["op"] == "remove" and label is not None:
        return "a remove record must not carry a label"
    if label is not None:
        prob = validate_allowlist_label(label)
        if prob:
            return f"label: {prob}"
    digest = record["base_policy_digest"]
    if not (isinstance(digest, str) and len(digest) == 64
            and all(c in "0123456789abcdef" for c in digest)):
        return "base_policy_digest is not a full sha256 hex digest"
    for k in ("created_at", "expires_at"):
        if not isinstance(record[k], int) or isinstance(record[k], bool):
            return f"{k} is not an integer timestamp"
    return None


def _read_pending_record(path):
    """Returns (record, problem)."""
    try:
        record = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        return None, f"unreadable record ({e})"
    prob = _validate_pending_record(record)
    if prob:
        return None, prob
    return record, None


def _load_profiles_tolerant():
    """profiles.json's profiles dict for DISPLAY/COUNTING purposes, or
    None when the file cannot be read. Unlike load_profiles this never
    exits: a malformed profiles file must not break the diff render —
    named proposals bound through it are simply unattributable."""
    try:
        raw = json.loads(PROFILES_PATH.read_text())
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    profs = raw.get("profiles")
    return profs if isinstance(profs, dict) else None


def _resolved_policy_path():
    return Path(POLICY_PATH).resolve()


def _profile_policy_path_matches(profile):
    pp = profile.get("policy_path") if isinstance(profile, dict) else None
    if not pp:
        return False
    try:
        return Path(os.path.expanduser(str(pp))).resolve() \
            == _resolved_policy_path()
    except (OSError, RuntimeError):
        return False


def _digest_pinned_profiles():
    """Names (profiles-file order) of profiles that pin THIS policy
    file's digest (spec §5.5.1)."""
    profs = _load_profiles_tolerant()
    if profs is None:
        return []
    return [name for name, pf in profs.items()
            if _profile_policy_path_matches(pf)
            and isinstance(pf, dict) and pf.get("policy_sha256")]


def _count_policy_bound_proposals(base_digest):
    """(invalidated, excluded, adhoc) over the pending proposals on
    disk, counted at render time (spec §5.5.2). A proposal counts as
    invalidated only when its named profile resolves to THIS policy
    file AND the proposal's bound digest equals the current digest.
    Ad hoc proposals are unattributed by construction and reported
    separately; anything that cannot be attributed is excluded."""
    invalidated = excluded = adhoc = 0
    if not PROPOSALS_DIR.exists():
        return invalidated, excluded, adhoc
    profs = _load_profiles_tolerant()
    for f in sorted(PROPOSALS_DIR.glob("*.json")):
        try:
            prop = json.loads(f.read_text())
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            excluded += 1
            continue
        if not isinstance(prop, dict):
            excluded += 1
            continue
        pname = prop.get("profile")
        if pname is None or pname == "adhoc-testnet":
            adhoc += 1
            continue
        if not isinstance(pname, str):
            # A malformed profile field (list/dict/number where a
            # profile name belongs) makes the record unattributable —
            # an EXCLUSION under §5.5.2, never a crash: the recount
            # must complete so the ceremony can render (fix round 1,
            # F3b). An unhashable value would otherwise kill
            # profs.get() with a TypeError.
            excluded += 1
            continue
        if profs is None:
            excluded += 1
            continue
        try:
            pf = profs.get(pname)
            if not isinstance(pf, dict) or not pf.get("policy_path"):
                excluded += 1
                continue
            if _profile_policy_path_matches(pf) \
                    and prop.get("policy_sha256") == base_digest:
                invalidated += 1
        except (TypeError, ValueError):
            excluded += 1
            continue
    return invalidated, excluded, adhoc


def _allowlist_consequence_lines(base_digest):
    """The §5.5 consequence block: (ordinary lines, profile lines).
    Profile lines are returned separately because they render escaped
    with truncation DISABLED (spec §4.2/F5)."""
    invalidated, excluded, adhoc = _count_policy_bound_proposals(
        base_digest)
    lines = []
    if invalidated:
        lines.append(
            f"applying changes the policy digest — {invalidated} "
            f"pending proposal(s) bound to this policy file at the "
            f"current digest will be invalidated (snapshot, counted "
            f"just now)")
    if excluded:
        lines.append(
            f"{excluded} further pending proposal(s) could not be "
            f"attributed to a policy file and are not counted")
    if adhoc:
        lines.append(
            f"{adhoc} ad hoc proposal(s) cannot be attributed to a "
            f"specific policy file — the signer accepts any `--policy` "
            f"file whose bytes match the bound digest — and are not "
            f"counted")
    profile_lines = [
        f"profile {name} pins this policy's digest — signing under "
        f"it is refused until you run `xrpl-sign sync-profile "
        f"--profile {name}`"
        for name in _digest_pinned_profiles()]
    return lines, profile_lines


def _render_allowlist_diff(op, address, destination_tag, label,
                           policy_raw, base_digest):
    """Render the change diff from LIVE state (spec §4.2): at propose
    time and again inside approve's critical section — never stored
    text. The first line states the operation from the validated op.
    Ordinary lines are escaped and capped per line; the profile
    consequence lines are escaped with truncation disabled."""
    entries = (policy_raw or {}).get("destination_allowlist", []) or []
    matches = [e for e in entries
               if _allowlist_pair_matches(e, address, destination_tag)]
    tag_txt = str(destination_tag) if destination_tag is not None \
        else "none"
    raw = []
    if op == "add":
        raw.append("add to the payment destination allowlist:")
        raw.append(f"  address: {address}")
        raw.append(f"  destination_tag: {tag_txt}")
        if label is not None:
            raw.append(f"  label: {label}")
        raw.append("  added_at: set at apply time")
        raw.append(f"  entries: {len(entries)} → {len(entries) + 1}")
        raw.append("  payments to this pair become signable once applied")
        raw.append("  for the first 24h after applying, the signing "
                   "ceremony flags this destination "
                   "⚠️ NEW DESTINATION")
    else:
        raw.append("remove from the payment destination allowlist:")
        raw.append(f"  address: {address}")
        raw.append(f"  destination_tag: {tag_txt}")
        entry = matches[0] if matches else {}
        if entry.get("label") is not None:
            raw.append(f"  label: {entry['label']}")
        added = entry.get("added_at")
        if isinstance(added, int) and not isinstance(added, bool):
            date = time.strftime("%Y-%m-%d", time.gmtime(added))
            raw.append(f"  added_at: {added} ({date})")
        else:
            raw.append("  added_at: (pre-timestamping)")
        raw.append(f"  entries: {len(entries)} → {len(entries) - 1}")
        raw.append("  payments to this pair will be DENIED once applied")
    lines = [safe_terminal_text(ln, max_len=512) for ln in raw]
    cons, profile_lines = _allowlist_consequence_lines(base_digest)
    lines += [safe_terminal_text(ln, max_len=512) for ln in cons]
    lines += [safe_terminal_text(ln, max_len=None)
              for ln in profile_lines]
    return lines


def _existing_entry_age_text(entry, now):
    added = entry.get("added_at")
    if isinstance(added, int) and not isinstance(added, bool):
        return f"added {format_allowlist_age_long(max(0, now - added))}"
    return "added before timestamping began"


def _pending_slot_lines(now, policy_raw, base_digest):
    """The pending-slot check (spec §4.1 step 7). Returns (blocked,
    lines): expired records are deleted + audited and do not block; a
    live record blocks and its diff is rendered; a malformed record
    blocks with a refusal (cancel is the escape hatch)."""
    pdir = allowlist_pending_dir()
    if not pdir.exists():
        return False, []
    for path in sorted(pdir.glob("*.json")):
        record, prob = _read_pending_record(path)
        if record is None:
            return True, [
                "a pending allowlist change record exists but is "
                f"malformed ({prob}) — refusing to record another",
                "run `xrpl-trade allowlist cancel` to clear it"]
        if now >= record["expires_at"]:
            path.unlink(missing_ok=True)
            audit("allowlist_change_expired", path.stem, None, "local",
                  "-", "expired", note=f"change_hash={path.stem}")
            continue
        lines = ["a pending allowlist change already exists — "
                 "refusing to record another:"]
        lines += _render_allowlist_diff(
            record["op"], record["address"], record["destination_tag"],
            record["label"], policy_raw, base_digest)
        lines.append(f"pending change hash: {path.stem}")
        lines.append("approve it (`xrpl-trade allowlist approve "
                     "--hash <hash>`) or cancel it (`xrpl-trade "
                     "allowlist cancel`) first")
        return True, lines
    return False, []


def _read_only_refusal_lines():
    return ["READ-ONLY MODE: allowlist changes are disabled.",
            "Run `xrpl-trade live` first if you want to change the "
            "allowlist."]


def allowlist_propose(op, address, tag_raw, label):
    """`allowlist add/remove` (spec §5.1): validate, render the exact
    diff, record ONE pending change. NEVER writes policy.json."""
    action = "allowlist_add" if op == "add" else "allowlist_remove"
    if is_read_only():
        audit(action, None, None, "local", "-", "refused",
              note="read-only mode")
        return 1, _read_only_refusal_lines()
    problem = _strict_classic_address_problem(address)
    if problem is not None:
        note = ("input looked like a seed/secret — refused"
                if problem == SEED_WARNING else problem)
        audit(action, None, None, "local", "-", "refused", note=note)
        return 1, [problem]
    tag, problem = _parse_cli_tag(tag_raw)
    if problem is not None:
        audit(action, None, None, "local", "-", "refused", note=problem)
        return 1, [problem]
    if op == "add" and label is not None:
        problem = validate_allowlist_label(label)
        if problem is not None:
            audit(action, None, None, "local", "-", "refused",
                  note=problem)
            return 1, [problem]
    with policy_lock():
        try:
            policy_raw, base_digest = _load_policy_raw_for_write()
        except AllowlistError as e:
            return 1, [str(e)]
        entries = policy_raw.get("destination_allowlist", []) or []
        matches = [e for e in entries
                   if _allowlist_pair_matches(e, address, tag)]
        now = int(time.time())
        tag_txt = str(tag) if tag is not None else "none"
        if op == "add" and matches:
            lines = [f"{address} (destination tag {tag_txt}) is "
                     f"already on the allowlist "
                     f"({_existing_entry_age_text(matches[0], now)}) "
                     f"— nothing to do."]
            if len(matches) > 1:
                lines.append(
                    f"⚠ WARNING: this pair appears {len(matches)} "
                    f"times in the allowlist — duplicates should not "
                    f"exist; the file may have been edited by hand. "
                    f"Nothing was written. `remove` will refuse "
                    f"until the duplication is resolved.")
            return 0, lines
        if op == "remove" and not matches:
            return 1, [f"{address} (destination tag {tag_txt}) is not "
                       f"on the allowlist — nothing to remove."]
        if op == "remove" and len(matches) > 1:
            audit(action, None, None, "local", "-", "refused",
                  note=f"duplicate entries: {len(matches)}")
            return 1, [
                f"⚠ REFUSED: this pair appears {len(matches)} times "
                f"in the allowlist — duplicates should not exist; the "
                f"file may have been edited by hand. Nothing was "
                f"written."]
        blocked, slot_lines = _pending_slot_lines(now, policy_raw,
                                                  base_digest)
        if blocked:
            return 1, slot_lines
        record = {
            "record_version": ALLOWLIST_RECORD_VERSION,
            "proposal_id": secrets.token_hex(16),
            "op": op,
            "address": address,
            "destination_tag": tag,
            "label": label if op == "add" else None,
            "base_policy_digest": base_digest,
            "created_at": now,
            "expires_at": now + ALLOWLIST_PENDING_TTL_SECONDS,
        }
        change_hash = _allowlist_change_hash(record)
        pdir = allowlist_pending_dir()
        pdir.mkdir(parents=True, exist_ok=True)
        final = pdir / f"{change_hash}.json"
        tmp = pdir / f"{change_hash}.json.tmp"
        try:
            tmp.write_text(json.dumps(record, indent=2, sort_keys=True)
                           + "\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, final)
        except OSError as e:
            return 1, [f"could not record the pending change: {e}"]
        audit(f"allowlist_{op}_proposed", change_hash, None, "local",
              "-", "proposed",
              note=f"address={address} destination_tag={tag}"
                   + (f" label={label}" if label is not None else "")
                   + f" change_hash={change_hash}")
        lines = _render_allowlist_diff(op, address, tag, label,
                                       policy_raw, base_digest)
        lines += ["",
                  f"pending change hash: {change_hash}",
                  f"to apply:  xrpl-trade allowlist approve --hash "
                  f"{change_hash}",
                  "to cancel: xrpl-trade allowlist cancel",
                  "this pending change expires in 1 hour"]
        return 0, lines


def allowlist_approve(supplied_hash, emit=None):
    """`allowlist approve --hash <full>` (spec §4.3): ONE critical
    section under the policy lock — read-only recheck, record
    validation + hash recomputation, expiry, ONE raw policy snapshot,
    staleness by digest, field revalidation, diff re-render, apply,
    audit. No outcome other than the recorded change is possible.

    `emit`, when given, is called with the re-rendered diff lines
    INSIDE the critical section, immediately after the render and
    BEFORE the policy file is replaced (spec §4.3 step 6 prints the
    diff before step 7 applies it; fix round 1, F3a). The emitted
    lines are the exact list the engine computed from the snapshot —
    never a re-render — and the returned lines then carry only the
    post-apply outcome."""
    if not (isinstance(supplied_hash, str) and len(supplied_hash) == 64
            and all(c in "0123456789abcdef" for c in supplied_hash)):
        return 1, ["that is not a full change hash (64 hex "
                   "characters) — copy the full hash from the "
                   "add/remove output"]
    with policy_lock():
        if is_read_only():
            audit("allowlist_approve", supplied_hash, None, "local",
                  "-", "refused", note="read-only mode")
            return 1, _read_only_refusal_lines()
        path = allowlist_pending_dir() / f"{supplied_hash}.json"
        if not path.exists():
            audit("allowlist_approve", supplied_hash, None, "local",
                  "-", "refused",
                  note="no pending change with that hash")
            return 1, ["no pending allowlist change with that hash "
                       "— nothing applied"]
        record, prob = _read_pending_record(path)
        if record is None:
            audit("allowlist_approve", supplied_hash, None, "local",
                  "-", "refused",
                  note=f"pending record malformed: {prob}")
            return 1, [f"the pending allowlist change record is "
                       f"malformed ({prob}) — refusing; nothing "
                       f"applied"]
        if _allowlist_change_hash(record) != supplied_hash:
            audit("allowlist_approve", supplied_hash, None, "local",
                  "-", "refused", note="change hash mismatch")
            return 1, ["the pending record's contents do not match "
                       "its change hash — refusing; nothing applied"]
        now = int(time.time())
        if now >= record["expires_at"]:
            path.unlink(missing_ok=True)
            audit("allowlist_change_expired", supplied_hash, None,
                  "local", "-", "expired",
                  note=f"change_hash={supplied_hash}")
            audit("allowlist_approve", supplied_hash, None, "local",
                  "-", "refused", note="pending change expired")
            return 1, ["this pending allowlist change has expired — "
                       "nothing applied; run the add/remove command "
                       "again"]
        try:
            policy_raw, digest_now = _load_policy_raw_for_write()
        except AllowlistError as e:
            return 1, [str(e)]
        if digest_now != record["base_policy_digest"]:
            audit("allowlist_approve", supplied_hash, None, "local",
                  "-", "refused",
                  note="policy changed since the change was proposed "
                       "(stale base digest)")
            return 1, ["the policy has changed since this change was "
                       "proposed — the pending change is stale and "
                       "was NOT applied",
                       "run `xrpl-trade allowlist cancel`, then "
                       "propose the change again"]
        problem = _strict_classic_address_problem(record["address"])
        if problem is None and record["label"] is not None:
            problem = validate_allowlist_label(record["label"])
        if problem is not None:
            audit("allowlist_approve", supplied_hash, None, "local",
                  "-", "refused",
                  note="recorded change failed revalidation")
            return 1, [problem]
        op = record["op"]
        lines = _render_allowlist_diff(op, record["address"],
                                       record["destination_tag"],
                                       record["label"], policy_raw,
                                       digest_now)
        if emit is not None:
            # The diff leaves the engine NOW — before the entries are
            # mutated and before _write_policy_raw replaces the file —
            # so what the operator reads is the snapshot's diff, shown
            # while the policy on disk is still the old bytes.
            emit(lines)
            lines = []
        entries = policy_raw.setdefault("destination_allowlist", [])
        if op == "add":
            new_entry = {"address": record["address"],
                         "destination_tag": record["destination_tag"],
                         "added_at": now}
            if record["label"] is not None:
                new_entry["label"] = record["label"]
            entries.append(new_entry)
        else:
            idx = [i for i, e in enumerate(entries)
                   if _allowlist_pair_matches(e, record["address"],
                                              record["destination_tag"])]
            if len(idx) != 1:
                audit("allowlist_approve", supplied_hash, None,
                      "local", "-", "refused",
                      note="matching entry count changed under the "
                           "digest check")
                return 1, ["the allowlist no longer contains "
                           "exactly one matching entry — NOT applied"]
            del entries[idx[0]]
        try:
            digest_after = _write_policy_raw(policy_raw)
        except (AllowlistError, OSError) as e:
            # Write failed: nothing applied, no 'added' audit, and the
            # pending record is KEPT so the operator can retry
            # (spec §9 test 21).
            return 1, [f"could not write the policy file: {e}"]
        note = (f"address={record['address']} "
                f"destination_tag={record['destination_tag']}"
                + (f" label={record['label']}"
                   if record["label"] is not None else "")
                + f" change_hash={supplied_hash}"
                + f" policy_digest_before={digest_now}"
                + f" policy_digest_after={digest_after}")
        try:
            audit("allowlist_add" if op == "add" else "allowlist_remove",
                  supplied_hash, None, "local", "-",
                  "added" if op == "add" else "removed", note=note)
        except Exception as e:  # noqa: BLE001 — spec §5.6 partial outcome
            path.unlink(missing_ok=True)
            return 1, [
                f"⚠️ PARTIAL OUTCOME — this allowlist change WAS "
                f"applied, but its audit record could not be written "
                f"({e}).",
                f"Policy is now at digest {digest_after[:16]}…. The "
                f"audit log is missing this change. Check "
                f"~/.xrpl/audit.log and the disk state before further "
                f"allowlist operations. Do NOT re-run approve — the "
                f"change is already in effect and the pending record "
                f"has been cleared."]
        path.unlink(missing_ok=True)
        lines += ["",
                  f"✓ allowlist {op} applied — policy sha256 now "
                  f"{digest_after[:16]}…"]
        return 0, lines


def allowlist_cancel():
    """`allowlist cancel` (spec §3.3): delete the pending record.
    Works in read-only mode — cancelling only ever removes a pending
    change, never applies one."""
    with policy_lock():
        pdir = allowlist_pending_dir()
        paths = sorted(pdir.glob("*.json")) if pdir.exists() else []
        if not paths:
            return 0, ["no pending allowlist change to cancel"]
        path = paths[0]
        stem = path.stem
        record, _prob = _read_pending_record(path)
        now = int(time.time())
        path.unlink(missing_ok=True)
        if record is not None and now >= record["expires_at"]:
            audit("allowlist_change_expired", stem, None, "local", "-",
                  "expired", note=f"change_hash={stem}")
            return 0, [f"the pending allowlist change ({stem[:16]}…) "
                       f"had already expired — cleared"]
        if record is not None:
            audit("allowlist_change_cancelled", stem, None, "local",
                  "-", "cancelled",
                  note=f"op={record['op']} address={record['address']} "
                       f"destination_tag={record['destination_tag']} "
                       f"change_hash={stem}")
            tag_txt = str(record["destination_tag"]) \
                if record["destination_tag"] is not None else "none"
            return 0, [f"pending allowlist change cancelled: "
                       f"{record['op']} {record['address']} "
                       f"(destination tag {tag_txt}) — change hash "
                       f"{stem}"]
        audit("allowlist_change_cancelled", stem, None, "local", "-",
              "cancelled", note="record was malformed")
        return 0, ["pending allowlist change record was malformed — "
                   "cleared"]


def allowlist_list():
    """`allowlist list` (spec §3.2): full addresses, tags, ages,
    labels, and the full current policy digest in the header. Works
    in read-only mode."""
    try:
        policy_raw, digest = _load_policy_raw_for_write()
    except AllowlistError as e:
        return 1, [str(e)]
    entries = policy_raw.get("destination_allowlist", []) or []
    lines = [f"payment destination allowlist — {len(entries)} entries",
             f"policy sha256: {digest}"]
    if not entries:
        lines.append("no destinations yet — add one with `xrpl-trade "
                     "allowlist add --address <address>`")
    now = int(time.time())
    for e in entries:
        tag = e.get("destination_tag")
        tag_txt = str(tag) if tag is not None else "—"
        added = e.get("added_at")
        if isinstance(added, int) and not isinstance(added, bool):
            date = time.strftime("%Y-%m-%d", time.gmtime(added))
            age = max(0, now - added)
            age_txt = f"added {date}, {format_allowlist_age_long(age)}"
            if age < ALLOWLIST_NEW_DESTINATION_SECONDS:
                age_txt += " ⚠ NEW — in the 24h warning window"
        else:
            age_txt = "(pre-timestamping)"
        line = f"{e.get('address')}  tag {tag_txt}  {age_txt}"
        if e.get("label") is not None:
            line += f"  {e['label']}"
        lines.append(safe_terminal_text(line, max_len=512))
    return 0, lines


# ---------- the pairs change ceremony (pairs spec v0.7) ----------
# `xrpl-trade pairs add/remove` never writes approved.json. They
# validate, render the exact diff, and record ONE pending change under
# ~/.xrpl/pairs-pending/<change-hash>.json. `pairs approve --hash
# <full hash>` applies it as a two-phase commit (§9.3) under the shared
# policy lock: pending commit record -> approved.json replace ->
# finalized commit record (THE durable commit point) -> audit append.
# There is NO bypass: no flag, environment variable, or config key
# records or applies a change without the two steps. The engine
# functions below return (exit_code, [lines]) and print nothing;
# xrpl-trade's cmd_pairs prints the lines and exits with the code.

PAIRS_PENDING_TTL_SECONDS = 3600
PAIRS_RECORD_VERSION = 1
PAIRS_COMMIT_SCHEMA = 1
# The missing-file binding (§9.3): a domain-separated constant, never
# the digest of any file content, so creating or deleting
# approved.json always changes the binding.
PAIRS_MISSING_SHA256 = hashlib.sha256(
    b"xrpl-muse-skill/pairs-missing/v1").hexdigest()
_PAIRS_PENDING_KEYS = {"schema", "op", "stored_key", "entry", "label",
                       "base_approved_sha256", "base_pairs_revision",
                       "base_pairs_epoch", "created_at", "expires_at",
                       "proposal_id"}
# Audit event actions that record an audited committed pairs state —
# the only events §7's baseline selection may use.
PAIRS_STATE_BEARING_ACTIONS = ("pairs_applied", "pairs_genesis",
                               "pairs_recovery")
PAIRS_DIVERGENCE_NOTE = (
    "NOTE: the committed pairs state differs from the last "
    "ceremony-audited state. Cause not determined — an out-of-band "
    "edit and an interrupted audit append produce the same evidence.")
PAIRS_NO_BASELINE_LINE = \
    "No ceremony audit baseline recorded for approved.json."
PAIRS_RECORD_DIVERGENCE_NOTE = (
    "NOTE: approved.json does not match the pairs commit record; "
    "signing is refused until the state is reconciled.")


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _durable_write_bytes(path, data: bytes) -> str:
    """The durable-write contract (pairs spec §9.3): temp file in the
    same directory, created OWNER-ONLY (0600) before the first write
    (fix round 1, SOL finding 3 — the temp file holds signer-trusted
    state and must never exist at a wider mode, even briefly), fsync
    the file, atomic rename, fsync the DIRECTORY. Returns the
    SHA-256 of the bytes written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = None
    for attempt in (1, 2):
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
            break
        except FileExistsError:
            if attempt == 2:
                raise
            # A temp left behind by a crashed write. Every writer of
            # these files holds the shared policy lock, so no live
            # writer can own it: clear it and retry the exclusive
            # create once.
            tmp.unlink(missing_ok=True)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    _fsync_dir(path.parent)
    return hashlib.sha256(data).hexdigest()


def _durable_write_json(path, obj) -> str:
    data = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _durable_write_bytes(path, data)


def _approved_bytes(doc) -> bytes:
    """The canonical serialization for an approved.json write."""
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _reject_duplicate_keys(pairs_list):
    """object_pairs_hook: duplicate JSON keys anywhere are a hard
    error on the pairs paths — reserialization must never silently
    discard an entry."""
    obj = {}
    for k, v in pairs_list:
        if k in obj:
            raise ValueError(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _valid_revision_value(rev) -> bool:
    return isinstance(rev, int) and not isinstance(rev, bool) and rev >= 0


def _read_approved_strict():
    """Read approved.json under the strict contract (§5/§9.1).

    Returns (state, doc, digest, revision): state is "missing" (doc
    None, digest the §9.3 missing-state marker, revision 0) or
    "present". Raises PairsError on ANY invalid or unreadable input —
    invalid UTF-8, malformed JSON, duplicate keys, a non-object top
    level, a non-object pairs value, or an invalid pairs_revision."""
    if not APPROVED_PATH.exists():
        return "missing", None, PAIRS_MISSING_SHA256, 0
    try:
        raw = APPROVED_PATH.read_bytes()
    except OSError as e:
        raise PairsError(
            f"approved.json cannot be read ({e}) — refusing")
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PairsError("approved.json is not valid UTF-8 — refusing")
    try:
        doc = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except ValueError as e:
        raise PairsError(f"approved.json is not valid JSON ({e}) — refusing")
    if not isinstance(doc, dict):
        raise PairsError(
            "approved.json top level is not a JSON object — refusing")
    if not isinstance(doc.get("pairs", {}), dict):
        raise PairsError(
            "approved.json 'pairs' is not a JSON object — refusing")
    rev = doc.get("pairs_revision", 0)
    if not _valid_revision_value(rev):
        raise PairsError(
            f"approved.json pairs_revision {rev!r} is not a "
            f"non-negative integer — refusing")
    return "present", doc, digest, rev


def _read_approved_tolerant():
    """The diagnostic reader (§9.1): NEVER raises. Returns (state,
    pairs, digest, revision, anomalies) where state is "missing",
    "present", or "invalid"; pairs is the readable pairs mapping (or
    None when nothing readable exists); anomalies names the damage.
    Its output feeds display only — never a proposal or a signature."""
    anomalies = []
    if not APPROVED_PATH.exists():
        return "missing", {}, PAIRS_MISSING_SHA256, 0, anomalies
    try:
        raw = APPROVED_PATH.read_bytes()
    except OSError as e:
        return "invalid", None, None, None, [f"approved.json cannot be "
                                              f"read ({e})"]
    digest = hashlib.sha256(raw).hexdigest()
    try:
        _state, doc, _d, rev = _read_approved_strict()
        return "present", doc.get("pairs", {}), digest, rev, anomalies
    except PairsError as e:
        anomalies.append(str(e))
    try:
        doc = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return "invalid", None, digest, None, anomalies
    if not isinstance(doc, dict) or not isinstance(doc.get("pairs"), dict):
        return "invalid", None, digest, None, anomalies
    rev = doc.get("pairs_revision")
    if not _valid_revision_value(rev):
        rev = None
    return "present", doc["pairs"], digest, rev, anomalies


def _validate_pairs_commit_record(rec):
    """Returns a problem string, or None."""
    if not isinstance(rec, dict):
        return "record is not a JSON object"
    if rec.get("schema") != PAIRS_COMMIT_SCHEMA:
        return f"unsupported commit record schema {rec.get('schema')!r}"
    if rec.get("status") not in ("committed", "pending"):
        return f"unknown commit record status {rec.get('status')!r}"
    for field in ("digest",):
        v = rec.get(field)
        if not (isinstance(v, str) and len(v) == 64
                and all(c in "0123456789abcdef" for c in v)):
            return f"commit record {field} is not a full sha256 digest"
    for field in ("revision", "epoch"):
        if not _valid_revision_value(rec.get(field)):
            return f"commit record {field} is not a non-negative integer"
    pend = rec.get("pending")
    if rec["status"] == "committed" and pend is not None:
        return "a committed record must not carry a pending state"
    if rec["status"] == "pending":
        if not isinstance(pend, dict):
            return "a pending record must carry the pending state"
        if not (isinstance(pend.get("digest"), str)
                and len(pend["digest"]) == 64
                and all(c in "0123456789abcdef" for c in pend["digest"])):
            return "pending digest is not a full sha256 digest"
        for field in ("revision", "epoch"):
            if not _valid_revision_value(pend.get(field)):
                return f"pending {field} is not a non-negative integer"
        # Fix round 1 (SOL finding 2, P1): a pending record is the
        # NEXT generation of the committed state, by construction —
        # the two-phase apply writes pending revision/epoch as
        # committed + 1, and recovery publishes the pending epoch.
        # Anything else (a stale, replayed, or skipped generation) is
        # not a well-formed successor and is refused here, so
        # recovery can never publish an epoch as written from a
        # record that did not come from a real interrupted apply.
        if pend["revision"] != rec["revision"] + 1:
            return ("pending revision is not the committed revision "
                    "plus one — not a valid successor generation")
        if pend["epoch"] != rec["epoch"] + 1:
            return ("pending epoch is not the committed epoch plus "
                    "one — not a valid successor generation")
    return None


def _read_pairs_commit():
    """The pairs commit record, or None when it does not exist.
    Raises PairsError when it exists but is invalid — an invalid
    record is NEVER silently regenerated (§9.3 genesis)."""
    p = pairs_commit_path()
    if not p.exists():
        return None
    try:
        raw = p.read_bytes()
    except OSError as e:
        raise PairsError(f"pairs commit record cannot be read ({e}) "
                         f"— refusing")
    try:
        rec = json.loads(raw.decode("utf-8"),
                         object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, UnicodeDecodeError) as e:
        raise PairsError(f"pairs commit record is not valid JSON "
                         f"({e}) — refusing")
    prob = _validate_pairs_commit_record(rec)
    if prob:
        raise PairsError(f"pairs commit record is invalid ({prob}) "
                         f"— refusing")
    return rec


def _write_pairs_commit(record):
    _durable_write_json(pairs_commit_path(), record)


def _pairs_genesis(state, digest, revision):
    """Create the commit record from live state (§9.3 genesis).
    The CALLER holds the policy lock (or is creating it under one)."""
    record = {"schema": PAIRS_COMMIT_SCHEMA, "status": "committed",
              "digest": digest, "revision": revision, "epoch": 0,
              "pending": None}
    _write_pairs_commit(record)
    audit("pairs_genesis", None, None, "local", "-", "genesis",
          note=f"state={state} after_digest={digest} "
               f"after_revision={revision} after_epoch=0",
          pairs_after={"digest": digest, "revision": revision,
                       "epoch": 0})
    return record


def _snapshot_from(state, doc, digest, revision, record):
    pairs = {}
    if doc is not None:
        pairs = doc.get("pairs", {}) or {}
    return {"pairs": pairs, "state": state, "sha256": digest,
            "revision": revision, "epoch": record["epoch"],
            "record": record, "doc": doc}


def _load_snapshot_locked():
    """Snapshot load for a caller already holding the policy lock."""
    state, doc, digest, revision = _read_approved_strict()
    record = _read_pairs_commit()
    if record is None:
        record = _pairs_genesis(state, digest, revision)
    return _snapshot_from(state, doc, digest, revision, record)


def pairs_for_read():
    """The pairs mapping for READ-ONLY lookups (quote / plan-trade —
    fix round 1, SOL finding 5): the TOLERANT diagnostic reader's
    view. Never writes (a missing commit record must not trigger a
    genesis on a read path) and never refuses on a damaged file;
    returns {} when nothing readable exists. Its output feeds a
    book read only — never a proposal or a signature."""
    _state, pairs, _digest, _revision, _anomalies = \
        _read_approved_tolerant()
    return pairs or {}


def load_approved_snapshot():
    """Read approved.json ONCE, strictly, with the commit record
    (§9.1/§9.3). Returns the snapshot dict {pairs, state, sha256,
    revision, epoch, record, doc}. Raises PairsError on invalid or
    unreadable input. On a pre-ceremony install the first load
    creates the commit record (genesis) under the policy lock."""
    state, doc, digest, revision = _read_approved_strict()
    record = _read_pairs_commit()
    if record is not None:
        return _snapshot_from(state, doc, digest, revision, record)
    with policy_lock():
        return _load_snapshot_locked()


def pairs_admission(prop):
    """The signer admission invariant (§9.3), evaluated under the
    shared lock: (a) the commit record is committed; (b) the live
    snapshot matches the record; (c) the proposal's bound pairs state
    equals the record. Returns (snapshot, problems) — problems empty
    means admitted. Raises PairsError on invalid state files."""
    with policy_lock():
        snap = _load_snapshot_locked()
        record = snap["record"]
        problems = []
        if record["status"] != "committed":
            problems.append(
                "a pairs commit is incomplete (status: pending) — "
                "run `xrpl-trade pairs recover` before signing")
        if (snap["sha256"], snap["revision"]) != (record["digest"],
                                                  record["revision"]):
            problems.append(
                "approved.json does not match the pairs commit "
                "record — signing is refused until the state is "
                "reconciled")
        bound = (prop.get("approved_sha256"), prop.get("pairs_revision"),
                 prop.get("pairs_epoch"))
        if bound != (record["digest"], record["revision"],
                     record["epoch"]):
            problems.append(
                "this proposal was built against a different pairs "
                "state (digest/revision/epoch) — the approved pairs "
                "changed since it was proposed; rebuild the proposal")
        return snap, problems


# ---------- pairs validation (§6) ----------

def _classify_currency(code):
    """Classify one currency input (§6.1). Returns {kind, stored, wire,
    display}: kind is xrp/standard/alias/hex; stored is the form written
    to approved.json; wire is the 20-byte wire identity (or "XRP");
    display is the §6.1 display form (verdict-6 projection). Raises
    PairsError with the refusal reason."""
    if not isinstance(code, str) or not code:
        raise PairsError(f"invalid currency code {code!r}")
    if code == "XRP":
        return {"kind": "xrp", "stored": "XRP", "wire": "XRP",
                "display": "XRP"}
    if len(code) == 40 and all(c in "0123456789abcdefABCDEF"
                               for c in code):
        stored = code.upper()
        raw = bytes.fromhex(stored).rstrip(b"\x00")
        if not raw or any(b < 0x20 or b > 0x7E for b in raw):
            raise PairsError(
                f"currency {stored} is an opaque 160-bit code — it "
                f"does not decode to a nonempty printable ASCII name, "
                f"so its display form would be the raw hex text and "
                f"its two spellings would split one asset's spend "
                f"accounting; opaque codes are refused in this "
                f"version (pairs spec §6.1, D9)")
        return {"kind": "hex", "stored": stored, "wire": stored,
                "display": raw.decode("ascii")}
    if len(code) == 3 and code.isascii() and code.isalnum():
        if any(ch.islower() for ch in code):
            raise PairsError(
                f"currency {code!r} is a lowercase standard code — "
                f"refusing: the pair-name paths uppercase the name "
                f"before the entry is read, so this pair would be "
                f"silently traded as {code.upper()!r}; lowercase "
                f"standard codes are refused in this version "
                f"(pairs spec §6.1)")
        return {"kind": "standard", "stored": code,
                "wire": currency_wire_bytes(code), "display": code}
    value = pair_currency_value(code)  # raises PairsError on bad input
    return {"kind": "alias", "stored": code,
            "wire": currency_wire_bytes(value),
            "display": display_currency(value)}


def _stored_assets_display(pairs):
    """(wire_asset, display_form) for every side of every stored pair,
    grandfathered entries included — the collision-check universe."""
    out = []
    for _key, p in (pairs or {}).items():
        if not isinstance(p, dict):
            continue
        for cur_field, iss_field in (("base", "base_issuer"),
                                     ("quote", "quote_issuer")):
            cur = p.get(cur_field)
            if not isinstance(cur, str):
                continue
            try:
                wire = entry_wire_asset(cur, p.get(iss_field))
                disp = pair_display_form(cur)
            except PairsError:
                continue
            out.append((wire, disp))
    return out


def _validate_pair_add(stored_key, base_in, base_issuer, quote_in,
                       quote_issuer, label, snap):
    """Full §6 validation of a proposed add against the snapshot.
    Returns (entry, problem): entry is the stored entry dict."""
    if label is not None:
        prob = validate_allowlist_label(label)
        if prob:
            return None, prob
    try:
        b = _classify_currency(base_in)
        q = _classify_currency(quote_in)
    except PairsError as e:
        return None, str(e)
    for cls, issuer, side in ((b, base_issuer, "base"),
                              (q, quote_issuer, "quote")):
        if cls["kind"] == "xrp":
            if issuer is not None:
                return None, (f"the {side} side is XRP (native) — an "
                              f"issuer must not be given for XRP")
        else:
            if issuer is None:
                return None, (f"an issuer is required for the {side} "
                              f"side ({cls['stored']})")
            prob = _strict_classic_address_problem(issuer)
            if prob is not None:
                return None, f"{side} issuer: {prob}"
    bw = (b["wire"], None if b["kind"] == "xrp" else base_issuer)
    qw = (q["wire"], None if q["kind"] == "xrp" else quote_issuer)
    if bw == qw:
        return None, ("the pair's two sides are the same asset — "
                      "refusing")
    # D9 outright refusal (§6.1, the USD case), wire-based — fix
    # round 2 (SOL verdict 8): the SAME check the signer applies,
    # wire_asset_refusal() on the wire asset the builder produces
    # from each side. This validator runs at propose AND again at
    # approve, so the ceremony refuses at both steps, for EVERY
    # input form — plain aliases included: a stored "U$D" alias
    # builds a nonstandard wire asset displaying as exactly 3
    # chars, precisely what the signer refuses. Fix round 1
    # applied this refusal only to explicit hex input further
    # below, so the ceremony could commit a pair the signer then
    # refused — after the commit had already advanced the epoch
    # and revoked pending proposals. One shared helper, so add,
    # approve, and signer semantics cannot drift again.
    for wire in (bw, qw):
        refusal = wire_asset_refusal(wire)
        if refusal:
            return None, (
                f"{refusal} — display-colliding currencies are "
                f"deferred in this version (D9), so the pairs "
                f"ceremony refuses this pair at validation "
                f"(spec §6.1)")
    pairs = snap["pairs"]
    if stored_key in pairs:
        return None, (f"pair {stored_key} already exists — remove it "
                      f"first (there is no silent overwrite)")
    for key in pairs:
        if isinstance(key, str) and key.upper() == stored_key:
            return None, (f"the name {stored_key} collides under "
                          f"lookup with the existing stored key "
                          f"{key!r} — refusing to create a second key "
                          f"that lookup cannot tell apart")
    newset = frozenset((bw, qw))
    for key, a, bb in _pair_entries_wire(pairs):
        if a != bb and frozenset((a, bb)) == newset:
            return None, (f"these assets are already an approved pair "
                          f"under {key} (in either orientation) — "
                          f"refusing a dual listing, which the signer "
                          f"would deny as ambiguous")
    # D9: display-collision rules (§6.1), for EVERY new side. (The
    # outright 3-char-display refusal itself is the wire-based
    # wire_asset_refusal() check above — shared with the signer;
    # what remains here is the same-display/same-issuer/different-
    # wire collision against stored assets and the other side.)
    stored_assets = _stored_assets_display(pairs)
    for cls, wire in ((b, bw), (q, qw)):
        others = list(stored_assets)
        other = qw if cls is b else bw
        other_cls = q if cls is b else b
        others.append((other, other_cls["display"]))
        for (owire, odisp) in others:
            if (odisp == cls["display"] and owire[1] == wire[1]
                    and owire[0] != wire[0]):
                return None, (
                    f"currency {cls['stored']} displays as "
                    f"{cls['display']!r} under the same issuer as a "
                    f"different asset — display-colliding currencies "
                    f"are deferred in this version (D9): the "
                    f"signer's spend keys and trade preview are "
                    f"display-derived and could not tell them apart")
    entry = {"base": b["stored"], "base_issuer": bw[1],
             "quote": q["stored"], "quote_issuer": qw[1]}
    if label is not None:
        entry["label"] = label
    return entry, None


def _select_remove_key(name, snap):
    """The §6.4 exact-key selection for remove. Returns (key, entry,
    problem): removal selects ONE exact stored key, verbatim."""
    pairs = snap["pairs"]
    if name in pairs:
        return name, pairs[name], None
    matches = [k for k in pairs
               if isinstance(k, str) and k.upper() == name.upper()]
    if len(matches) == 1:
        return None, None, (
            f"{name!r} is not a stored pair key — the exact stored "
            f"key is {matches[0]!r}; re-run with: xrpl-trade pairs "
            f"remove --pair {matches[0]}")
    if len(matches) > 1:
        return None, None, (
            f"{name!r} matches several stored keys under lookup: "
            f"{', '.join(sorted(matches))} — name one exactly; "
            f"removal never guesses")
    return None, None, (f"pair {name!r} is not in the approved pairs "
                        f"— nothing to remove")


# ---------- pairs pending records (§5) ----------

def _pairs_change_hash(record):
    """SHA-256 of the record's canonical JSON: binds the schema, op,
    exact stored key, entry, label, base digest/revision/epoch,
    creation and expiry times, and the unique proposal id."""
    blob = json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _validate_pairs_pending_record(record):
    """Schema validation for a pairs pending-change record.
    Returns a problem string, or None."""
    if not isinstance(record, dict):
        return "record is not a JSON object"
    if set(record.keys()) != _PAIRS_PENDING_KEYS:
        return "record keys do not match the pairs pending-change schema"
    if record["schema"] != PAIRS_RECORD_VERSION \
            or isinstance(record["schema"], bool):
        return f"unsupported schema {record['schema']!r}"
    pid = record["proposal_id"]
    if not (isinstance(pid, str) and len(pid) == 32
            and all(c in "0123456789abcdef" for c in pid)):
        return "proposal_id is not 32 lowercase hex characters"
    if record["op"] not in ("add", "remove"):
        return f"unknown op {record['op']!r}"
    if not isinstance(record["stored_key"], str):
        return "stored_key is not a string"
    if not isinstance(record["entry"], dict):
        return "entry is not a JSON object"
    label = record["label"]
    if record["op"] == "remove" and label is not None:
        return "a remove record must not carry a label"
    if label is not None:
        prob = validate_allowlist_label(label)
        if prob:
            return f"label: {prob}"
    digest = record["base_approved_sha256"]
    if not (isinstance(digest, str) and len(digest) == 64
            and all(c in "0123456789abcdef" for c in digest)):
        return "base_approved_sha256 is not a full sha256 hex digest"
    for k in ("base_pairs_revision", "base_pairs_epoch"):
        if not _valid_revision_value(record[k]):
            return f"{k} is not a non-negative integer"
    for k in ("created_at", "expires_at"):
        if not isinstance(record[k], int) or isinstance(record[k], bool):
            return f"{k} is not an integer timestamp"
    return None


def _read_pairs_pending_record(path):
    """Returns (record, problem)."""
    try:
        record = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        return None, f"unreadable record ({e})"
    prob = _validate_pairs_pending_record(record)
    if prob:
        return None, prob
    return record, None


# ---------- pairs rendering (§7) ----------

def _pair_side_text(cur, issuer):
    if cur == "XRP":
        return "XRP (native)"
    return f"{cur} (issuer {issuer})"


def _render_pairs_diff(op, stored_key, entry, pairs_before, snap,
                       entered_name=None):
    """Render the change diff from LIVE state (§7): at propose time
    and again inside approve's critical section — never stored text.
    Every line is escaped with truncation disabled: addresses and
    pair names are never cut."""
    raw = []
    n = len(pairs_before)
    if entered_name is not None and entered_name != stored_key:
        raw.append(f"pair name as entered: {entered_name}")
    if op == "add":
        raw.append("add to the approved trading pairs:")
        raw.append(f"  pair: {stored_key}")
        raw.append(f"  base: {_pair_side_text(entry['base'], entry.get('base_issuer'))}")
        raw.append(f"  quote: {_pair_side_text(entry['quote'], entry.get('quote_issuer'))}")
        if entry.get("label") is not None:
            raw.append(f"  label: {entry['label']}")
        raw.append(f"  pairs: {n} → {n + 1}")
        raw.append("  offers on this pair become signable once applied")
    else:
        raw.append("remove from the approved trading pairs:")
        raw.append(f"  pair: {stored_key}")
        raw.append(f"  base: {_pair_side_text(entry.get('base'), entry.get('base_issuer'))}")
        raw.append(f"  quote: {_pair_side_text(entry.get('quote'), entry.get('quote_issuer'))}")
        if entry.get("label") is not None:
            raw.append(f"  label: {entry['label']}")
        raw.append(f"  pairs: {n} → {n - 1}")
        raw.append("  offers on this pair will be DENIED once applied")
        if _pair_referenced_elsewhere(stored_key):
            raw.append("  ⚠ this pair name is referenced by favorites "
                       "or templates — those references are not "
                       "updated by this removal")
    if snap["state"] == "missing":
        raw.append("  approved.json will be CREATED")
    else:
        raw.append(f"  base approved.json sha256: {snap['sha256']}")
    raw.append(f"  base pairs_revision: {snap['revision']}")
    raw.append(f"  base pairs epoch: {snap['epoch']}")
    return [safe_terminal_text(ln, max_len=None) for ln in raw]


def _pair_referenced_elsewhere(stored_key):
    """True when the pair name appears in the favorites or templates
    files (a local text scan — §7's removal warning, never a block)."""
    for path in (FAVORITES_PATH, TEMPLATES_PATH):
        try:
            if path.exists() and stored_key in path.read_text(
                    errors="replace"):
                return True
        except OSError:
            continue
    return False


def _pairs_audit_baseline():
    """(digest, revision, epoch) recorded by the latest STATE-BEARING
    pairs audit event, or None when there is none (§7).

    The binding is read ONLY from the event's dedicated `pairs_after`
    structured fields, type-validated (fix round 1, SOL finding 4):
    the free-form note also carries operator-supplied pair text, so a
    note that merely CONTAINS binding-looking text must never steer
    the divergence comparison."""
    if not AUDIT_PATH.exists():
        return None
    baseline = None
    try:
        text = AUDIT_PATH.read_text(errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict) \
                or e.get("action") not in PAIRS_STATE_BEARING_ACTIONS:
            continue
        pa = e.get("pairs_after")
        if not isinstance(pa, dict):
            continue
        digest, rev, epoch = pa.get("digest"), pa.get("revision"), \
            pa.get("epoch")
        if isinstance(digest, str) and len(digest) == 64 \
                and all(c in "0123456789abcdef" for c in digest) \
                and _valid_revision_value(rev) \
                and _valid_revision_value(epoch):
            baseline = (digest, rev, epoch)
    return baseline


def _pairs_divergence_lines(snap_digest, snap_revision, record):
    """The §7 divergence report: two separate comparisons, each with
    its own cause-free line."""
    lines = []
    baseline = _pairs_audit_baseline()
    if record is None:
        lines.append(PAIRS_NO_BASELINE_LINE)
        return lines
    committed = (record["digest"], record["revision"], record["epoch"])
    if baseline is None:
        lines.append(PAIRS_NO_BASELINE_LINE)
    elif baseline != committed:
        lines.append(PAIRS_DIVERGENCE_NOTE)
    if snap_digest is not None \
            and (snap_digest, snap_revision) != (record["digest"],
                                                 record["revision"]):
        lines.append(PAIRS_RECORD_DIVERGENCE_NOTE)
    return lines


def _pairs_start_state_problem(snap):
    """Ordinary edits require a matching committed state (§9.3).
    Returns refusal lines, or None."""
    record = snap["record"]
    if record["status"] != "committed":
        return ["a pairs commit is incomplete (status: pending) — "
                "run `xrpl-trade pairs recover` first; no change "
                "can be proposed or applied until the commit is "
                "resolved"]
    if (snap["sha256"], snap["revision"]) != (record["digest"],
                                              record["revision"]):
        return [PAIRS_RECORD_DIVERGENCE_NOTE,
                "reconcile the state first (restore approved.json, "
                "or remove ~/.xrpl/pairs-commit.json deliberately "
                "to re-baseline it) — no change can be proposed "
                "from a state the ceremony cannot bind"]
    return None


def _pairs_pending_slot_lines(now, snap):
    """The pending-slot check (§5): expired records are deleted +
    audited and do not block; a live record blocks and its diff is
    rendered; a malformed record blocks with a refusal (cancel is
    the escape hatch). Returns (blocked, lines)."""
    pdir = pairs_pending_dir()
    if not pdir.exists():
        return False, []
    for path in sorted(pdir.glob("*.json")):
        record, prob = _read_pairs_pending_record(path)
        if record is None:
            return True, [
                "a pending pairs change record exists but is "
                f"malformed ({prob}) — refusing to record another",
                "run `xrpl-trade pairs cancel` to clear it"]
        if now >= record["expires_at"]:
            path.unlink(missing_ok=True)
            audit("pairs_change_expired", path.stem, None, "local",
                  "-", "expired", note=f"change_hash={path.stem}")
            continue
        lines = ["a pending pairs change already exists — refusing "
                 "to record another:"]
        lines += _render_pairs_diff(record["op"], record["stored_key"],
                                    record["entry"], snap["pairs"],
                                    snap)
        lines.append(f"pending change hash: {path.stem}")
        lines.append("approve it (`xrpl-trade pairs approve "
                     "--hash <hash>`) or cancel it (`xrpl-trade "
                     "pairs cancel`) first")
        return True, lines
    return False, []


def _pairs_read_only_lines():
    return ["READ-ONLY MODE: pairs changes are disabled.",
            "Run `xrpl-trade live` first if you want to change the "
            "approved pairs."]


def pairs_propose(op, pair_name, base=None, base_issuer=None,
                  quote=None, quote_issuer=None, label=None):
    """`pairs add/remove` (§5): validate, render the exact diff,
    record ONE pending change. NEVER writes approved.json."""
    action = "pairs_add" if op == "add" else "pairs_remove"
    if is_read_only():
        audit(action, None, None, "local", "-", "refused",
              note="read-only mode")
        return 1, _pairs_read_only_lines()
    with policy_lock():
        try:
            snap = _load_snapshot_locked()
        except PairsError as e:
            return 1, [str(e)]
        problem_lines = _pairs_start_state_problem(snap)
        if problem_lines:
            return 1, problem_lines
        now = int(time.time())
        blocked, slot_lines = _pairs_pending_slot_lines(now, snap)
        if blocked:
            return 1, slot_lines
        if op == "add":
            stored_key = pair_name.upper()
            entry, prob = _validate_pair_add(
                stored_key, base, base_issuer, quote, quote_issuer,
                label, snap)
            if prob:
                audit(action, None, None, "local", "-", "refused",
                      note=prob)
                return 1, [prob]
            rec_label = label
        else:
            stored_key, entry, prob = _select_remove_key(pair_name, snap)
            if prob:
                audit(action, None, None, "local", "-", "refused",
                      note=prob)
                return 1, [prob]
            rec_label = None
        record = {
            "schema": PAIRS_RECORD_VERSION,
            "op": op,
            "stored_key": stored_key,
            "entry": entry,
            "label": rec_label,
            "base_approved_sha256": snap["sha256"],
            "base_pairs_revision": snap["revision"],
            "base_pairs_epoch": snap["epoch"],
            "created_at": now,
            "expires_at": now + PAIRS_PENDING_TTL_SECONDS,
            "proposal_id": secrets.token_hex(16),
        }
        change_hash = _pairs_change_hash(record)
        pdir = pairs_pending_dir()
        pdir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(pdir, 0o700)
        except OSError:
            pass
        final = pdir / f"{change_hash}.json"
        tmp = pdir / f"{change_hash}.json.tmp"
        try:
            tmp.write_text(json.dumps(record, indent=2, sort_keys=True)
                           + "\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, final)
        except OSError as e:
            return 1, [f"could not record the pending change: {e}"]
        audit(f"pairs_{op}_proposed", change_hash, None, "local", "-",
              "proposed",
              note=f"pair={stored_key} change_hash={change_hash}")
        lines = _render_pairs_diff(
            op, stored_key, entry, snap["pairs"], snap,
            entered_name=pair_name if op == "add" else None)
        lines += ["",
                  f"pending change hash: {change_hash}",
                  f"to apply:  xrpl-trade pairs approve --hash "
                  f"{change_hash}",
                  "to cancel: xrpl-trade pairs cancel",
                  "this pending change expires in 1 hour"]
        return 0, lines


def pairs_approve(supplied_hash, emit=None):
    """`pairs approve --hash <full>` (§5/§9.3): ONE critical section
    under the policy lock — read-only recheck, record validation +
    hash recomputation, expiry, commit-state check, staleness by
    (digest, revision, epoch), full §6 revalidation, diff re-render
    (emitted BEFORE the commit), then the two-phase commit whose
    durable point is the finalized commit record; the audit append
    follows it. `emit` receives the re-rendered diff lines inside the
    critical section, before any state file is replaced."""
    if not (isinstance(supplied_hash, str) and len(supplied_hash) == 64
            and all(c in "0123456789abcdef" for c in supplied_hash)):
        return 1, ["that is not a full change hash (64 hex "
                   "characters) — copy the full hash from the "
                   "add/remove output"]
    with policy_lock():
        if is_read_only():
            audit("pairs_approve", supplied_hash, None, "local", "-",
                  "refused", note="read-only mode")
            return 1, _pairs_read_only_lines()
        path = pairs_pending_dir() / f"{supplied_hash}.json"
        if not path.exists():
            audit("pairs_approve", supplied_hash, None, "local", "-",
                  "refused", note="no pending change with that hash")
            return 1, ["no pending pairs change with that hash — "
                       "nothing applied"]
        record, prob = _read_pairs_pending_record(path)
        if record is None:
            audit("pairs_approve", supplied_hash, None, "local", "-",
                  "refused",
                  note=f"pending record malformed: {prob}")
            return 1, [f"the pending pairs change record is "
                       f"malformed ({prob}) — refusing; nothing "
                       f"applied"]
        if _pairs_change_hash(record) != supplied_hash:
            audit("pairs_approve", supplied_hash, None, "local", "-",
                  "refused", note="change hash mismatch")
            return 1, ["the pending record's contents do not match "
                       "its change hash — refusing; nothing applied"]
        now = int(time.time())
        if now >= record["expires_at"]:
            path.unlink(missing_ok=True)
            audit("pairs_change_expired", supplied_hash, None,
                  "local", "-", "expired",
                  note=f"change_hash={supplied_hash}")
            audit("pairs_approve", supplied_hash, None, "local", "-",
                  "refused", note="pending change expired")
            return 1, ["this pending pairs change has expired — "
                       "nothing applied; run the add/remove command "
                       "again"]
        try:
            snap = _load_snapshot_locked()
        except PairsError as e:
            return 1, [str(e)]
        problem_lines = _pairs_start_state_problem(snap)
        if problem_lines:
            return 1, problem_lines
        if (record["base_approved_sha256"] != snap["sha256"]
                or record["base_pairs_revision"] != snap["revision"]
                or record["base_pairs_epoch"] != snap["epoch"]):
            audit("pairs_approve", supplied_hash, None, "local", "-",
                  "refused",
                  note="pairs state changed since the change was "
                       "proposed (stale base binding)")
            return 1, ["the approved pairs have changed since this "
                       "change was proposed — the pending change is "
                       "stale and was NOT applied",
                       "run `xrpl-trade pairs cancel`, then propose "
                       "the change again"]
        op = record["op"]
        stored_key = record["stored_key"]
        if op == "add":
            entry, prob = _validate_pair_add(
                stored_key, record["entry"].get("base"),
                record["entry"].get("base_issuer"),
                record["entry"].get("quote"),
                record["entry"].get("quote_issuer"),
                record["label"], snap)
            if prob:
                audit("pairs_approve", supplied_hash, None, "local",
                      "-", "refused",
                      note=f"recorded change failed revalidation: {prob}")
                return 1, [prob]
            if entry != record["entry"]:
                audit("pairs_approve", supplied_hash, None, "local",
                      "-", "refused",
                      note="re-derived entry differs from the record")
                return 1, ["the re-derived change differs from the "
                           "recorded change — refusing; nothing "
                           "applied"]
        else:
            key, current, prob = _select_remove_key(stored_key, snap)
            if prob or key != stored_key or current != record["entry"]:
                audit("pairs_approve", supplied_hash, None, "local",
                      "-", "refused",
                      note="recorded removal no longer matches live "
                           "state")
                return 1, ["the pair recorded for removal no longer "
                           "matches the live state — refusing; "
                           "nothing applied"]
            entry = record["entry"]
        lines = _render_pairs_diff(op, stored_key, entry,
                                   snap["pairs"], snap)
        if emit is not None:
            emit(lines)
            lines = []
        # Build the new document: the strict-parsed live doc (unknown
        # top-level keys preserved), with pairs_revision advanced.
        import copy as _copy
        doc = _copy.deepcopy(snap["doc"]) if snap["doc"] is not None \
            else {"pairs": {}}
        doc.setdefault("pairs", {})
        if op == "add":
            doc["pairs"][stored_key] = entry
        else:
            del doc["pairs"][stored_key]
        new_revision = snap["revision"] + 1
        doc["pairs_revision"] = new_revision
        data = _approved_bytes(doc)
        new_digest = hashlib.sha256(data).hexdigest()
        commit = snap["record"]
        new_epoch = commit["epoch"] + 1
        # Phase 1: the commit record goes pending.
        _write_pairs_commit({
            "schema": PAIRS_COMMIT_SCHEMA, "status": "pending",
            "digest": commit["digest"], "revision": commit["revision"],
            "epoch": commit["epoch"],
            "pending": {"digest": new_digest, "revision": new_revision,
                        "epoch": new_epoch}})
        # Phase 2: approved.json is atomically replaced.
        _durable_write_bytes(APPROVED_PATH, data)
        # Phase 3: the finalized commit record — THE durable commit
        # point.
        _write_pairs_commit({
            "schema": PAIRS_COMMIT_SCHEMA, "status": "committed",
            "digest": new_digest, "revision": new_revision,
            "epoch": new_epoch, "pending": None})
        # Phase 4: the audit append, after the commit point.
        note = (f"op={op} pair={stored_key} "
                f"entry={json.dumps(entry, sort_keys=True)} "
                f"change_hash={supplied_hash} "
                f"proposal_id={record['proposal_id']} "
                f"before_digest={snap['sha256']} "
                f"before_revision={snap['revision']} "
                f"before_epoch={snap['epoch']} "
                f"after_digest={new_digest} "
                f"after_revision={new_revision} "
                f"after_epoch={new_epoch}")
        try:
            audit("pairs_applied", supplied_hash, None, "local", "-",
                  "applied", note=note,
                  pairs_after={"digest": new_digest,
                               "revision": new_revision,
                               "epoch": new_epoch})
        except Exception as e:  # noqa: BLE001 — §5 partial outcome
            path.unlink(missing_ok=True)
            return 1, [
                f"⚠️ APPLIED, AUDIT FAILED — this pairs change WAS "
                f"applied and committed (epoch {new_epoch}), but its "
                f"audit record could not be written ({e}).",
                "Signing is NOT blocked: admission reads the commit "
                "record, not the audit log. `xrpl-trade pairs list` "
                "will show the divergence note until the next "
                "state-bearing event. Do NOT re-run approve — the "
                "change is already in effect and the pending record "
                "has been cleared."]
        path.unlink(missing_ok=True)
        lines += ["",
                  f"✓ pairs {op} applied — approved.json sha256 now "
                  f"{new_digest[:16]}…, epoch {new_epoch}"]
        return 0, lines


def pairs_cancel():
    """`pairs cancel`: delete the pending record. Works in read-only
    mode — cancelling only ever removes a pending change."""
    with policy_lock():
        pdir = pairs_pending_dir()
        paths = sorted(pdir.glob("*.json")) if pdir.exists() else []
        if not paths:
            return 0, ["no pending pairs change to cancel"]
        path = paths[0]
        stem = path.stem
        record, _prob = _read_pairs_pending_record(path)
        now = int(time.time())
        path.unlink(missing_ok=True)
        if record is not None and now >= record["expires_at"]:
            audit("pairs_change_expired", stem, None, "local", "-",
                  "expired", note=f"change_hash={stem}")
            return 0, [f"the pending pairs change ({stem[:16]}…) had "
                       f"already expired — cleared"]
        if record is not None:
            audit("pairs_change_cancelled", stem, None, "local", "-",
                  "cancelled",
                  note=f"op={record['op']} pair={record['stored_key']} "
                       f"change_hash={stem}")
            return 0, [f"pending pairs change cancelled: "
                       f"{record['op']} {record['stored_key']} — "
                       f"change hash {stem}"]
        audit("pairs_change_cancelled", stem, None, "local", "-",
              "cancelled", note="record was malformed")
        return 0, ["pending pairs change record was malformed — "
                   "cleared"]


def pairs_recover():
    """`pairs recover` (§9.3): finalize an interrupted commit. The
    pending epoch is preserved in EVERY finalize path — a pending
    record over old live bytes can mean the replacement never landed
    OR that it landed and the old file was restored, and recovery
    cannot prove "never landed", so an interrupted apply always
    consumes its epoch. Works in read-only mode (it changes no pair)."""
    with policy_lock():
        try:
            record = _read_pairs_commit()
        except PairsError as e:
            return 1, [str(e)]
        if record is None:
            return 0, ["no pairs commit record exists — nothing to "
                       "recover (the record is created on first use)"]
        try:
            state, doc, digest, revision = _read_approved_strict()
        except PairsError as e:
            return 1, [str(e)]
        if record["status"] == "committed":
            if (digest, revision) == (record["digest"],
                                      record["revision"]):
                return 0, ["pairs commit state is committed and "
                           "matches approved.json — nothing to "
                           "recover"]
            return 1, [PAIRS_RECORD_DIVERGENCE_NOTE,
                       "no commit is pending, so recovery has "
                       "nothing to finalize — reconcile the state by "
                       "hand (restore approved.json, or remove "
                       "~/.xrpl/pairs-commit.json deliberately to "
                       "re-baseline)"]
        pend = record["pending"]
        if (digest, revision) == (pend["digest"], pend["revision"]):
            new = {"schema": PAIRS_COMMIT_SCHEMA, "status": "committed",
                   "digest": pend["digest"],
                   "revision": pend["revision"], "epoch": pend["epoch"],
                   "pending": None}
            outcome = "finalized-landed"
        elif (digest, revision) == (record["digest"],
                                    record["revision"]):
            new = {"schema": PAIRS_COMMIT_SCHEMA, "status": "committed",
                   "digest": record["digest"],
                   "revision": record["revision"],
                   "epoch": pend["epoch"], "pending": None}
            outcome = "finalized-rolled-back"
        else:
            return 1, ["the live pairs state matches neither side of "
                       "the interrupted commit — recovery refuses to "
                       "guess; the commit record stays pending for "
                       "investigation"]
        _write_pairs_commit(new)
        note = (f"outcome={outcome} after_digest={new['digest']} "
                f"after_revision={new['revision']} "
                f"after_epoch={new['epoch']}")
        try:
            audit("pairs_recovery", None, None, "local", "-",
                  "recovered", note=note,
                  pairs_after={"digest": new["digest"],
                               "revision": new["revision"],
                               "epoch": new["epoch"]})
        except Exception as e:  # noqa: BLE001 — finalized, unaudited
            return 1, [
                f"recovery finalized ({outcome}) — the commit record "
                f"is committed at epoch {new['epoch']}, but the audit "
                f"append failed ({e}). Signing works against the new "
                f"epoch; `xrpl-trade pairs list` will show the "
                f"divergence note until the next state-bearing event."]
        return 0, [f"✓ pairs commit recovered: {outcome} — epoch now "
                   f"{new['epoch']}, revision {new['revision']}"]


def pairs_list():
    """`pairs list`: the diagnostic listing (§9.1/§7). Tolerant —
    reports readable entries and names anomalies; never feeds a
    proposal or a signature. Works in read-only mode."""
    state, pairs, digest, revision, anomalies = _read_approved_tolerant()
    try:
        record = _read_pairs_commit()
        record_problem = None
    except PairsError as e:
        record, record_problem = None, str(e)
    n = len(pairs) if pairs else 0
    lines = [f"approved trading pairs — {n} entries"]
    if state == "missing":
        lines.append("approved.json: MISSING (no file) — the missing "
                     "state binds proposals to the pairs-missing "
                     "marker")
    elif digest:
        lines.append(f"approved.json sha256: {digest}")
    if record is not None:
        lines.append(f"pairs_revision: {revision}   epoch "
                     f"(revocation generation): {record['epoch']}   "
                     f"commit record: {record['status']}")
    elif record_problem:
        lines.append(f"⚠ {record_problem}")
    for a in anomalies:
        lines.append(f"⚠ {a}")
    if pairs:
        wire_seen = {}
        for key in sorted(pairs):
            p = pairs[key]
            if not isinstance(p, dict):
                lines.append(safe_terminal_text(
                    f"{key}: ⚠ malformed entry (not an object)",
                    max_len=None))
                continue
            line = (f"{key}: "
                    f"{_pair_side_text(p.get('base'), p.get('base_issuer'))}"
                    f" / "
                    f"{_pair_side_text(p.get('quote'), p.get('quote_issuer'))}")
            if p.get("label") is not None:
                line += f"  {p['label']}"
            lines.append(safe_terminal_text(line, max_len=None))
            if isinstance(key, str) and key != key.upper():
                lines.append(
                    f"  ⚠ {key} is not in lookup form — unreachable "
                    f"by --pair name (grandfathered; the signer's "
                    f"pair gate still honors it)")
            try:
                a = entry_wire_asset(p.get("base"), p.get("base_issuer"))
                b = entry_wire_asset(p.get("quote"), p.get("quote_issuer"))
                if a != b:
                    fs = frozenset((a, b))
                    if fs in wire_seen:
                        lines.append(
                            f"  ⚠ {key} lists the same assets as "
                            f"{wire_seen[fs]} in the other orientation "
                            f"— a dual listing; the signer refuses "
                            f"offers on it as ambiguous")
                    else:
                        wire_seen[fs] = key
            except PairsError:
                lines.append(f"  ⚠ {key} has an unusable currency "
                             f"definition")
    # A pending change, if one is recorded.
    pdir = pairs_pending_dir()
    if pdir.exists():
        for path in sorted(pdir.glob("*.json")):
            record_p, prob = _read_pairs_pending_record(path)
            if record_p is None:
                lines.append(f"⚠ a pending pairs change record is "
                             f"malformed ({prob}) — `xrpl-trade pairs "
                             f"cancel` clears it")
            else:
                lines.append("")
                lines.append("pending pairs change:")
                if pairs is not None:
                    snap_like = {"pairs": pairs, "state": state,
                                 "sha256": digest or PAIRS_MISSING_SHA256,
                                 "revision": revision or 0,
                                 "epoch": record["epoch"] if record else 0}
                    lines += _render_pairs_diff(
                        record_p["op"], record_p["stored_key"],
                        record_p["entry"], pairs, snap_like)
                lines.append(f"pending change hash: {path.stem}")
    lines += _pairs_divergence_lines(
        digest, revision,
        record if record_problem is None else None)
    # EVERY rendered line is escaped in full (fix round 1, SOL
    # finding 4): pair keys, labels, and file-derived diagnostics are
    # operator/ledger-shaped text, and the warning lines above
    # interpolate raw keys. Escaping is idempotent for the lines that
    # were already escaped at construction (the diff render, the
    # entry lines), so one final pass covers all of them uniformly.
    return 0, [safe_terminal_text(ln, max_len=None) for ln in lines]


def decode_nft_uri(uri_hex, limit=90):
    """Hex-decode an NFToken URI for display. Never raises.

    The URI is attacker-controlled: it is sanitized (see
    safe_terminal_text) before it can reach a human review screen.
    """
    try:
        txt = bytes.fromhex(uri_hex or "").decode("utf-8", "replace")
    except (ValueError, TypeError):
        return "<uri is not valid hex>"
    return safe_terminal_text(txt, limit)


def get_validated_ledger(client):
    """Current validated ledger index. Returns (index, problem)."""
    from xrpl.models.requests import Ledger
    try:
        r = client.request(Ledger(ledger_index="validated"))
    except Exception as e:  # noqa: BLE001
        return None, f"could not read the validated ledger: {e}"
    if not r.is_successful():
        return None, f"could not read the validated ledger: {r.result}"
    idx = (r.result or {}).get("ledger_index")
    if not isinstance(idx, int):
        return None, "validated ledger response had no ledger_index"
    return idx, None


def _entry_ripple_date(entry, tx):
    """Ripple-epoch date for an account_tx entry.

    Prefers the transaction's own ``date``; falls back to the entry's
    ``close_time_iso`` (ledger close time) when the node omits it.
    Returns None when neither is available.
    """
    ripple_date = tx.get("date")
    if isinstance(ripple_date, int):
        return ripple_date
    iso = entry.get("close_time_iso")
    if isinstance(iso, str):
        try:
            from datetime import datetime, timezone
            dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
            unix = int(dt.replace(tzinfo=timezone.utc).timestamp())
            return unix - RIPPLE_EPOCH
        except (ValueError, OverflowError):
            return None
    return None


def extract_mint_token_ids(meta):
    """NFTokenIDs created by one NFTokenMint, from its tx metadata.

    A first mint creates the NFTokenPage (CreatedNode/NewFields); later
    mints modify it (ModifiedNode) — those are found by diffing
    FinalFields against PreviousFields. The metadata's top-level
    ``nftoken_id`` (present on some nodes) is used as a fallback.
    Returns a list (usually one). Never raises.
    """
    if not isinstance(meta, dict):
        return []
    created, final_ids, prev_ids = [], set(), set()
    for node in meta.get("AffectedNodes", []) or []:
        if not isinstance(node, dict):
            continue
        for kind in ("CreatedNode", "ModifiedNode"):
            nd = node.get(kind)
            if not isinstance(nd, dict):
                continue
            if nd.get("LedgerEntryType") != "NFTokenPage":
                continue
            new_fields = nd.get("NewFields") or {}
            for t in new_fields.get("NFTokens", []) or []:
                nid = (t.get("NFToken") or {}).get("NFTokenID")
                if nid:
                    created.append(nid)
            for fkey, dest in (("FinalFields", final_ids),
                               ("PreviousFields", prev_ids)):
                for t in (nd.get(fkey) or {}).get("NFTokens", []) or []:
                    nid = (t.get("NFToken") or {}).get("NFTokenID")
                    if nid:
                        dest.add(nid)
    if created:
        return created
    diffed = sorted(final_ids - prev_ids)
    if diffed:
        return diffed
    # Some nodes echo the minted token at the metadata top level.
    nid = meta.get("nftoken_id")
    return [nid] if nid else []


def scan_artist_mints(client, address, stop_ledger=None, cutoff_unix=None,
                      max_pages=NFT_NEW_MAX_PAGES,
                      page_limit=NFT_NEW_PAGE_LIMIT):
    """Newest-first account_tx walk filtered to NFTokenMint.

    Stops at the first tx at/past stop_ledger (watermark) or older than
    cutoff_unix, or after max_pages. Returns (mints, pages_used,
    problem). Each mint: {ledger_index, date_unix, uri_hex, taxon,
    token_ids}. A lookup failure is a soft problem for the caller to
    report per-favorite — this is a read-only digest, not a gate."""
    from xrpl.models.requests import AccountTx
    mints, marker, pages = [], None, 0
    while True:
        try:
            r = client.request(AccountTx(account=address, limit=page_limit,
                                         marker=marker))
        except Exception as e:  # noqa: BLE001
            return mints, pages, f"account_tx failed: {e}"
        if not r.is_successful():
            return mints, pages, \
                f"account_tx failed: {(r.result or {}).get('error', r.result)}"
        for entry in (r.result or {}).get("transactions", []) or []:
            if not isinstance(entry, dict):
                continue
            li = entry.get("ledger_index")
            if stop_ledger is not None and isinstance(li, int) \
                    and li <= stop_ledger:
                return mints, pages + 1, None
            tx = entry.get("tx") or entry.get("tx_json") or {}
            if tx.get("TransactionType") != "NFTokenMint":
                continue
            ripple_d = _entry_ripple_date(entry, tx)
            unix = ripple_d + RIPPLE_EPOCH \
                if isinstance(ripple_d, (int, float)) else None
            if cutoff_unix is not None and unix is not None \
                    and unix < cutoff_unix:
                return mints, pages + 1, None
            mints.append({
                "ledger_index": li,
                "date_unix": unix,
                "uri_hex": tx.get("URI", ""),
                "taxon": tx.get("NFTokenTaxon"),
                "token_ids": extract_mint_token_ids(
                    entry.get("meta") or entry.get("metaData")),
            })
        marker = (r.result or {}).get("marker")
        pages += 1
        if not marker or pages >= max_pages:
            break
    return mints, pages, None


def _consumed_offer_info(meta):
    """(owner, nft_id) of a consumed NFTokenOffer from its DeletedNode.

    Checks PreviousFields then FinalFields (servers differ on which is
    present). Returns (None, None) when not found. Never raises."""
    try:
        for node in (meta or {}).get("AffectedNodes", []) or []:
            if not isinstance(node, dict):
                continue
            nd = node.get("DeletedNode")
            if not isinstance(nd, dict):
                continue
            if nd.get("LedgerEntryType") != "NFTokenOffer":
                continue
            owner, nft_id = None, None
            for sect in ("PreviousFields", "FinalFields"):
                f = nd.get(sect) or {}
                owner = owner or f.get("Owner")
                nft_id = nft_id or f.get("NFTokenID")
            if owner or nft_id:
                return owner, nft_id
    except Exception:  # noqa: BLE001
        pass
    return None, None


def scan_nft_receipts(client, address, max_tx=200, cutoff_days=7,
                      page_limit=100):
    """Newest-first account_tx walk for NFTs the account received or sent.

    Covers NFTokenAcceptOffer (direction derived from the consumed offer:
    who accepted, whose offer it was) and NFTokenMint (issuer vs
    destination). Stops after max_tx examined or past cutoff_days.
    Returns (receipts, problem). Each receipt: {ledger_index, date_unix,
    kind, nft_id, counterparty, direction, tx_hash} where direction is
    'received', 'sent', 'minted' (own mint) or 'unknown'. Read-only,
    best-effort — never raises."""
    from xrpl.models.requests import AccountTx
    cutoff = time.time() - cutoff_days * 86400 if cutoff_days else None
    receipts, marker, examined = [], None, 0
    while True:
        try:
            r = client.request(AccountTx(account=address, limit=page_limit,
                                         marker=marker))
        except Exception as e:  # noqa: BLE001
            return receipts, f"account_tx failed: {e}"
        if not r.is_successful():
            return receipts, \
                f"account_tx failed: {(r.result or {}).get('error', r.result)}"
        for entry in (r.result or {}).get("transactions", []) or []:
            if not isinstance(entry, dict):
                continue
            examined += 1
            tx = entry.get("tx") or entry.get("tx_json") or {}
            tt = tx.get("TransactionType")
            if tt not in ("NFTokenAcceptOffer", "NFTokenMint"):
                if examined >= max_tx:
                    break
                continue
            ripple_d = _entry_ripple_date(entry, tx)
            unix = ripple_d + RIPPLE_EPOCH \
                if isinstance(ripple_d, (int, float)) else None
            if cutoff is not None and unix is not None and unix < cutoff:
                return receipts, None
            meta = entry.get("meta") or entry.get("metaData") or {}
            h = tx.get("hash") or entry.get("hash")
            if tt == "NFTokenMint":
                issuer = tx.get("Issuer") or tx.get("Account")
                dest = tx.get("Destination")
                tids = extract_mint_token_ids(meta)
                if issuer == address:
                    direction, cpty = "minted", dest
                else:
                    direction, cpty = "received", issuer
                receipts.append({
                    "ledger_index": entry.get("ledger_index"),
                    "date_unix": unix, "kind": "mint",
                    "nft_id": tids[0] if tids else None,
                    "counterparty": cpty, "direction": direction,
                    "tx_hash": h,
                })
            else:
                sell_id = tx.get("NFTokenSellOffer")
                is_sell = bool(sell_id)
                accepter = tx.get("Account")
                offer_owner, offer_nft = _consumed_offer_info(meta)
                if accepter == address:
                    cpty = offer_owner
                    direction = "received" if is_sell else "sent"
                elif offer_owner == address:
                    cpty = accepter
                    direction = "received" if not is_sell else "sent"
                else:
                    cpty, direction = accepter, "unknown"
                receipts.append({
                    "ledger_index": entry.get("ledger_index"),
                    "date_unix": unix, "kind": "accept",
                    "nft_id": tx.get("NFTokenID") or offer_nft,
                    "counterparty": cpty, "direction": direction,
                    "tx_hash": h,
                })
            if examined >= max_tx:
                break
        else:
            marker = (r.result or {}).get("marker")
            if not marker:
                break
            continue
        break
    return receipts, None


def nft_sell_price(client, nft_id):
    """Cheapest current listing for one token. Returns (price_text,
    problem): price_text is None when not listed; problem is a soft
    lookup failure (best-effort read, not a gate)."""
    from xrpl.models.requests import NFTSellOffers
    try:
        r = client.request(NFTSellOffers(nft_id=nft_id))
    except Exception as e:  # noqa: BLE001
        return None, f"sell-offer lookup failed: {e}"
    if not r.is_successful():
        return None, "sell-offer lookup failed"
    offers = (r.result or {}).get("offers", []) or []
    if not offers:
        return None, None
    xrp = []
    for o in offers:
        a = o.get("Amount")
        if isinstance(a, str):
            try:
                from xrpl.utils import drops_to_xrp
                xrp.append((Decimal(drops_to_xrp(a)), o))
            except Exception:  # noqa: BLE001
                continue
    if xrp:
        return fmt_amount(min(xrp, key=lambda p: p[0])[1]["Amount"]), None
    first = offers[0].get("Amount")
    if first is None:
        return None, "sell offer has no readable Amount"
    return fmt_amount(first), None


def check_nft_accept_offer(tx: dict, client, policy: dict):
    """Policy denials for an NFTokenAcceptOffer + the XRP amount it will
    spend (fetched from the live offer entry). Returns (denials,
    xrp_amount_or_None)."""
    denials = []
    if not nft_policy(policy).get("allow_buy_offers", False):
        return (["nft buy side is disabled by policy "
                 "(nft.allow_buy_offers=false) — refusing"], None)
    offer_index = tx.get("NFTokenSellOffer", "")
    _lines, od, amount = nft_sell_offer_report(client, offer_index)
    denials.extend(od)
    if denials:
        return denials, None
    return [], amount


# ---------- tx introspection (from tx JSON only) ----------

def tx_tokens(tx):
    """All non-XRP (currency, issuer) identities touched by a tx."""
    toks = set()

    def add_amount(a):
        if isinstance(a, dict):
            toks.add(norm_token(a["currency"], a.get("issuer")))

    ttype = tx.get("TransactionType")
    if ttype == "OfferCreate":
        add_amount(tx.get("TakerPays"))
        add_amount(tx.get("TakerGets"))
    elif ttype == "TrustSet":
        add_amount(tx.get("LimitAmount"))
    elif ttype == "Payment":
        add_amount(tx.get("Amount"))
    toks.discard(("XRP", None))
    return toks


def tx_tokens_wire(tx):
    """tx_tokens() over WIRE identity (pairs spec §6.1): every non-XRP
    amount's (wire currency hex, issuer), native XRP excluded. Used by
    the signer when a pairs snapshot is in force."""
    toks = set()

    def add_amount(a):
        if isinstance(a, dict):
            toks.add(amount_wire_asset(a))

    ttype = tx.get("TransactionType")
    if ttype == "OfferCreate":
        add_amount(tx.get("TakerPays"))
        add_amount(tx.get("TakerGets"))
    elif ttype == "TrustSet":
        add_amount(tx.get("LimitAmount"))
    elif ttype == "Payment":
        add_amount(tx.get("Amount"))
    toks.discard(("XRP", None))
    return toks


def tx_spends(tx):
    """Aggregated (asset_key, Decimal) amounts this tx spends.

    For offers the spent side is TakerGets (what the creator provides) —
    capping the received side would be wrong. Fee is always XRP.
    Returns a dict asset_key -> Decimal.
    """
    from xrpl.utils import drops_to_xrp
    spends = {}

    def add(key, amt):
        spends[key] = spends.get(key, Decimal(0)) + amt

    ttype = tx.get("TransactionType")
    if ttype == "OfferCreate":
        gets = tx.get("TakerGets")
        add(asset_key(gets), amount_value(gets))
    elif ttype == "Payment":
        amt = tx.get("Amount")
        add(asset_key(amt), amount_value(amt))
    # TrustSet / OfferCancel / NFTokenMint / NFTokenCreateOffer (sell)
    # spend nothing beyond the fee. Buy offers (bids) DO spend: the bid
    # XRP locks in the offer, so it counts like OfferCreate's TakerGets.
    # (NFTokenAcceptOffer's spend lives in the referenced sell offer —
    # the signer folds it in via check_nft_accept_offer.)
    if ttype == "NFTokenCreateOffer":
        amt = tx.get("Amount")
        if tx.get("Owner") is not None and isinstance(amt, str):
            add("XRP", Decimal(drops_to_xrp(amt)))
    if ttype == "Batch":
        # Total batch spend: every inner's spend (inner fees are "0")
        # plus the outer fee exactly once. Per-inner detail lives in
        # batch_spends(); this total is what generic callers may use.
        _per_inner, total = batch_spends(tx)
        return total
    add("XRP", Decimal(drops_to_xrp(tx.get("Fee", "0"))))
    return spends


# ---------- Batch (XLS-56) validation, fees, hashes, outcomes ----------

def _inner_allowed_fields(ttype):
    """The inner-tx field schema: the standalone schema adapted by exactly
    the four documented fields (spec §4 parity) — Flags is REQUIRED
    (tfInnerBatchTxn), LastLedgerSequence is FORBIDDEN (carried by the
    outer only), Fee and SigningPubKey are checked separately because
    their VALUES, not their presence, are adapted."""
    return (ALLOWED_FIELDS.get(ttype, COMMON_FIELDS)
            | {"Flags"}) - {"LastLedgerSequence"}


def validate_inner_amounts(inner: dict) -> list:
    """validate_amounts() for a Batch inner, via the documented adaptation.

    The standalone validator requires a positive Fee and a
    LastLedgerSequence; inners carry Fee "0" and no LastLedgerSequence by
    design. So the EXISTING function runs on a shallow copy with exactly
    those two fields adapted (Fee -> "1", LastLedgerSequence -> 1), and
    the real values are enforced by validate_batch_wire(). Every amount
    check itself is the standalone code, unchanged."""
    adapted = dict(inner)
    adapted["Fee"] = "1"
    adapted["LastLedgerSequence"] = 1
    return validate_amounts(adapted)


def validate_batch_wire(tx: dict) -> list:
    """Pure wire-shape validation of a Batch outer + every inner (spec §4).

    No network, no policy: this is the shape/account/flag/sequence layer
    that BOTH the proposer (§3, first pass) and the signer (§4,
    authoritative) run on the RAW wire dicts before any SDK conversion.
    Returns a list of problems (empty = valid).
    """
    problems = []
    if tx.get("TransactionType") != "Batch":
        return ["transaction is not a Batch"]
    problems.extend(validate_tx_shape(tx, ["Batch"]))
    flags = tx.get("Flags")
    if flags != BATCH_MODE_ALL_OR_NOTHING:
        problems.append(
            f"Batch Flags {flags!r} != tfAllOrNothing "
            f"({BATCH_MODE_ALL_OR_NOTHING}) — v1 allows exactly one mode "
            f"flag (zero or several mode flags are refused)")
    raws = tx.get("RawTransactions")
    if not isinstance(raws, list):
        problems.append("Batch RawTransactions is not a list — refusing")
        return problems
    if not (BATCH_MIN_INNERS <= len(raws) <= BATCH_MAX_INNERS):
        problems.append(
            f"Batch has {len(raws)} inners — v1 requires "
            f"{BATCH_MIN_INNERS}..{BATCH_MAX_INNERS}")
    outer_seq = tx.get("Sequence")
    for i, entry in enumerate(raws):
        label = f"inner #{i + 1}"
        if not isinstance(entry, dict) or set(entry) != {"RawTransaction"} \
                or not isinstance(entry.get("RawTransaction"), dict):
            problems.append(
                f"{label}: malformed RawTransaction wrapper (must be a "
                f"single-key {{'RawTransaction': {{...}}}} object)")
            continue
        inner = entry["RawTransaction"]
        itype = inner.get("TransactionType")
        if itype == "Batch":
            problems.append(f"{label}: nested Batch is denied")
            continue
        if itype not in BATCH_INNER_TYPES:
            problems.append(
                f"{label}: inner type {itype!r} is not a v1 inner type "
                f"{list(BATCH_INNER_TYPES)} — refusing")
            continue
        problems.extend(
            f"{label}: {p}" for p in validate_tx_shape(
                inner, BATCH_INNER_TYPES,
                allowed_override=_inner_allowed_fields(itype)))
        if inner.get("Account") != tx.get("Account"):
            problems.append(
                f"{label}: inner Account {inner.get('Account')!r} != "
                f"outer Account {tx.get('Account')!r} — single-account "
                f"batches only")
        if "TxnSignature" in inner:
            problems.append(f"{label}: inner carries TxnSignature — denied")
        if inner.get("SigningPubKey") != "":
            problems.append(
                f"{label}: inner SigningPubKey must be present and empty")
        if str(inner.get("Fee")) != "0":
            problems.append(
                f"{label}: inner Fee must be \"0\", got "
                f"{inner.get('Fee')!r}")
        if inner.get("Flags") != TF_INNER_BATCH_TXN:
            problems.append(
                f"{label}: inner Flags must be exactly tfInnerBatchTxn "
                f"({TF_INNER_BATCH_TXN}), got {inner.get('Flags')!r}")
        if "LastLedgerSequence" in inner:
            problems.append(
                f"{label}: inner carries LastLedgerSequence — only the "
                f"outer may")
        if isinstance(outer_seq, int) and inner.get("Sequence") != outer_seq + i + 1:
            problems.append(
                f"{label}: inner Sequence {inner.get('Sequence')!r} != "
                f"outer Sequence + {i + 1} ({outer_seq + i + 1}) — "
                f"consecutive sequences required")
    return problems


def batch_fee_drops(n_inners: int, open_ledger_fee, base_fee) -> int:
    """The v1 Batch fee rule (spec §3, pinned in Phase 0):
    Fee = (N + 2) x max(open_ledger_fee, base_fee), whole drops.

    The `fee` RPC quotes open_ledger_fee for ONE reference transaction;
    the (N + 2) factor is the explicit Batch scaling (one Batch overhead
    + the outer + one reference cost per inner, single signer). Any
    fractional intermediate rounds UP."""
    import math
    b = max(Decimal(str(open_ledger_fee)), Decimal(str(base_fee)))
    return int(math.ceil((Decimal(n_inners) + 2) * b))


# ---------- standalone proposal fee rule (fee-estimation fix) ----------
# Design note 2026-12-07, §9 decisions LOCKED by Mike the same day.
# xrpl-py's autofill derives its fee from the `fee` RPC's median_fee,
# a network statistic polluted by other people's high-fee traffic
# (2026-11-25: base/open read 10 drops while the median read 5000 and
# autofill returned 5985). The standalone proposer therefore issues
# its OWN fee RPC and applies the rule below; median_fee is never an
# input. Same shape as the Batch rule above — own fee RPC,
# max(open, base), whole drops, refusal instead of clamping — with a
# pure cushion factor instead of Batch's (N + 2) scaling, because a
# standalone proposal is exactly one reference transaction.

FEE_INPUT_SANITY_CEILING_DROPS = 100_000
STANDALONE_FEE_CUSHION = 2


class FeeInputError(ValueError):
    """The fee RPC's answer cannot support a proposal fee — the
    proposer must stop (fail closed), never fall back to another
    fee source."""


def _fee_input_drops(value, name) -> Decimal:
    """One fee-RPC drop figure, validated: present, numeric, finite,
    positive, and at or below the sanity ceiling. Anything else is
    garbage input, not a fee worth paying (design note §4.3)."""
    if value is None or isinstance(value, bool):
        raise FeeInputError(f"{name} is missing or not a number: "
                            f"{value!r}")
    try:
        d = Decimal(str(value))
    except Exception:  # noqa: BLE001 — any parse failure is garbage
        raise FeeInputError(f"{name} is not numeric: {value!r}")
    if not d.is_finite() or d <= 0:
        raise FeeInputError(f"{name} must be positive, got {value!r}")
    if d > FEE_INPUT_SANITY_CEILING_DROPS:
        raise FeeInputError(
            f"{name} is {value!r} — above the sanity ceiling of "
            f"{FEE_INPUT_SANITY_CEILING_DROPS} drops; treating the "
            f"fee RPC answer as garbage")
    return d


def validated_fee_inputs(open_ledger_fee, base_fee):
    """(open_ledger_fee, base_fee) as validated Decimals."""
    return (_fee_input_drops(open_ledger_fee, "open_ledger_fee"),
            _fee_input_drops(base_fee, "base_fee"))


def standalone_fee_drops(open_ledger_fee, base_fee) -> int:
    """The standalone fee rule: Fee = ceil(2 x max(open_ledger_fee,
    base_fee)), whole drops. Raises FeeInputError on unusable inputs."""
    import math
    open_d, base_d = validated_fee_inputs(open_ledger_fee, base_fee)
    return int(math.ceil(Decimal(STANDALONE_FEE_CUSHION)
                         * max(open_d, base_d)))


def derive_inner_hashes(tx: dict) -> list:
    """Expected inner tx hashes, derived from the outer's committed
    RawTransactions (spec §5): the standard transaction-ID construction,
    SHA-512Half(0x54584E00 || binary serialization of the inner wire
    dict exactly as committed). Verified against live records in
    Phase 0 (9/9 inners across 4 batches)."""
    hashes = []
    for entry in tx.get("RawTransactions", []):
        inner = entry["RawTransaction"]
        blob = bytes.fromhex(tx_binary(inner))
        digest = hashlib.sha512(
            bytes.fromhex("54584E00") + blob).digest()[:32]
        hashes.append(digest.hex().upper())
    return hashes


def batch_spends(tx: dict):
    """(per_inner_spends, total_spends) for a Batch (spec §4).

    per_inner_spends: one spends dict per inner (tx_spends of the inner;
    inner fees are "0" so nothing is added for them). total_spends: the
    per-asset sums across inners PLUS the outer fee exactly once (XRP).
    """
    from xrpl.utils import drops_to_xrp
    per_inner = []
    total = {}
    for entry in tx.get("RawTransactions", []):
        inner = entry.get("RawTransaction", {})
        spends = tx_spends(inner)
        per_inner.append(spends)
        for asset, amt in spends.items():
            total[asset] = total.get(asset, Decimal(0)) + amt
    fee = Decimal(drops_to_xrp(str(tx.get("Fee", "0"))))
    if fee > 0:
        total["XRP"] = total.get("XRP", Decimal(0)) + fee
    return per_inner, total


# ---------- policy ----------

DEFAULT_POLICY = {
    "policy_version": POLICY_VERSION,
    "network_lock": "testnet",
    "max_fee_drops": 1000,
    "spend_limits": {
        "XRP": {"per_tx": "25", "per_day": "100"},
    },
    "destination_allowlist": [],  # [{"address": "r…", "destination_tag": 7|null}]
    "max_deviation_bps": 1000,
    "max_spread_bps": 1000,      # book bid/ask spread cap for price checks
    "min_book_depth": "5",       # min pays-side depth per book side (base units)
    "max_offer_lifetime_seconds": 86400,
    "proposal_ttl_seconds": 86400,
    "allowed_tx_types": DEFAULT_ALLOWED_TX_TYPES,
    "nft": {
        "max_transfer_fee": 10000,    # out of 50000 = 10%
        "max_mints_per_day": 10,
        "allowed_mint_flags": [1, 8],  # tfBurnable + tfTransferable
        "max_uri_bytes": 256,
        "allow_buy_offers": False,    # opt-in: nft-buy / nft-bid
        "max_bid_xrp": "10",          # per-bid cap when buys are enabled
    },
}


class PolicyError(ValueError):
    """The policy file failed strict schema validation — fail closed."""


def _policy_decimal(v, what, problems):
    """Parse a policy decimal (string or int, never bool/float)."""
    if isinstance(v, bool) or isinstance(v, float):
        problems.append(f"{what} must be a decimal string or integer, "
                        f"not {type(v).__name__}")
        return None
    try:
        d = Decimal(str(v))
    except Exception:  # noqa: BLE001
        problems.append(f"{what} is not a valid decimal: {v!r}")
        return None
    if not d.is_finite():
        problems.append(f"{what} must be finite: {v!r}")
        return None
    return d


def _policy_int(v, what, problems, lo=None, hi=None):
    """Validate a policy integer (never bool, never float)."""
    if isinstance(v, bool) or not isinstance(v, int):
        problems.append(f"{what} must be an integer, "
                        f"not {type(v).__name__}: {v!r}")
        return None
    if lo is not None and v < lo:
        problems.append(f"{what} out of range (min {lo}): {v!r}")
        return None
    if hi is not None and v > hi:
        problems.append(f"{what} out of range (max {hi}): {v!r}")
        return None
    return v


def validate_policy(pol):
    """Strict schema validation for the signer policy.

    Rejects unknown keys, wrong types, non-finite limits, invalid
    addresses, and out-of-range settings BEFORE the policy is used.
    Raises PolicyError listing every problem found. Returns the policy
    unchanged when valid.

    spend_limits is REQUIRED: without it there is no budget to enforce,
    so a policy omitting it is refused rather than merged over defaults.
    All other missing keys are filled from documented defaults at merge
    time. The giveaway policy variant carries two extra known keys
    (giveaway, allow_any_payment_destination).
    """
    # The giveaway policy variant (written by `giveaway setup`) carries
    # two extra known keys beyond DEFAULT_POLICY.
    KNOWN_KEYS = set(DEFAULT_POLICY) | {"giveaway",
                                        "allow_any_payment_destination"}
    problems = []
    if not isinstance(pol, dict):
        raise PolicyError("policy file must contain a JSON object")
    for k in pol:
        if k not in KNOWN_KEYS:
            problems.append(f"unknown policy key {k!r} — refusing")
    if "spend_limits" not in pol:
        problems.append("missing required policy key 'spend_limits' — "
                        "refusing: without spend limits there is no budget "
                        "to enforce")

    for key in ("giveaway", "allow_any_payment_destination"):
        if key in pol and not isinstance(pol[key], bool):
            # The string "false" is truthy — a classic policy bypass.
            problems.append(f"{key} must be a JSON boolean, not "
                            f"{type(pol[key]).__name__}: {pol[key]!r} — "
                            f"refusing")

    nl = pol.get("network_lock", DEFAULT_POLICY["network_lock"])
    if not isinstance(nl, str) or nl not in NETWORKS:
        problems.append(f"network_lock must be one of "
                        f"{sorted(NETWORKS)}: {nl!r}")

    if "max_fee_drops" in pol:
        _policy_int(pol["max_fee_drops"], "max_fee_drops", problems,
                    lo=1, hi=1_000_000_000)

    if "spend_limits" in pol:
        sl = pol["spend_limits"]
        if not isinstance(sl, dict) or not sl:
            problems.append("spend_limits must be a non-empty object")
        else:
            for asset, lim in sl.items():
                if not isinstance(asset, str) or not asset:
                    problems.append(f"spend_limits asset key invalid: "
                                    f"{asset!r}")
                    continue
                if not isinstance(lim, dict):
                    problems.append(f"spend_limits[{asset!r}] must be an "
                                    f"object")
                    continue
                for k in lim:
                    if k not in ("per_tx", "per_day"):
                        problems.append(f"spend_limits[{asset!r}] unknown "
                                        f"key {k!r} — refusing")
                ptx = _policy_decimal(lim.get("per_tx"), f"spend_limits"
                                      f"[{asset!r}].per_tx", problems)
                pday = _policy_decimal(lim.get("per_day"), f"spend_limits"
                                       f"[{asset!r}].per_day", problems)
                # Spend caps must be usable numbers: a float, a bool, a
                # negative, or garbage each fail closed here with one
                # clear phrase.
                for name, d in (("per_tx", ptx), ("per_day", pday)):
                    raw = lim.get(name)
                    if d is None or d < 0:
                        problems.append(
                            f"spend_limits[{asset!r}].{name} must be a "
                            f"non-negative decimal string or integer: "
                            f"{raw!r} — refusing")
                if ptx is not None and pday is not None and ptx > pday:
                    problems.append(f"spend_limits[{asset!r}]: per_tx "
                                    f"({ptx}) exceeds per_day ({pday})")

    if "destination_allowlist" in pol:
        al = pol["destination_allowlist"]
        if not isinstance(al, list):
            problems.append("destination_allowlist must be a list")
        else:
            for i, e in enumerate(al):
                if not isinstance(e, dict):
                    problems.append(f"destination_allowlist[{i}] must be "
                                    f"an object")
                    continue
                for k in e:
                    if k not in ("address", "destination_tag", "added_at",
                                 "label"):
                        problems.append(f"destination_allowlist[{i}] "
                                        f"unknown key {k!r} — refusing")
                if not is_valid_classic_address(e.get("address", "")):
                    problems.append(f"destination_allowlist[{i}] address "
                                    f"{e.get('address')!r} is not a valid "
                                    f"classic address — refusing")
                tag = e.get("destination_tag")
                if tag is not None:
                    _policy_int(tag, f"destination_allowlist[{i}]."
                                f"destination_tag", problems,
                                lo=0, hi=2**32 - 1)
                # added_at is written by add_destination_allowlist_entry
                # and drives the NEW DESTINATION recency flag — accept it,
                # but it must be a sane integer timestamp, not a smuggled
                # string or float.
                if "added_at" in e:
                    _policy_int(e["added_at"],
                                f"destination_allowlist[{i}].added_at",
                                problems, lo=0)
                # label (allowlist spec §5.3): display-only, written only
                # by the allowlist ceremony. Must be a string of 1-40
                # characters with no control/format characters. NOTE: a
                # policy carrying labels fails validation on a PRE-RELEASE
                # signer (unknown key) — fail-closed by design; the
                # release note carries the downgrade warning.
                if "label" in e:
                    lab_problem = validate_allowlist_label(e["label"])
                    if lab_problem:
                        problems.append(f"destination_allowlist[{i}] "
                                        f"label: {lab_problem}")

    for key in ("max_deviation_bps", "max_spread_bps"):
        if key in pol:
            _policy_int(pol[key], key, problems, lo=0, hi=100_000)
    if "min_book_depth" in pol:
        d = _policy_decimal(pol["min_book_depth"], "min_book_depth",
                            problems)
        if d is not None and d < 0:
            problems.append(f"min_book_depth must be >= 0: {d}")
    for key in ("max_offer_lifetime_seconds", "proposal_ttl_seconds"):
        if key in pol:
            _policy_int(pol[key], key, problems, lo=1, hi=31_536_000)

    if "allowed_tx_types" in pol:
        att = pol["allowed_tx_types"]
        if not isinstance(att, list) or not all(isinstance(t, str)
                                                for t in att):
            problems.append("allowed_tx_types must be a list of strings")
        else:
            for t in att:
                if t not in SUPPORTED_TX_TYPES:
                    problems.append(f"allowed_tx_types has unsupported "
                                    f"transaction type {t!r} — refusing")

    if "nft" in pol:
        nft = pol["nft"]
        if not isinstance(nft, dict):
            problems.append("nft must be an object")
        else:
            for k in nft:
                if k not in DEFAULT_POLICY["nft"]:
                    problems.append(f"nft: unknown key {k!r} — refusing")
            if "max_transfer_fee" in nft:
                _policy_int(nft["max_transfer_fee"], "nft.max_transfer_fee",
                            problems, lo=0, hi=NFT_MAX_TRANSFER_FEE)
            if "max_mints_per_day" in nft:
                _policy_int(nft["max_mints_per_day"],
                            "nft.max_mints_per_day", problems,
                            lo=0, hi=1_000_000)
            if "allowed_mint_flags" in nft:
                amf = nft["allowed_mint_flags"]
                if not isinstance(amf, list):
                    problems.append("nft.allowed_mint_flags must be a list")
                else:
                    for f in amf:
                        if isinstance(f, bool) or not isinstance(f, int) \
                                or f not in (1, 2, 4, 8):
                            problems.append("nft.allowed_mint_flags entries "
                                            f"must be NFTokenMint flag bits "
                                            f"(1,2,4,8): {f!r}")
            if "max_uri_bytes" in nft:
                _policy_int(nft["max_uri_bytes"], "nft.max_uri_bytes",
                            problems, lo=1, hi=256)
            if "allow_buy_offers" in nft and not isinstance(
                    nft["allow_buy_offers"], bool):
                # The string "false" is truthy — a classic policy bypass.
                problems.append("nft.allow_buy_offers must be a JSON "
                                "boolean, not "
                                f"{type(nft['allow_buy_offers']).__name__}: "
                                f"{nft['allow_buy_offers']!r} — refusing")
            if "max_bid_xrp" in nft:
                d = _policy_decimal(nft["max_bid_xrp"], "nft.max_bid_xrp",
                                    problems)
                if d is not None and d <= 0:
                    problems.append(f"nft.max_bid_xrp must be > 0: {d}")

    if problems:
        raise PolicyError("policy failed validation:\n  " +
                          "\n  ".join(problems))
    return pol


def _merge_policy(pol):
    """DEFAULT_POLICY merged UNDER the file's contents (load_policy's
    long-standing semantics)."""
    merged = dict(DEFAULT_POLICY)
    for k, v in pol.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            sub = dict(merged[k])
            sub.update(v)
            merged[k] = sub
        else:
            merged[k] = v
    return merged


def _parse_policy_bytes(raw_bytes, p):
    """Parse + version-check + strictly validate policy bytes.

    Shared by load_policy and load_policy_snapshot so both enforce the
    identical gates. sys.exit with load_policy's messages on any problem.
    """
    try:
        pol = json.loads(raw_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        sys.exit(f"Policy file is not valid JSON: {p}")
    if not isinstance(pol, dict) or pol.get("policy_version") != POLICY_VERSION:
        ver = pol.get("policy_version") if isinstance(pol, dict) else None
        sys.exit(f"Policy is v{ver}, signer requires "
                 f"v{POLICY_VERSION} — run `xrpl-sign migrate-policy`.")
    # Strict schema validation BEFORE the policy is trusted. Unknown keys,
    # wrong types ("false" enabling the buy side), and non-finite limits
    # are rejected here — never merged into the live policy.
    try:
        validate_policy(pol)
    except PolicyError as ex:
        sys.exit(f"policy schema violation: {ex}")
    return pol


def load_policy(path=None):
    p = Path(path) if path else POLICY_PATH
    if not p.exists():
        sys.exit(f"No policy file. Run `xrpl-sign init-policy` first ({p}).")
    try:
        pol = json.loads(p.read_text())
    except json.JSONDecodeError:
        sys.exit(f"Policy file is not valid JSON: {p}")
    if pol.get("policy_version") != POLICY_VERSION:
        sys.exit(f"Policy is v{pol.get('policy_version')}, signer requires "
                 f"v{POLICY_VERSION} — run `xrpl-sign migrate-policy`.")
    # Strict schema validation BEFORE the policy is trusted. Unknown keys,
    # wrong types ("false" enabling the buy side), and non-finite limits
    # are rejected here — never merged into the live policy.
    try:
        validate_policy(pol)
    except PolicyError as ex:
        sys.exit(f"policy schema violation: {ex}")
    return _merge_policy(pol)


def load_policy_snapshot(path=None):
    """Read the policy file's bytes EXACTLY ONCE (allowlist spec §5.5.3).

    Returns (merged_policy, sha256_hex) where the digest is computed
    over the very bytes that were parsed, validated, and merged — so a
    caller can check a bound/pinned digest against the snapshot and
    then enforce THAT policy object, never a second read. The signer's
    approve path uses this so the bytes enforced are provably the
    bytes whose digest was checked.
    """
    p = Path(os.path.expanduser(path)) if path else POLICY_PATH
    if not p.exists():
        sys.exit(f"No policy file. Run `xrpl-sign init-policy` first ({p}).")
    raw_bytes = p.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    pol = _parse_policy_bytes(raw_bytes, p)
    return _merge_policy(pol), digest


def check_protected_files(extra=()):
    """Fail closed unless signer state is owner-only.

    The protected deployment boundary is: the xrpl-sign program itself,
    policy.json, approved.json, favorites.json, state.json, state.lock,
    audit.log. (The
    binary is a deployment concern — documented in SECURITY.md.) If the
    agent can rewrite policy or delete state, daily limits are fiction.
    Proposals stay agent-writable: they are treated as hostile input and
    fully verified.

    `extra` adds more protected paths (giveaway mode: the giveaway policy
    and giveaway.json, which may hold the donation-wallet seed).
    """
    problems = []
    try:
        euid = os.geteuid()
    except AttributeError:
        return  # non-POSIX: deployment must protect these another way
    # `extra` covers giveaway-mode files: the giveaway policy and
    # giveaway.json (which may hold the donation-wallet seed).
    for p in (POLICY_PATH, PROFILES_PATH, APPROVED_PATH, FAVORITES_PATH,
              STATE_PATH, STATE_LOCK_PATH, policy_lock_path(), AUDIT_PATH,
              AUTOPILOT_PATH, pairs_commit_path(), *extra):
        if not p.exists():
            continue
        st = p.stat()
        if st.st_uid != euid:
            problems.append(f"{p} is not owned by the current user")
        if st.st_mode & 0o077:
            problems.append(
                f"{p} is group/world-accessible "
                f"(mode {oct(st.st_mode & 0o777)}) — run chmod 600")
    if problems:
        sys.exit("Signer state is not protected — refusing to sign:\n  "
                 + "\n  ".join(problems))


# ---------- concurrency-safe spend tracker ----------

class SpentTracker:
    """True rolling-24h per-asset spend tracker with an exclusive file lock.

    State is a list of timestamped entries (not one 24h bucket), so the
    limit cannot be doubled around a reset boundary. Entries are
    ``pending`` from reservation until the ledger outcome is known:

    - validated tesSUCCESS -> ``confirmed`` (counts toward the limit)
    - validated failure, or LastLedgerSequence passed with the tx provably
      not included -> entry dropped (released)
    - ambiguous submission error -> entry STAYS pending. It is never
      released on a guess; sweep_pending() resolves it against the ledger
      on the next signing run.

    Concurrent signers cannot both slip under a cap: check+reserve is one
    atomic section under the lock.
    """

    def __init__(self, state_path=None, lock_path=None):
        self.state_path = Path(state_path) if state_path else STATE_PATH
        self.lock_path = Path(lock_path) if lock_path else STATE_LOCK_PATH

    @contextlib.contextmanager
    def _locked(self):
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        new_lock = not self.lock_path.exists()
        with open(self.lock_path, "w") as lf:
            if new_lock:
                os.chmod(self.lock_path, 0o600)
            fcntl.flock(lf, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lf, fcntl.LOCK_UN)

    class StateError(Exception):
        """Spend state is corrupt or unreadable — fail closed, recover."""

    @staticmethod
    def _validate_entry(e):
        """P2-6: reject negative/nonfinite amounts and inconsistent records.

        Returns the entry if valid; raises StateError otherwise. Invalid
        accounting must never silently offset genuine spending.
        """
        if not isinstance(e, dict):
            raise SpentTracker.StateError(f"entry is not an object: {e!r}")
        for key in ("rid", "ts", "asset", "amount", "status"):
            if key not in e:
                raise SpentTracker.StateError(
                    f"entry missing {key!r}: {e!r}")
        if e["status"] not in ("pending", "confirmed"):
            raise SpentTracker.StateError(
                f"entry has unknown status {e['status']!r}: {e!r}")
        # Types are part of the contract: a bool ts would collapse to 1,
        # a non-string asset/rid would poison totals, and a non-int
        # last_ledger would break ledger comparisons in sweep_pending.
        if isinstance(e["ts"], bool):
            raise SpentTracker.StateError(f"entry ts is a bool: {e!r}")
        if not isinstance(e["asset"], str):
            raise SpentTracker.StateError(
                f"entry asset is not a string: {e!r}")
        if not isinstance(e["rid"], str):
            raise SpentTracker.StateError(
                f"entry rid is not a string: {e!r}")
        ll = e.get("last_ledger")
        if ll is not None and (isinstance(ll, bool)
                               or not isinstance(ll, int)):
            raise SpentTracker.StateError(
                f"entry last_ledger is not an int: {e!r}")
        try:
            amt = Decimal(str(e["amount"]))
        except Exception:
            raise SpentTracker.StateError(
                f"entry amount unparsable: {e!r}")
        if not amt.is_finite():
            raise SpentTracker.StateError(
                f"entry amount is non-finite: {e!r}")
        if amt < 0:
            raise SpentTracker.StateError(
                f"entry amount is negative: {e!r}")
        try:
            int(e["ts"])
        except Exception:
            raise SpentTracker.StateError(
                f"entry ts unparsable: {e!r}")
        return e

    def _load(self):
        # P2-6: a missing file is a fresh start; a CORRUPT file must NOT
        # silently reset limits — that would let spending exceed caps.
        try:
            raw = self.state_path.read_text()
        except FileNotFoundError:
            return {"entries": []}
        except OSError as ex:
            raise SpentTracker.StateError(
                f"cannot read spend state {self.state_path}: {ex}")
        try:
            st = json.loads(raw)
        except json.JSONDecodeError as ex:
            raise SpentTracker.StateError(
                f"spend state {self.state_path} is corrupt ({ex}); "
                f"limits are NOT reset — run `xrpl-sign recover-state` "
                f"to reconcile from the ledger")
        if not isinstance(st, dict):
            raise SpentTracker.StateError(
                f"spend state {self.state_path} has unknown shape — refusing "
                f"to reset limits; run `xrpl-sign recover-state`")
        if st.get("blocked"):
            raise SpentTracker.StateError(
                f"spend state is BLOCKED "
                f"({st.get('blocked_reason', 'no reason recorded')}); "
                f"spending limits cannot be verified — run "
                f"`xrpl-sign recover-state` to reconcile from the audit log")
        if isinstance(st.get("entries"), list):
            return {"entries": [self._validate_entry(e)
                                for e in st["entries"]]}
        if isinstance(st.get("totals"), dict):
            # migrate the v0.3 single-bucket format — validating every
            # amount first: a corrupt total must abort, never migrate
            # into a time bomb that crashes _totals later.
            w0 = st.get("window_start", 0)
            if isinstance(w0, bool) or not isinstance(w0, int):
                raise SpentTracker.StateError(
                    f"corrupt v0.3 window_start: {w0!r} — spending limits "
                    f"are NOT reset; run `xrpl-sign recover-state`")
            entries = []
            for a, v in st["totals"].items():
                try:
                    amt = Decimal(str(v))
                except Exception:
                    amt = None
                if (not isinstance(a, str) or amt is None
                        or not amt.is_finite() or amt < 0):
                    raise SpentTracker.StateError(
                        f"corrupt v0.3 totals for {a!r}: {v!r} — spending "
                        f"limits are NOT reset; run `xrpl-sign "
                        f"recover-state`")
                entries.append(
                    {"rid": "migrated", "ts": w0, "asset": a,
                     "amount": str(v), "status": "confirmed",
                     "tx_hash": None, "last_ledger": None,
                     "submit_ledger": None})
            return {"entries": entries}
        raise SpentTracker.StateError(
            f"spend state {self.state_path} has unknown shape — refusing "
            f"to reset limits; run `xrpl-sign recover-state`")

    def _save(self, st):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st))
        os.chmod(tmp, 0o600)
        tmp.replace(self.state_path)

    @staticmethod
    def _prune(entries, now):
        # P1-3: unresolved liabilities are retained REGARDLESS of age.
        # Only confirmed entries age out of the rolling window; pending
        # entries stay until the ledger outcome is proven (sweep_pending).
        return [e for e in entries
                if e.get("status") == "pending"
                or now - int(e.get("ts", 0)) < ROLLING_WINDOW]

    @staticmethod
    def _totals(entries):
        t = {}
        for e in entries:
            t[e["asset"]] = t.get(e["asset"], Decimal(0)) + Decimal(e["amount"])
        return t

    @staticmethod
    def _validate_spends(spends):
        """P2-6: spends must be finite, non-negative Decimals. Negative
        amounts must never offset genuine spending."""
        problems = []
        for asset, amt in spends.items():
            if not isinstance(amt, Decimal):
                problems.append(f"{asset} spend is not a Decimal — refusing")
                continue
            if not amt.is_finite():
                problems.append(f"{asset} spend {amt} is not finite — refusing")
                continue
            if amt < 0:
                problems.append(f"{asset} spend {amt} is negative — refusing")
        return problems

    def _deny(self, spends, entries, policy):
        denials = []
        denials.extend(self._validate_spends(spends))
        if denials:
            return denials
        totals = self._totals(entries)
        limits = policy.get("spend_limits", {})
        for asset, amt in spends.items():
            lim = limits.get(asset)
            if lim is None:
                denials.append(
                    f"no spend limit configured for {asset} — fail closed "
                    f"(add it to spend_limits or remove the asset)")
                continue
            if not amt.is_finite():
                denials.append(f"{asset} spend {amt} is not finite — refusing")
                continue
            if amt > Decimal(lim["per_tx"]):
                denials.append(
                    f"{asset} spend {amt} > per-tx limit {lim['per_tx']}")
            day = totals.get(asset, Decimal(0))
            if day + amt > Decimal(lim["per_day"]):
                denials.append(
                    f"{asset} rolling-24h spend would be {day + amt} > "
                    f"per-day limit {lim['per_day']} (used {day})")
        return denials

    def check(self, spends: dict, policy) -> list:
        """Denial reasons if reserving `spends` now would breach limits.
        Does not mutate. `spends`: {asset_key: Decimal}."""
        with self._locked():
            entries = self._prune(self._load()["entries"], int(time.time()))
            return self._deny(spends, entries, policy)

    def try_reserve(self, spends: dict, policy):
        """Atomically check limits AND record pending entries.

        Returns (denials, reservation_id). Empty denials = reserved."""
        import uuid
        rid = uuid.uuid4().hex[:16]
        with self._locked():
            now = int(time.time())
            entries = self._prune(self._load()["entries"], now)
            denials = self._deny(spends, entries, policy)
            if denials:
                return denials, None
            for asset, amt in spends.items():
                entries.append({"rid": rid, "ts": now, "asset": asset,
                                "amount": str(amt), "status": "pending",
                                "tx_hash": None, "last_ledger": None})
            self._save({"entries": entries})
        return [], rid

    def _deny_batch(self, per_inner_spends, total_spends, entries,
                    policy) -> list:
        """The Batch limit semantics (spec §4), pure given the current
        entries. Shared by check_batch (provisional) and
        try_reserve_batch (atomic) so the check and the reservation can
        never diverge:

        - every asset touched must have a configured limit (fail
          closed);
        - per-transaction limits apply PER INNER, per asset — an
          asset's per-tx cap is NEVER applied to a non-XRP aggregate
          (SOL closeout round 2, finding 1: try_reserve's standalone
          _deny applied per-tx caps to the batch aggregate for every
          asset, which is not the §4 rule);
        - the ONE aggregate per-transaction check is XRP: the XRP
          per-tx cap applies to the TOTAL XRP leaving the account in
          the batch (inner XRP spends + the outer fee, counted once)
          — matching standalone semantics, where a tx's spend and its
          fee are checked together;
        - the rolling-24h caps apply to the per-asset aggregates."""
        denials = []
        for spends in list(per_inner_spends) + [total_spends]:
            denials.extend(self._validate_spends(spends))
        if denials:
            return denials
        totals = self._totals(entries)
        limits = policy.get("spend_limits", {})
        assets = set(total_spends)
        for spends in per_inner_spends:
            assets |= set(spends)
        for asset in sorted(assets):
            if asset not in limits:
                denials.append(
                    f"no spend limit configured for {asset} — fail "
                    f"closed (add it to spend_limits or remove the "
                    f"asset)")
        for idx, spends in enumerate(per_inner_spends):
            for asset, amt in spends.items():
                lim = limits.get(asset)
                if lim is not None and amt > Decimal(lim["per_tx"]):
                    denials.append(
                        f"inner #{idx + 1}: {asset} spend {amt} > "
                        f"per-tx limit {lim['per_tx']}")
        xrp_total = total_spends.get("XRP")
        if xrp_total is not None and "XRP" in limits:
            lim = limits["XRP"]
            if xrp_total > Decimal(lim["per_tx"]):
                denials.append(
                    f"XRP total spend {xrp_total} (inner spends + "
                    f"outer fee) > per-tx limit {lim['per_tx']}")
        for asset, amt in total_spends.items():
            lim = limits.get(asset)
            if lim is not None:
                day = totals.get(asset, Decimal(0))
                if day + amt > Decimal(lim["per_day"]):
                    denials.append(
                        f"{asset} rolling-24h spend would be "
                        f"{day + amt} > per-day limit "
                        f"{lim['per_day']} (used {day})")
        return denials

    def check_batch(self, per_inner_spends, total_spends, policy) -> list:
        """Batch spend check (spec §4) — provisional, does not mutate.
        Semantics: _deny_batch (per-inner per-tx limits, the aggregate
        XRP per-tx cap, aggregate rolling-24h caps)."""
        with self._locked():
            entries = self._prune(self._load()["entries"], int(time.time()))
            return self._deny_batch(per_inner_spends, total_spends,
                                    entries, policy)

    def try_reserve_batch(self, per_inner_spends, total_spends, policy):
        """Atomically check the §4 Batch limits AND record the batch's
        ONE reservation (the per-asset totals, fee counted once).

        Returns (denials, reservation_id). Empty denials = reserved.
        This is the ONLY reservation path a Batch may take: the
        standalone try_reserve applies per-tx caps to aggregates,
        which diverges from §4 (SOL closeout round 2, finding 1)."""
        import uuid
        rid = uuid.uuid4().hex[:16]
        with self._locked():
            now = int(time.time())
            entries = self._prune(self._load()["entries"], now)
            denials = self._deny_batch(per_inner_spends, total_spends,
                                       entries, policy)
            if denials:
                return denials, None
            for asset, amt in total_spends.items():
                entries.append({"rid": rid, "ts": now, "asset": asset,
                                "amount": str(amt), "status": "pending",
                                "tx_hash": None, "last_ledger": None})
            self._save({"entries": entries})
        return [], rid

    def mark_batch(self, rid, outer_hash, network=None):
        """Durably mark a reservation's entries as Batch-owned (keyed
        by the outer hash). A Batch hold may resolve ONLY through §5
        Batch evidence — the marker is what stops sweep_pending and
        audit-log recovery from ever routing the hold through
        standalone reconciliation when the persisted Batch record is
        missing or unreadable (SOL closeout round 2, finding 3). The
        bound network is stamped alongside the marker (round 3,
        finding 3): if the record file is later lost, the stamp is
        what lets recovery rebuild the record AND verify the Batch
        on its own network — a search on any other network proves
        nothing about it."""
        with self._locked():
            st = self._load()
            for e in st["entries"]:
                if e.get("rid") == rid:
                    e["batch"] = outer_hash
                    if network:
                        e["batch_network"] = network
            self._save(st)

    # ---- synthetic count reservations (NFT mint quota) ----
    #
    # A mint is not a currency spend, but the rolling cap needs the same
    # atomicity: check+reserve in one locked section so parallel signers
    # cannot both slip under the cap. Count entries ride the normal
    # pending -> bound -> confirmed/released lifecycle, so sweep_pending()
    # and ambiguous-submission handling work unchanged.

    @staticmethod
    def _count(entries, asset):
        return sum(int(e.get("amount", "0")) for e in entries
                   if e.get("asset") == asset)

    def check_count(self, asset, amount, cap) -> list:
        """Denial reasons if reserving `amount` more of `asset` would breach
        `cap`. Does not mutate."""
        with self._locked():
            entries = self._prune(self._load()["entries"], int(time.time()))
            n = self._count(entries, asset)
            if n + amount > cap:
                return [f"{asset}: {n} in the last 24h + {amount} would "
                        f"exceed cap {cap} — refusing"]
            return []

    def try_reserve_count(self, asset, amount, cap):
        """Atomically check a count cap AND record a pending count entry.

        Returns (denials, reservation_id). Empty denials = reserved."""
        import uuid
        rid = uuid.uuid4().hex[:16]
        with self._locked():
            now = int(time.time())
            entries = self._prune(self._load()["entries"], now)
            n = self._count(entries, asset)
            if n + amount > cap:
                return ([f"{asset}: {n} in the last 24h + {amount} would "
                         f"exceed cap {cap} — refusing"], None)
            entries.append({"rid": rid, "ts": now, "asset": asset,
                            "amount": str(amount), "status": "pending",
                            "tx_hash": None, "last_ledger": None})
            self._save({"entries": entries})
        return [], rid

    def release_reservation(self, rid):
        """Drop pending entries for a reservation that never got signed
        (e.g. bad seed, wallet mismatch). Only unbound entries are dropped."""
        if not rid:
            return
        with self._locked():
            st = self._load()
            st["entries"] = [e for e in self._prune(st["entries"], int(time.time()))
                             if not (e.get("rid") == rid
                                     and e.get("status") == "pending"
                                     and not e.get("tx_hash"))]
            self._save(st)

    def bind_reservation(self, rid, tx_hash, last_ledger, submit_ledger=None):
        """Attach the signed transaction's identity to a reservation.

        submit_ledger (the validated ledger index at signing time) anchors
        the proven-non-inclusion check: only a node whose complete history
        covers [submit_ledger, last_ledger] can prove the tx never landed.
        """
        with self._locked():
            st = self._load()
            for e in st["entries"]:
                if e.get("rid") == rid and e.get("status") == "pending":
                    e["tx_hash"] = tx_hash
                    e["last_ledger"] = last_ledger
                    e["submit_ledger"] = submit_ledger
            self._save(st)

    def confirm(self, tx_hash):
        """Validated tesSUCCESS: entries stay and count toward the limit."""
        with self._locked():
            st = self._load()
            for e in st["entries"]:
                if e.get("tx_hash") == tx_hash and e.get("status") == "pending":
                    e["status"] = "confirmed"
            self._save(st)

    def release_tx(self, tx_hash, fee_drops=None):
        """Validated failure: drop the trade entries, but RETAIN the fee.

        A validated failed transaction still consumed its fee — releasing
        the fee reservation would under-count real spending (P1-3). The
        fee becomes a confirmed XRP entry; everything else is dropped.
        """
        with self._locked():
            st = self._load()
            kept = [e for e in st["entries"]
                    if e.get("tx_hash") != tx_hash]
            if fee_drops:
                from xrpl.utils import drops_to_xrp
                fee_xrp = Decimal(drops_to_xrp(str(fee_drops)))
                if fee_xrp > 0:
                    kept.append({
                        "rid": f"fee-{tx_hash[:16]}",
                        "ts": int(time.time()),
                        "asset": "XRP",
                        "amount": str(fee_xrp),
                        "status": "confirmed",
                        "tx_hash": tx_hash,
                        "last_ledger": None,
                        "submit_ledger": None,
                        "note": "fee consumed by validated failed tx",
                    })
            st["entries"] = kept
            self._save(st)

    @staticmethod
    def _history_covers(complete_ledgers, lo, hi) -> bool:
        """Does the node's complete history cover [lo, hi]?

        complete_ledgers looks like "1000-2000" or "1000-1100,1150-2000".
        A pruned node cannot prove non-inclusion — fail closed.
        """
        if not complete_ledgers or lo is None or hi is None:
            return False
        try:
            lo, hi = int(lo), int(hi)
            for part in str(complete_ledgers).split(","):
                part = part.strip()
                if "-" in part:
                    a, b = part.split("-", 1)
                    if int(a) <= lo and int(b) >= hi:
                        return True
                elif int(part) == lo == hi:
                    return True
        except (ValueError, TypeError):
            return False
        return False

    def sweep_pending(self, client, client_network=None,
                      client_factory=None):
        """Resolve ambiguous pending reservations against the ledger (P1-3).

        For each bound pending entry whose LastLedgerSequence has passed
        the validated ledger:
        - tx found, validated, tesSUCCESS -> confirmed.
        - tx found, validated, FAILED -> trade entries released, but the
          consumed FEE is retained as a confirmed XRP spend.
        - tx NOT found -> released ONLY on proven non-inclusion: the
          node's complete_ledgers must cover [submit_ledger, last_ledger].
          Anything less (tooBusy, timeouts, pruned history, unvalidated
          data) keeps the entry pending. Never release on a guess.

        Batch reservations additionally bind to their SAVED network
        (SOL closeout round 3, finding 3): `client` serves the
        caller's current context, declared via `client_network`; a
        Batch is verified ONLY on the network its record (or, for a
        lost record, its reservation stamp) binds — via `client` when
        that is the bound network, else via `client_factory(network)`
        (default try_make_client). A Batch whose bound network has
        no constructable client stays unresolved; evidence from any
        other network — including a non-inclusion "proof" — is never
        applied to it. Callers that do not declare `client_network`
        cannot resolve Batch holds at all (fail closed). And once a
        Batch outcome IS computed from bound-network evidence, it is
        applied before — and independently of — the standalone
        ledger-height gate: the caller's validated height never
        gates a Batch settlement (round 4, finding 3).
        """
        from xrpl.models.requests import Ledger, Tx
        from xrpl.utils import drops_to_xrp
        with self._locked():
            now = int(time.time())
            entries = self._prune(self._load()["entries"], now)
            bound = [e for e in entries
                     if e.get("status") == "pending" and e.get("tx_hash")
                     and e.get("last_ledger")]
            if not bound:
                self._save({"entries": entries})
                return
            try:
                led = client.request(
                    Ledger(ledger_index="validated")).result
                cur = int(led["ledger_index"])
                complete = led.get("complete_ledgers", "")
            except Exception:  # noqa: BLE001
                self._save({"entries": entries})
                return  # cannot tell — keep everything pending
            # Batch reservations resolve by the §5 rules, not by the
            # outer result alone (spec §4): a persisted batch record for
            # the tx hash routes the WHOLE reservation through
            # verify_batch_outcome(). Outcomes are computed once per
            # distinct batch hash, before the per-entry loop.
            # A reservation is Batch-owned when a record exists OR the
            # entries carry the durable batch marker (mark_batch). A
            # Batch-owned hold whose record is missing/unreadable is
            # reconstructed from the ledger itself — and if that fails
            # it stays HELD (unresolved). It NEVER falls through to the
            # standalone reconciliation below (SOL closeout round 2,
            # finding 3).
            # Batch verification is bound to each Batch's SAVED
            # network (round 3, finding 3): clients are resolved per
            # network and cached for the sweep; the LLS gate uses the
            # BOUND network's validated ledger, not the caller's.
            net_clients = {}
            net_cur = {}

            def batch_client(network):
                if network is None:
                    return None
                if network not in net_clients:
                    c = None
                    if client_network is not None \
                            and network == client_network:
                        c = client
                    elif client_factory is not None:
                        try:
                            c = client_factory(network)
                        except Exception:  # noqa: BLE001
                            c = None
                    else:
                        c = try_make_client(network)
                    net_clients[network] = c
                return net_clients[network]

            def batch_cur(network, bclient):
                if network not in net_cur:
                    try:
                        net_cur[network] = int(bclient.request(
                            Ledger(ledger_index="validated")
                        ).result["ledger_index"])
                    except Exception:  # noqa: BLE001
                        net_cur[network] = None
                return net_cur[network]

            batch_outcomes = {}
            batch_owned = set()
            for e in bound:
                h = e["tx_hash"]
                if h in batch_outcomes:
                    continue
                rec = load_batch_record(h)
                if rec is None and not e.get("batch"):
                    continue  # not a Batch reservation
                batch_owned.add(h)
                # The bound network: the (validated) record's network
                # is authoritative; for a missing/invalid record, the
                # network stamped on the reservation entries at bind
                # time (mark_batch / audit rebuild). Unknown network
                # -> the hold stays unresolved: no other network's
                # evidence may settle it.
                network = rec.get("network") if rec else None
                if network is None:
                    network = next(
                        (x.get("batch_network") for x in bound
                         if x["tx_hash"] == h
                         and x.get("batch_network")), None)
                bclient = batch_client(network)
                if bclient is None:
                    batch_outcomes[h] = (
                        "unresolved",
                        {"outer_hash": h, "network": network,
                         "reason": "bound network unavailable"})
                    continue
                bcur = batch_cur(network, bclient)
                if bcur is None or int(e["last_ledger"]) >= int(bcur):
                    continue  # not yet provable on its OWN network
                if rec is None:
                    rec = reconstruct_batch_record(
                        bclient, h, e.get("submit_ledger"),
                        e.get("last_ledger"), network=network)
                if rec is None:
                    batch_outcomes[h] = (
                        "unresolved",
                        {"outer_hash": h, "record_missing": True})
                else:
                    batch_outcomes[h] = verify_batch_outcome(
                        bclient, h, rec["inner_hashes"],
                        rec.get("submit_ledger"), rec.get("last_ledger"))
            keep = []
            fee_retained_for = set()
            for e in entries:
                if e.get("status") == "pending" and e.get("tx_hash") \
                        and e["tx_hash"] in batch_outcomes:
                    # A Batch outcome — computed from evidence on the
                    # Batch's BOUND network — applies BEFORE, and
                    # independently of, the standalone ledger-height
                    # gate below (SOL closeout round 4, finding 3):
                    # `cur` is the CALLER context's validated height,
                    # which describes the caller's network, not the
                    # Batch's. Gating Batch settlement on it left a
                    # reservation pending even when its bound network
                    # had returned the validated outer and every
                    # inner, whenever the caller's height was below
                    # the Batch's LastLedgerSequence.
                    status, det = batch_outcomes[e["tx_hash"]]
                    if status == "success":
                        e["status"] = "confirmed"
                        keep.append(e)
                    elif status == "rollback":
                        if det.get("outer_fee_charged") is None:
                            # The charged fee is unknown — settling
                            # would retain the wrong amount. Keep the
                            # hold (SOL closeout round 2, finding 2).
                            keep.append(e)
                        else:
                            # Drop the trade entries; the consumed outer
                            # fee is retained ONCE per batch (below).
                            fee_retained_for.add(e["tx_hash"])
                    elif status == "not_included":
                        pass  # proven never landed -> release in full
                    else:  # unresolved — keep the hold
                        keep.append(e)
                    continue
                if e.get("status") == "pending" \
                        and (e.get("batch")
                             or e.get("tx_hash") in batch_owned):
                    # Batch-owned but no outcome was computed (e.g. its
                    # LastLedgerSequence has not passed on the bound
                    # network): the hold stays pending — never
                    # standalone reconciliation. The hash-level check
                    # covers the unmarked sibling entries of a marked
                    # reservation.
                    keep.append(e)
                    continue
                if not (e.get("status") == "pending" and e.get("tx_hash")
                        and e.get("last_ledger")
                        and int(e["last_ledger"]) < int(cur)):
                    keep.append(e)
                    continue
                try:
                    r = client.request(Tx(transaction=e["tx_hash"]))
                except Exception:  # noqa: BLE001
                    keep.append(e)  # uncertain — keep pending
                    continue
                if not r.is_successful():
                    # Not found (or node trouble): release ONLY on proven
                    # non-inclusion over the full submission range.
                    if self._history_covers(
                            complete, e.get("submit_ledger"),
                            e.get("last_ledger")):
                        continue  # proven never-included -> release
                    keep.append(e)  # cannot prove it — keep pending
                    continue
                if not r.result.get("validated"):
                    keep.append(e)  # unvalidated data — keep pending
                    continue
                res = (r.result.get("meta", {}) or {}
                       ).get("TransactionResult")
                if res == "tesSUCCESS":
                    e["status"] = "confirmed"
                    keep.append(e)
                else:
                    # Validated failure: the fee was still consumed.
                    # Drop the trade entries, retain the fee as confirmed.
                    try:
                        fee_xrp = Decimal(drops_to_xrp(
                            str(r.result.get("Fee", "0"))))
                    except Exception:  # noqa: BLE001
                        fee_xrp = Decimal(0)
                    if fee_xrp > 0:
                        e["asset"] = "XRP"
                        e["amount"] = str(fee_xrp)
                        e["status"] = "confirmed"
                        e["note"] = ("fee consumed by validated failed tx "
                                     f"({res})")
                        keep.append(e)
                    # else: nothing was consumed -> drop the entry
            for h in fee_retained_for:
                _status, det = batch_outcomes[h]
                try:
                    # Retain the fee ACTUALLY charged (metadata balance
                    # delta), never the specified Fee — tecINSUFF_FEE
                    # can charge less, and the supplied Fee cannot
                    # establish the charged amount (SOL closeout
                    # round 2, finding 2). verify_batch_outcome only
                    # returns "rollback" when the charged fee is known,
                    # and the per-entry loop re-checks it above.
                    fee_xrp = Decimal(drops_to_xrp(
                        str(det.get("outer_fee_charged"))))
                except Exception:  # noqa: BLE001
                    fee_xrp = Decimal(0)
                if fee_xrp > 0:
                    keep.append({
                        "rid": f"fee-{h[:16]}",
                        "ts": now,
                        "asset": "XRP",
                        "amount": str(fee_xrp),
                        "status": "confirmed",
                        "tx_hash": h,
                        "last_ledger": None,
                        "submit_ledger": None,
                        "note": "fee consumed by rolled-back Batch",
                    })
            self._save({"entries": keep})

def batch_record_path(outer_hash):
    return BATCH_RECORDS_DIR / f"batch-{outer_hash}.json"


def save_batch_record(record):
    """Persist a Batch submission record BEFORE submission (spec §4):
    bound network, submission ledger range, outer hash, and every
    expected inner hash — so post-submission verification, pending
    reconciliation, and audit-log recovery can all repeat the §5
    checks from persisted data. Owner-only file."""
    BATCH_RECORDS_DIR.mkdir(parents=True, exist_ok=True)
    path = batch_record_path(record["outer_hash"])
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(record, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    return path


_HEX64_RE = re.compile(r"^[0-9A-Fa-f]{64}$")


def _is_hex64(v):
    return isinstance(v, str) and bool(_HEX64_RE.match(v))


def validate_batch_record(rec):
    """The record if it is well-formed, else None (SOL closeout
    round 3, finding 2). A persisted Batch record is trusted input
    to settlement, so its shape is validated before ANY use: the
    required fields (outer hash, bound network, submission range,
    expected inner hashes) must be present and well-formed, and the
    expected inner hashes must be 2–4 DISTINCT hashes — the v1
    inner-count bounds (§2/§4). Anything else — including a file
    that parses as `{}` — is not a record: callers treat it exactly
    like a missing record (reconstruct on the bound network, or the
    hold stays). A record that passed here can never make the
    verifier check zero inners.

    Round 4 (finding 2): validation must NEVER raise on a malformed
    record — a corrupt file is a hold-preserving event, not an
    exception. Every field's TYPE is checked before any membership
    test or set construction touches it (an unhashable network
    value reached the `in NETWORKS` test and raised; unhashable
    inner-hash entries reached a set build and raised). Hash
    identities compare WITHOUT regard to case: distinctness is
    judged on the lowercased hashes, so the same hash in two cases
    is a duplicate."""
    if not isinstance(rec, dict):
        return None
    if not _is_hex64(rec.get("outer_hash")):
        return None
    network = rec.get("network")
    if not isinstance(network, str) or network not in NETWORKS:
        return None
    ih = rec.get("inner_hashes")
    if not isinstance(ih, list) or not 2 <= len(ih) <= 4:
        return None
    if any(not _is_hex64(h) for h in ih):
        return None
    if len({h.lower() for h in ih}) != len(ih):
        return None
    for k in ("submit_ledger", "last_ledger"):
        if k not in rec:
            return None
        v = rec[k]
        if v is not None and (isinstance(v, bool)
                              or not isinstance(v, int)):
            return None
    acct = rec.get("account")
    if acct is not None and not isinstance(acct, str):
        return None
    return rec


def load_batch_record(outer_hash):
    """The persisted Batch record for an outer hash, or None when
    the file is missing, unreadable, or NOT WELL-FORMED
    (validate_batch_record) — a malformed record is a missing
    record for every settlement purpose. The record's saved outer
    hash must MATCH the lookup key it was loaded under (round 4,
    finding 2): a record naming a different outer — swapped or
    misfiled content — is not a record for this Batch. The match
    ignores case, like every hash comparison here. Loading never
    raises: undecodable bytes are a malformed record too."""
    if not isinstance(outer_hash, str):
        return None
    try:
        rec = json.loads(batch_record_path(outer_hash).read_text())
    except (OSError, ValueError):
        return None
    rec = validate_batch_record(rec)
    if rec is None:
        return None
    if rec["outer_hash"].lower() != outer_hash.lower():
        return None
    return rec


def reconstruct_batch_record(client, outer_hash, submit_ledger=None,
                             last_ledger=None, network=None):
    """Rebuild a missing/unreadable Batch record from the ledger itself
    (SOL closeout round 2, finding 3): the validated outer record IS
    the Batch — its committed RawTransactions derive the expected
    inner hashes exactly as the signer derived them before
    submission. The submission range comes from the reservation entry
    (submit_ledger / last_ledger survive on the spend entries and in
    the audit log). The bound network (round 3, finding 3) is
    PRESERVED from the reservation stamp / audit data — it is never
    written as None again: a record without a bound network is
    unusable for settlement, so when the network genuinely cannot
    be recovered this returns None and the hold stays unresolved.
    Also returns None when the outer cannot be fetched as a
    validated Batch — the hold then stays unresolved; it is never
    resolved by standalone rules."""
    from xrpl.models.requests import Tx
    if network not in NETWORKS:
        return None
    try:
        r = client.request(Tx(transaction=outer_hash))
    except Exception:  # noqa: BLE001 — node trouble proves nothing
        return None
    if not r.is_successful() or not r.result.get("validated"):
        return None
    txj = r.result.get("tx_json") or r.result
    if not isinstance(txj, dict) or txj.get("TransactionType") != "Batch":
        return None
    try:
        inner_hashes = derive_inner_hashes(txj)
    except Exception:  # noqa: BLE001 — unparseable outer: cannot rebuild
        return None
    if not inner_hashes:
        return None
    rec = {"outer_hash": outer_hash,
           "proposal_hash": None,
           "network": network,
           "account": txj.get("Account"),
           "inner_hashes": inner_hashes,
           "submit_ledger": submit_ledger,
           "last_ledger": (last_ledger
                           if last_ledger is not None
                           else txj.get("LastLedgerSequence")),
           "created_at": int(time.time()),
           "reconstructed": True}
    if validate_batch_record(rec) is None:
        return None
    save_batch_record(rec)
    return rec


def charged_fee_drops(record):
    """The fee ACTUALLY charged by a validated transaction record, in
    drops: the transaction account's AccountRoot balance decrease in
    the record's metadata. For a Batch outer that committed no inner
    (validated outer failure, or outer tesSUCCESS with all inners
    absent) the outer record's only balance effect on the account is
    the fee, so the delta is exactly the charged fee. This can be
    LESS than the record's Fee field — Fee is the SPECIFIED fee, and
    tecINSUFF_FEE charges only what the account can pay above its
    reserve — so retention accounting must use this figure, never the
    specified Fee (SOL Phase 1 closeout, 2026-12-04). Returns the
    charged fee as a drops string, or None when the metadata does not
    show the account's balance change."""
    if not isinstance(record, dict):
        return None
    meta = record.get("meta") or {}
    txj = record.get("tx_json") or record
    account = txj.get("Account")
    if not account:
        return None
    for node in meta.get("AffectedNodes", []) or []:
        if not isinstance(node, dict):
            continue
        mod = node.get("ModifiedNode") or {}
        if mod.get("LedgerEntryType") != "AccountRoot":
            continue
        final = mod.get("FinalFields") or {}
        if final.get("Account") != account:
            continue
        prev = (mod.get("PreviousFields") or {}).get("Balance")
        new = final.get("Balance")
        if prev is None or new is None:
            return None
        try:
            delta = int(prev) - int(new)
        except (TypeError, ValueError):
            return None
        return str(delta) if delta >= 0 else None
    return None


def _record_txj(record):
    """The transaction dict of a Tx record (API v2 nests it under
    tx_json; v1 carried it at the top level)."""
    txj = record.get("tx_json") or record
    return txj if isinstance(txj, dict) else {}


def _account_sequence_effect(record):
    """(sequence_before, sequence_after) for the record's account from
    its AccountRoot ModifiedNode, or (None, None) when the metadata
    does not show it. This is the §5 "sequence effect": ledger
    evidence, never an assumption."""
    meta = record.get("meta") or {}
    account = _record_txj(record).get("Account")
    for node in meta.get("AffectedNodes", []) or []:
        if not isinstance(node, dict):
            continue
        mod = node.get("ModifiedNode") or {}
        if mod.get("LedgerEntryType") != "AccountRoot":
            continue
        final = mod.get("FinalFields") or {}
        if account and final.get("Account") != account:
            continue
        prev = (mod.get("PreviousFields") or {}).get("Sequence")
        new = final.get("Sequence")
        if prev is None or new is None:
            return (None, None)
        return (prev, new)
    return (None, None)


def _amount_eq(a, b):
    """Amount equality across the wire shapes: drops strings compare
    as integers; IOU dicts compare currency + issuer + value."""
    if isinstance(a, str) and isinstance(b, str):
        try:
            return int(a) == int(b)
        except ValueError:
            return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        if a.get("currency") != b.get("currency") \
                or a.get("issuer") != b.get("issuer"):
            return False
        try:
            return Decimal(str(a.get("value"))) \
                == Decimal(str(b.get("value")))
        except Exception:  # noqa: BLE001
            return a.get("value") == b.get("value")
    return a == b


def _amount_decimal(amount):
    """The numeric value of a wire amount (drops for an XRP string,
    the value field for an issued-currency dict), or None."""
    if isinstance(amount, str):
        try:
            return Decimal(int(amount))
        except (TypeError, ValueError):
            return None
    if isinstance(amount, dict):
        try:
            return Decimal(str(amount.get("value")))
        except Exception:  # noqa: BLE001
            return None
    return None


def _account_asset_delta(txj, meta, asset):
    """The submitting account's ESTABLISHED holding change of one
    trade side's asset in an inner record: a Decimal (drops for
    XRP, units for an issued currency), or None when the metadata
    does not establish it.

    XRP: the account's AccountRoot Balance delta — an inner pays
    no fee, and a merely-resting offer changes OwnerCount, not
    Balance, so any Balance movement in this record is the trade.

    Issued currency: the account's RippleState line for that
    currency + issuer. XRPL records trust lines as RippleState
    ledger entries whose amount object lives in Balance (SOL
    closeout round 4, finding 4 — there is no "TrustLine" ledger
    entry type; the round-3 check read that name and so never saw
    a real line). The line that carries the asset is matched by
    the currency and the line's two ENDPOINTS — the LowLimit and
    HighLimit issuers, one of which is this account and the other
    the asset's issuer — never by Balance.issuer, which on real
    records is the neutral ACCOUNT_ONE, not the asset issuer
    (SOL closeout round 5, finding 4). The Balance is stated from
    the LOW account's side: the low party's holding is +value,
    the high party's is −value."""
    account = txj.get("Account")
    if not account:
        return None
    nodes = meta.get("AffectedNodes", []) or []
    if isinstance(asset, str):
        for node in nodes:
            if not isinstance(node, dict):
                continue
            nd = node.get("ModifiedNode")
            if not isinstance(nd, dict):
                continue
            if nd.get("LedgerEntryType") != "AccountRoot":
                continue
            final = nd.get("FinalFields") or {}
            if final.get("Account") != account:
                continue
            prev = (nd.get("PreviousFields") or {}).get("Balance")
            new = final.get("Balance")
            if prev is None or new is None:
                return None
            try:
                return Decimal(int(new) - int(prev))
            except (TypeError, ValueError):
                return None
        return None
    if isinstance(asset, dict):
        currency = asset.get("currency")
        issuer = asset.get("issuer")
        total = None
        for node in nodes:
            if not isinstance(node, dict):
                continue
            for kind in ("ModifiedNode", "CreatedNode",
                         "DeletedNode"):
                nd = node.get(kind)
                if not isinstance(nd, dict):
                    continue
                if nd.get("LedgerEntryType") != "RippleState":
                    continue
                fields = nd.get("FinalFields") or nd.get("NewFields") \
                    or {}
                bal = fields.get("Balance")
                if not isinstance(bal, dict) \
                        or bal.get("currency") != currency:
                    continue
                low = (fields.get("LowLimit") or {}).get("issuer")
                high = (fields.get("HighLimit") or {}).get("issuer")
                # Match the asset by the line's endpoints, not by
                # Balance.issuer (neutral ACCOUNT_ONE on real
                # records — SOL closeout round 5, finding 4): one
                # endpoint must be this account, the other the
                # asset's issuer.
                if {low, high} != {account, issuer}:
                    continue
                if account == low:
                    sign = 1
                elif account == high:
                    sign = -1
                else:
                    continue
                try:
                    last = Decimal(str(bal.get("value")))
                except Exception:  # noqa: BLE001
                    continue
                if kind == "CreatedNode":
                    prev_v, new_v = Decimal(0), sign * last
                elif kind == "DeletedNode":
                    # The line is gone; the holding its FinalFields
                    # balance represented is extinguished.
                    prev_v, new_v = sign * last, Decimal(0)
                else:
                    prev_b = (nd.get("PreviousFields")
                              or {}).get("Balance")
                    if not isinstance(prev_b, dict):
                        continue
                    try:
                        prev_v = sign * Decimal(
                            str(prev_b.get("value")))
                    except Exception:  # noqa: BLE001
                        continue
                    new_v = sign * last
                total = (total if total is not None else Decimal(0)) \
                    + (new_v - prev_v)
        return total
    return None


def _offer_exchange_amounts(txj, meta):
    """(paid, received): the exchanged amounts an OfferCreate
    inner's metadata ESTABLISHES, each in its own side's amount
    shape (a drops string for XRP, an amount dict for an issued
    currency), or None for a side the metadata does not establish.

    Offer sides (SOL closeout round 5, finding 4 — the round-4
    mapping had them reversed): the offer CREATOR sells
    TakerGets and buys TakerPays. paid is therefore the amount of
    the TakerGets asset that LEFT the account; received is the
    amount of the TakerPays asset that ARRIVED."""
    def as_amount(asset, qty):
        if isinstance(asset, str):
            return str(int(qty))
        return {"currency": asset.get("currency"),
                "issuer": asset.get("issuer"),
                "value": format(qty, "f")}

    paid = received = None
    delta = _account_asset_delta(txj, meta, txj.get("TakerGets"))
    if delta is not None and delta < 0:
        paid = as_amount(txj.get("TakerGets"), -delta)
    delta = _account_asset_delta(txj, meta, txj.get("TakerPays"))
    if delta is not None and delta > 0:
        received = as_amount(txj.get("TakerPays"), delta)
    return paid, received


def _exchange_is_complete(txj, paid, received):
    """Whether an established exchange is the COMPLETE fill of
    this order (SOL closeout round 5, finding 4): completeness is
    judged on the RECEIVED side against the TakerPays target —
    the creator buys TakerPays, and a crossing can deliver the
    full TakerPays while taking LESS than the full TakerGets
    (the crossing executes at the resting offer's price, which
    can beat this order's limit), so an offer that received
    everything it asked for is completely filled even though it
    paid less than it offered. Paid-side exhaustion is NOT the
    test (the round-4 either-side rule rested on the reversed
    side mapping). When the received side does not establish the
    full target, completeness is NOT decided here — the caller
    reports the known amounts with completeness unclassified
    rather than guessing "partial"."""
    want = _amount_decimal(txj.get("TakerPays"))
    got = _amount_decimal(received)
    return want is not None and got is not None and got >= want


def _offer_fill_established(txj, meta):
    """Whether an OfferCreate inner's metadata ESTABLISHES that this
    order exchanged any value (SOL closeout round 3, finding 4):
    the submitting account's own balance of either trade asset
    moved in this inner's record (see _offer_exchange_amounts for
    the established amounts). Deleted or modified OFFER nodes
    alone never establish an exchange: they can belong to
    counterparties, and the ledger deletes expired or unfunded
    offers during processing without any exchange."""
    paid, received = _offer_exchange_amounts(txj, meta)
    return paid is not None or received is not None


def _inner_effect(index, record):
    """A §5 verified-effect line for one committed inner, derived from
    its validated record (its own tx fields + metadata) — never from
    the plan. Offer effects follow the amended §5 language: a cancel
    is "succeeded, no deletion" ONLY when the record shows no offer
    DeletedNode. A create's outcome is attributed to THIS order
    only (SOL closeout round 3, finding 4): a resting remainder
    must be an offer node matching the submitting account AND this
    inner's sequence; a fill is reported only when the metadata
    establishes the exchange (_offer_exchange_amounts) — offer
    nodes belonging to counterparties, and offers deleted as
    expired/unfunded during processing, prove neither. And a
    trade with no resting remainder is a COMPLETE fill only when
    the established RECEIVED amount reaches the full TakerPays
    target (round 5, finding 4 — the creator sells TakerGets and
    buys TakerPays); a trade short of that is reported with its
    established amounts and its completeness left unclassified,
    never guessed."""
    txj = _record_txj(record)
    meta = record.get("meta") or {}
    itype = txj.get("TransactionType")
    label = f"inner #{index + 1}"
    offers_deleted = []
    own_created = None
    own_modified = None
    acct = txj.get("Account")
    seq = txj.get("Sequence")
    for node in meta.get("AffectedNodes", []) or []:
        if not isinstance(node, dict):
            continue
        if "DeletedNode" in node:
            dn = node["DeletedNode"] or {}
            if dn.get("LedgerEntryType") == "Offer":
                offers_deleted.append(dn.get("FinalFields") or {})
        elif "CreatedNode" in node:
            cn = node["CreatedNode"] or {}
            if cn.get("LedgerEntryType") == "Offer":
                fields = cn.get("NewFields") or {}
                if fields.get("Account") == acct \
                        and fields.get("Sequence") == seq:
                    own_created = fields
        elif "ModifiedNode" in node:
            mn = node["ModifiedNode"] or {}
            if mn.get("LedgerEntryType") == "Offer":
                fields = mn.get("FinalFields") or {}
                if fields.get("Account") == acct \
                        and fields.get("Sequence") == seq:
                    own_modified = fields
    if itype == "OfferCancel":
        seq = txj.get("OfferSequence")
        if offers_deleted:
            return (f"{label} OfferCancel: offer {seq} cancelled "
                    f"(offer deleted)")
        return (f"{label} OfferCancel: succeeded, no deletion "
                f"(offer {seq} was already gone)")
    if itype == "OfferCreate":
        if own_created is not None:
            pays = own_created.get("TakerPays")
            gets = own_created.get("TakerGets")
            if _amount_eq(pays, txj.get("TakerPays")) \
                    and _amount_eq(gets, txj.get("TakerGets")):
                return (f"{label} OfferCreate: resting — new offer "
                        f"seq {own_created.get('Sequence')}, pays "
                        f"{fmt_amount(pays, True)} / gets "
                        f"{fmt_amount(gets, True)}")
            return (f"{label} OfferCreate: partially filled — "
                    f"resting remainder pays "
                    f"{fmt_amount(pays, True)} / gets "
                    f"{fmt_amount(gets, True)}")
        if own_modified is not None:
            return (f"{label} OfferCreate: partially filled — "
                    f"resting remainder pays "
                    f"{fmt_amount(own_modified.get('TakerPays'), True)}"
                    f" / gets "
                    f"{fmt_amount(own_modified.get('TakerGets'), True)}")
        paid, received = _offer_exchange_amounts(txj, meta)
        if paid is not None or received is not None:
            paid_s = fmt_amount(paid, True) if paid is not None \
                else "not established"
            received_s = fmt_amount(received, True) \
                if received is not None else "not established"
            if _exchange_is_complete(txj, paid, received):
                return (f"{label} OfferCreate: filled immediately "
                        f"(no resting offer; the record's balance "
                        f"evidence establishes the full TakerPays "
                        f"received — paid {paid_s} / received "
                        f"{received_s})")
            # A trade is established but completeness is not
            # (SOL closeout round 5, finding 4): a trade with no
            # resting remainder is NOT necessarily a fill — a
            # partial trade can leave nothing resting (IOC
            # remainder cancelled, remainder unfunded) — and the
            # received side has not established the full
            # TakerPays. Print the known amounts and leave
            # completeness UNCLASSIFIED; do not guess "partial"
            # either.
            return (f"{label} OfferCreate: traded (paid {paid_s} "
                    f"/ received {received_s}); no resting "
                    f"remainder — fill completeness unclassified "
                    f"(the full TakerPays receipt is not "
                    f"established)")
        return (f"{label} OfferCreate: committed — offer outcome "
                f"not established by the metadata (no resting offer "
                f"for this account/sequence; no balance evidence of "
                f"a fill)")
    if itype == "Payment":
        # API v2 records name the payment amount DeliverMax (the
        # Amount rename); v1 records carry Amount. Read either.
        amount = txj.get("Amount")
        if amount is None:
            amount = txj.get("DeliverMax")
        if amount is None or not txj.get("Destination"):
            return f"{label} Payment: committed"
        return (f"{label} Payment: committed — "
                f"{fmt_amount(amount, True)} to "
                f"{txj['Destination']}")
    return f"{label} {itype}: committed"


def verify_batch_outcome(client, outer_hash, inner_hashes,
                         submit_ledger=None, last_ledger=None):
    """The §5 success condition and failure/release taxonomy.

    Returns (status, details) with status one of:
      "success"      — outer validated tesSUCCESS AND every expected
                       inner has a validated tesSUCCESS record in the
                       outer's ledger with ParentBatchID == outer hash.
      "rollback"     — the outer validated but no inner committed:
                       either a validated outer failure (fee charged),
                       or a validated outer tesSUCCESS with proven
                       absence of ALL inners from that complete ledger.
      "not_included" — the outer hash is proven absent from the whole
                       persisted submission range after its
                       LastLedgerSequence passed (full-hold release).
      "unresolved"   — anything else: timeout, incomplete history,
                       wrong parent, mixed evidence. Report only what
                       the ledger proves; an absent inner record cannot
                       identify which inner failed.
    Absence is evidenced ONLY by the retained complete validated
    ledger or by ledger-scoped lookups reporting searched_all — never
    by a plain txnNotFound (spec §7.2).

    Evidence strictness (SOL closeout round 2, finding 2): settlement
    requires (a) the exact VALIDATED ledger with a COMPLETE
    transaction list — a successful `ledger` RPC response whose
    validation flag or transaction data is missing/incomplete is NOT
    complete — or (b) a scoped txnNotFound carrying explicit
    complete-search evidence. An unsuccessful outer lookup reaches
    the non-inclusion branch ONLY when it is a genuine txnNotFound;
    any other error is unresolved. A validated-looking outer response
    with no TransactionResult is unresolved, never rollback. And
    "rollback" is returned only when the fee ACTUALLY charged is
    known from the record's metadata — the supplied Fee field can
    never establish it (tecINSUFF_FEE) — otherwise the hold stays.

    Round 3 (finding 2): the expected inner set is validated at this
    boundary (2–4 distinct hashes — see below), and the
    outer-failure branch settles ONLY a validated `tec` with a
    known charge; any other validated result code stays unresolved.

    Round 4 (finding 2): the boundary validates entry TYPES before
    any set construction (a malformed entry preserves the hold
    instead of raising), and every hash identity — the outer, the
    expected inners, the complete-ledger list, ParentBatchID —
    compares without regard to case.
    """
    from xrpl.models.requests import Ledger, Tx
    # Verifier boundary (SOL closeout round 3, finding 2): the
    # expected inner set must be 2–4 DISTINCT well-formed hashes —
    # the v1 inner-count bounds. Anything else is UNRESOLVED, never
    # success: with an empty or degenerate set the checks below
    # could otherwise "confirm" a Batch over zero inners.
    # Round 4 (finding 2): every entry's TYPE is validated before
    # any set construction touches the list (an unhashable entry —
    # a list, a dict — raised out of the set build instead of
    # preserving the hold), and hash identities compare without
    # regard to case: distinctness is judged lowercased, and the
    # outer hash itself must be a well-formed hash.
    ihs = list(inner_hashes) if isinstance(inner_hashes, (list, tuple)) \
        else []
    details = {"outer_hash": outer_hash,
               "inner_hashes": ihs, "inners": {}}
    if not _is_hex64(outer_hash) \
            or not 2 <= len(ihs) <= 4 \
            or any(not _is_hex64(h) for h in ihs) \
            or len({h.lower() for h in ihs}) != len(ihs):
        details["reason"] = "expected inner set is not 2-4 distinct hashes"
        return "unresolved", details
    inner_hashes = ihs
    outer_l = outer_hash.lower()
    try:
        r = client.request(Tx(transaction=outer_hash))
    except Exception:  # noqa: BLE001 — node trouble proves nothing
        return "unresolved", details
    if r.is_successful() and r.result.get("validated"):
        res = r.result
        ledger_i = res.get("ledger_index")
        meta = res.get("meta", {}) or {}
        tres = meta.get("TransactionResult")
        if not isinstance(tres, str) or not tres or ledger_i is None:
            # A missing outer result proves nothing: never rollback.
            return "unresolved", details
        # API v2 Tx responses carry the transaction under "tx_json";
        # v1 carried it at the top level. Read the fee from either.
        seq_before, seq_after = _account_sequence_effect(res)
        details.update(outer_ledger=ledger_i, outer_result=tres,
                       outer_fee=res.get("Fee")
                       or (res.get("tx_json") or {}).get("Fee"),
                       outer_fee_charged=charged_fee_drops(res),
                       sequence_effect={"before": seq_before,
                                        "after": seq_after})
        if tres != "tesSUCCESS":
            # Validated outer failure: settle ONLY a validated `tec`
            # (the class that validates with a fee charge and no
            # state change beyond it) with the charged fee known from
            # the metadata (SOL closeout round 3, finding 2). Any
            # other validated result code in this branch — and any
            # tec whose charge is unknown — stays UNRESOLVED: the
            # supplied Fee cannot establish the charged amount.
            if not tres.startswith("tec") \
                    or details["outer_fee_charged"] is None:
                return "unresolved", details
            return "rollback", details
        # The outer record identifies THE ledger for every inner lookup.
        # Retain its complete transaction list as absence evidence —
        # COMPLETE means: the response is for the exact ledger, the
        # ledger is validated, a transaction list is present, and
        # EVERY entry yields a hash (an unexpanded or truncated list
        # proves nothing). The outer itself must appear in the list;
        # a list without it is inconsistent, not complete.
        ledger_hashes = None
        try:
            lr = client.request(Ledger(ledger_index=ledger_i,
                                       transactions=True, expand=True))
            if lr.is_successful() and isinstance(lr.result, dict):
                lres = lr.result
                led = lres.get("ledger") or {}
                lidx = lres.get("ledger_index")
                if lidx is None:
                    lidx = led.get("ledger_index")
                complete = bool(lres.get("validated")
                                or led.get("validated"))
                txs = led.get("transactions")
                if (complete and txs is not None
                        and int(lidx) == int(ledger_i)):
                    hashes = set()
                    ok = True
                    for t in txs:
                        if isinstance(t, str):
                            hashes.add(t.lower())
                        elif isinstance(t, dict):
                            h = t.get("hash") or (
                                t.get("tx_json") or {}).get("hash")
                            if not isinstance(h, str) or not h:
                                ok = False
                                break
                            hashes.add(h.lower())
                        else:
                            ok = False
                            break
                    if ok and outer_l in hashes:
                        ledger_hashes = hashes
        except Exception:  # noqa: BLE001 — fall back to scoped lookups
            ledger_hashes = None
        details["complete_ledger_retained"] = ledger_hashes is not None
        present_good = 0
        proven_absent = 0
        effects = []
        for idx, ih in enumerate(inner_hashes):
            ev = {"found": False}
            in_ledger = (ledger_hashes is not None
                         and ih.lower() in ledger_hashes)
            rec = None
            if in_ledger or ledger_hashes is None:
                try:
                    ir = client.request(Tx(transaction=ih,
                                           min_ledger=ledger_i,
                                           max_ledger=ledger_i))
                    if ir.is_successful() and ir.result.get("validated"):
                        rec = ir.result
                    if (isinstance(ir.result, dict)
                            and not ir.is_successful()
                            and ir.result.get("error") == "txnNotFound"):
                        # Complete-search evidence counts ONLY on a
                        # genuine scoped txnNotFound (SOL round 2).
                        ev["searched_all"] = bool(
                            ir.result.get("searched_all"))
                except Exception:  # noqa: BLE001
                    rec = None
            if rec is not None:
                im = rec.get("meta", {}) or {}
                ev.update(found=True, ledger=rec.get("ledger_index"),
                          result=im.get("TransactionResult"),
                          parent=im.get("ParentBatchID"))
                parent = im.get("ParentBatchID")
                if (rec.get("ledger_index") == ledger_i
                        and im.get("TransactionResult") == "tesSUCCESS"
                        and isinstance(parent, str)
                        and parent.lower() == outer_l):
                    present_good += 1
                    effects.append(_inner_effect(idx, rec))
                else:
                    # Wrong ledger / wrong parent / failed inner under a
                    # successful outer: mixed evidence — do not guess.
                    details["inners"][ih] = ev
                    return "unresolved", details
            elif ledger_hashes is not None and not in_ledger:
                proven_absent += 1  # absent from the complete ledger
                ev["absence"] = "complete-ledger"
            elif ev.get("searched_all"):
                proven_absent += 1
                ev["absence"] = "searched_all"
            details["inners"][ih] = ev
        if present_good == len(inner_hashes):
            details["offer_effects"] = effects
            return "success", details
        if present_good == 0 and proven_absent == len(inner_hashes):
            # Outer applied, no inner committed — settle ONLY when the
            # charged fee is known from the metadata (finding 2).
            if details["outer_fee_charged"] is None:
                return "unresolved", details
            return "rollback", details
        return "unresolved", details
    if r.is_successful():
        return "unresolved", details  # seen but not validated
    # Not successful: ONLY a genuine txnNotFound may proceed to the
    # non-inclusion proof. Any other lookup error (node trouble,
    # tooBusy, malformed response) proves nothing — the hold stays.
    if not (isinstance(r.result, dict)
            and r.result.get("error") == "txnNotFound"):
        return "unresolved", details
    # Outer not found: proven non-inclusion requires (a) the outer's
    # LastLedgerSequence has passed, AND (b) a complete search of the
    # persisted submission range — evidenced EITHER by the node's
    # complete_ledgers covering [submit_ledger, last_ledger], OR by a
    # ledger-scoped lookup over exactly that range reporting
    # searched_all (the §7.2 absence standard). A plain txnNotFound
    # proves nothing. (Some nodes — e.g. the public testnet cluster —
    # do not publish complete_ledgers at all; the scoped lookup is
    # the only complete-search evidence they offer.)
    try:
        led = client.request(Ledger(ledger_index="validated")).result
        cur = int(led["ledger_index"])
        complete = led.get("complete_ledgers", "")
    except Exception:  # noqa: BLE001
        return "unresolved", details
    if last_ledger is None or int(last_ledger) >= cur:
        return "unresolved", details
    if SpentTracker._history_covers(complete, submit_ledger,
                                     last_ledger):
        details["non_inclusion_range"] = [submit_ledger, last_ledger]
        details["absence"] = "complete_ledgers"
        return "not_included", details
    if submit_ledger is not None:
        try:
            sr = client.request(Tx(transaction=outer_hash,
                                   min_ledger=int(submit_ledger),
                                   max_ledger=int(last_ledger)))
            if (not sr.is_successful() and isinstance(sr.result, dict)
                    and sr.result.get("error") == "txnNotFound"
                    and sr.result.get("searched_all")):
                details["non_inclusion_range"] = [submit_ledger,
                                                  last_ledger]
                details["absence"] = "searched_all"
                return "not_included", details
        except Exception:  # noqa: BLE001
            pass
    return "unresolved", details


def audit(action, proposal_hash, tx_hash, network, account, result, note="",
          spends=None, pairs_after=None):
    XRPL_DIR.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": int(time.time()),
        "action": action,
        "proposal_hash": proposal_hash,
        "tx_hash": tx_hash,
        "network": network,
        "account": account,
        "result": result,
        "note": note,
    }
    if spends:
        entry["spends"] = {k: str(v) for k, v in spends.items()}
    if pairs_after is not None:
        # The committed pairs binding as DEDICATED structured fields
        # (fix round 1, SOL finding 4): §7's baseline selection reads
        # these and only these — the free-form note also carries
        # operator-supplied pair text and is never parsed for state.
        entry["pairs_after"] = {
            "digest": pairs_after["digest"],
            "revision": pairs_after["revision"],
            "epoch": pairs_after["epoch"]}
    new_file = not AUDIT_PATH.exists()
    with AUDIT_PATH.open("a") as f:
        f.write(json.dumps(entry) + "\n")
    if new_file:
        os.chmod(AUDIT_PATH, 0o600)


# ---------- network client (lazy: imports xrpl-py only when called) ----------

def fetch_xrp_usd(timeout=10):
    """Current XRP/USD from Bitstamp's public ticker (no auth).

    Returns a float, or None if the fetch fails. Read-only; never raises —
    callers (e.g. the balance display) must degrade gracefully."""
    try:
        req = urllib.request.Request(
            "https://www.bitstamp.net/api/v2/ticker/xrpusd/",
            headers={"User-Agent": "xrpl-muse-skill/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return float(json.load(resp)["last"])
    except Exception:  # noqa: BLE001 — price display is best-effort
        return None


_XRP_HIST_CACHE = os.path.expanduser("~/.xrpl/xrp_usd_history.json")
_XRP_HIST_TTL = 7 * 86400  # refresh the yearly chart weekly


def fetch_xrp_usd_history():
    """Daily XRP/USD closes for the last ~365 days, as {date_str: price}.

    One CoinGecko call (free, no key), cached locally for a week. Returns
    {} on any failure — callers degrade to XRP-only. Never raises."""
    import time as _time
    now = _time.time()
    try:
        if os.path.isfile(_XRP_HIST_CACHE):
            age = now - os.path.getmtime(_XRP_HIST_CACHE)
            if age < _XRP_HIST_TTL:
                with open(_XRP_HIST_CACHE, encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict) and data:
                    return data
    except Exception:  # noqa: BLE001 — cache is best-effort
        pass
    try:
        req = urllib.request.Request(
            "https://api.coingecko.com/api/v3/coins/ripple/market_chart"
            "?vs_currency=usd&days=365",
            headers={"User-Agent": "xrpl-muse-skill/1.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            prices = json.load(resp).get("prices", [])
        data = {}
        for ms, px in prices:
            if px and px > 0:
                d = _time.strftime("%Y-%m-%d", _time.gmtime(ms / 1000))
                data[d] = float(px)
        if data:
            try:
                os.makedirs(os.path.dirname(_XRP_HIST_CACHE), exist_ok=True)
                with open(_XRP_HIST_CACHE, "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
                os.chmod(_XRP_HIST_CACHE, 0o600)
            except Exception:  # noqa: BLE001 — cache write is optional
                pass
        return data
    except Exception:  # noqa: BLE001
        return {}


def fetch_xrp_usd_at(when):
    """XRP/USD on a given day. `when` is a unix timestamp or 'YYYY-MM-DD'.

    Returns the CoinGecko daily close (or nearest available day), or None.
    Never raises."""
    import time as _time
    import datetime as _dt
    hist = fetch_xrp_usd_history()
    if not hist:
        return None
    try:
        if isinstance(when, (int, float)):
            day = _time.strftime("%Y-%m-%d", _time.gmtime(when))
        else:
            day = str(when)[:10]
        if day in hist:
            return hist[day]
        # nearest available day (usually today, not yet in the daily chart)
        target = _dt.date.fromisoformat(day)
        best, best_px = None, None
        for d, px in hist.items():
            try:
                delta = abs((_dt.date.fromisoformat(d) - target).days)
            except ValueError:
                continue
            if best is None or delta < best:
                best, best_px = delta, px
        return best_px
    except Exception:  # noqa: BLE001
        return None

def try_make_client(network):
    """A healthy client for `network`, or None when no node answers.

    The non-exiting twin of make_client: recovery paths (the Batch
    sweep resolving a hold on its BOUND network, SOL closeout round
    3, finding 3) must be able to fail soft — an unconstructable
    client means the hold stays unresolved, never a process exit and
    never a fallback to another network's client."""
    import asyncio
    import time as _time
    from xrpl.clients import JsonRpcClient
    from xrpl.models.requests import ServerInfo

    def _request(self, request):
        return asyncio.run(self._request_impl(request, timeout=30.0))

    if network not in NETWORKS:
        return None
    for url in NETWORKS[network]:
        c = JsonRpcClient(url)
        c.request = _request.__get__(c, JsonRpcClient)
        for attempt in range(3):
            try:
                if c.request(ServerInfo()).is_successful():
                    return c
                break
            except Exception:  # noqa: BLE001
                _time.sleep(1 + attempt)
    return None


def make_client(network):
    import asyncio
    import time as _time
    from xrpl.clients import JsonRpcClient
    from xrpl.models.requests import ServerInfo

    def _request(self, request):
        return asyncio.run(self._request_impl(request, timeout=30.0))

    last_err = None
    for url in NETWORKS[network]:
        c = JsonRpcClient(url)
        c.request = _request.__get__(c, JsonRpcClient)
        for attempt in range(3):
            try:
                if c.request(ServerInfo()).is_successful():
                    return c
                break
            except Exception as e:  # noqa: BLE001
                last_err = e
                _time.sleep(1 + attempt)
    sys.exit(f"No healthy {network} node ({last_err}).")
