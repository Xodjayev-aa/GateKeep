"""
GateKeep URL threat model — reference feature extractor.

Computes the 32 lexical/structural features used by the model. This file is
the SOURCE OF TRUTH for training; src/lib/ml/features.ts is a line-for-line
TypeScript port used for in-browser inference. ml/fixtures/features.json is
generated from this module and asserted against the TS port by
src/lib/ml/ml.test.ts, so the two can never silently drift apart.

Rules (both implementations must follow them exactly):
  * Input is the raw URL string, trimmed. A missing scheme gets "https://".
  * url_len / n_digits_url / n_at_url / n_pct_url / n_slash_url are computed
    on the scheme-stripped string (parser-free, byte-identical on both sides).
  * Parsed-component features (host/path/query) come from the platform URL
    parser: Python urllib.parse.urlsplit vs WHATWG URL in the browser.
    Both agree on ASCII URLs without exotic percent-encoding (the dominant
    case; covered by the parity fixtures).
  * Validation mirrors WHATWG failures (empty host, whitespace in host,
    unbalanced IPv6 brackets, non-numeric or out-of-range port). On failure
    both sides return the same partial feature vector (string-only features,
    everything else zero).
  * Nothing is ever fetched: features are pure string analysis.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
VOCAB = json.loads((ROOT / "src" / "lib" / "ml" / "vocab.json").read_text(encoding="utf-8"))

# Fixed feature order — identical to FEATURE_NAMES in src/lib/ml/features.ts.
FEATURE_NAMES = [
    "url_len", "host_len", "path_len", "query_len", "sld_len", "tld_len",
    "n_digits_url", "n_at_url", "n_pct_url", "n_slash_url",
    "n_dots_host", "n_hyphens_host", "n_underscores_host", "n_digits_host",
    "digit_ratio_host", "entropy_host", "entropy_path",
    "host_labels", "subdomain_count", "path_depth", "n_query_params",
    "is_https", "has_port", "has_userinfo", "is_ip_host", "is_shortener",
    "has_exec_ext", "has_archive_ext", "has_hex_blob", "has_b64_blob",
    "brand_dist", "lure_word_count",
    "brand_dist_confusable", "confusable_brand_match", "brand_in_url_mismatch",
    "risky_tld",
]

SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
TOKEN_RE = re.compile(r"[^0-9A-Za-z+/=]+")
B64_RE = re.compile(r"^[A-Za-z0-9+/=]+$")
HEX_BLOB_RE = re.compile(r"[0-9a-fA-F]{16,}")
WHITESPACE_RE = re.compile(r"\s")


def strip_scheme(s: str) -> str:
    return SCHEME_RE.sub("", s, count=1)


def clean(raw: str) -> str:
    """Trim + remove tab/LF/CR anywhere — WHATWG URL does this before parsing,
    so the TS port must see the same string."""
    return re.sub(r"[\t\n\r]", "", raw.strip())


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def levenshtein(a: str, b: str) -> int:
    """Standard Levenshtein distance (identical to src/lib/typosquat.ts)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = curr
    return prev[-1]


def is_ipv4(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not re.fullmatch(r"\d+", p):
            return False
        if int(p) > 255:
            return False
    return True


def is_ip_host(host: str) -> bool:
    h = host.lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return (
        is_ipv4(h)
        or (":" in h)
        or bool(re.fullmatch(r"\d+", h))
        or bool(re.fullmatch(r"0x[0-9a-fA-F]+", h))
    )


def _parse(raw: str):
    """Parse + validate, mirroring WHATWG URL behaviour. Raises ValueError on
    inputs the browser URL constructor would reject."""
    s = clean(raw)
    if not SCHEME_RE.match(s):
        s = "https://" + s
    p = urlsplit(s)
    scheme = p.scheme.lower()
    netloc = p.netloc

    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)

    # --- host / port (WHATWG-style) ---
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            raise ValueError("unbalanced IPv6 brackets")
        host = hostport[: end + 1]
        rest = hostport[end + 1 :]
        port = rest[1:] if rest.startswith(":") else ""
    elif hostport.count(":") == 1:
        host, _, port = hostport.partition(":")
    else:
        host, port = hostport, ""  # no port, or bare multi-colon IPv6

    # --- validation: the browser URL constructor rejects these ---
    if not host:
        raise ValueError("empty host")
    if WHITESPACE_RE.search(host):
        raise ValueError("whitespace in host")
    if port:
        if not re.fullmatch(r"\d+", port) or int(port) > 65535:
            raise ValueError("invalid port")

    host = host.lower()
    # IDN → punycode, matching the browser's UTS-46 host conversion.
    if any(ord(c) > 127 for c in host):
        try:
            host = host.encode("idna").decode("ascii")
        except Exception as exc:  # noqa: BLE001 — mirror: unconvertible host = failure
            raise ValueError("invalid IDN host") from exc

    # Default-port stripping (matches WHATWG URL: JS url.port === "" for defaults)
    if (scheme, port) in {("http", "80"), ("https", "443"), ("ws", "80"),
                          ("wss", "443"), ("ftp", "21")}:
        port = ""

    path = p.path if p.path else "/"  # WHATWG URL always has at least "/"
    query = p.query
    return scheme, host, port, userinfo, path, query


def normalize_confusables(s: str) -> str:
    """Map look-alike characters (0→o, 1/l/|→l, rn→m…) — identical to
    normalizeConfusables() in src/lib/typosquat.ts."""
    out = s.lower()
    for a, b in (("rn", "m"), ("0", "o"), ("1", "l"), ("|", "l"), ("$", "s"),
                 ("@", "a"), ("!", "i"), ("5", "s"), ("3", "e"), ("vv", "w")):
        out = out.replace(a, b)
    return out


BRAND_SET = set(VOCAB["brands"])


# --- brand features: train.py monkeypatches this with a rapidfuzz-backed
# implementation for speed; values are identical (standard Levenshtein). ---
def brand_features(sld: str) -> tuple[float, float, float]:
    """(raw brand distance, confusable-normalised distance,
    confusable-only exact match e.g. micros0ft → microsoft)."""
    if not sld:
        return 0.0, 0.0, 0.0
    dist = float(min(levenshtein(sld, b) for b in VOCAB["brands"]))
    norm = normalize_confusables(sld)
    dist_c = float(min(levenshtein(norm, b) for b in VOCAB["brands"]))
    match = 1.0 if norm != sld and norm in BRAND_SET and sld not in BRAND_SET else 0.0
    return dist, dist_c, match


def _partial_features(stripped: str) -> dict[str, float]:
    """Fallback vector for URLs the parser rejects: string-only features."""
    f = {name: 0.0 for name in FEATURE_NAMES}
    f["url_len"] = float(len(stripped))
    f["n_digits_url"] = float(sum(1 for c in stripped if c.isdigit()))
    f["n_at_url"] = float(stripped.count("@"))
    f["n_pct_url"] = float(stripped.count("%"))
    f["n_slash_url"] = float(stripped.count("/"))
    return f


def extract_features(raw_url: str) -> dict[str, float]:
    stripped = strip_scheme(clean(raw_url))
    try:
        scheme, host, port, userinfo, path, query = _parse(raw_url)
    except Exception:  # noqa: BLE001 — any parse failure → partial vector
        return _partial_features(stripped)

    labels = [l for l in host.split(".") if l]
    host_labels = len(labels)
    sld = labels[-2] if host_labels >= 2 else (labels[0] if labels else "")
    tld = labels[-1] if labels else ""

    n_digits_host = sum(1 for c in host if c.isdigit())
    tokens = [t for t in TOKEN_RE.split(stripped) if t]

    # lure_word_count: substring hits of social-engineering words in host+path.
    haystack = (host + path).lower()
    lure_word_count = float(sum(1 for w in VOCAB["lureWords"] if w in haystack))

    # brand features: raw distance, confusable-normalised distance, and the
    # confusable-only exact match (micros0ft → microsoft) that raw distance
    # alone rates as just "1 edit away".
    brand_dist, brand_dist_confusable, confusable_match = brand_features(sld)

    # brand_in_url_mismatch: a brand name appears as an exact token in the
    # host/path but the registrable domain is NOT that brand —
    # secure-paypal.com, github.com.evil.io, /paypal/verify on a stranger.
    hay_tokens = [t for t in re.split(r"[^a-z0-9]+", haystack) if t]
    brand_in_url_mismatch = (
        1.0 if any(t in BRAND_SET and t != sld for t in hay_tokens) else 0.0
    )

    risky_tld = 1.0 if tld in VOCAB["riskyTlds"] else 0.0

    last_segment = path.rsplit("/", 1)[-1]
    ext = last_segment.rsplit(".", 1)[-1].lower() if "." in last_segment else ""

    path_depth = float(sum(1 for seg in path.split("/") if seg))
    n_query_params = float(sum(1 for seg in query.split("&") if seg)) if query else 0.0

    return {
        "url_len": float(len(stripped)),
        "host_len": float(len(host)),
        "path_len": float(len(path)),
        "query_len": float(len(query)),
        "sld_len": float(len(sld)),
        "tld_len": float(len(tld)),
        "n_digits_url": float(sum(1 for c in stripped if c.isdigit())),
        "n_at_url": float(stripped.count("@")),
        "n_pct_url": float(stripped.count("%")),
        "n_slash_url": float(stripped.count("/")),
        "n_dots_host": float(host.count(".")),
        "n_hyphens_host": float(host.count("-")),
        "n_underscores_host": float(host.count("_")),
        "n_digits_host": float(n_digits_host),
        "digit_ratio_host": float(n_digits_host / len(host)) if host else 0.0,
        "entropy_host": shannon(host),
        "entropy_path": shannon(path),
        "host_labels": float(host_labels),
        "subdomain_count": float(max(0, host_labels - 2)),
        "path_depth": path_depth,
        "n_query_params": n_query_params,
        "is_https": 1.0 if scheme == "https" else 0.0,
        "has_port": 1.0 if port else 0.0,
        "has_userinfo": 1.0 if userinfo else 0.0,
        "is_ip_host": 1.0 if is_ip_host(host) else 0.0,
        "is_shortener": 1.0 if any(host == s or host.endswith("." + s) for s in VOCAB["shorteners"]) else 0.0,
        "has_exec_ext": 1.0 if ext in VOCAB["riskyExts"] else 0.0,
        "has_archive_ext": 1.0 if ext in VOCAB["archiveExts"] else 0.0,
        "has_hex_blob": 1.0 if HEX_BLOB_RE.search(stripped) else 0.0,
        "has_b64_blob": 1.0
        if any(
            len(t) >= 24
            and B64_RE.fullmatch(t)
            and any(c.isdigit() for c in t)
            and any(c.isalpha() for c in t)
            for t in tokens
        )
        else 0.0,
        "brand_dist": brand_dist,
        "lure_word_count": lure_word_count,
        "brand_dist_confusable": brand_dist_confusable,
        "confusable_brand_match": confusable_match,
        "brand_in_url_mismatch": brand_in_url_mismatch,
        "risky_tld": risky_tld,
    }


def feature_vector(raw_url: str) -> list[float]:
    f = extract_features(raw_url)
    return [f[name] for name in FEATURE_NAMES]


def registrable_group(raw_url: str) -> str:
    """Naive registrable-domain key used for the group-disjoint train/test
    split (keeps every URL of the same domain on one side of the split)."""
    try:
        _, host, _, _, _, _ = _parse(raw_url)
    except Exception:  # noqa: BLE001
        return "__unparsed__"
    labels = [l for l in host.split(".") if l]
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return host


if __name__ == "__main__":
    import sys

    for u in sys.argv[1:]:
        print(u, "->", json.dumps(extract_features(u)))
