#!/usr/bin/env python3
"""
GateKeep-URL-Net training pipeline.

Trains the on-device URL threat model that ships inside the GateKeep web app:

  raw URL string → 32 lexical/structural features (ml/features.py)
                 → StandardScaler + LogisticRegression (scikit-learn)
                 → exported weights JSON → src/lib/ml/url_model.json
                 → TypeScript inference in the browser (src/lib/ml/model.ts)

Everything here runs OFFLINE on public datasets; no URL is ever fetched.
Reproduce with:
    ml/fetch_data.sh && ml/.venv/bin/pip install -r ml/requirements.txt
    ml/.venv/bin/python ml/train.py

Outputs:
  src/lib/ml/url_model.json   weights + metadata (committed, ~10 KB)
  ml/metrics.json             full evaluation report (committed)
  ml/fixtures/features.json   feature-parity fixture (Python ↔ TS)
  ml/fixtures/predictions.json probability fixture (sklearn ↔ TS)
"""

from __future__ import annotations

import json
import math
import sys
import time
from datetime import date
from pathlib import Path

import numpy as np
import pandas as pd

import features as F
from features import FEATURE_NAMES, extract_features, registrable_group

# ---------------------------------------------------------------- speed-up ---
# rapidfuzz computes the exact same standard Levenshtein values as
# features.levenshtein, just in C — used only to pre-warm brand distances
# across ~200k unique SLDs during training.
from rapidfuzz.distance import Levenshtein as RFLev  # noqa: E402

_BRAND_CACHE: dict[str, tuple[float, float, float]] = {}


def _fast_brand_features(sld: str) -> tuple[float, float, float]:
    if not sld:
        return 0.0, 0.0, 0.0
    hit = _BRAND_CACHE.get(sld)
    if hit is None:
        brands = F.VOCAB["brands"]
        dist = float(min(RFLev.distance(sld, b) for b in brands))
        norm = F.normalize_confusables(sld)
        dist_c = float(min(RFLev.distance(norm, b) for b in brands))
        match = 1.0 if norm != sld and norm in F.BRAND_SET and sld not in F.BRAND_SET else 0.0
        hit = (dist, dist_c, match)
        _BRAND_CACHE[sld] = hit
    return hit


F.brand_features = _fast_brand_features

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "ml" / "data" / "balanced_urls.csv"
HOLDOUT = ROOT / "ml" / "data" / "holdout_kaggle.csv"
OUT_MODEL = ROOT / "src" / "lib" / "ml" / "url_model.json"
OUT_METRICS = ROOT / "ml" / "metrics.json"
FIXTURES = ROOT / "ml" / "fixtures"

SEED = 42
MODEL_NAME = "GateKeep-URL-Net"
MODEL_VERSION = "1.0.0"

# Rare0/1 features (has_port ≈ 0.1% of rows) otherwise get std ≈ 0.02 and
# explode to z ≈ 40 after standardization, dominating the logit. Floor the
# scale so a single rare flag can move the logit by a bounded amount.
MIN_SCALE = 0.1

# ---------------------------------------------------------------------------
# Training-only augmentation: the raw corpus (PhishTank landing pages vs
# Alexa/Common-Crawl pages) underrepresents GateKeep's core case — the
# TYPOSQUAT DOWNLOAD LINK (look-alike brand domain serving an installer).
# We generate 5,000 deterministic synthetic examples of that pattern and add
# them to the TRAIN split only. The test split and the OOD holdout stay 100%
# real, so reported metrics remain honest; the model card discloses this.
# ---------------------------------------------------------------------------
def make_typosquat_urls(n: int = 5000, seed: int = SEED, exclude: set[str] | None = None) -> list[str]:
    import random

    rng = random.Random(seed)
    exclude = exclude or set()
    brands = [b for b in F.VOCAB["brands"] if len(b) >= 5]
    lures = ["download", "setup", "installer", "update", "activate", "claim",
             "reward", "bonus", "secure", "wallet", "free", "unlock"]
    tlds = ["com", "net", "org", "info", "xyz", "top", "online", "site"]
    conf = str.maketrans({"0": "o", "1": "l", "5": "s", "3": "e"})

    def mutate(brand: str) -> str | None:
        kind = rng.randrange(5)
        if kind == 0:  # confusable digit/letter swap: micros0ft
            m = brand.translate(conf)
            return m if m != brand else None
        if kind == 1 and len(brand) > 5:  # deletion: microsfot
            i = rng.randrange(1, len(brand) - 1)
            return brand[:i] + brand[i + 1 :]
        if kind == 2:  # duplication: micrrosoft
            i = rng.randrange(len(brand))
            return brand[: i + 1] + brand[i] + brand[i + 1 :]
        if kind == 3:  # insertion: micr0soft-style already covered; insert junk
            i = rng.randrange(len(brand))
            return brand[:i] + rng.choice("0135x") + brand[i:]
        # adjacent swap: microsfoft
        if len(brand) < 6:
            return None
        i = rng.randrange(len(brand) - 1)
        return brand[:i] + brand[i + 1] + brand[i] + brand[i + 2 :]

    out: set[str] = set()
    attempts = 0
    while len(out) < n and attempts < n * 20:
        attempts += 1
        brand = rng.choice(brands)
        mut = mutate(brand)
        if not mut or mut == brand:
            continue
        shape = rng.randrange(4)
        if shape == 0:
            host = f"{mut}.{rng.choice(tlds)}"
        elif shape == 1:
            host = f"www.{mut}.{rng.choice(tlds)}"
        elif shape == 2:
            host = f"{rng.choice(lures)}-{mut}.{rng.choice(tlds)}"
        else:
            host = f"{mut}-{rng.choice(lures)}.{rng.choice(tlds)}"
        path_kind = rng.randrange(5)
        word = rng.choice(lures)
        if path_kind == 0:
            path = f"/download/{brand.capitalize()}_{word}_Setup_Installer.exe"
        elif path_kind == 1:
            path = f"/{word}-{mut}.exe"
        elif path_kind == 2:
            path = f"/get/{word}.zip"
        elif path_kind == 3:
            path = f"/update/{brand}_{word}.msi"
        else:
            path = f"/{word}/installer.apk"
        scheme = "http" if rng.random() < 0.3 else "https"
        url = f"{scheme}://{host}{path}"
        if url not in exclude:
            out.add(url)
    return sorted(out)


def make_benign_app_urls(n: int = 4000, seed: int = SEED + 1, *,
                         benign_urls: "pd.Series", exclude: set[str] | None = None) -> list[str]:
    """Hard negatives: realistic application paths (login/signin/dashboard…)
    attached to REAL benign registrable hosts from the training split. Without
    these, the model learns the dataset shortcut 'login path ⇒ phishing'
    (the benign side of the corpus is mostly top-level marketing pages) and
    false-positives on things like accounts.google.com. Train-only, disclosed
    in the model card alongside the malicious augmentation."""
    import random

    rng = random.Random(seed)
    exclude = exclude or set()
    hosts: set[str] = set()
    for u in benign_urls:
        try:
            _, host, _, _, _, _ = F._parse(u)
        except Exception:  # noqa: BLE001
            continue
        if host and not F.is_ip_host(host) and "." in host and len(host) <= 40:
            hosts.add(host)
    hosts_l = sorted(hosts)
    if not hosts_l:
        return []
    paths = [
        "/login", "/signin", "/accounts/login/", "/users/sign_in", "/auth/login",
        "/account/settings", "/dashboard", "/sessions/new",
        "/login?return_to=%2Fhome", "/signin/challenge/pwd",
        "/account/password/reset", "/oauth/authorize?client_id=web",
        "/users/login", "/my/account", "/checkout/login",
    ]
    out: set[str] = set()
    attempts = 0
    while len(out) < n and attempts < n * 30:
        attempts += 1
        host = rng.choice(hosts_l)
        path = rng.choice(paths)
        url = f"https://{host}{path}"
        if url not in exclude:
            out.add(url)
    return sorted(out)


# ------------------------------------------------------------------- data ----
def load_main() -> pd.DataFrame:
    if not DATA.exists():
        sys.exit(f"missing {DATA} — run ml/fetch_data.sh first")
    df = pd.read_csv(DATA, dtype=str, encoding="utf-8-sig")
    df.columns = [c.strip().lower() for c in df.columns]
    df = df[["label", "url"]].copy()
    df["label"] = df["label"].str.strip().str.lower()
    df = df[df["label"].isin(["phishing", "legitimate"])]
    df["y"] = (df["label"] == "phishing").astype(int)
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"] != ""]
    # drop exact duplicates and URLs carrying conflicting labels
    conflict = df.groupby("url")["y"].nunique()
    df = df[~df["url"].isin(conflict[conflict > 1].index)]
    df = df.drop_duplicates("url", keep="first").reset_index(drop=True)
    return df


def load_holdout() -> pd.DataFrame | None:
    if not HOLDOUT.exists():
        return None
    df = pd.read_csv(HOLDOUT, header=None, names=["url", "label", "extra"],
                     dtype=str, encoding="utf-8-sig")
    df["label"] = df["label"].str.strip().str.lower()
    df = df[df["label"].isin(["clean", "malicious"])]
    df["y"] = (df["label"] == "malicious").astype(int)
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"] != ""]
    conflict = df.groupby("url")["y"].nunique()
    df = df[~df["url"].isin(conflict[conflict > 1].index)]
    return df.drop_duplicates("url", keep="first").reset_index(drop=True)


def featurize(urls: pd.Series) -> np.ndarray:
    t0 = time.time()
    rows = [extract_features(u) for u in urls]
    X = np.array([[r[name] for name in FEATURE_NAMES] for r in rows], dtype=float)
    print(f"  featurized {len(rows)} URLs in {time.time() - t0:.1f}s "
          f"({len(_BRAND_CACHE)} unique SLDs cached)")
    return X


# -------------------------------------------------------------- evaluation ---
def classification_metrics(y_true: np.ndarray, proba: np.ndarray) -> dict:
    from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                                 precision_score, recall_score, roc_auc_score)
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, pred)), 4),
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, proba)), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def sigmoid(z: np.ndarray | float) -> np.ndarray | float:
    """Numerically safe logistic function — must match the TS port exactly."""
    z = np.asarray(z, dtype=float)
    out = np.where(z >= 0, 1.0 / (1.0 + np.exp(-np.abs(z))),
                   np.exp(-np.abs(z)) / (1.0 + np.exp(-np.abs(z))))
    return float(out) if out.ndim == 0 else out


# ----------------------------------------------------------------- export ----
def export_model(lr, scaler, metrics: dict, rows: dict) -> None:
    payload = {
        "name": MODEL_NAME,
        "version": MODEL_VERSION,
        "kind": "logistic-regression",
        "trainedAt": date.today().isoformat(),
        "features": [
            {"name": name, "mean": float(m), "scale": float(s), "coef": float(c)}
            for name, m, s, c in zip(FEATURE_NAMES, scaler.mean_, scaler.scale_, lr.coef_[0])
        ],
        "intercept": float(lr.intercept_[0]),
        "dataset": {
            "name": "URL Phishing Detection Dataset (Hassan-Albattra)",
            "repo": "github.com/Hassan-Albattra/URL_Phishing_Detection_Dataset",
            "license": "MIT",
            "rows": rows["total"],
            "classes": {"benign": rows["benign"], "malicious": rows["malicious"]},
            "sources": {
                "malicious": "PhishTank + OpenPhish verified feeds (2023)",
                "benign": "Alexa Top Sites + Common Crawl (2023)",
            },
        },
        "split": {
            "method": "group-disjoint 80/20 by registrable domain (seed 42)",
            "trainRows": rows["train"],
            "testRows": rows["test"],
        },
        "metrics": metrics,
        "inference": "p = sigmoid(intercept + Σ coef_i · (x_i − mean_i)/scale_i)",
    }
    OUT_MODEL.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(f"✓ wrote {OUT_MODEL.relative_to(ROOT)} ({OUT_MODEL.stat().st_size} bytes)")


def export_fixtures(model_probs: dict[str, float], urls: list[str]) -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    feats = {u: extract_features(u) for u in urls}
    (FIXTURES / "features.json").write_text(
        json.dumps({"note": "Generated by ml/train.py from ml/features.py — asserted against "
                            "src/lib/ml/features.ts by src/lib/ml/ml.test.ts.",
                    "expected": feats}, indent=1, sort_keys=True) + "\n",
        encoding="utf-8")
    (FIXTURES / "predictions.json").write_text(
        json.dumps({"note": "Malicious probabilities for the same URLs, computed from the "
                            "exported weights (hand-rolled sigmoid, verified == sklearn "
                            "predict_proba) — asserted against src/lib/ml/model.ts.",
                    "expected": model_probs}, indent=1, sort_keys=True) + "\n",
        encoding="utf-8")
    print(f"✓ wrote fixtures ({len(urls)} URLs)")


# ------------------------------------------------------------------- main ----
def main() -> None:
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import GroupShuffleSplit
    from sklearn.preprocessing import StandardScaler

    print("loading datasets…")
    df = load_main()
    rows_total = len(df)
    rows_benign = int((df["y"] == 0).sum())
    rows_mal = int((df["y"] == 1).sum())
    print(f"  main: {rows_total} unique URLs ({rows_benign} benign / {rows_mal} malicious)")

    holdout = load_holdout()
    if holdout is not None:
        print(f"  holdout: {len(holdout)} unique URLs "
              f"({int((holdout['y'] == 0).sum())} clean / {int((holdout['y'] == 1).sum())} malicious)")

    # group-disjoint split: no registrable domain appears on both sides
    groups = df["url"].map(registrable_group)
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    train_idx, test_idx = next(gss.split(df, df["y"], groups))
    tr, te = df.iloc[train_idx], df.iloc[test_idx]
    print(f"split: {len(tr)} train / {len(te)} test "
          f"({groups.iloc[train_idx].nunique()} / {groups.iloc[test_idx].nunique()} domains)")

    print("featurizing…")
    X_tr_real = featurize(tr["url"])
    y_tr_real = tr["y"].to_numpy()
    X_te = featurize(te["url"])
    y_te = te["y"].to_numpy()

    # prevalence of the flag features on the REAL training split (model card)
    flag_names = ["confusable_brand_match", "brand_in_url_mismatch", "risky_tld",
                  "has_port", "has_exec_ext", "has_archive_ext", "is_shortener", "has_hex_blob"]
    prevalence = {}
    for n in flag_names:
        i = FEATURE_NAMES.index(n)
        prevalence[n] = {
            "maliciousPct": round(100.0 * float((X_tr_real[y_tr_real == 1, i] > 0).mean()), 3),
            "benignPct": round(100.0 * float((X_tr_real[y_tr_real == 0, i] > 0).mean()), 3),
        }

    # training-only typosquat-download augmentation (see module docstring block)
    synth_urls = make_typosquat_urls(exclude=set(df["url"]))
    print(f"augmentation: +{len(synth_urls)} synthetic typosquat-download URLs (train only)")
    benign_train = tr.loc[tr["y"] == 0, "url"]
    hard_neg_urls = make_benign_app_urls(benign_urls=benign_train, exclude=set(df["url"]))
    print(f"augmentation: +{len(hard_neg_urls)} hard-negative app-path URLs on real benign hosts (train only)")
    X_synth = featurize(pd.Series(synth_urls + hard_neg_urls))
    y_synth = np.concatenate([
        np.ones(len(synth_urls), dtype=int),
        np.zeros(len(hard_neg_urls), dtype=int),
    ])
    X_tr = np.vstack([X_tr_real, X_synth])
    y_tr = np.concatenate([y_tr_real, y_synth])

    scaler = StandardScaler().fit(X_tr)
    scaler.scale_ = np.maximum(scaler.scale_, MIN_SCALE)  # rare-flag blowup guard
    X_tr_s, X_te_s = scaler.transform(X_tr), scaler.transform(X_te)

    models = {
        "logistic_regression": LogisticRegression(
            C=1.0, max_iter=1000, class_weight="balanced", solver="lbfgs", random_state=SEED),
        "random_forest": RandomForestClassifier(
            n_estimators=200, min_samples_leaf=2, max_features="sqrt",
            class_weight="balanced", n_jobs=-1, random_state=SEED),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=300, learning_rate=0.1, random_state=SEED),
    }

    report: dict = {
        "seed": SEED,
        "minScaleFloor": MIN_SCALE,
        "augmentation": {
            "rows": len(synth_urls) + len(hard_neg_urls),
            "maliciousRows": len(synth_urls),
            "benignRows": len(hard_neg_urls),
            "kind": "typosquat-download links (confusable/typo brand mutations + installer paths) "
                    "and hard-negative app paths (login/signin/dashboard) on real benign hosts",
            "appliedTo": "train split only — test split and OOD holdout are 100% real URLs",
            "generator": "ml/train.py::make_typosquat_urls / make_benign_app_urls (deterministic, seed 42/43)",
            "rationale": "the raw corpus underrepresents fake-installer download links from "
                         "look-alike brand domains (GateKeep's core case) and lacks benign "
                         "application deep-links, which lets the model learn the shortcut "
                         "'login path ⇒ phishing'",
        },
        "featurePrevalenceRealTrain": prevalence,
        "models": {},
    }
    fitted = {}
    for name, clf in models.items():
        t0 = time.time()
        if name == "logistic_regression":
            clf.fit(X_tr_s, y_tr)
            proba = clf.predict_proba(X_te_s)[:, 1]
        else:
            clf.fit(X_tr, y_tr)
            proba = clf.predict_proba(X_te)[:, 1]
        m = classification_metrics(y_te, proba)
        m["trainSeconds"] = round(time.time() - t0, 1)
        report["models"][name] = m
        fitted[name] = clf
        print(f"  {name:24s} acc={m['accuracy']:.4f} f1={m['f1']:.4f} "
              f"auc={m['roc_auc']:.4f} ({m['trainSeconds']}s)")

    lr = fitted["logistic_regression"]

    # out-of-distribution evaluation on the independent 10k corpus
    if holdout is not None:
        X_ood = featurize(holdout["url"])
        y_ood = holdout["y"].to_numpy()
        proba_ood = lr.predict_proba(scaler.transform(X_ood))[:, 1]
        report["oodHoldout"] = {
            "name": "khanren/Malicious-URL-Detection-Dataset · Kaggle Dataset.csv (10k)",
            "note": "Different collection (Kaggle sid321axn: PhishTank/URLhaus + crawls); "
                    "never seen during training or model selection.",
            **classification_metrics(y_ood, proba_ood),
        }
        o = report["oodHoldout"]
        print(f"  OOD holdout            acc={o['accuracy']:.4f} f1={o['f1']:.4f} auc={o['roc_auc']:.4f}")

    # RF importances for the model card (LR ships; RF explains feature ranking)
    report["randomForestFeatureImportance"] = {
        name: round(float(imp), 4)
        for name, imp in sorted(
            zip(FEATURE_NAMES, fitted["random_forest"].feature_importances_),
            key=lambda kv: -kv[1],
        )
    }

    # ---- verify hand-rolled sigmoid == sklearn before exporting ----
    X_probe = X_te_s[:2000]
    manual = sigmoid(lr.intercept_[0] + X_probe @ lr.coef_[0])
    sk = lr.predict_proba(X_probe)[:, 1]
    max_err = float(np.max(np.abs(manual - sk)))
    assert max_err < 1e-9, f"sigmoid mismatch: {max_err}"
    report["sigmoidParityMaxAbsError"] = max_err
    print(f"sigmoid parity vs sklearn: max abs error {max_err:.2e}")

    rows = {"total": rows_total, "benign": rows_benign, "malicious": rows_mal,
            "train": len(tr), "test": len(te)}
    export_model(lr, scaler, report, rows)
    OUT_METRICS.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"✓ wrote {OUT_METRICS.relative_to(ROOT)}")

    # ---- fixtures: features + exported-weight probabilities ----
    fixture_urls = [
        # app demo URLs (must behave correctly in the UI tests)
        "https://www.micros0ft.com/download/Windows11_Setup_Installer.exe",
        "https://github.com/microsoft/vscode/releases",
        "https://gatekeep-guard.vercel.app/",
        "http://185.220.101.47/setup.exe",
        # representative benign
        "https://www.microsoft.com/en-us/download/details.aspx?id=56487",
        "https://accounts.google.com/signin/challenge/pwd",
        "https://www.amazon.com/gp/help/customer/display.html",
        "https://www.google.com/search?q=how+do+phishing+links+work",
        "https://en.wikipedia.org/wiki/Phishing",
        # representative malicious
        "https://secure-paypal.com/login",
        "https://free-bonus-wallet.xyz/claim",
        "http://guiadebelezadejpa.com/Paypal_Virefication/5486ecddcd98d85e4a24ab714e60257d/",
        "https://xn--pypal-4ve.com/login",
        "https://bit.ly/3xKq9z1",
        "https://github.com/someone/brand-new-tool/releases/download/v1/tool_Setup.exe",
        # parser edge cases (parity-critical)
        "example.com:8080/deep/path?x=1&y=2",
        "http://user:pass@evil-drop.example:8080/a%20b.exe",
        "http://[::1]:8080/admin",
        "https://exa mple.com/x",          # rejected by WHATWG → partial vector
        "https://totally-legit-app.vercel.app/setup.exe",
    ]
    probs = {}
    for u in fixture_urls:
        x = np.array([extract_features(u)[n] for n in FEATURE_NAMES])
        z = lr.intercept_[0] + float((scaler.transform(x.reshape(1, -1))[0] @ lr.coef_[0]))
        probs[u] = round(sigmoid(z), 10)
        print(f"  p(malicious)={probs[u]:.4f}  {u}")
    # exported-weights inference must equal sklearn's own predict_proba
    X_fix = scaler.transform(np.array([[extract_features(u)[n] for n in FEATURE_NAMES]
                                       for u in fixture_urls]))
    sk_fix = lr.predict_proba(X_fix)[:, 1]
    fix_err = float(np.max(np.abs(np.array(list(probs.values())) - sk_fix)))
    assert fix_err < 1e-8, f"fixture parity failure: {fix_err}"
    export_fixtures(probs, fixture_urls)
    print("done.")


if __name__ == "__main__":
    main()
