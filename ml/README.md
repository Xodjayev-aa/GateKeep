# GateKeep-URL-Net — model card

**What it is:** a logistic-regression threat classifier that runs *inside the
browser* on every URL scan. It turns the raw link string into 36 lexical and
structural features and returns `p(malicious)` plus the exact per-feature
contribution of the score — the middle pane of the app renders this as the
"On-device ML model" card.

It is one layer of GateKeep's analysis, not the only one: the rule engine
(magic bytes, typosquatting, script patterns, GitHub publisher trust) still
carries the specific evidence; the model adds a trained, calibrated prior over
the URL's lexical shape.

```
raw URL ──► ml/features.py (training) / src/lib/ml/features.ts (browser)
                │  36 features, pure string analysis, zero network
                ▼
        StandardScaler (mean/scale exported with the weights)
                ▼
        LogisticRegression  p = σ(intercept + Σ coefᵢ · zᵢ)
                │
                ▼
        src/lib/ml/url_model.json  (~9 KB of weights, committed)
                │
                ▼
        src/lib/ml/model.ts — inference + exact contributions (sum to the logit)
                │
                ▼
        finding bands: ≥0.85 high · ≥0.60 medium · ≤0.15 pass
```

## Data

| | |
|---|---|
| Primary corpus | [Hassan-Albattra/URL_Phishing_Detection_Dataset](https://github.com/Hassan-Albattra/URL_Phishing_Detection_Dataset) (**MIT**) — 340,000 URLs, balanced 170k/170k |
| Malicious sources | PhishTank + OpenPhish verified feeds (collected Jan–Dec 2023) |
| Benign sources | Alexa Top Sites + Common Crawl (same period) |
| Independent holdout | [khanren/Malicious-URL-Detection-Dataset](https://github.com/khanren/Malicious-URL-Detection-Dataset) `Kaggle Dataset.csv` — 10k URLs from a *different* collection (Kaggle sid321axn: PhishTank/URLhaus + crawls), never used in training or model selection |
| Fetch | `ml/fetch_data.sh` (downloads into `ml/data/`, gitignored) |

Cleaning: whitespace strip → drop empties → drop exact duplicates → drop URLs
with conflicting labels → 339,723 unique labeled URLs.

## Features (36)

Pure string analysis of the URL — nothing is fetched, resolved, or executed:

- **Lengths/counts:** URL, host, path, query, SLD, TLD lengths; digits, `@`,
  `%`, `/`, `.`, `-`, `_` counts; digit ratio in host.
- **Statistics:** Shannon entropy of host and path.
- **Structure:** host label count, subdomain depth, path depth, query-param
  count, HTTPS, non-standard port, userinfo (`@`), raw-IP host, URL shortener,
  executable/archive extensions, long hex blobs, Base64-like blobs.
- **Brand intelligence:** Levenshtein distance from the SLD to 59 well-known
  software brands; the same distance after confusable normalisation
  (`0→o, 1→l, rn→m…`) with an exact-match flag (`micros0ft → microsoft`); and
  a brand-token-on-a-foreign-domain flag (`secure-paypal.com`,
  `github.com.evil.io`, `/paypal/verify` on a stranger) — the interaction that
  plain linear distance cannot see.
- **Lure vocabulary:** count of 44 social-engineering words (`login`,
  `verify`, `wallet`, `refund`, …) in host+path; 20 high-risk TLDs.

The vocabulary lives in [`src/lib/ml/vocab.json`](../src/lib/ml/vocab.json) —
a single file consumed by both the Python trainer and the TypeScript
inference code, so the two can never disagree about what a "brand" or a
"risky TLD" is.

## Training

```bash
ml/fetch_data.sh                                   # download corpora
python3 -m venv ml/.venv && ml/.venv/bin/pip install -r ml/requirements.txt
ml/.venv/bin/python ml/train.py                    # ~90 s, fully offline
```

- **Split:** group-disjoint 80/20 by registrable domain (seed 42) — no domain
  appears on both sides, so the model cannot cheat by memorising hosts.
- **Models compared** on the same split: logistic regression, random forest,
  histogram gradient boosting.
- **Shipped model:** logistic regression — chosen deliberately. Gradient
  boosting scores higher in-domain (AUC 0.984) but miscalibrates badly on
  exactly the URLs GateKeep users paste (it rates `accounts.google.com/signin`
  and shared-hosting app domains as ~100% malicious by overfitting crawl
  artefacts). The linear model is within 0.024 AUC, calibrated, and — the
  deciding factor — *exactly explainable*: its per-feature contributions sum
  to the logit, so the UI can show its math.
- **Scale floor (0.1):** rare binary flags (e.g. `has_port` in 0.46% of
  malicious rows, 0% of benign) would otherwise get std ≈ 0.02, explode to
  z ≈ 40, and dominate the logit on a single flag.
- **Export:** `src/lib/ml/url_model.json` — means, scales, coefficients,
  intercept, dataset provenance and metrics. The file is committed; the app
  never downloads a model.

### Training-only augmentation (disclosed)

The raw corpus under-represents GateKeep's core case (fake-installer download
links from look-alike brand domains) and lacks benign application deep-links,
which lets a model learn the shortcut *"login path ⇒ phishing"*. Two
deterministic, disclosed augmentations are added **to the train split only**:

| | rows | what |
|---|---|---|
| `make_typosquat_urls` | +5,000 malicious | confusable/typo brand mutations (`micros0ft`, `micrrosoft`, `paypa1`) on plausible hosts with installer paths (`.exe/.msi/.zip/.apk`) |
| `make_benign_app_urls` | +4,000 benign | realistic app paths (`/login`, `/signin/challenge/pwd`, `/account/settings`, …) attached to **real benign hosts** sampled from the training split |

The held-out test set and the independent OOD holdout stay **100% real URLs**,
so every reported metric is measured on untouched data. Rationale and
generator code: `ml/train.py`.

## Results (all measured on real, unseen URLs)

**Group-disjoint test split — 68,099 real URLs, no domain overlap with training:**

| Model | Accuracy | F1 | ROC-AUC |
|---|---|---|---|
| **Logistic regression (shipped)** | 0.8897 | 0.8942 | **0.9595** |
| Random forest (200 trees) | 0.9248 | 0.9283 | 0.9789 |
| Hist gradient boosting | 0.9290 | 0.9321 | 0.9836 |

LR confusion matrix @0.5: TN 28,837 · FP 3,664 · FN 3,847 · TP 31,751.

**Independent 10k holdout** (different collection, never seen in training *or*
model selection): accuracy **0.9037**, precision **0.9825**, recall 0.8219,
F1 0.8950, ROC-AUC **0.9760**. The model generalises across corpora, not just
across a random split of one corpus.

Full numbers, feature prevalences and RF importances: [`ml/metrics.json`](metrics.json).

### Parity guarantees

- `ml/fixtures/features.json` — 20 URLs × 36 features generated by the Python
  extractor; `src/lib/ml/ml.test.ts` asserts the TypeScript port reproduces
  every value to 1e-9.
- `ml/fixtures/predictions.json` — the same URLs' probabilities computed from
  the exported weights (verified in-training to match `sklearn.predict_proba`
  to 1e-16); the TS test asserts inference matches to 1e-6.
- Band tests pin the demo URLs: preset-1 typosquat ≥ 0.85, preset-3 GitHub
  release ≤ 0.15, `accounts.google.com/signin` < 0.60, own domain < 0.60.

Re-run any of this after changing features: `ml/train.py` regenerates model,
metrics and fixtures in one shot; `npm test` then proves the browser side
agrees.

## Honest limitations

- **Lexical only.** No page content, DNS, WHOIS, certificate, or reputation
  data — by design (GateKeep never fetches the target). A URL that looks clean
  can still be malicious; a hostile-looking URL can be legitimate.
- **Corpus era and balance.** Training data is from 2023 and artificially
  50/50; real traffic is overwhelmingly benign, so precision here is
  optimistic relative to deployment. Phishing style drifts — expect today's
  live feeds to score worse than the holdout.
- **Source artefacts.** Despite the group split, augmentation and scale floor,
  benign and malicious rows come from different collection pipelines; some
  learned weight reflects *how data was collected* rather than malice
  (`is_https` is the largest RF importance for exactly this reason).
- **Probabilities are not guarantees.** Bands feed the existing severity
  scoring (high −20, medium −10); the rule engine's evidence remains the
  primary verdict driver, and the app says so in the UI.

## Files

| Path | Purpose |
|---|---|
| `ml/features.py` | reference feature extractor (source of truth) |
| `ml/train.py` | cleaning, split, augmentation, training, export, fixtures |
| `ml/fetch_data.sh` | downloads both corpora into `ml/data/` (gitignored) |
| `ml/requirements.txt` | numpy, pandas, scikit-learn, rapidfuzz |
| `ml/metrics.json` | full evaluation report (committed) |
| `ml/fixtures/` | Python↔TS parity fixtures (committed) |
| `src/lib/ml/vocab.json` | shared brand/lure/extension/TLD vocabulary |
| `src/lib/ml/url_model.json` | exported weights + provenance (committed) |
| `src/lib/ml/features.ts` | browser feature extractor (ported line-for-line) |
| `src/lib/ml/model.ts` | inference, bands, contributions |
| `src/lib/ml/ml.test.ts` | parity + band tests (part of `npm test`) |
