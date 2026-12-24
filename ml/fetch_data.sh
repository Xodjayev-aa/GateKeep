#!/usr/bin/env bash
# Fetches the training data for GateKeep-URL-Net into ml/data/ (gitignored).
#
# Sources (both on GitHub so only github.com/codeload.github.com are needed):
#  1. Hassan-Albattra/URL_Phishing_Detection_Dataset (MIT) — 340,000 labeled
#     URLs: phishing from PhishTank + OpenPhish, legitimate from Alexa Top
#     Sites + Common Crawl, collected Jan–Dec 2023.
#  2. khanren/Malicious-URL-Detection-Dataset — independent 10k-URL holdout
#     (Kaggle sid321axn corpus: PhishTank/URLhaus + crawls) used only for the
#     out-of-distribution evaluation reported in ml/metrics.json.
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p data
echo "→ downloading main dataset (340k URLs, MIT)…"
curl -sL "https://codeload.github.com/Hassan-Albattra/URL_Phishing_Detection_Dataset/tar.gz/refs/heads/main" -o data/_main.tar.gz
tar -xzf data/_main.tar.gz --strip-components=1 -C data \
  URL_Phishing_Detection_Dataset-main/balanced_urls.csv
rm -f data/_main.tar.gz

echo "→ downloading 10k independent holdout…"
curl -s "https://api.github.com/repos/khanren/Malicious-URL-Detection-Dataset/contents/Datasets/Kaggle%20Dataset.csv" \
  | python3 -c "import json,sys,base64; open('data/holdout_kaggle.csv','wb').write(base64.b64decode(json.load(sys.stdin)['content']))"

echo "✓ data ready:"
wc -l data/balanced_urls.csv data/holdout_kaggle.csv
