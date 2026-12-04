# External APIs, Protocols & Datasets Used

This project combines local machine learning with the following external APIs, network protocols, and public datasets:

- **Google Safe Browsing API v4 (`ml/threat_intel.py`)**
  Queries Google's live `threatMatches:find` endpoint across `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, and `POTENTIALLY_HARMFUL_APPLICATION` threat lists (`2.5s` timeout, `15m` cache). Requires `GOOGLE_SAFE_BROWSING_KEY` in `ml/.env` and degrades gracefully if unconfigured.

- **RDAP — Registration Data Access Protocol (`ml/domain_checks.py`)**
  Queries `https://rdap.org/domain/{domain}` (`4s` timeout, `24h` cache) to retrieve a domain's registration date and calculate domain age (`< 30d` / `< 180d` penalties, `> 730d` maturity cap). Skipped for subdomains on 35 shared-hosting platforms (`pages.dev`, `blogspot.com`, etc.).

- **WHOIS (`python-whois` in `ml/domain_checks.py`)**
  Used as an automatic fallback (`4s` timeout) when `rdap.org` does not return a registration event — notably for academic `.edu` domains.

- **Live Port-443 SSL/TLS Handshake (`ml/ssl_checks.py`)**
  Opens a direct `3s` TLS socket connection (`socket` + `ssl` + Mozilla root certificates via `certifi`) on HTTPS hosts without fetching webpage HTML. Inspects certificate validity, issuer, and `notBefore` age (`1h` cache) to detect expired, self-signed, untrusted, or brand-new (`<= 7d`) certificates.

- **PhiUSIIL Phishing URL Dataset (`ml/build_dataset.py`, `ml/train_model.py`)**
  Labeled phishing and legitimate URL dataset (UCI Machine Learning Repository) used to extract the 26 lexical/TLD features and train/benchmark Logistic Regression, MLP, and the deployed Random Forest classifier.

- **OpenPhish Community Feed (`ml/build_set_a.py`)**
  Live feed (`https://openphish.com/feed.txt`) of active wild phishing URLs paired with legitimate URLs from the **Tranco Top-1M List** (`https://tranco-list.eu/top-1m.csv.zip`) to build the independent real-world Set A evaluation dataset (`result_datasets/set_a_real_600.csv`).
