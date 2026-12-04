"""Builds set_a_real_600.csv (url,label) from live OpenPhish + Tranco. Run on YOUR machine (needs internet):
   pip install requests   &&   python build_set_a.py"""
import csv, io, random, zipfile, requests
from urllib.parse import urlparse
random.seed(42)
N_PHISH, N_SAFE, N_INDIAN = 300, 300, 50

# ---- phishing: live OpenPhish community feed (download same day you test) ----
feed = requests.get("https://openphish.com/feed.txt", timeout=30).text.split()
by_host = {}
for u in feed:                                   # keep 1 URL per hostname -> no single-host bias
    h = urlparse(u).hostname
    if h and h not in by_host: by_host[h] = u
phish = random.sample(list(by_host.values()), min(N_PHISH, len(by_host)))
if len(phish) < N_PHISH: print(f"WARNING: only {len(phish)} phishing URLs available; add PhishTank to reach {N_PHISH}")

# ---- safe: Tranco top list, realistic page URLs (not bare homepages) ----
z = zipfile.ZipFile(io.BytesIO(requests.get("https://tranco-list.eu/top-1m.csv.zip", timeout=120).content))
dom = [l.split(",")[1] for l in z.open(z.namelist()[0]).read().decode().splitlines()]
indian = [d for d in dom[:100000] if d.endswith((".in",".gov.in",".ac.in",".co.in",".edu.in"))]
global_ = [d for d in dom[:20000] if not d.endswith(".in")]
picked = random.sample(indian, N_INDIAN) + random.sample(global_, N_SAFE - N_INDIAN)
paths = ["/","/login","/signin","/account","/help","/about","/search?q=login","/contact","/products?id=1042&ref=home","/en/support","/account/settings?tab=security"]
phish_hosts = set(by_host)
safe = [f"https://{random.choice(['www.',''])}{d}{random.choice(paths)}" for d in picked if d not in phish_hosts]

rows = [(u,"phishing") for u in phish] + [(u,"safe") for u in safe]
random.shuffle(rows)
with open("set_a_real_600.csv","w",newline="",encoding="utf-8-sig") as f:
    w = csv.writer(f); w.writerow(["url","label"]); w.writerows(rows)
print(len(rows), "rows written")
