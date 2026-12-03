#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hunter_live.py - Mode DAEMON: berburu situs ilegal Indonesia terus-menerus (OSINT pasif).

FILE MANDIRI: modul analisis (dari hunter.py) sudah digabung di dalam file ini. Tidak perlu hunter.py.

Cara kerja (semua berjalan paralel dan tanpa henti sampai Anda menekan Ctrl+C):
  PRODUSEN (menemukan kandidat domain baru)
    - certstream     : aliran sertifikat real-time, disaring kata kunci + pola "merek+angka"
    - crt.sh         : polling berkala, mengambil sertifikat TERBARU per kata kunci
    - urlscan.io     : polling berkala (page.country:ID, 2 hari terakhir)
    - Google dork    : polling berkala via Programmable Search API (opsional)
    - file seed/NRD  : dipantau, baris baru otomatis diproses
    - pivot          : redirect, outlink "situs saudara", IP (urlscan), favicon (Shodan)
    - recheck        : domain yang tadinya mati/DNS gagal dicek ulang berkala
  KONSUMEN
    - N worker menganalisis tiap domain (DNS -> HTTP -> klasifikasi -> skor Indonesia -> bukti)
    - Hasil langsung ditulis REALTIME:
        result.txt        situs VALID (hidup + terindikasi ilegal + asal Indonesia)
        valid_urls.txt    hanya URL valid (siap salin)
        review.txt        perlu tinjauan manual (go.id/ac.id diretas, pinjol, WAF, dll.)
        invalid.log       tidak valid + alasan (matikan dengan --no-invalid-log)
        clusters.txt      klaster jaringan operator (diperbarui tiap 30 menit)
        evidence/<domain> bukti (HTML, header, SHA-256, timestamp)
    - state.db (SQLite) menyimpan semua domain yang pernah diperiksa, jadi restart tidak
      melaporkan ulang domain yang sama. Hapus state.db untuk mulai dari nol.

Instalasi
  pip install requests certstream mmh3 tldextract

Jalankan
  python hunter_live.py
  nohup python hunter_live.py > hunter.log 2>&1 &        # latar belakang
  python hunter_live.py --workers 40 --seeds kandidat.txt --nrd-file nrd.txt
  python hunter_live.py --certstream-url ws://127.0.0.1:8080   # certstream self-hosted

Env opsional: URLSCAN_API_KEY, SHODAN_API_KEY, GOOGLE_API_KEY, GOOGLE_CX

Semua metode PASIF (hanya GET halaman publik). Hasil = bahan tinjauan; verifikasi manual
sebelum melapor ke Komdigi.
"""

# ===== BAGIAN 1: modul analisis & klasifikasi =====
import argparse
import codecs
import concurrent.futures as cf
import datetime as dt
import hashlib
import html as htmllib
import ipaddress
import json
import os
import re
import socket
import sys
import time
from collections import defaultdict
from urllib.parse import urlparse, urljoin

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    sys.exit("Modul 'requests' belum terpasang. Jalankan: pip install requests")

try:
    import mmh3
except ImportError:
    mmh3 = None

try:
    import tldextract
    _TLD = tldextract.TLDExtract(suffix_list_urls=())
except Exception:
    _TLD = None

# ----------------------------------------------------------------------------
# Konfigurasi
# ----------------------------------------------------------------------------
UA = "Mozilla/5.0 (compatible; hunter-osint/1.0; pelaporan-konten-ilegal)"
MAX_BYTES = 1_500_000
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": UA, "Accept-Language": "id,en;q=0.8"})

DEFAULT_KEYWORDS = ["slot", "gacor", "togel", "maxwin", "judi", "sbobet", "toto", "pinjol"]

DEFAULT_DORKS = [
    '"slot gacor" site:.id',
    '"situs togel" site:.id',
    '"link alternatif" slot site:.id',
    '"slot gacor" site:go.id',
    '"slot gacor" site:ac.id',
    '"judi online" daftar site:co.id',
]

HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
SECOND_LEVEL = {"co.id", "or.id", "web.id", "ac.id", "go.id", "sch.id", "my.id", "biz.id",
                "net.id", "mil.id", "desa.id", "ponpes.id", "co.uk", "com.au", "com.sg", "com.my"}
GOV_EDU_SUFFIX = (".go.id", ".ac.id", ".sch.id", ".desa.id", ".mil.id")
PLATFORM_SUFFIXES = (
    "blogspot.com", "wordpress.com", "github.io", "netlify.app", "vercel.app", "pages.dev",
    "workers.dev", "herokuapp.com", "firebaseapp.com", "web.app", "weebly.com", "wixsite.com",
    "cloudflare.com", "amazonaws.com", "googleusercontent.com", "azurewebsites.net",
    "google.com", "facebook.com", "youtube.com", "instagram.com", "twitter.com", "x.com",
    "t.me", "wa.me", "tiktok.com", "medium.com", "gitbook.io", "notion.site",
)
BLOCK_PAGE_MARKERS = ("internetpositif", "trustpositif", "uzone.id", "internetbaik",
                      "internetsehat", "mercusuar")

# --- Kamus klasifikasi -------------------------------------------------------
CATEGORIES = {
    "judi_online": {
        "strong": ["slot gacor", "slot online", "situs slot", "slot88", "slot demo", "togel",
                   "toto macau", "toto slot", "maxwin", "rtp slot", "judi online", "judi bola",
                   "judi slot", "sbobet", "casino online", "live casino", "agen judi",
                   "bandar togel", "bandar judi", "bandar bola", "pragmatic play", "pg soft",
                   "scatter hitam", "link alternatif", "situs gacor", "sportsbook",
                   "poker online", "bola tangkas", "sabung ayam", "slot pulsa",
                   "deposit pulsa", "taruhan bola", "gates of olympus", "starlight princess"],
        "weak": ["daftar", "login", "deposit", "withdraw", "bonus", "jackpot", "jp", "rtp",
                 "member baru", "minimal deposit", "dana", "ovo", "gopay", "qris", "wd",
                 "bet", "promo", "kemenangan", "cuan"],
    },
    "pinjol_ilegal (verifikasi izin OJK)": {
        "strong": ["pinjaman online tanpa jaminan", "tanpa bi checking", "tanpa slik",
                   "cair 5 menit", "pinjaman cepat cair", "pinjaman tanpa agunan",
                   "pinjol cepat cair", "tanpa survey", "tanpa survei"],
        "weak": ["pinjaman", "limit", "tenor", "bunga", "cicilan", "ajukan", "dana tunai", "ktp"],
    },
    "konten_dewasa": {
        "strong": ["bokep", "video bokep", "nonton bokep", "video porno", "bokep indo",
                   "streaming bokep", "jav sub indo", "video mesum", "bokep viral"],
        "weak": ["streaming", "download", "terbaru", "viral", "full video", "sub indo", "18+"],
    },
}
NEGATIVE_CUES = ["berita", "ditangkap", "polisi", "bahaya judi", "pemberantasan", "diblokir",
                 "komdigi", "kominfo", "opini", "artikel", "hukum", "edukasi"]

ID_STOPWORDS = set("""yang dan untuk dengan di dari ini itu anda kami adalah pada dalam atau akan bisa
dapat juga tidak ke para sebagai agar karena secara semua paling terbaik terpercaya daftar situs mudah
cepat gratis kamu saya lebih sudah telah hanya oleh setiap bermain permainan resmi""".split())

BANK_RE = re.compile(r"\brp\.? ?\d|\bbca\b|\bbni\b|\bbri\b|\bmandiri\b|\bcimb\b|\bdanamon\b|"
                     r"\bpermata\b|\bovo\b|\bgopay\b|\blinkaja\b|\bqris\b|\bdana\b|rupiah", re.I)
PHONE_RE = re.compile(r"(?:\+62|\b62|\b0)8\d{8,11}\b")
GA_RE = re.compile(r"\b(G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,2}|GTM-[A-Z0-9]{5,8}|AW-\d{6,12})\b")
WA_RE = re.compile(r"(?:wa\.me/|api\.whatsapp\.com/send\?phone=|whatsapp\.com/send\?phone=)(\+?\d{8,15})")
TG_RE = re.compile(r"(?:t\.me|telegram\.me)/([A-Za-z0-9_]{4,32})")
PARKED_MARKERS = ("domain is for sale", "this domain is parked", "domain ini dijual",
                  "buy this domain", "domain parking", "sedoparking")
WAF_MARKERS = ("just a moment", "attention required", "cf-browser-verification", "checking your browser")


def log(msg):
    print(f"[{dt.datetime.now():%H:%M:%S}] {msg}", file=sys.stderr, flush=True)


# ----------------------------------------------------------------------------
# Normalisasi domain
# ----------------------------------------------------------------------------
def reg_domain(host):
    if _TLD:
        e = _TLD(host)
        if e.domain and e.suffix:
            return f"{e.domain}.{e.suffix}"
        return host
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def norm_host(raw):
    raw = (raw or "").strip().lower()
    if not raw or raw.startswith("#"):
        return None
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    else:
        raw = raw.split("/")[0]
    raw = raw.split(":")[0].lstrip("*.").strip(".")
    if raw.startswith("www."):
        raw = raw[4:]
    if not HOST_RE.match(raw) or raw.endswith(PLATFORM_SUFFIXES):
        return None
    rd = reg_domain(raw)
    if rd.endswith(PLATFORM_SUFFIXES):
        return None
    return rd


# ----------------------------------------------------------------------------
# Sumber penemuan (discovery)
# ----------------------------------------------------------------------------
def src_crtsh(keywords, max_per_kw):
    found = set()
    for kw in keywords:
        data = None
        for attempt in range(3):
            try:
                r = SESSION.get("https://crt.sh/", params={"q": f"%{kw}%", "output": "json"}, timeout=60)
                if r.status_code == 200:
                    data = r.json()
                    break
            except Exception:
                pass
            time.sleep(5 * (attempt + 1))
        if not data:
            log(f"crt.sh: tidak ada hasil / timeout untuk '{kw}'")
            continue
        names = set()
        for row in data:
            for n in str(row.get("name_value", "")).split("\n"):
                names.add(n)
            if len(names) >= max_per_kw * 3:
                break
        got = {h for h in (norm_host(n) for n in names) if h}
        log(f"crt.sh '{kw}': {len(got)} domain")
        found |= set(list(got)[:max_per_kw])
        time.sleep(2)
    return {h: None for h in found}


def src_urlscan(keywords, api_key):
    found = {}
    headers = {"API-Key": api_key} if api_key else {}
    for kw in keywords:
        try:
            r = SESSION.get("https://urlscan.io/api/v1/search/",
                            params={"q": f'page.country:ID AND page.title:"{kw}"', "size": 100},
                            headers=headers, timeout=30)
            if r.status_code != 200:
                log(f"urlscan '{kw}': HTTP {r.status_code}")
                continue
            n = 0
            for item in r.json().get("results", []):
                h = norm_host(item.get("page", {}).get("domain", ""))
                if h:
                    found[h] = None
                    n += 1
            log(f"urlscan '{kw}': {n} domain")
        except Exception as e:
            log(f"urlscan error: {e}")
        time.sleep(2)
    return found


def src_google(dorks, key, cx, pages=2):
    found = {}
    if not (key and cx):
        log("Google dork dilewati (GOOGLE_API_KEY / GOOGLE_CX belum di-set)")
        return found
    for d in dorks:
        for p in range(pages):
            try:
                r = SESSION.get("https://www.googleapis.com/customsearch/v1",
                                params={"key": key, "cx": cx, "q": d, "start": 1 + p * 10, "num": 10},
                                timeout=30)
                if r.status_code != 200:
                    log(f"Google CSE '{d}': HTTP {r.status_code}")
                    break
                for it in r.json().get("items", []):
                    link = it.get("link", "")
                    h = norm_host(link)
                    if h:
                        found.setdefault(h, link)  # simpan URL spesifik (berguna untuk SEO poisoning)
            except Exception as e:
                log(f"Google CSE error: {e}")
                break
            time.sleep(1)
    log(f"Google dork: {len(found)} domain")
    return found


def src_file(path, keywords=None):
    found = {}
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                raw = line.strip()
                h = norm_host(raw)
                if not h:
                    continue
                if keywords and not any(k in raw.lower() for k in keywords):
                    continue
                found[h] = raw if raw.startswith("http") else None
    except OSError as e:
        log(f"Gagal membaca {path}: {e}")
    log(f"{path}: {len(found)} domain")
    return found


# ----------------------------------------------------------------------------
# Jaringan dasar: DNS, fetch, RDAP
# ----------------------------------------------------------------------------
def resolve(host):
    ips = []
    try:
        for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


_rdap_cache = {}


def ip_country(ip):
    if ip in _rdap_cache:
        return _rdap_cache[ip]
    cc = ""
    try:
        r = SESSION.get(f"https://rdap.apnic.net/ip/{ip}", timeout=15)
        if r.status_code == 200:
            cc = (r.json().get("country") or "").upper()
    except Exception:
        pass
    _rdap_cache[ip] = cc
    return cc


def fetch(host, timeout, hint_url=None):
    urls = []
    if hint_url and hint_url.startswith("http"):
        urls.append(hint_url)
    urls += [f"https://{host}/", f"http://{host}/"]
    last_err = "tidak diketahui"
    for url in urls:
        try:
            r = SESSION.get(url, timeout=timeout, allow_redirects=True, stream=True, verify=False)
            body = b""
            for chunk in r.iter_content(65536):
                body += chunk
                if len(body) > MAX_BYTES:
                    break
            r.close()
            return r, body, None
        except Exception as e:
            last_err = type(e).__name__
    return None, b"", last_err


def decode_body(r, body):
    enc = r.encoding if r.encoding and r.encoding.lower() != "iso-8859-1" else "utf-8"
    try:
        return body.decode(enc, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def html_to_text(h):
    h = re.sub(r"(?is)<(script|style|noscript).*?</\1>", " ", h)
    h = re.sub(r"(?s)<[^>]+>", " ", h)
    return re.sub(r"\s+", " ", htmllib.unescape(h)).strip()


def get_favicon_hash(base_url, html):
    if not mmh3:
        return ""
    m = re.search(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*href=["\']([^"\']+)["\']', html, re.I)
    fav = urljoin(base_url, m.group(1)) if m else urljoin(base_url, "/favicon.ico")
    try:
        r = SESSION.get(fav, timeout=10, verify=False)
        if r.status_code == 200 and 0 < len(r.content) < 300_000:
            return str(mmh3.hash(codecs.encode(r.content, "base64")))
    except Exception:
        pass
    return ""


# ----------------------------------------------------------------------------
# Klasifikasi & skor Indonesia
# ----------------------------------------------------------------------------
def _compile(words):
    return [(w, re.compile(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", re.I)) for w in words]


_COMPILED = {c: {"strong": _compile(v["strong"]), "weak": _compile(v["weak"])} for c, v in CATEGORIES.items()}
_NEG = _compile(NEGATIVE_CUES)


def classify(title, text):
    blob = f"{title} {text[:60000]}"
    neg = min(3, sum(1 for _, rx in _NEG if rx.search(blob)))
    best = (None, 0, [])
    for cat, d in _COMPILED.items():
        strong = [w for w, rx in d["strong"] if rx.search(blob)]
        weak = [w for w, rx in d["weak"] if rx.search(blob)]
        score = 3 * len(strong) + len(weak) - 2 * neg
        if any(rx.search(title) for w, rx in d["strong"]):
            score += 3
        if strong and score > best[1]:
            best = (cat, score, strong[:8])
    return best


def indo_points(host, html, text, country):
    pts, sig = 0, []
    if host.endswith(".id"):
        pts += 2
        sig.append("TLD .id")
    m = re.search(r'<html[^>]*\blang=["\']?([A-Za-z-]+)', html[:4000], re.I)
    if m:
        lang = m.group(1).lower()
        if lang in ("id", "in") or lang.startswith("id-"):
            pts += 2
            sig.append("lang=id")
    tokens = re.findall(r"[a-z]+", text.lower())[:3000]
    if len(tokens) >= 40:
        ratio = sum(1 for t in tokens if t in ID_STOPWORDS) / len(tokens)
        if ratio >= 0.06:
            pts += 3
            sig.append(f"teks berbahasa Indonesia ({ratio:.2f})")
        elif ratio >= 0.03:
            pts += 1
            sig.append(f"teks sebagian Indonesia ({ratio:.2f})")
    if BANK_RE.search(text):
        pts += 2
        sig.append("bank/e-wallet/Rp")
    if PHONE_RE.search(html):
        pts += 1
        sig.append("nomor HP Indonesia")
    if country == "ID":
        pts += 2
        sig.append("IP berlokasi ID (APNIC RDAP)")
    return pts, sig


# ----------------------------------------------------------------------------
# Analisis satu domain
# ----------------------------------------------------------------------------
def analyze(host, hint_url, args):
    res = {"host": host, "bucket": "invalid", "reason": "", "category": "", "score": 0,
           "id_points": 0, "id_signals": [], "ips": [], "country": "", "title": "",
           "final_url": "", "status": None, "ids": {}, "favicon": "", "evidence": "",
           "redirect_hosts": [], "matched": []}

    ips = [ip for ip in resolve(host) if is_public(ip)]
    if not ips:
        res["reason"] = "DNS tidak ter-resolve / IP non-publik"
        return res
    res["ips"] = ips
    res["country"] = ip_country(ips[0])

    r, body, err = fetch(host, args.timeout, hint_url)
    if r is None:
        res["reason"] = f"tidak dapat diakses ({err})"
        return res

    res["status"] = r.status_code
    res["final_url"] = r.url
    final_host = (urlparse(r.url).hostname or "").lower()
    chain = [urlparse(h.url).hostname for h in r.history] + [final_host]
    res["redirect_hosts"] = sorted({norm_host(c) for c in chain if c and norm_host(c) and norm_host(c) != host})

    if any(m in final_host for m in BLOCK_PAGE_MARKERS):
        res["reason"] = "sudah diblokir (dialihkan ke halaman Internet Positif)"
        return res

    html = decode_body(r, body)
    low = html.lower()
    tm = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    title = re.sub(r"\s+", " ", htmllib.unescape(tm.group(1))).strip()[:150] if tm else ""
    res["title"] = title
    text = html_to_text(html)

    if "internet positif" in low or "situs ini diblokir" in low:
        res["reason"] = "sudah diblokir (halaman pemblokiran terdeteksi)"
        return res

    waf = any(m in low for m in WAF_MARKERS)
    host_has_kw = any(k in host for k in DEFAULT_KEYWORDS)
    if r.status_code in (403, 429, 503) and waf:
        if host_has_kw:
            res["bucket"], res["reason"] = "review", "terproteksi WAF/Cloudflare, nama domain mencurigakan - tinjau manual (browser)"
        else:
            res["reason"] = "terproteksi WAF/Cloudflare, tidak bisa dianalisis otomatis"
        return res
    if r.status_code >= 400:
        res["reason"] = f"HTTP {r.status_code}"
        return res
    if len(text) < 120 or any(m in low for m in PARKED_MARKERS):
        if host_has_kw and len(text) < 120:
            res["bucket"], res["reason"] = "review", "halaman hampir kosong (kemungkinan dirender JS) - gunakan --screenshot / tinjau manual"
        else:
            res["reason"] = "parkir / kosong"
        return res

    cat, score, matched = classify(title, text)
    res.update({"category": cat or "", "score": score, "matched": matched})
    pts, sig = indo_points(host, html, text, res["country"])
    res["id_points"], res["id_signals"] = pts, sig

    if not cat or score < args.min_score:
        res["reason"] = f"konten tidak terindikasi ilegal (skor {score} < {args.min_score})"
        return res
    if pts < args.min_id:
        res["reason"] = f"terindikasi {cat} tetapi bukan situs Indonesia (skor ID {pts} < {args.min_id})"
        return res

    # Identitas bersama untuk clustering
    res["ids"] = {
        "ga": sorted(set(GA_RE.findall(html))),
        "wa": sorted({n.lstrip("+") for n in WA_RE.findall(html)}),
        "tg": sorted({t.lower() for t in TG_RE.findall(html) if t.lower() not in ("share", "joinchat")}),
    }
    res["favicon"] = get_favicon_hash(r.url, html)

    if host.endswith(GOV_EDU_SUFFIX):
        res["bucket"], res["reason"] = "review", "domain pemerintah/pendidikan - kemungkinan situs sah yang diretas (SEO poisoning); laporkan ke pemilik situs & BSSN, bukan takedown domain"
    elif cat.startswith("pinjol"):
        res["bucket"], res["reason"] = "review", "pinjol: cek dulu izin di OJK sebelum dilaporkan"
    else:
        res["bucket"], res["reason"] = "valid", "hidup + terindikasi ilegal + asal Indonesia"

    # Simpan bukti
    try:
        edir = os.path.join(args.evidence_dir, host)
        os.makedirs(edir, exist_ok=True)
        with open(os.path.join(edir, "page.html"), "wb") as f:
            f.write(body)
        meta = {"host": host, "url": r.url, "status": r.status_code,
                "fetched_at_utc": dt.datetime.utcnow().isoformat() + "Z",
                "sha256": hashlib.sha256(body).hexdigest(), "ips": ips,
                "ip_country": res["country"], "headers": dict(r.headers),
                "redirect_chain": [h.url for h in r.history] + [r.url],
                "category": cat, "score": score, "matched": matched,
                "id_signals": sig, "ids": res["ids"], "favicon_hash": res["favicon"]}
        with open(os.path.join(edir, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
        res["evidence"] = edir
    except OSError as e:
        log(f"gagal simpan bukti {host}: {e}")
    return res


def analyze_many(cands, args):
    results = {}
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(analyze, h, hint, args): h for h, hint in cands.items()}
        done = 0
        for fut in cf.as_completed(futs):
            h = futs[fut]
            try:
                results[h] = fut.result()
            except Exception as e:
                results[h] = {"host": h, "bucket": "invalid", "reason": f"error internal: {type(e).__name__}",
                              "category": "", "score": 0, "id_points": 0, "ips": [], "country": "",
                              "title": "", "final_url": "", "ids": {}, "favicon": "", "evidence": "",
                              "redirect_hosts": [], "id_signals": [], "matched": [], "status": None}
            done += 1
            if done % 25 == 0 or done == len(futs):
                log(f"analisis {done}/{len(futs)}")
    return results


# ----------------------------------------------------------------------------
# Pivot (infrastructure pivoting)
# ----------------------------------------------------------------------------
def pivot(valid_results, urlscan_key, shodan_key):
    new = {}
    headers = {"API-Key": urlscan_key} if urlscan_key else {}
    seen_ip, seen_fav = set(), set()
    for res in valid_results:
        for rh in res.get("redirect_hosts", []):          # domain tujuan redirect
            new.setdefault(rh, None)
        # Pivot IP hanya jika IP berlokasi ID (menghindari IP CDN bersama)
        for ip in res.get("ips", [])[:1]:
            if res.get("country") == "ID" and ip not in seen_ip:
                seen_ip.add(ip)
                try:
                    r = SESSION.get("https://urlscan.io/api/v1/search/",
                                    params={"q": f'page.ip:"{ip}"', "size": 100}, headers=headers, timeout=30)
                    if r.status_code == 200:
                        for it in r.json().get("results", []):
                            h = norm_host(it.get("page", {}).get("domain", ""))
                            if h:
                                new.setdefault(h, None)
                except Exception:
                    pass
                time.sleep(2)
        fav = res.get("favicon")
        if shodan_key and fav and fav not in seen_fav:
            seen_fav.add(fav)
            try:
                r = SESSION.get("https://api.shodan.io/shodan/host/search",
                                params={"key": shodan_key, "query": f"http.favicon.hash:{fav}"}, timeout=40)
                if r.status_code == 200:
                    for m in r.json().get("matches", []):
                        for hn in (m.get("hostnames") or []) + (m.get("domains") or []):
                            h = norm_host(hn)
                            if h:
                                new.setdefault(h, None)
            except Exception:
                pass
            time.sleep(1)
    log(f"pivot menghasilkan {len(new)} kandidat baru")
    return new


# ----------------------------------------------------------------------------
# Clustering jaringan operator
# ----------------------------------------------------------------------------
def build_clusters(results):
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        parent[find(a)] = find(b)

    key_hosts = defaultdict(list)
    for res in results:
        h = res["host"]
        find(h)
        for g in res["ids"].get("ga", []):
            key_hosts[f"GA:{g}"].append(h)
        for w in res["ids"].get("wa", []):
            key_hosts[f"WA:{w}"].append(h)
        for t in res["ids"].get("tg", []):
            key_hosts[f"TG:{t}"].append(h)
        if res.get("favicon"):
            key_hosts[f"FAV:{res['favicon']}"].append(h)
        for rh in res.get("redirect_hosts", []):
            key_hosts[f"REDIR:{rh}"].append(h)
        if res.get("country") == "ID" and res.get("ips"):
            key_hosts[f"IP:{res['ips'][0]}"].append(h)

    for hosts in key_hosts.values():
        for other in hosts[1:]:
            union(hosts[0], other)

    groups = defaultdict(list)
    for res in results:
        groups[find(res["host"])].append(res["host"])
    clusters = []
    for members in groups.values():
        if len(members) < 2:
            continue
        shared = sorted(k for k, hs in key_hosts.items() if len(set(hs) & set(members)) >= 2)
        clusters.append((sorted(members), shared))
    clusters.sort(key=lambda c: -len(c[0]))
    return clusters


# ----------------------------------------------------------------------------
# Screenshot (opsional)
# ----------------------------------------------------------------------------
def take_screenshots(results, evidence_dir):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        log("Playwright belum terpasang, screenshot dilewati (pip install playwright && playwright install chromium)")
        return
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900})
        for res in results:
            url = res.get("final_url") or f"http://{res['host']}/"
            page = ctx.new_page()
            try:
                page.goto(url, timeout=25000, wait_until="load")
                d = os.path.join(evidence_dir, res["host"])
                os.makedirs(d, exist_ok=True)
                page.screenshot(path=os.path.join(d, "screenshot.png"), full_page=False)
            except Exception as e:
                log(f"screenshot gagal {res['host']}: {type(e).__name__}")
            finally:
                page.close()
        browser.close()


# ----------------------------------------------------------------------------
# Laporan
# ----------------------------------------------------------------------------
def write_report(path, all_results, clusters, args):
    valid = sorted((r for r in all_results if r["bucket"] == "valid"), key=lambda r: -r["score"])
    review = sorted((r for r in all_results if r["bucket"] == "review"), key=lambda r: -r["score"])
    invalid = sorted((r for r in all_results if r["bucket"] == "invalid"), key=lambda r: r["host"])
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with open(path, "w", encoding="utf-8") as f:
        w = f.write
        w(f"# hunter.py - hasil hunting situs ilegal Indonesia\n# dibuat   : {now}\n")
        w(f"# total    : {len(all_results)} domain dianalisis | VALID {len(valid)} | "
          f"TINJAU MANUAL {len(review)} | TIDAK VALID {len(invalid)}\n")
        w("# catatan  : hasil otomatis = bahan tinjauan. Verifikasi manual (buka halaman/screenshot) sebelum melapor.\n\n")

        w("=" * 78 + "\n[1] DAFTAR URL VALID (hidup + terindikasi ilegal + asal Indonesia)\n" + "=" * 78 + "\n")
        for r in valid:
            w(f"{r['final_url'] or 'http://' + r['host']}\n")

        w("\n" + "=" * 78 + "\n[2] DETAIL VALID\n" + "=" * 78 + "\n")
        w("domain | kategori | skor | skor_ID | negara_IP | IP | judul | bukti\n")
        for r in valid:
            w(f"{r['host']} | {r['category']} | {r['score']} | {r['id_points']} | {r['country'] or '-'} | "
              f"{','.join(r['ips'][:2])} | {r['title']} | {r['evidence']}\n")
            w(f"    kata kunci: {', '.join(r['matched'])}\n")
            w(f"    sinyal Indonesia: {', '.join(r['id_signals'])}\n")

        w("\n" + "=" * 78 + "\n[3] PERLU TINJAUAN MANUAL\n" + "=" * 78 + "\n")
        for r in review:
            w(f"{r['host']} | {r['category'] or '-'} | skor {r['score']} | {r['reason']}\n")

        w("\n" + "=" * 78 + "\n[4] KLASTER JARINGAN OPERATOR (prioritaskan klaster terbesar)\n" + "=" * 78 + "\n")
        if not clusters:
            w("(tidak ada klaster)\n")
        for i, (members, shared) in enumerate(clusters, 1):
            w(f"Klaster {i}: {len(members)} domain\n    anggota : {', '.join(members)}\n")
            w(f"    pengait : {', '.join(shared[:10])}\n")

        w("\n" + "=" * 78 + "\n[5] TIDAK VALID (domain | alasan)\n" + "=" * 78 + "\n")
        for r in invalid:
            w(f"{r['host']} | {r['reason']}\n")
    log(f"laporan ditulis ke {path}")


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def parse_args():
    ap = argparse.ArgumentParser(description="Hunter situs ilegal Indonesia (OSINT pasif) untuk Komdigi")
    ap.add_argument("--keywords", nargs="+", default=DEFAULT_KEYWORDS, help="kata kunci untuk crt.sh/urlscan/filter NRD")
    ap.add_argument("--dork", action="append", default=[], help="dork tambahan untuk Google CSE (bisa diulang)")
    ap.add_argument("--seeds", help="file berisi domain/URL kandidat (satu per baris)")
    ap.add_argument("--nrd-file", help="feed newly registered domains; disaring dengan --keywords")
    ap.add_argument("--blocked-file", help="daftar domain yang sudah diblokir (dilewati)")
    ap.add_argument("--out", default="result.txt")
    ap.add_argument("--evidence-dir", default="evidence")
    ap.add_argument("--workers", type=int, default=20)
    ap.add_argument("--timeout", type=int, default=12)
    ap.add_argument("--depth", type=int, default=1, help="jumlah putaran pivot (0 = tanpa pivot)")
    ap.add_argument("--min-score", type=int, default=8, help="skor minimal klasifikasi ilegal")
    ap.add_argument("--min-id", type=int, default=3, help="skor minimal 'asal Indonesia'")
    ap.add_argument("--max-per-keyword", type=int, default=300)
    ap.add_argument("--max-domains", type=int, default=5000)
    ap.add_argument("--no-crtsh", action="store_true")
    ap.add_argument("--no-urlscan", action="store_true")
    ap.add_argument("--screenshot", action="store_true", help="ambil screenshot untuk domain valid (butuh playwright)")
    return ap.parse_args()


def main():
    args = parse_args()
    urlscan_key = os.getenv("URLSCAN_API_KEY", "")
    shodan_key = os.getenv("SHODAN_API_KEY", "")
    kws = [k.lower() for k in args.keywords]

    blocked = set()
    if args.blocked_file:
        blocked = set(src_file(args.blocked_file).keys())

    cands = {}
    if not args.no_crtsh:
        cands.update(src_crtsh(kws, args.max_per_keyword))
    if not args.no_urlscan:
        cands.update(src_urlscan(kws, urlscan_key))
    for h, u in src_google(DEFAULT_DORKS + args.dork, os.getenv("GOOGLE_API_KEY"), os.getenv("GOOGLE_CX")).items():
        cands.setdefault(h, u)
    if args.seeds:
        cands.update(src_file(args.seeds))
    if args.nrd_file:
        cands.update(src_file(args.nrd_file, keywords=kws))

    cands = {h: u for h, u in cands.items() if h not in blocked}
    if len(cands) > args.max_domains:
        log(f"kandidat dibatasi {args.max_domains} dari {len(cands)}")
        cands = dict(list(cands.items())[:args.max_domains])
    log(f"total kandidat awal: {len(cands)}")

    all_results = {}
    try:
        for rnd in range(args.depth + 1):
            todo = {h: u for h, u in cands.items() if h not in all_results and h not in blocked}
            if not todo:
                break
            log(f"putaran {rnd}: menganalisis {len(todo)} domain")
            all_results.update(analyze_many(todo, args))
            if rnd == args.depth:
                break
            confirmed = [r for r in all_results.values() if r["bucket"] == "valid"]
            if not confirmed:
                break
            for h, u in pivot(confirmed, urlscan_key, shodan_key).items():
                if h not in blocked:
                    cands.setdefault(h, u)
    except KeyboardInterrupt:
        log("dihentikan pengguna, menulis hasil sementara...")

    results = list(all_results.values())
    shown = [r for r in results if r["bucket"] in ("valid", "review")]
    if args.screenshot:
        take_screenshots(shown, args.evidence_dir)
    clusters = build_clusters([r for r in results if r["bucket"] == "valid"])
    write_report(args.out, results, clusters, args)

    v = sum(r["bucket"] == "valid" for r in results)
    rv = sum(r["bucket"] == "review" for r in results)
    log(f"selesai: valid={v} tinjau-manual={rv} tidak-valid={len(results) - v - rv}")


# ===== BAGIAN 2: daemon realtime =====
import argparse
import datetime as dt
import json
import os
import queue
import re
import signal
import sqlite3
import sys
import threading
import time
from collections import Counter

H = sys.modules[__name__]   # modul analisis (bagian atas file ini)

BRAND_RE = re.compile(r"^[a-z]{3,14}\d{2,3}\.(?:site|shop|top|xyz|online|click|live|vip|fun|store|icu|cfd|sbs|club|pro|lol|link|cc)$")
NOISE_HOSTS = ("googleapis", "gstatic", "google", "cloudflare", "jsdelivr", "cdnjs", "bootstrapcdn",
               "fontawesome", "jquery", "w3.org", "schema.org", "gravatar", "wp.com", "wordpress",
               "facebook", "twitter", "instagram", "youtube", "tiktok", "whatsapp", "telegram",
               "apple.com", "microsoft", "amazon", "unpkg", "polyfill", "sentry", "gtag", "doubleclick")
URL_RE = re.compile(r"https?://([a-z0-9][a-z0-9.-]{2,60}\.[a-z]{2,24})", re.I)


def ts():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"[{ts()}] {msg}", file=sys.stderr, flush=True)


def blank(host, reason):
    return {"host": host, "bucket": "invalid", "reason": reason, "category": "", "score": 0,
            "id_points": 0, "id_signals": [], "ips": [], "country": "", "title": "", "final_url": "",
            "status": None, "ids": {}, "favicon": "", "evidence": "", "redirect_hosts": [], "matched": []}


# ----------------------------------------------------------------------------
# State bersama
# ----------------------------------------------------------------------------
class State:
    def __init__(self, args):
        self.args = args
        self.q = queue.Queue(maxsize=50000)
        self.pivotq = queue.Queue(maxsize=2000)
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.dblock = threading.Lock()
        self.fileloc = threading.Lock()
        self.stats = Counter()
        self.started = time.time()
        self.keywords = [k.lower() for k in args.keywords]
        self.brands = Counter()
        self.blocked = set()
        self.urlscan_key = os.getenv("URLSCAN_API_KEY", "")
        self.shodan_key = os.getenv("SHODAN_API_KEY", "")

        self.db = sqlite3.connect(args.db, check_same_thread=False)
        self.db.execute("""CREATE TABLE IF NOT EXISTS domains(
            host TEXT PRIMARY KEY, bucket TEXT, reason TEXT, category TEXT, score INT,
            first_seen TEXT, last_checked REAL, tries INT DEFAULT 1, source TEXT, data TEXT)""")
        self.db.commit()
        self.seen = {r[0] for r in self.db.execute("SELECT host FROM domains")}
        if args.blocked_file:
            self.blocked = set(H.src_file(args.blocked_file).keys())
        log(f"state.db: {len(self.seen)} domain sudah pernah diperiksa")

    def enqueue(self, host, hint=None, source="?"):
        if not host or self.stop.is_set():
            return False
        with self.lock:
            if host in self.seen or host in self.blocked:
                return False
            self.seen.add(host)
        try:
            self.q.put_nowait((host, hint, source))
            self.stats["masuk_antrian"] += 1
            return True
        except queue.Full:
            with self.lock:
                self.seen.discard(host)
            return False

    def append(self, path, line):
        with self.fileloc:
            with open(path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()


# ----------------------------------------------------------------------------
# Pemrosesan hasil analisis (REALTIME)
# ----------------------------------------------------------------------------
def extract_outlinks(S, res):
    path = os.path.join(S.args.evidence_dir, res["host"], "page.html")
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            html = f.read()
    except OSError:
        return []
    out = []
    for m in URL_RE.finditer(html):
        raw = m.group(1).lower()
        if any(n in raw for n in NOISE_HOSTS):
            continue
        h = H.norm_host(raw)
        if h and h != res["host"] and h not in out:
            out.append(h)
        if len(out) >= S.args.max_outlinks:
            break
    return out


def expand_from_valid(S, res):
    host = res["host"]
    for rh in res.get("redirect_hosts", []):
        S.enqueue(rh, None, f"redirect:{host}")
    for oh in extract_outlinks(S, res):
        S.enqueue(oh, None, f"outlink:{host}")
    # ekspansi kata kunci dari "merek" (huruf sebelum angka), min. 2 domain valid berbeda
    m = re.match(r"^([a-z]{5,14})\d{2,4}", host)
    if m:
        b = m.group(1)
        with S.lock:
            S.brands[b] += 1
            if S.brands[b] >= 2 and b not in S.keywords and len(S.keywords) < 60:
                S.keywords.append(b)
                log(f"kata kunci baru dari merek berulang: '{b}'")
    try:
        S.pivotq.put_nowait(res)
    except queue.Full:
        pass


def handle_result(S, res, source):
    bucket, host = res["bucket"], res["host"]
    S.stats["dianalisis"] += 1
    S.stats[bucket] += 1
    with S.dblock:
        S.db.execute(
            """INSERT INTO domains(host,bucket,reason,category,score,first_seen,last_checked,tries,source,data)
               VALUES(?,?,?,?,?,?,?,1,?,?)
               ON CONFLICT(host) DO UPDATE SET bucket=excluded.bucket, reason=excluded.reason,
                 category=excluded.category, score=excluded.score, last_checked=excluded.last_checked,
                 tries=tries+1, data=excluded.data""",
            (host, bucket, res["reason"], res["category"], res["score"], ts(), time.time(),
             source, json.dumps(res, default=str)))
        S.db.commit()

    a = S.args
    url = res.get("final_url") or f"http://{host}/"
    if bucket == "valid":
        S.append(a.out,
                 f"[{ts()}] VALID | {url} | kategori={res['category']} | skor={res['score']} | "
                 f"skorID={res['id_points']} | negaraIP={res['country'] or '-'} | ip={','.join(res['ips'][:2])} | "
                 f"judul={res['title']} | kata={','.join(res['matched'][:5])} | bukti={res['evidence']} | sumber={source}")
        S.append(a.valid_urls, url)
        print(f"[+] VALID  {url}  ({res['category']}, skor {res['score']}) <- {source}", flush=True)
        expand_from_valid(S, res)
    elif bucket == "review":
        S.append(a.review_out, f"[{ts()}] REVIEW | {host} | {res['category'] or '-'} | skor={res['score']} | {res['reason']} | sumber={source}")
        print(f"[?] REVIEW {host}  ({res['reason'][:60]})", flush=True)
    elif a.log_invalid:
        S.append(a.invalid_log, f"[{ts()}] {host} | {res['reason']}")


def worker(S):
    while not S.stop.is_set():
        try:
            host, hint, source = S.q.get(timeout=1)
        except queue.Empty:
            continue
        try:
            res = H.analyze(host, hint, S.args)
        except Exception as e:
            res = blank(host, f"error internal: {type(e).__name__}")
        try:
            handle_result(S, res, source)
        except Exception as e:
            log(f"gagal memproses hasil {host}: {e}")


def pivot_worker(S):
    while not S.stop.is_set():
        try:
            res = S.pivotq.get(timeout=1)
        except queue.Empty:
            continue
        try:
            for h, u in H.pivot([res], S.urlscan_key, S.shodan_key).items():
                S.enqueue(h, u, f"pivot:{res['host']}")
        except Exception as e:
            log(f"pivot error: {e}")


# ----------------------------------------------------------------------------
# Produsen: pollers berkala
# ----------------------------------------------------------------------------
def every(S, name, interval, fn):
    def run():
        while not S.stop.is_set():
            try:
                fn(S)
            except Exception as e:
                log(f"[{name}] error: {type(e).__name__}: {e}")
            S.stop.wait(interval)
    t = threading.Thread(target=run, name=name, daemon=True)
    t.start()
    return t


def crtsh_recent(kw, n):
    for attempt in range(2):
        try:
            r = H.SESSION.get("https://crt.sh/", timeout=90, params={
                "q": f"%{kw}%", "output": "json", "exclude": "expired", "deduplicate": "Y"})
            if r.status_code == 200:
                rows = r.json()
                rows.sort(key=lambda x: x.get("id", 0), reverse=True)   # sertifikat terbaru dulu
                out = []
                for row in rows[: n * 3]:
                    for name in str(row.get("name_value", "")).split("\n"):
                        h = H.norm_host(name)
                        if h and h not in out:
                            out.append(h)
                return out[:n]
        except Exception:
            pass
        time.sleep(5)
    return []


def poll_crtsh(S):
    for kw in list(S.keywords):
        if S.stop.is_set():
            return
        hosts = crtsh_recent(kw, S.args.max_per_keyword)
        new = sum(S.enqueue(h, None, f"crt.sh:{kw}") for h in hosts)
        log(f"crt.sh '{kw}': {len(hosts)} domain, {new} baru")
        S.stop.wait(3)


def poll_urlscan(S):
    headers = {"API-Key": S.urlscan_key} if S.urlscan_key else {}
    for kw in list(S.keywords):
        if S.stop.is_set():
            return
        try:
            r = H.SESSION.get("https://urlscan.io/api/v1/search/", headers=headers, timeout=30, params={
                "q": f'page.country:ID AND page.title:"{kw}" AND date:>now-2d', "size": 100})
            if r.status_code == 200:
                new = 0
                for it in r.json().get("results", []):
                    h = H.norm_host(it.get("page", {}).get("domain", ""))
                    new += S.enqueue(h, None, f"urlscan:{kw}") if h else 0
                log(f"urlscan '{kw}': {new} baru")
            else:
                log(f"urlscan '{kw}': HTTP {r.status_code}")
        except Exception as e:
            log(f"urlscan error: {e}")
        S.stop.wait(3)


def poll_google(S):
    key, cx = os.getenv("GOOGLE_API_KEY"), os.getenv("GOOGLE_CX")
    if not (key and cx):
        return
    found = H.src_google(H.DEFAULT_DORKS + S.args.dork, key, cx)
    new = sum(S.enqueue(h, u, "google-dork") for h, u in found.items())
    log(f"google dork: {new} baru")


_file_mtimes = {}


def poll_files(S):
    for path, filt in ((S.args.seeds, False), (S.args.nrd_file, True)):
        if not path or not os.path.exists(path):
            continue
        mt = os.path.getmtime(path)
        if _file_mtimes.get(path) == mt:
            continue
        _file_mtimes[path] = mt
        found = H.src_file(path, keywords=S.keywords if filt else None)
        new = sum(S.enqueue(h, u, f"file:{os.path.basename(path)}") for h, u in found.items())
        log(f"{path}: {new} baru")


def suspicious(S, d):
    return bool(BRAND_RE.match(d)) or any(k in d for k in S.keywords if len(k) >= 4)


def run_certstream(S):
    try:
        import certstream
    except ImportError:
        log("certstream tidak terpasang (pip install certstream) - sumber real-time dilewati")
        return

    def cb(message, context):
        if message.get("message_type") != "certificate_update":
            return
        for d in message["data"]["leaf_cert"].get("all_domains", []):
            h = H.norm_host(d)
            if h and suspicious(S, h):
                S.enqueue(h, None, "certstream")

    while not S.stop.is_set():
        try:
            log(f"certstream terhubung ke {S.args.certstream_url}")
            certstream.listen_for_events(cb, url=S.args.certstream_url)
        except Exception as e:
            log(f"certstream terputus ({type(e).__name__}), mencoba lagi 15 dtk")
        S.stop.wait(15)


def recheck(S):
    cutoff = time.time() - S.args.recheck_hours * 3600
    with S.dblock:
        rows = S.db.execute(
            """SELECT host FROM domains WHERE bucket='invalid' AND tries<? AND last_checked<?
               AND (reason LIKE 'DNS%' OR reason LIKE 'tidak dapat diakses%' OR reason LIKE 'HTTP 5%'
                    OR reason LIKE 'terproteksi%' OR reason LIKE 'parkir%') LIMIT 500""",
            (S.args.max_tries, cutoff)).fetchall()
    n = 0
    for (h,) in rows:
        with S.lock:
            S.seen.discard(h)
        n += S.enqueue(h, None, "recheck")
    if n:
        log(f"recheck: {n} domain dijadwalkan ulang")


def write_clusters(S):
    with S.dblock:
        rows = S.db.execute("SELECT data FROM domains WHERE bucket='valid'").fetchall()
    results = [json.loads(r[0]) for r in rows]
    clusters = H.build_clusters(results)
    with S.fileloc:
        with open(S.args.clusters, "w", encoding="utf-8") as f:
            f.write(f"# klaster jaringan operator - diperbarui {ts()} - {len(results)} domain valid\n")
            for i, (members, shared) in enumerate(clusters, 1):
                f.write(f"Klaster {i}: {len(members)} domain\n  anggota: {', '.join(members)}\n  pengait: {', '.join(shared[:10])}\n")


def print_stats(S):
    up = int(time.time() - S.started)
    n = S.stats["dianalisis"]
    rate = n / max(up / 60, 0.01)
    log(f"[stat] up={up // 3600}j{up % 3600 // 60:02d}m antrian={S.q.qsize()} dianalisis={n} "
        f"valid={S.stats['valid']} review={S.stats['review']} invalid={S.stats['invalid']} "
        f"({rate:.1f}/menit) kata_kunci={len(S.keywords)}")


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def parse_args():
    ap = argparse.ArgumentParser(description="hunter_live - daemon hunting situs ilegal Indonesia (OSINT pasif)")
    ap.add_argument("--keywords", nargs="+", default=H.DEFAULT_KEYWORDS)
    ap.add_argument("--dork", action="append", default=[])
    ap.add_argument("--seeds")
    ap.add_argument("--nrd-file")
    ap.add_argument("--blocked-file")
    ap.add_argument("--out", default="result.txt")
    ap.add_argument("--valid-urls", default="valid_urls.txt")
    ap.add_argument("--review-out", default="review.txt")
    ap.add_argument("--invalid-log", default="invalid.log")
    ap.add_argument("--no-invalid-log", dest="log_invalid", action="store_false")
    ap.add_argument("--clusters", default="clusters.txt")
    ap.add_argument("--evidence-dir", default="evidence")
    ap.add_argument("--db", default="state.db")
    ap.add_argument("--workers", type=int, default=30)
    ap.add_argument("--timeout", type=int, default=12)
    ap.add_argument("--min-score", type=int, default=8)
    ap.add_argument("--min-id", type=int, default=3)
    ap.add_argument("--max-per-keyword", type=int, default=200)
    ap.add_argument("--max-outlinks", type=int, default=40)
    ap.add_argument("--crtsh-interval", type=int, default=900)
    ap.add_argument("--urlscan-interval", type=int, default=900)
    ap.add_argument("--google-interval", type=int, default=21600)
    ap.add_argument("--file-interval", type=int, default=120)
    ap.add_argument("--recheck-hours", type=int, default=24)
    ap.add_argument("--max-tries", type=int, default=3)
    ap.add_argument("--certstream-url", default="wss://certstream.calidog.io")
    ap.add_argument("--no-certstream", action="store_true")
    ap.add_argument("--no-crtsh", action="store_true")
    ap.add_argument("--no-urlscan", action="store_true")
    return ap.parse_args()


def main():
    args = parse_args()
    S = State(args)
    signal.signal(signal.SIGTERM, lambda *a: S.stop.set())

    if not os.path.exists(args.out):
        S.append(args.out, f"# hunter_live - situs VALID (hidup + terindikasi ilegal + asal Indonesia) - mulai {ts()}")

    for i in range(args.workers):
        threading.Thread(target=worker, args=(S,), name=f"worker-{i}", daemon=True).start()
    threading.Thread(target=pivot_worker, args=(S,), name="pivot", daemon=True).start()

    if not args.no_certstream:
        threading.Thread(target=run_certstream, args=(S,), name="certstream", daemon=True).start()
    if not args.no_crtsh:
        every(S, "crtsh", args.crtsh_interval, poll_crtsh)
    if not args.no_urlscan:
        every(S, "urlscan", args.urlscan_interval, poll_urlscan)
    every(S, "google", args.google_interval, poll_google)
    every(S, "files", args.file_interval, poll_files)
    every(S, "recheck", 3600, recheck)
    every(S, "clusters", 1800, write_clusters)
    every(S, "stats", 60, print_stats)

    log(f"hunter_live berjalan ({args.workers} worker). Hasil valid -> {args.out}. Tekan Ctrl+C untuk berhenti.")
    try:
        while not S.stop.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        log("menghentikan...")
        S.stop.set()
    time.sleep(2)
    try:
        write_clusters(S)
    except Exception:
        pass
    print_stats(S)
    S.db.close()


if __name__ == "__main__":
    main()
