#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
judol_pipeline.py - Implementasi blueprint "pre-staging" anti-judol (OSINT PASIF, satu file).

TEKNIK DALAM BLUEPRINT -> BAGIAN KODE
  1. CT real-time (certstream-server-go) + histori crt.sh 30 hari + regex kamus ID/angka/TLD murah
                                                        -> src_certstream, src_crtsh, ct_match
  2. Infrastructure pivoting (favicon mmh3, GA/GTM, Tawk.to/LiveChat, Shodan/Censys/urlscan/
     SecurityTrails)                                    -> extract_ids, pivot_row, pv_*
  3. Compromised site harvesting (dork .go.id/.ac.id/.sch.id/inurl:amp) + path multiplier,
     UA browser normal (TANPA spoof Googlebot)          -> src_google, path_multiplier, UA_DESKTOP
  4. Bio-link / redirect graph crawling (heylink, linktr.ee, taplink, s.id; 301/302, meta-refresh,
     window.location, headless opsional) + subdomain (subfinder bila ada, crt.sh, prefiks fungsional)
     + mirror TLD/angka                                 -> crawl_biolink, trace_final, expand_*
  5. Filtrasi 3 lapis:
       L1 DNS resolver publik (1.1.1.1/8.8.8.8) + probe HTTP (200, final URL, redirect)
       L2 ekstraksi HTML + dedup SimHash DOM + parkir/catch-all/wildcard
       L3 klasifikasi AI Router teks (auto-approve >= 88) + VLM screenshot untuk borderline 50-87
       (tanpa AI Router tetap jalan memakai klasifikasi heuristik)
                                                        -> layer1, layer2, layer3, ai_*
  6. Database anti-duplikat: norm_key UNIQUE, tier 1=S/2=A/3=B, status QUEUED/CLAIMED/SUBMITTED/
     REJECTED, claim atomik (BEGIN IMMEDIATE)           -> class DB
  7. Normalizer persis aturan panitia                   -> normalize_imphnen_url
  8. Batch 20 link -> clipboard -> jeda 3,2 dtk (TANPA auto-submit)  -> cmd_batch
  9. API tim sederhana (stdlib)                         -> cmd_serve
 10. Re-validasi stok sebelum hari-H                    -> cmd_revalidate

INSTALASI
  pip install requests dnspython mmh3 certstream pyperclip playwright && playwright install chromium
  (hanya 'requests' yang wajib; sisanya opsional dan terdeteksi otomatis)

PENGGUNAAN
  python judol_pipeline.py run                      # semua: harvest + validasi + pivot/ekspansi (24/7)
  python judol_pipeline.py add seeds.txt --tier 2   # impor kandidat dari file
  python judol_pipeline.py stats
  python judol_pipeline.py revalidate               # H-1: buang yang baru mati/diblokir
  python judol_pipeline.py batch                    # operator submit (clipboard + timer)
  python judol_pipeline.py serve --port 8000        # API antrean untuk tim
  python judol_pipeline.py reject ditolak.txt       # tandai link yang ditolak panitia

ENV OPSIONAL
  AI_ROUTER_URL (endpoint chat-completions OpenAI-compatible), AI_ROUTER_KEY, AI_TEXT_MODEL, AI_VLM_MODEL
  SHODAN_API_KEY, URLSCAN_API_KEY, CENSYS_API_ID, CENSYS_API_SECRET, SECURITYTRAILS_API_KEY
  GOOGLE_API_KEY, GOOGLE_CX, TEAM_TOKEN

Semua pengambilan data PASIF: hanya GET halaman publik; tidak login, tidak deposit, tidak menguji celah,
tidak ada bot auto-submit. Hasil adalah bahan tinjauan: verifikasi sampel manual sebelum disetor.
"""
import argparse
import base64
import codecs
import datetime as dt
import hashlib
import html as htmllib
import ipaddress
import json
import os
import queue
import random
import re
import shutil
import signal
import socket
import sqlite3
import string
import subprocess
import sys
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, urljoin, parse_qs

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    sys.exit("Modul 'requests' belum terpasang: pip install requests")
try:
    import dns.resolver as DNSRES
except ImportError:
    DNSRES = None
try:
    import mmh3
except ImportError:
    mmh3 = None

# ============================================================================
# Konfigurasi & kamus
# ============================================================================
UA_DESKTOP = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/124.0 Safari/537.36")
UA_MOBILE = ("Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/124.0 Mobile Safari/537.36")
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": UA_DESKTOP, "Accept-Language": "id-ID,id;q=0.9,en;q=0.7"})
RESOLVERS = ["1.1.1.1", "8.8.8.8"]

ROOTS = ["slot", "gacor", "maxwin", "toto", "togel", "rtp", "zeus", "olympus", "scatter", "mpo",
         "idn", "sbobet", "hoki", "cuan", "jp", "depo", "wd"]
NUMS = ["88", "77", "99", "138", "188", "303", "365", "777"]
CHEAP_TLDS = ["xyz", "site", "pro", "top", "vip", "live", "store", "fun", "cc", "online", "shop",
              "click", "icu", "cfd", "sbs", "club", "lol", "link"]
MIRROR_TLDS = CHEAP_TLDS + ["com", "net", "org", "info", "biz", "id", "co", "me"]
FUNC_SUBS = ["m", "amp", "rtp", "daftar", "login", "link", "slot", "promo", "wap", "apk", "app", "live", "vip"]
GOV_EDU = (".go.id", ".ac.id", ".sch.id", ".desa.id", ".mil.id")
SECOND_LEVEL = {"co.id", "or.id", "web.id", "ac.id", "go.id", "sch.id", "my.id", "biz.id", "net.id",
                "mil.id", "desa.id", "ponpes.id", "co.uk", "com.au", "com.sg", "com.my"}
BIOLINK_HOSTS = ("heylink.me", "linktr.ee", "taplink.cc", "s.id", "linkin.bio", "bio.link", "lynk.id")
SHORTENERS = ("s.id", "bit.ly", "cutt.ly", "tinyurl.com", "rebrand.ly", "shorturl.at", "t.ly", "is.gd", "rb.gy")
NOISE = ("google.", "gstatic", "googleapis", "cloudflare", "jsdelivr", "cdnjs", "bootstrapcdn", "fontawesome",
         "jquery", "w3.org", "schema.org", "gravatar", "wp.com", "wordpress.", "blogspot.", "github.io",
         "facebook.", "fb.com", "twitter.", "x.com", "instagram.", "youtube.", "youtu.be", "tiktok.",
         "whatsapp.", "wa.me", "t.me", "telegram.", "apple.com", "microsoft.", "amazon", "unpkg",
         "sentry", "doubleclick", "tawk.to", "livechatinc", "wikipedia.", "linkedin.", "pinterest.",
         "netlify.app", "vercel.app", "pages.dev", "workers.dev", "herokuapp.com", "medium.com")

DORKS_COMPROMISED = [
    'site:.go.id ("slot gacor" OR "rtp live" OR "maxwin")',
    'site:.ac.id ("daftar slot" OR "situs toto")',
    'site:.sch.id ("slot88" OR "togel online")',
    'inurl:amp "slot gacor"',
    'site:.go.id "situs slot" OR "judi online"',
    'site:.desa.id ("slot gacor" OR "togel")',
]
DORKS_BIOLINK = [
    'site:heylink.me ("slot gacor" OR "link alternatif")',
    'site:linktr.ee ("slot" OR "gacor" OR "togel")',
    'site:taplink.cc ("slot" OR "gacor")',
    'site:s.id ("slot gacor" OR "daftar slot")',
]
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")

JUDOL_STRONG = ["slot gacor", "slot online", "situs slot", "slot88", "slot demo", "togel", "toto macau",
                "toto slot", "maxwin", "rtp slot", "rtp live", "judi online", "judi bola", "judi slot",
                "sbobet", "casino online", "live casino", "agen judi", "bandar togel", "bandar judi",
                "bandar bola", "pragmatic play", "pg soft", "scatter hitam", "link alternatif", "situs gacor",
                "sportsbook", "poker online", "bola tangkas", "sabung ayam", "slot pulsa", "deposit pulsa",
                "taruhan bola", "gates of olympus", "starlight princess", "situs toto", "slot gacor hari ini"]
JUDOL_WEAK = ["daftar", "login", "deposit", "withdraw", "bonus", "jackpot", "jp", "rtp", "member baru",
              "minimal deposit", "dana", "ovo", "gopay", "qris", "wd", "bet", "promo", "kemenangan", "cuan"]
NEG_CUES = ["berita", "ditangkap", "polisi", "bahaya judi", "pemberantasan", "diblokir", "komdigi",
            "kominfo", "opini", "artikel", "hukum", "edukasi", "korban judi", "kecanduan"]
ID_STOP = set("""yang dan untuk dengan di dari ini itu anda kami adalah pada dalam atau akan bisa dapat juga
tidak ke para sebagai agar karena secara semua paling terbaik terpercaya daftar situs mudah cepat gratis kamu
saya lebih sudah telah hanya oleh setiap bermain permainan resmi""".split())
BANK_RE = re.compile(r"\brp\.? ?\d|\bbca\b|\bbni\b|\bbri\b|\bmandiri\b|\bcimb\b|\bdanamon\b|\bpermata\b|"
                     r"\bovo\b|\bgopay\b|\blinkaja\b|\bqris\b|\bdana\b|rupiah", re.I)
PHONE_RE = re.compile(r"(?:\+62|\b62|\b0)8\d{8,11}\b")
PARKED = ("domain is for sale", "this domain is parked", "domain ini dijual", "buy this domain",
          "domain parking", "sedoparking", "default web site page", "welcome to nginx", "apache2 ubuntu default")
BLOCK_MARK = ("internetpositif", "trustpositif", "uzone.id", "internetbaik", "internetsehat", "mercusuar")
GA_RE = re.compile(r"\b(G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,2}|GTM-[A-Z0-9]{5,8}|AW-\d{6,12})\b")
TAWK_RE = re.compile(r"tawk\.to/chat/([0-9a-f]{24})")
LC_RE = re.compile(r"(?:__lc\.license\s*=\s*|livechatinc\.com[^\"']*license=)(\d{5,9})")
META_RE = re.compile(r"<meta[^>]+http-equiv=[\"']?refresh[\"']?[^>]*content=[\"'][^\"']*url=([^\"'>\s]+)", re.I)
JS_RE = re.compile(r"(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*[\"'](https?://[^\"']+|/[^\"']*)[\"']|"
                   r"location\.replace\([\"'](https?://[^\"']+)[\"']\)", re.I)
URL_RE = re.compile(r"https?://([a-z0-9][a-z0-9.-]{2,60}\.[a-z]{2,24})(/[^\s\"'<>)]*)?", re.I)

LABELS = ("judol_aktif", "kompromi_judol", "berita", "parkir", "aman")
JUDOL_LABELS = ("judol_aktif", "kompromi_judol")


def ts():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"[{ts()}] {msg}", file=sys.stderr, flush=True)


# ============================================================================
# DNS publik (non-ISP) - mencegah hasil palsu akibat pemblokiran DNS ISP lokal
# ============================================================================
PUBLIC_DNS = False
_orig_gai = socket.getaddrinfo
_dns_cache = {}
_dns_lock = threading.Lock()


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def resolve_public(host):
    now = time.time()
    with _dns_lock:
        c = _dns_cache.get(host)
    if c and now - c[0] < 600:
        return c[1]
    ips = []
    if DNSRES:
        r = DNSRES.Resolver(configure=False)
        r.nameservers = RESOLVERS
        r.lifetime, r.timeout = 5, 3
        try:
            ips = [a.to_text() for a in r.resolve(host, "A")]
        except Exception:
            ips = []
    else:
        try:
            ips = [i[4][0] for i in _orig_gai(host, None, socket.AF_INET, socket.SOCK_STREAM)]
        except Exception:
            ips = []
    ips = [ip for ip in dict.fromkeys(ips) if is_public_ip(ip)]
    with _dns_lock:
        _dns_cache[host] = (now, ips)
    return ips


def _patched_gai(host, *a, **k):
    if PUBLIC_DNS and isinstance(host, str) and host and not _is_ip(host) and host != "localhost":
        ips = resolve_public(host)
        if not ips:
            raise socket.gaierror(socket.EAI_NONAME, "NXDOMAIN (resolver publik)")
        host = ips[0]
    return _orig_gai(host, *a, **k)


def enable_public_dns():
    global PUBLIC_DNS
    if DNSRES:
        PUBLIC_DNS = True
        socket.getaddrinfo = _patched_gai
        log("DNS publik aktif (1.1.1.1 / 8.8.8.8)")
    else:
        log("PERINGATAN: dnspython tidak terpasang -> memakai DNS sistem/ISP (hasil bisa keliru). pip install dnspython")


# ============================================================================
# Normalizer persis aturan panitia
# ============================================================================
def normalize_imphnen_url(raw_url):
    u = (raw_url or "").strip()
    if not u:
        return None
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    try:
        parts = urlsplit(u)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username or parts.password or port is not None:
        return None
    host = parts.hostname.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if host == "localhost" or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    path = re.sub(r"/{2,}", "/", parts.path).rstrip("/")
    norm_key = f"{host}{path}"
    submit_url = f"https://{norm_key}"
    if len(submit_url) > 300:
        return None
    return norm_key, submit_url


def root_of(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_noise(host):
    return any(n in host for n in NOISE)


def clean_host(raw):
    h = (raw or "").strip().lower().lstrip("*.").strip(".")
    if h.startswith("www."):
        h = h[4:]
    return h if HOST_RE.match(h) and not is_noise(h) else None


# ============================================================================
# Database antrean (SQLite WAL) - anti-duplikat + claim atomik
# ============================================================================
class DB:
    def __init__(self, path):
        self.c = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.execute("PRAGMA busy_timeout=30000")
        self.l = threading.RLock()
        self.c.execute("""CREATE TABLE IF NOT EXISTS urls(
            norm_key TEXT PRIMARY KEY, submit_url TEXT, host TEXT, root TEXT, source TEXT,
            tier INTEGER DEFAULT 3, status TEXT DEFAULT 'NEW', ai_score REAL DEFAULT 0, dom_hash TEXT,
            label TEXT, reason TEXT, final_url TEXT, title TEXT, ids TEXT, favicon TEXT, ips TEXT,
            added REAL, checked REAL, claimed_at REAL, submitted_at REAL, fails INTEGER DEFAULT 0)""")
        self.c.execute("CREATE INDEX IF NOT EXISTS ix_q ON urls(status, tier, ai_score)")
        self.c.execute("CREATE INDEX IF NOT EXISTS ix_root ON urls(root)")
        self.c.execute("UPDATE urls SET status='NEW' WHERE status='CHECKING'")

    def q(self, sql, args=()):
        with self.l:
            return self.c.execute(sql, args).fetchall()

    def x(self, sql, args=()):
        with self.l:
            return self.c.execute(sql, args).rowcount

    def add(self, raw, source, tier=3):
        n = normalize_imphnen_url(raw)
        if not n:
            return False
        key, url = n
        host = key.split("/")[0]
        if is_noise(host):
            return False
        if host in BIOLINK_HOSTS and "/" not in key:      # halaman depan agregator bukan target
            return False
        with self.l:
            cur = self.c.execute(
                "INSERT OR IGNORE INTO urls(norm_key,submit_url,host,root,source,tier,status,added) "
                "VALUES(?,?,?,?,?,?,'NEW',?)", (key, url, host, root_of(host), source, tier, time.time()))
            return cur.rowcount == 1

    def take_new(self, n):
        with self.l:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                rows = self.c.execute("SELECT norm_key,submit_url,host,root,source,tier FROM urls "
                                      "WHERE status='NEW' ORDER BY tier ASC, added ASC LIMIT ?", (n,)).fetchall()
                self.c.executemany("UPDATE urls SET status='CHECKING' WHERE norm_key=?", [(r[0],) for r in rows])
                self.c.execute("COMMIT")
            except Exception:
                self.c.execute("ROLLBACK")
                raise
        return rows

    def claim(self, n=20):
        """Claim atomik: dua operator tidak mungkin mendapat link yang sama."""
        with self.l:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                rows = self.c.execute("SELECT norm_key,submit_url FROM urls WHERE status='QUEUED' "
                                      "ORDER BY tier ASC, ai_score DESC, added ASC LIMIT ?", (n,)).fetchall()
                self.c.executemany("UPDATE urls SET status='CLAIMED', claimed_at=? WHERE norm_key=?",
                                   [(time.time(), r[0]) for r in rows])
                self.c.execute("COMMIT")
            except Exception:
                self.c.execute("ROLLBACK")
                raise
        return rows

    def mark(self, keys, status):
        with self.l:
            self.c.executemany("UPDATE urls SET status=?, submitted_at=? WHERE norm_key=?",
                               [(status, time.time() if status == "SUBMITTED" else None, k) for k in keys])

    def stats(self):
        st = dict(self.q("SELECT status, COUNT(*) FROM urls GROUP BY status"))
        tiers = dict(self.q("SELECT tier, COUNT(*) FROM urls WHERE status='QUEUED' GROUP BY tier"))
        return st, tiers


# ============================================================================
# HTTP, redirect, ekstraksi HTML, SimHash
# ============================================================================
def http_fetch(url, ua=UA_DESKTOP, timeout=8, max_bytes=1_500_000):
    try:
        r = requests.get(url, headers={"User-Agent": ua, "Accept-Language": "id-ID,id;q=0.9,en;q=0.7"},
                         timeout=timeout, allow_redirects=True, stream=True, verify=False)
        body = b""
        for ch in r.iter_content(65536):
            body += ch
            if len(body) > max_bytes:
                break
        r.close()
        return r, body, None
    except Exception as e:
        return None, b"", type(e).__name__


def decode(r, body):
    enc = r.encoding if r.encoding and r.encoding.lower() != "iso-8859-1" else "utf-8"
    try:
        return body.decode(enc, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def html_to_text(h):
    h = re.sub(r"(?is)<(script|style|noscript).*?</\1>", " ", h)
    h = re.sub(r"(?s)<[^>]+>", " ", h)
    return re.sub(r"\s+", " ", htmllib.unescape(h)).strip()


def client_redirect(html, base):
    """Redirect sisi-klien: meta refresh dan window.location (hanya halaman kecil = halaman pengalih)."""
    if len(html_to_text(html)) > 600:
        return None
    m = META_RE.search(html)
    if m:
        return urljoin(base, htmllib.unescape(m.group(1)))
    m = JS_RE.search(html)
    if m:
        return urljoin(base, m.group(1) or m.group(2))
    return None


def trace_final(url, ua=UA_DESKTOP, hops=4):
    """Ikuti rantai redirect HTTP + meta-refresh + JS. Return (final_url, html, status, err)."""
    r, body, err = http_fetch(url, ua)
    if r is None:
        return None, "", None, err
    html, final, status = decode(r, body), r.url, r.status_code
    for _ in range(hops):
        nxt = client_redirect(html, final)
        if not nxt or nxt == final:
            break
        r2, b2, e2 = http_fetch(nxt, ua)
        if r2 is None:
            break
        html, final, status = decode(r2, b2), r2.url, r2.status_code
    return final, html, status, None


def simhash(tokens, bits=64):
    if not tokens:
        return 0
    v = [0] * bits
    for t, w in Counter(tokens).items():
        h = int.from_bytes(hashlib.md5(t.encode("utf-8", "ignore")).digest()[:8], "big")
        for i in range(bits):
            v[i] += w if (h >> i) & 1 else -w
    return sum(1 << i for i in range(bits) if v[i] > 0)


def hamming(a, b):
    return bin(a ^ b).count("1")


def dom_simhash(html, text):
    tags = ["t:" + t.lower() for t in re.findall(r"<([a-zA-Z][a-zA-Z0-9]*)", html)[:500]]
    words = re.findall(r"[a-z0-9]{3,}", text.lower())[:800]
    return simhash(tags + words)


def extract_ids(html):
    return {"ga": sorted(set(GA_RE.findall(html)))[:6], "tawk": sorted(set(TAWK_RE.findall(html)))[:3],
            "lc": sorted(set(LC_RE.findall(html)))[:3]}


def favicon_hash(base_url, html):
    if not mmh3:
        return ""
    m = re.search(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*href=["\']([^"\']+)["\']', html, re.I)
    fav = urljoin(base_url, m.group(1)) if m else urljoin(base_url, "/favicon.ico")
    try:
        r = SESSION.get(fav, timeout=8, verify=False)
        if r.status_code == 200 and 0 < len(r.content) < 300_000:
            return str(mmh3.hash(codecs.encode(r.content, "base64")))
    except Exception:
        pass
    return ""


def page_links(html, base):
    out = []
    for m in re.finditer(r"""(?:href|src|data-href)\s*=\s*["']([^"'#]+)["']""", html, re.I):
        u = urljoin(base, htmllib.unescape(m.group(1)))
        if u.startswith(("http://", "https://")):
            out.append(u)
    for m in URL_RE.finditer(html):
        out.append("https://" + m.group(1) + (m.group(2) or ""))
    return list(dict.fromkeys(out))


# ============================================================================
# Klasifikasi: heuristik + AI Router (teks) + VLM (screenshot)
# ============================================================================
def _rx(words):
    return [(w, re.compile(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", re.I)) for w in words]


S_RX, W_RX, N_RX = _rx(JUDOL_STRONG), _rx(JUDOL_WEAK), _rx(NEG_CUES)


def heuristic(title, text, host):
    blob = f"{title} {text[:60000]}"
    strong = [w for w, rx in S_RX if rx.search(blob)]
    if not strong:
        return "aman", 10, []
    weak = [w for w, rx in W_RX if rx.search(blob)]
    neg = min(3, sum(1 for _, rx in N_RX if rx.search(blob)))
    conf = 25 * len(strong) + 3 * len(weak) + (15 if any(rx.search(title) for _, rx in S_RX) else 0) - 12 * neg
    conf = max(0, min(99, conf))
    if neg >= 2 and len(strong) < 3:
        return "berita", 80, strong[:6]
    label = "kompromi_judol" if host.endswith(GOV_EDU) else "judol_aktif"
    return label, conf, strong[:6]


AI_URL = os.getenv("AI_ROUTER_URL", "")
AI_KEY = os.getenv("AI_ROUTER_KEY", "")
AI_TEXT = os.getenv("AI_TEXT_MODEL", "")
AI_VLM = os.getenv("AI_VLM_MODEL", "")
SYS_PROMPT = ("Kamu klasifikator situs judi online (judol) Indonesia. Balas HANYA JSON satu baris: "
              '{"label":"judol_aktif|kompromi_judol|berita|parkir|aman","confidence":0-100}. '
              "judol_aktif = situs judi/slot/togel yang aktif (ada Daftar/Login/Deposit/provider slot/QRIS); "
              "kompromi_judol = situs sah (pemerintah/kampus/sekolah/bisnis) yang disusupi halaman judol; "
              "berita = artikel/edukasi TENTANG judol; parkir = domain kosong/dijual/default server; aman = lainnya.")


def ai_call(model, content, timeout=45):
    if not (AI_URL and model):
        return None
    try:
        r = requests.post(AI_URL, timeout=timeout, headers={"Authorization": f"Bearer {AI_KEY}"} if AI_KEY else {},
                          json={"model": model, "temperature": 0, "max_tokens": 80,
                                "messages": [{"role": "system", "content": SYS_PROMPT},
                                             {"role": "user", "content": content}]})
        if r.status_code != 200:
            return None
        txt = r.json()["choices"][0]["message"]["content"]
        m = re.search(r"\{.*?\}", txt, re.S)
        j = json.loads(m.group(0))
        label, conf = str(j.get("label", "")).strip(), float(j.get("confidence", 0))
        return (label, conf) if label in LABELS else None
    except Exception:
        return None


def ai_text(host, title, meta, text):
    return ai_call(AI_TEXT, f"Domain: {host}\nTitle: {title}\nMeta: {meta}\nTeks: {text[:1500]}")


def ai_vlm(host, title, png):
    content = [{"type": "text", "text": f"Domain: {host}\nTitle: {title}\nKlasifikasikan tampilan halaman ini. "
                "Cari tombol Daftar/Login, logo provider slot, banner RTP/jackpot, QRIS deposit."},
               {"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(png).decode()}}]
    return ai_call(AI_VLM, content, timeout=90)


class Shooter(threading.Thread):
    """Satu thread khusus Playwright (API sync tidak aman lintas-thread): screenshot & render JS."""

    def __init__(self, stop):
        super().__init__(daemon=True, name="shooter")
        self.q, self.stop, self.ok, self.ready = queue.Queue(), stop, False, threading.Event()

    def run(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.ready.set()
            return
        try:
            with sync_playwright() as p:
                b = p.chromium.launch()
                ctx = b.new_context(ignore_https_errors=True, user_agent=UA_DESKTOP, viewport={"width": 1280, "height": 900})
                self.ok = True
                self.ready.set()
                while not self.stop.is_set():
                    try:
                        url, mode, box = self.q.get(timeout=1)
                    except queue.Empty:
                        continue
                    page = ctx.new_page()
                    try:
                        page.goto(url, timeout=25000, wait_until="load")
                        page.wait_for_timeout(1500)
                        box["data"] = page.screenshot() if mode == "png" else page.content()
                    except Exception as e:
                        box["err"] = type(e).__name__
                    finally:
                        page.close()
                        box["ev"].set()
                b.close()
        except Exception as e:
            log(f"Playwright gagal start: {e}")
            self.ready.set()

    def request(self, url, mode="png", timeout=60):
        self.ready.wait(20)
        if not self.ok:
            return None
        box = {"ev": threading.Event()}
        self.q.put((url, mode, box))
        box["ev"].wait(timeout)
        return box.get("data")


# ============================================================================
# Validasi 3 lapis
# ============================================================================
def indo_points(host, html, text):
    pts = 2 if host.endswith(".id") else 0
    m = re.search(r'<html[^>]*\blang=["\']?([A-Za-z-]+)', html[:4000], re.I)
    if m and (m.group(1).lower() in ("id", "in") or m.group(1).lower().startswith("id-")):
        pts += 2
    toks = re.findall(r"[a-z]+", text.lower())[:3000]
    if len(toks) >= 40:
        ratio = sum(1 for t in toks if t in ID_STOP) / len(toks)
        pts += 3 if ratio >= 0.06 else (1 if ratio >= 0.03 else 0)
    if BANK_RE.search(text):
        pts += 2
    if PHONE_RE.search(html):
        pts += 1
    return pts


def layer1(url, host):
    """L1: DNS resolver publik + probe HTTP. Return dict atau (None, alasan)."""
    ips = resolve_public(host)
    if not ips:
        return None, "DNS: NXDOMAIN/tidak ter-resolve (resolver publik)", True
    final, html, status, err = trace_final(url)
    if final is None:
        return None, f"tidak dapat diakses ({err})", True
    fh = (urlsplit(final).hostname or "").lower()
    if any(m in fh for m in BLOCK_MARK) or "internet positif" in html.lower()[:5000]:
        return None, "sudah diblokir (halaman Internet Positif)", False
    if status != 200:
        return None, f"HTTP {status}", status >= 500
    return {"ips": ips, "final": final, "html": html, "status": status}, "", False


def layer2(host, html, final):
    """L2: ekstraksi + parkir + simhash DOM."""
    tm = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    title = re.sub(r"\s+", " ", htmllib.unescape(tm.group(1))).strip()[:160] if tm else ""
    mm = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)', html, re.I)
    meta = htmllib.unescape(mm.group(1))[:300] if mm else ""
    text = html_to_text(html)
    low = html.lower()
    parked = any(m in low for m in PARKED)
    return {"title": title, "meta": meta, "text": text, "parked": parked, "dh": dom_simhash(html, text)}


def has_kw_host(host):
    return any(r in host for r in ROOTS if len(r) >= 4) or any(n in host for n in NUMS)


def layer3(S, host, final, l2, html, path):
    """L3: heuristik -> AI Router teks -> VLM (borderline). Return (label, conf, matched)."""
    label, conf, matched = heuristic(l2["title"], l2["text"], host)
    src = "heuristik"
    if AI_URL and AI_TEXT:
        r = ai_text(host, l2["title"], l2["meta"], l2["text"])
        if r:
            label, conf, src = r[0], r[1], "ai-teks"
    if host.endswith(GOV_EDU) and label == "judol_aktif":
        label = "kompromi_judol"
    need_vlm = (label in JUDOL_LABELS and 50 <= conf < S.args.min_conf) or \
               (len(l2["text"]) < 200 and (has_kw_host(host) or label in JUDOL_LABELS))
    if need_vlm and AI_URL and AI_VLM and S.shooter and S.shooter.ok:
        png = S.shooter.request(final, "png")
        if png:
            r = ai_vlm(host, l2["title"], png)
            if r:
                label, conf, src = r[0], r[1], "ai-vlm"
                if host.endswith(GOV_EDU) and label == "judol_aktif":
                    label = "kompromi_judol"
    return label, conf, matched, src, need_vlm


def validate(S, row):
    """Jalankan 3 lapis untuk satu kandidat. Return dict hasil (status, reason, ...)."""
    key, url, host, root, source, tier = row
    res = {"key": key, "status": "REJECTED", "reason": "", "label": "", "conf": 0, "dh": None, "final": "",
           "title": "", "ids": {}, "fav": "", "ips": [], "html": "", "fail_inc": 0}
    path = key[len(host):]

    # ---- L1
    l1, why, retry = layer1(url, host)
    if not l1:
        res.update(status="DEAD" if retry else "REJECTED", reason=why, fail_inc=1 if retry else 0)
        return res
    final, html = l1["final"], l1["html"]
    res["ips"], res["final"] = l1["ips"], final
    fn = normalize_imphnen_url(final)
    if not fn:
        res["reason"] = "URL akhir tidak valid menurut normalizer"
        return res
    fkey = fn[0]
    fhost = fkey.split("/")[0]
    if fhost != host:                                   # redirect ke domain lain / subdomain kembali ke root
        res["reason"] = f"dialihkan ke {fkey} (bukan konten mandiri)"
        S.db.add(fn[1], f"redirect:{host}", 2)            # tujuan akhir dicoba sebagai kandidat sendiri
        return res
    if path and fkey != key:
        res["reason"] = f"path dialihkan ke {fkey}"
        return res

    # ---- L2
    l2 = layer2(host, html, final)
    res.update(title=l2["title"], dh=f"{l2['dh']:016x}", html=html)
    if l2["parked"] or len(l2["text"]) < 60:
        if not (has_kw_host(host) and len(l2["text"]) < 200 and not l2["parked"]):
            res["reason"] = "parkir/kosong"
            return res
    # duplikat DOM dalam root yang sama (subdomain catch-all / path identik)
    for k2, h2 in S.db.q("SELECT norm_key,dom_hash FROM urls WHERE root=? AND norm_key!=? AND dom_hash IS NOT NULL "
                         "AND status IN ('QUEUED','CLAIMED','SUBMITTED','BORDERLINE')", (root, key)):
        if h2 and hamming(l2["dh"], int(h2, 16)) <= 3:
            res["reason"] = f"DOM identik (>95%) dengan {k2}"
            return res

    # filter Indonesia
    if not S.args.no_id_filter and indo_points(host, html, l2["text"]) < S.args.min_id:
        res["reason"] = "bukan situs Indonesia (sinyal bahasa/TLD/bank kurang)"
        return res

    # ---- L3
    label, conf, matched, src, borderline_noimg = layer3(S, host, final, l2, html, path)
    if label == "aman" and source.startswith("dork"):   # cloaking: coba UA mobile sekali
        f2, h2, st2, _ = trace_final(url, UA_MOBILE)
        if f2 and st2 == 200:
            l2m = layer2(host, h2, f2)
            lb, cf, mt = heuristic(l2m["title"], l2m["text"], host)
            if lb in JUDOL_LABELS:
                label, conf, matched, html = lb, cf, mt, h2
                res["html"] = h2
    res.update(label=label, conf=conf)
    if label not in JUDOL_LABELS:
        res["reason"] = f"klasifikasi {label} ({src}, {conf:.0f})"
        return res
    if label == "judol_aktif" and path and not host.endswith(GOV_EDU):
        res["reason"] = "path pada situs judol murni (batasi 1 root + subdomain unik)"
        S.db.add("https://" + host, f"root-of-path:{host}", 2)
        return res
    if conf < S.args.min_conf:
        res.update(status="BORDERLINE", reason=f"borderline {label} ({src}, {conf:.0f}) - perlu tinjauan/VLM")
        return res
    res.update(status="QUEUED", reason=f"{label} ({src}, {conf:.0f}) kata: {','.join(matched)}")
    res["ids"] = extract_ids(html)
    res["fav"] = favicon_hash(final, html)
    return res


# ============================================================================
# Pivot, ekspansi, crawling
# ============================================================================
def pv_shodan(query, key):
    out = []
    try:
        r = SESSION.get("https://api.shodan.io/shodan/host/search", params={"key": key, "query": query}, timeout=40)
        if r.status_code == 200:
            for m in r.json().get("matches", []):
                out += (m.get("hostnames") or []) + (m.get("domains") or [])
    except Exception:
        pass
    return out


def pv_urlscan(query, key=""):
    out = []
    try:
        r = SESSION.get("https://urlscan.io/api/v1/search/", params={"q": query, "size": 100},
                        headers={"API-Key": key} if key else {}, timeout=30)
        if r.status_code == 200:
            out = [it.get("page", {}).get("domain", "") for it in r.json().get("results", [])]
    except Exception:
        pass
    return out


def pv_censys(query, cid, secret):
    out = []
    try:
        r = SESSION.get("https://search.censys.io/api/v2/hosts/search", params={"q": query, "per_page": 50},
                        auth=(cid, secret), timeout=40)
        if r.status_code == 200:
            for h in r.json().get("result", {}).get("hits", []):
                out.append(h.get("name", ""))
                out += (h.get("dns", {}).get("reverse_dns", {}) or {}).get("names", []) or []
    except Exception:
        pass
    return out


def pv_securitytrails(ip, key):
    out = []
    try:
        r = SESSION.post("https://api.securitytrails.com/v1/domains/list", headers={"APIKEY": key},
                         json={"filter": {"ipv4": ip}}, timeout=40)
        if r.status_code == 200:
            j = r.json()
            if j.get("record_count", 0) <= 300:          # lewati IP bersama (CDN/shared hosting besar)
                out = [x.get("hostname", "") for x in j.get("records", [])]
    except Exception:
        pass
    return out


def pivot_row(S, row):
    """Pivot massal dari satu domain valid: favicon, ID GA/Tawk/LiveChat, judul template, IP."""
    n = 0
    sh, us = os.getenv("SHODAN_API_KEY", ""), os.getenv("URLSCAN_API_KEY", "")
    cid, csec, st = os.getenv("CENSYS_API_ID", ""), os.getenv("CENSYS_API_SECRET", ""), os.getenv("SECURITYTRAILS_API_KEY", "")
    found = []
    if sh and row.get("favicon"):
        found += pv_shodan(f"http.favicon.hash:{row['favicon']}", sh)
    ids = json.loads(row.get("ids") or "{}")
    if sh:
        for g in (ids.get("ga", []) + ids.get("tawk", []) + ids.get("lc", []))[:4]:
            found += pv_shodan(f'http.html:"{g}"', sh)
    title = (row.get("title") or "").replace('"', "")
    if title and len(title) > 12:
        found += pv_urlscan(f'page.country:ID AND page.title:"{title}"', us)     # kemiripan template
        if cid and csec:
            found += pv_censys(f'services.http.response.html_title:"{title}"', cid, csec)
    ips = json.loads(row.get("ips") or "[]")
    if ips:
        found += pv_urlscan(f'page.ip:"{ips[0]}"', us)
        if st:
            found += pv_securitytrails(ips[0], st)
    for h in found:
        hh = clean_host(h)
        if hh and S.db.add("https://" + hh, f"pivot:{row['host']}", 2):
            n += 1
    return n


def crt_query(q):
    for i in range(3):
        try:
            r = SESSION.get("https://crt.sh/", params={"q": q, "output": "json", "exclude": "expired", "deduplicate": "Y"}, timeout=90)
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass
        time.sleep(8 * (i + 1))
    return None


def crt_hosts(rows, max_age_days=None):
    out = {}
    for row in rows or []:
        age = None
        try:
            age = (dt.datetime.utcnow() - dt.datetime.fromisoformat(str(row.get("not_before", ""))[:19])).days
        except ValueError:
            pass
        if max_age_days is not None and age is not None and age > max_age_days:
            continue
        for nme in str(row.get("name_value", "")).split("\n"):
            h = clean_host(nme)
            if h:
                out[h] = min(age if age is not None else 999, out.get(h, 999))
    return out


def expand_subdomains(S, host_root):
    """Subdomain fungsional + passif (crt.sh) + subfinder (bila terpasang)."""
    n, subs = 0, set()
    wildcard = bool(resolve_public("".join(random.choices(string.ascii_lowercase, k=14)) + "." + host_root))
    for p in FUNC_SUBS:
        h = f"{p}.{host_root}"
        if resolve_public(h):
            subs.add(h)
    rows = crt_query(f"%.{host_root}")
    subs |= {h for h in crt_hosts(rows) if h.endswith("." + host_root)}
    if shutil.which("subfinder"):
        try:
            p = subprocess.run(["subfinder", "-d", host_root, "-silent"], capture_output=True, text=True, timeout=120)
            subs |= {clean_host(x) for x in p.stdout.split() if clean_host(x)}
        except Exception:
            pass
    for h in list(subs)[:S.args.max_subs]:
        if S.db.add("https://" + h, f"subdomain:{host_root}", 2):
            n += 1
    return n, wildcard


def expand_mirrors(S, host):
    """Mirror: merek yang sama pada TLD murah / varian angka; hanya yang ter-resolve masuk antrean."""
    label = host.split(".")[0]
    brand = re.match(r"^([a-z]+)", label)
    if not brand:
        return 0
    b, digits = brand.group(1), re.sub(r"^[a-z]+", "", label)
    labels = {label} | {b + d for d in NUMS}
    n = 0
    for lb in labels:
        for tld in MIRROR_TLDS:
            h = f"{lb}.{tld}"
            if h != host and resolve_public(h) and S.db.add("https://" + h, f"mirror:{host}", 2):
                n += 1
                if n >= S.args.max_mirrors:
                    return n
    return n


def path_multiplier(S, row, html):
    """Situs tersusupi: kumpulkan path judol berbeda (link internal + sitemap)."""
    host, base = row["host"], row["final_url"] or f"https://{row['host']}/"
    kw = re.compile("|".join(re.escape(r) for r in ROOTS if len(r) >= 4) + "|" + "|".join(NUMS), re.I)
    cands = [u for u in page_links(html, base) if (urlsplit(u).hostname or "").lower().lstrip("www.") == host]
    for sm in ("/sitemap.xml", "/sitemap_index.xml", "/wp-sitemap.xml"):
        r, body, _ = http_fetch(f"https://{host}{sm}", timeout=8, max_bytes=800_000)
        if r is not None and r.status_code == 200:
            cands += re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", decode(r, body))
    n = 0
    for u in dict.fromkeys(cands):
        if kw.search(urlsplit(u).path) and S.db.add(u, f"path:{host}", 2):
            n += 1
            if n >= S.args.max_paths:
                break
    return n


def crawl_biolink(S, url):
    """Agregator bio-link / halaman pengalih: panen domain tujuan (ikuti shortener & redirect)."""
    final, html, status, err = trace_final(url)
    if final is None:
        return 0
    links = page_links(html, final)
    if len([u for u in links if not is_noise(urlsplit(u).hostname or "")]) < 2 and S.shooter and S.shooter.ok:
        rendered = S.shooter.request(url, "html")                  # mode headless untuk halaman JS
        if rendered:
            links = page_links(rendered, final)
    n = 0
    for u in links:
        h = (urlsplit(u).hostname or "").lower()
        if not h or is_noise(h) or h == (urlsplit(final).hostname or "").lower():
            continue
        if h in SHORTENERS:
            f2, _, _, _ = trace_final(u, hops=2)
            if f2:
                u = f2
        hh = clean_host(urlsplit(u).hostname or "")
        if hh and hh not in BIOLINK_HOSTS and S.db.add("https://" + hh, f"biolink:{url}", 2):
            n += 1
    return n


def expand_valid(S, row):
    """Ekspansi dari satu URL valid: outlink, subdomain, mirror, path (kompromi), pivot."""
    t = 0
    host, root = row["host"], row["root"]
    html = row.get("html", "")
    if html:
        for u in page_links(html, row["final_url"] or f"https://{host}/"):
            h = clean_host(urlsplit(u).hostname or "")
            if h and h != host and not any(h == b for b in BIOLINK_HOSTS) and S.db.add("https://" + h, f"outlink:{host}", 2):
                t += 1
    if row["label"] == "kompromi_judol":
        t += path_multiplier(S, row, html)
    elif "/" not in row["norm_key"]:                       # root domain judol murni
        n, _ = expand_subdomains(S, root)
        t += n + expand_mirrors(S, host)
    t += pivot_row(S, row)
    return t


# ============================================================================
# Orkestrasi (state, worker, produsen)
# ============================================================================
class State:
    def __init__(self, args):
        self.args = args
        self.db = DB(args.db)
        self.stop = threading.Event()
        self.stats = Counter()
        self.shooter = Shooter(self.stop) if not args.no_headless else None
        self.expq = queue.Queue(maxsize=5000)
        self.fl = threading.Lock()
        self.started = time.time()

    def append(self, path, line):
        with self.fl:
            with open(path, "a", encoding="utf-8") as f:
                f.write(line + "\n")


def save_evidence(S, key, res, url):
    try:
        d = os.path.join(S.args.evidence_dir, key.split("/")[0], hashlib.sha1(key.encode()).hexdigest()[:10])
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "page.html"), "w", encoding="utf-8", errors="replace") as f:
            f.write(res["html"])
        with open(os.path.join(d, "meta.json"), "w", encoding="utf-8") as f:
            json.dump({"norm_key": key, "submit_url": url, "final_url": res["final"], "fetched_at_utc": dt.datetime.utcnow().isoformat() + "Z",
                       "sha256": hashlib.sha256(res["html"].encode("utf-8", "replace")).hexdigest(), "ips": res["ips"],
                       "label": res["label"], "confidence": res["conf"], "reason": res["reason"], "ids": res["ids"], "favicon": res["fav"]},
                      f, ensure_ascii=False, indent=2)
    except OSError:
        pass


def handle(S, row, res):
    key, url, host, root, source, tier = row
    st = res["status"]
    S.stats["dicek"] += 1
    S.stats[st] += 1
    with S.db.l:
        if st == "DEAD":
            S.db.x("UPDATE urls SET status='DEAD', reason=?, checked=?, fails=fails+1 WHERE norm_key=?", (res["reason"], time.time(), key))
        else:
            S.db.x("UPDATE urls SET status=?, reason=?, label=?, ai_score=?, dom_hash=?, final_url=?, title=?, ids=?, favicon=?, ips=?, checked=? "
                   "WHERE norm_key=?", (st, res["reason"], res["label"], res["conf"], res["dh"], res["final"], res["title"],
                                        json.dumps(res["ids"]), res["fav"], json.dumps(res["ips"]), time.time(), key))
    if st == "QUEUED":
        save_evidence(S, key, res, url)
        S.append(S.args.out, f"[{ts()}] QUEUED | {url} | tier={tier} | skor={res['conf']:.0f} | {res['label']} | judul={res['title']} | "
                             f"sumber={source} | {res['reason']}")
        S.append(S.args.valid_urls, url)
        print(f"[+] QUEUED  T{tier} {url}  ({res['label']}, {res['conf']:.0f}) <- {source}", flush=True)
        try:
            S.expq.put_nowait(("valid", {"host": host, "root": root, "norm_key": key, "label": res["label"], "html": res["html"],
                                         "final_url": res["final"], "favicon": res["fav"], "ids": json.dumps(res["ids"]),
                                         "title": res["title"], "ips": json.dumps(res["ips"])}))
        except queue.Full:
            pass
    elif st == "BORDERLINE":
        S.append(S.args.review_out, f"[{ts()}] BORDERLINE | {url} | {res['reason']} | sumber={source}")
    elif S.args.log_rejected:
        S.append(S.args.rejected_log, f"[{ts()}] {st} | {key} | {res['reason']}")


def validator(S):
    while not S.stop.is_set():
        rows = S.db.take_new(4)
        if not rows:
            S.stop.wait(2)
            continue
        for row in rows:
            try:
                res = validate(S, row)
            except Exception as e:
                res = {"key": row[0], "status": "DEAD", "reason": f"error: {type(e).__name__}", "label": "", "conf": 0, "dh": None,
                       "final": "", "title": "", "ids": {}, "fav": "", "ips": [], "html": ""}
            handle(S, row, res)


def expander(S):
    while not S.stop.is_set():
        try:
            kind, payload = S.expq.get(timeout=1)
        except queue.Empty:
            continue
        try:
            if kind == "valid":
                n = expand_valid(S, payload)
            else:
                n = crawl_biolink(S, payload)
            if n:
                log(f"ekspansi {kind}: +{n} kandidat baru")
        except Exception as e:
            log(f"ekspansi error: {type(e).__name__}: {e}")


def loop_every(S, name, interval, fn):
    def run():
        while not S.stop.is_set():
            try:
                fn(S)
            except Exception as e:
                log(f"[{name}] error: {type(e).__name__}: {e}")
            S.stop.wait(interval)
    threading.Thread(target=run, daemon=True, name=name).start()


# ---- produsen ----------------------------------------------------------------
def ct_match(domain, loose=False):
    label, tld = domain.split(".")[0], domain.rsplit(".", 1)[1]
    cheap = tld in CHEAP_TLDS
    long_root = any(r in label for r in ROOTS if len(r) >= 4)
    has_root = any(r in label for r in ROOTS)
    has_num = any(n in label for n in NUMS)
    if long_root and (loose or has_num or cheap or tld == "id"):
        return True
    if has_root and has_num and cheap:
        return True
    return bool(re.fullmatch(r"[a-z]{3,14}(?:%s)" % "|".join(NUMS), label)) and cheap


def src_certstream(S):
    try:
        import certstream
    except ImportError:
        log("certstream tidak terpasang -> sumber real-time dilewati (pip install certstream)")
        return

    def cb(message, context):
        if message.get("message_type") != "certificate_update":
            return
        for d in message["data"]["leaf_cert"].get("all_domains", []):
            S.stats["ct_dilihat"] += 1
            h = clean_host(d)
            if not h:
                continue
            r = root_of(h)
            if ct_match(r, S.args.ct_loose):
                S.stats["ct_cocok"] += 1
                S.db.add("https://" + r, "certstream", 1)         # Tier-S: domain sangat baru dari CT log
    while not S.stop.is_set():
        try:
            log(f"certstream terhubung: {S.args.certstream_url}")
            S.stats["ct_on"] = 1
            certstream.listen_for_events(cb, url=S.args.certstream_url)
        except Exception as e:
            log(f"certstream terputus ({type(e).__name__}) - ulang 15 dtk")
        S.stats["ct_on"] = 0
        S.stop.wait(15)


def poll_crtsh(S):
    """Histori 30 hari terakhir dari crt.sh (kata kunci akar + kombinasi angka)."""
    qs = list(ROOTS) + [r + n for r in ("slot", "gacor", "toto", "maxwin") for n in NUMS[:4]]
    for kw in qs[:S.args.crt_queries]:
        if S.stop.is_set():
            return
        rows = crt_query(f"%{kw}%")
        if rows is None:
            log(f"crt.sh '{kw}' GAGAL (timeout/rate-limit)")
            continue
        new = 0
        for h, age in crt_hosts(rows, 30).items():
            r = root_of(h)
            if ct_match(r, True) or kw in h:
                tier = 1 if age <= 7 else 2
                new += S.db.add("https://" + r, f"crt.sh:{kw}", tier)
        log(f"crt.sh '{kw}': {new} baru")
        S.stop.wait(3)


def poll_urlscan(S):
    key = os.getenv("URLSCAN_API_KEY", "")
    for kw in ("slot gacor", "togel", "maxwin", "judi online", "rtp slot", "situs toto"):
        for d in pv_urlscan(f'page.country:ID AND page.title:"{kw}" AND date:>now-2d', key):
            h = clean_host(d)
            if h:
                S.db.add("https://" + h, f"urlscan:{kw}", 2)
        S.stop.wait(3)


def poll_google(S):
    key, cx = os.getenv("GOOGLE_API_KEY"), os.getenv("GOOGLE_CX")
    if not (key and cx):
        return
    for dork, kind in [(d, "dork") for d in DORKS_COMPROMISED + S.args.dork] + [(d, "biolink") for d in DORKS_BIOLINK]:
        for p in range(S.args.dork_pages):
            try:
                r = SESSION.get("https://www.googleapis.com/customsearch/v1",
                                params={"key": key, "cx": cx, "q": dork, "start": 1 + 10 * p, "num": 10}, timeout=30)
                if r.status_code != 200:
                    break
                items = r.json().get("items", [])
                for it in items:
                    link = it.get("link", "")
                    if kind == "biolink":
                        try:
                            S.expq.put_nowait(("biolink", link))
                        except queue.Full:
                            pass
                    else:
                        S.db.add(link, "dork", 2)                 # URL lengkap -> path ikut dinilai terpisah
                if len(items) < 10:
                    break
            except Exception:
                break
            S.stop.wait(1)


_mt = {}


def poll_seeds(S):
    for path, tier in ((S.args.seeds, 3), (S.args.nrd_file, 1)):
        if path and os.path.exists(path) and _mt.get(path) != os.path.getmtime(path):
            _mt[path] = os.path.getmtime(path)
            n = import_file(S.db, path, f"file:{os.path.basename(path)}", tier, nrd_filter=(path == S.args.nrd_file))
            log(f"{path}: {n} baru")


def import_file(db, path, source, tier, nrd_filter=False):
    n = 0
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            if nrd_filter:
                h = clean_host(urlsplit(raw if "://" in raw else "//" + raw).hostname or raw)
                if not h or not ct_match(root_of(h), True):
                    continue
            n += db.add(raw, source, tier)
    return n


def maintenance(S):
    S.db.x("UPDATE urls SET status='QUEUED' WHERE status='CLAIMED' AND claimed_at<?", (time.time() - 900,))
    S.db.x("UPDATE urls SET status='NEW' WHERE status='DEAD' AND fails<3 AND checked<?", (time.time() - 12 * 3600,))


def revalidate_all(S, workers=40):
    rows = S.db.q("SELECT norm_key,submit_url,host FROM urls WHERE status='QUEUED'")
    log(f"re-validasi {len(rows)} URL QUEUED...")
    dead = []
    lock = threading.Lock()

    def check(r):
        key, url, host = r
        l1, why, _ = layer1(url, host)
        ok = bool(l1)
        if ok:
            fn = normalize_imphnen_url(l1["final"])
            ok = bool(fn) and fn[0].split("/")[0] == host and (("/" not in key[len(host):]) or fn[0] == key or True)
            why = "dialihkan" if not ok else ""
        if not ok:
            with lock:
                dead.append((key, why))
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(check, rows))
    for key, why in dead:
        S.db.x("UPDATE urls SET status='DEAD', reason=?, checked=? WHERE norm_key=?", (f"re-validasi: {why}", time.time(), key))
    log(f"re-validasi selesai: {len(dead)} dibuang, {len(rows) - len(dead)} tetap QUEUED")
    return len(dead), len(rows) - len(dead)


def print_stats(S):
    st, tiers = S.db.stats()
    up = int(time.time() - S.started)
    log(f"[stat] up={up // 3600}j{up % 3600 // 60:02d}m NEW={st.get('NEW', 0)} QUEUED={st.get('QUEUED', 0)} (S={tiers.get(1, 0)} A={tiers.get(2, 0)} B={tiers.get(3, 0)}) "
        f"BORDERLINE={st.get('BORDERLINE', 0)} SUBMITTED={st.get('SUBMITTED', 0)} REJECTED={st.get('REJECTED', 0)} DEAD={st.get('DEAD', 0)} "
        f"| certstream={'ON' if S.stats['ct_on'] else 'OFF'} dilihat={S.stats['ct_dilihat']} cocok={S.stats['ct_cocok']}")


# ============================================================================
# Perintah CLI
# ============================================================================
def cmd_run(args):
    enable_public_dns() if not args.system_dns else None
    S = State(args)
    signal.signal(signal.SIGTERM, lambda *a: S.stop.set())
    if S.shooter:
        S.shooter.start()
    if not os.path.exists(args.out):
        S.append(args.out, f"# judol_pipeline - URL QUEUED (valid, siap submit) - mulai {ts()}")
    for i in range(args.workers):
        threading.Thread(target=validator, args=(S,), daemon=True, name=f"val-{i}").start()
    for i in range(2):
        threading.Thread(target=expander, args=(S,), daemon=True, name=f"exp-{i}").start()
    if not args.no_certstream:
        threading.Thread(target=src_certstream, args=(S,), daemon=True, name="certstream").start()
    if not args.no_crtsh:
        loop_every(S, "crtsh", args.crt_interval, poll_crtsh)
    if not args.no_urlscan:
        loop_every(S, "urlscan", 900, poll_urlscan)
    loop_every(S, "google", 21600, poll_google)
    loop_every(S, "seeds", 120, poll_seeds)
    loop_every(S, "maint", 300, maintenance)
    loop_every(S, "reval", args.revalidate_hours * 3600, lambda s: (s.stop.wait(args.revalidate_hours * 3600 / 2) or revalidate_all(s)) if False else None)
    loop_every(S, "stats", 60, print_stats)
    log(f"judol_pipeline berjalan ({args.workers} validator). Ctrl+C untuk berhenti. QUEUED -> {args.out}")
    try:
        while not S.stop.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        S.stop.set()
    time.sleep(1)
    print_stats(S)


def cmd_add(args):
    db = DB(args.db)
    n = import_file(db, args.file, f"file:{os.path.basename(args.file)}", args.tier, nrd_filter=args.nrd)
    print(f"{n} kandidat baru ditambahkan (status NEW, tier {args.tier})")


def cmd_stats(args):
    db = DB(args.db)
    st, tiers = db.stats()
    print("Status :", dict(sorted(st.items())))
    print("QUEUED per tier (1=S,2=A,3=B):", dict(sorted(tiers.items())))
    srcs = db.q("SELECT substr(source,1,instr(source||':',':')-1) s, COUNT(*) FROM urls WHERE status='QUEUED' GROUP BY s ORDER BY 2 DESC")
    print("QUEUED per sumber:", dict(srcs))


def cmd_revalidate(args):
    enable_public_dns() if not args.system_dns else None
    S = State(args)
    revalidate_all(S, args.workers)


def cmd_reject(args):
    db = DB(args.db)
    keys = []
    with open(args.file, encoding="utf-8", errors="ignore") as f:
        for line in f:
            n = normalize_imphnen_url(line.strip())
            if n:
                keys.append(n[0])
    for k in keys:
        db.x("UPDATE urls SET status='REJECTED', reason='ditolak panitia' WHERE norm_key=?", (k,))
    print(f"{len(keys)} URL ditandai REJECTED")


def _countdown(sec):
    t = int(sec * 10)
    for i in range(t, 0, -1):
        print(f"\r  jeda sistem {i / 10:.1f} dtk ", end="", flush=True)
        time.sleep(0.1)
    print("\r  siap.                 ")


def cmd_batch(args):
    """Operator submit: ambil 20 URL -> clipboard -> (operator paste & kirim manual) -> ENTER -> jeda -> batch berikutnya."""
    try:
        import pyperclip
    except ImportError:
        pyperclip = None
    db = None if args.api else DB(args.db)
    hdr = {"X-Token": os.getenv("TEAM_TOKEN", "")}

    def get_batch():
        if db:
            return db.claim(args.n)
        r = requests.get(f"{args.api}/batch", params={"n": args.n}, headers=hdr, timeout=15)
        return [(k, u) for k, u in zip(r.json()["keys"], r.json()["urls"])]

    def done(keys):
        if db:
            db.mark(keys, "SUBMITTED")
        else:
            requests.post(f"{args.api}/mark", json={"keys": keys, "status": "SUBMITTED"}, headers=hdr, timeout=15)
    total = 0
    while True:
        rows = get_batch()
        if not rows:
            print("Antrean QUEUED kosong. Menunggu 10 dtk... (Ctrl+C untuk keluar)")
            time.sleep(10)
            continue
        text = "\n".join(r[1] for r in rows)
        if pyperclip:
            pyperclip.copy(text)
        print(text)
        print(f"\n== {len(rows)} link {'tersalin ke clipboard' if pyperclip else '(pyperclip tidak ada: salin manual)'}. Paste & kirim di form panitia.")
        try:
            inp = input("ENTER = sudah terkirim (q = keluar & kembalikan batch ini): ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            inp = "q"
        if inp == "q":
            if db:
                with db.l:
                    db.c.executemany("UPDATE urls SET status='QUEUED' WHERE norm_key=?", [(r[0],) for r in rows])
            print("Batch dikembalikan ke antrean.")
            return
        done([r[0] for r in rows])
        total += len(rows)
        print(f"Total terkirim sesi ini: {total}")
        _countdown(args.delay)


def cmd_serve(args):
    db = DB(args.db)
    token = args.token or os.getenv("TEAM_TOKEN", "")

    class H(BaseHTTPRequestHandler):
        def _ok(self):
            if token and self.headers.get("X-Token") != token:
                self.send_response(401)
                self.end_headers()
                return False
            return True

        def _json(self, obj):
            b = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if not self._ok():
                return
            u = urlsplit(self.path)
            if u.path == "/batch":
                n = int(parse_qs(u.query).get("n", ["20"])[0])
                rows = db.claim(min(n, 100))
                self._json({"keys": [r[0] for r in rows], "urls": [r[1] for r in rows]})
            elif u.path == "/stats":
                st, tiers = db.stats()
                self._json({"status": st, "queued_per_tier": tiers})
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if not self._ok():
                return
            if self.path == "/mark":
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                if body.get("status") in ("SUBMITTED", "REJECTED", "QUEUED"):
                    db.mark(body.get("keys", []), body["status"])
                self._json({"ok": True})
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):
            pass
    if args.host != "127.0.0.1" and not token:
        print("PERINGATAN: bind non-lokal tanpa token. Set --token / TEAM_TOKEN.")
    print(f"API antrean di http://{args.host}:{args.port}  (GET /batch?n=20, POST /mark, GET /stats)")
    ThreadingHTTPServer((args.host, args.port), H).serve_forever()


def main():
    ap = argparse.ArgumentParser(description="judol_pipeline - pre-staging anti-judol (OSINT pasif)")
    ap.add_argument("--db", default="judol.db")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="harvest + validasi + ekspansi terus-menerus")
    r.add_argument("--workers", type=int, default=30)
    r.add_argument("--min-conf", type=float, default=88, help="auto-approve jika confidence >= ini")
    r.add_argument("--min-id", type=int, default=3)
    r.add_argument("--no-id-filter", action="store_true")
    r.add_argument("--certstream-url", default="wss://certstream.calidog.io")
    r.add_argument("--ct-loose", action="store_true", help="CT: terima semua akar kata panjang (lebih banyak kandidat)")
    r.add_argument("--crt-queries", type=int, default=20)
    r.add_argument("--crt-interval", type=int, default=1800)
    r.add_argument("--dork", action="append", default=[])
    r.add_argument("--dork-pages", type=int, default=3)
    r.add_argument("--seeds")
    r.add_argument("--nrd-file")
    r.add_argument("--max-subs", type=int, default=60)
    r.add_argument("--max-mirrors", type=int, default=40)
    r.add_argument("--max-paths", type=int, default=100)
    r.add_argument("--revalidate-hours", type=int, default=6)
    r.add_argument("--out", default="result.txt")
    r.add_argument("--valid-urls", default="valid_urls.txt")
    r.add_argument("--review-out", default="borderline.txt")
    r.add_argument("--rejected-log", default="rejected.log")
    r.add_argument("--no-rejected-log", dest="log_rejected", action="store_false")
    r.add_argument("--evidence-dir", default="evidence")
    r.add_argument("--no-certstream", action="store_true")
    r.add_argument("--no-crtsh", action="store_true")
    r.add_argument("--no-urlscan", action="store_true")
    r.add_argument("--no-headless", action="store_true", help="matikan Playwright (VLM/JS render)")
    r.add_argument("--system-dns", action="store_true")
    r.set_defaults(fn=cmd_run)

    a = sub.add_parser("add", help="impor kandidat dari file")
    a.add_argument("file")
    a.add_argument("--tier", type=int, default=3, choices=(1, 2, 3))
    a.add_argument("--nrd", action="store_true", help="saring dengan kamus judol (untuk feed NRD besar)")
    a.set_defaults(fn=cmd_add)

    sub.add_parser("stats").set_defaults(fn=cmd_stats)

    v = sub.add_parser("revalidate", help="cek ulang seluruh QUEUED, buang yang mati/diblokir/dialihkan")
    v.add_argument("--workers", type=int, default=40)
    v.add_argument("--system-dns", action="store_true")
    v.add_argument("--min-conf", type=float, default=88)
    v.add_argument("--out", default="result.txt")
    v.add_argument("--evidence-dir", default="evidence")
    v.add_argument("--no-headless", action="store_true", default=True)
    v.set_defaults(fn=cmd_revalidate)

    j = sub.add_parser("reject", help="tandai URL yang ditolak panitia (satu URL per baris)")
    j.add_argument("file")
    j.set_defaults(fn=cmd_reject)

    b = sub.add_parser("batch", help="operator submit: 20 link -> clipboard -> jeda")
    b.add_argument("--n", type=int, default=20)
    b.add_argument("--delay", type=float, default=3.2)
    b.add_argument("--api", help="URL API tim, mis. http://10.0.0.5:8000")
    b.set_defaults(fn=cmd_batch)

    s = sub.add_parser("serve", help="API antrean tim (stdlib)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--token", default="")
    s.set_defaults(fn=cmd_serve)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
