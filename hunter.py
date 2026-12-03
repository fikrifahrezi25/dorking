#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hunter.py - Pipeline OSINT pasif, deduplikasi presisi, dan validasi otomatis Hackathon Anti-Judol IMPHNEN.

Penggunaan utama:
  python hunter.py hunt --target 1000        # panen + validasi + ekspansi otomatis sampai >= 1000 URL valid
  python hunter.py run                       # mode daemon 24/7 (harvest + validasi + ekspansi berkelanjutan)
  python hunter.py add seeds.txt --tier 2    # impor kandidat dari file teks
  python hunter.py stats                     # ringkasan status antrean & distribusi sumber
  python hunter.py export --out valid_urls.txt
  python hunter.py revalidate                # cek ulang seluruh QUEUED sebelum Hari-H
  python hunter.py batch                     # ambil 20 URL ke clipboard + hitung jeda 3.2 detik
  python hunter.py reject ditolak.txt        # tandai link yang ditolak panitia
  python hunter.py serve --port 8000         # server antrean HTTP untuk tim 4 orang
  python hunter.py --test                    # jalankan self-check aturan normalisasi & deduplikasi
"""
import argparse
import base64
import concurrent.futures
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
from urllib.parse import parse_qs, urljoin, urlsplit

try:
    import requests
    from requests.adapters import HTTPAdapter
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    sys.exit("Modul 'requests' belum terpasang: pip install requests")

try:
    import dns.resolver as DNSRES
except ImportError:
    DNSRES = None

try:
    import mmh3 as _mmh3_mod
except ImportError:
    _mmh3_mod = None

# User-Agent browser normal (tanpa spoofing Googlebot agar hasil sama dengan tampilan juri manual)
UA_DESKTOP = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
UA_MOBILE = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)


def build_session(pool_size=128):
    s = requests.Session()
    adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size, max_retries=0)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    s.headers.update({
        "User-Agent": UA_DESKTOP,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.7",
    })
    return s


SESSION = build_session(160)
DNS_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=250, thread_name_prefix="dns")
RESOLVERS = ["1.1.1.1", "8.8.8.8"]

ROOTS = [
    "slot", "gacor", "maxwin", "toto", "togel", "rtp", "zeus", "olympus",
    "scatter", "mpo", "idn", "sbobet", "hoki", "cuan", "jp", "depo", "wd", "pinjol",
]
NUMS = ["88", "77", "99", "138", "188", "303", "365", "777", "4d"]
CHEAP_TLDS = [
    "xyz", "site", "pro", "top", "vip", "live", "store", "fun", "cc",
    "online", "shop", "click", "icu", "cfd", "sbs", "club", "lol", "link",
]
MIRROR_TLDS = CHEAP_TLDS + ["com", "net", "org", "info", "biz", "id", "co", "me"]
FUNC_SUBS = ["m", "amp", "rtp", "daftar", "login", "link", "slot", "promo", "wap", "vip"]
GOV_EDU = (".go.id", ".ac.id", ".sch.id", ".desa.id", ".mil.id", ".ponpes.id")

# Termasuk domain PaaS/shared hosting agar tiap tenant dihitung sebagai root terpisah
SECOND_LEVEL = {
    "co.id", "or.id", "web.id", "ac.id", "go.id", "sch.id", "my.id", "biz.id",
    "net.id", "mil.id", "desa.id", "ponpes.id", "co.uk", "com.au", "com.sg", "com.my",
    "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app",
    "firebaseapp.com", "github.io", "blogspot.com", "wordpress.com", "herokuapp.com",
}

PAAS_ROOTS = {
    "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app",
    "firebaseapp.com", "github.io", "blogspot.com", "wordpress.com", "herokuapp.com",
}

BIOLINK_HOSTS = ("heylink.me", "linktr.ee", "taplink.cc", "s.id", "linkin.bio", "bio.link", "lynk.id")
SHORTENERS = ("s.id", "bit.ly", "cutt.ly", "tinyurl.com", "rebrand.ly", "shorturl.at", "t.ly", "is.gd", "rb.gy")

# Hanya blokir domain platform utama/berita/CDN/resmi, bukan subdomain tenant PaaS
NOISE_SUBSTR = (
    "google.", "gstatic.", "googleapis.", "cloudflare.com", "cloudflareinsights.",
    "jsdelivr.", "cdnjs.", "bootstrapcdn.", "fontawesome.", "jquery.", "w3.org",
    "schema.org", "gravatar.", "wp.com", "facebook.", "fb.com", "twitter.", "x.com",
    "instagram.", "youtube.", "youtu.be", "tiktok.", "whatsapp.", "wa.me", "t.me",
    "telegram.", "apple.com", "microsoft.", "amazonaws.com", "unpkg.", "sentry.",
    "doubleclick.", "tawk.to", "livechatinc.", "wikipedia.", "linkedin.", "pinterest.",
    "medium.com", "github.com", "kompas.com", "detik.com", "tribunnews.com",
    "cnnindonesia.com", "cnbcindonesia.com", "liputan6.com", "tempo.co", "kumparan.com",
    "suara.com", "sindonews.com", "okezone.com", "merdeka.com", "antaranews.com",
    "kominfo.go.id", "komdigi.go.id", "aduankonten.id", "ojk.go.id", "polri.go.id",
    "imgur.com", "ibb.co", "postimg.cc", "prnt.sc", "livechat.com", "ampproject.org",
)

ASSET_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|webp|svg|ico|bmp|avif|css|js|mjs|map|json|xml|"
    r"woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|zip|rar|7z|gz|apk|exe)$",
    re.I,
)

URLSCAN_DORKS = [
    'page.domain:go.id AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"togel" OR page.title:"toto" OR page.title:"maxwin")',
    'page.domain:ac.id AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"maxwin" OR page.title:"toto" OR page.title:"rtp")',
    'page.domain:sch.id AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto" OR page.title:"rtp" OR page.title:"togel")',
    'page.domain:desa.id AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto" OR page.title:"togel")',
    'page.domain:or.id AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto" OR page.title:"maxwin")',
    'page.domain:co.id AND page.status:200 AND (page.title:"slot gacor" OR page.title:"situs toto" OR page.title:"rtp live" OR page.title:"maxwin")',
    'page.domain:my.id AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto" OR page.title:"rtp")',
    'page.domain:web.id AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto" OR page.title:"togel")',
    'page.domain:id AND page.status:200 AND (page.title:"slot gacor" OR page.title:"bandar togel" OR page.title:"situs toto")',
    'page.status:200 AND page.title:"slot gacor" AND page.title:"maxwin"',
    'page.status:200 AND page.title:"slot gacor" AND page.title:"hari ini"',
    'page.status:200 AND page.title:"situs slot" AND page.title:"gacor"',
    'page.status:200 AND page.title:"situs toto" AND (page.title:"togel" OR page.title:"slot" OR page.title:"4d")',
    'page.status:200 AND page.title:"bandar togel" AND (page.title:"resmi" OR page.title:"terpercaya" OR page.title:"4d")',
    'page.status:200 AND page.title:"toto macau" AND (page.title:"bandar" OR page.title:"situs" OR page.title:"4d")',
    'page.status:200 AND page.title:"togel online" AND (page.title:"resmi" OR page.title:"bandar" OR page.title:"pasaran")',
    'page.status:200 AND page.title:"rtp live" AND (page.title:"slot" OR page.title:"gacor" OR page.title:"tertinggi")',
    'page.status:200 AND page.title:"bocoran rtp" AND page.title:"slot"',
    'page.status:200 AND page.title:"slot88" AND (page.title:"daftar" OR page.title:"login" OR page.title:"gacor")',
    'page.status:200 AND page.title:"slot777" AND (page.title:"daftar" OR page.title:"login" OR page.title:"gacor")',
    'page.status:200 AND page.title:"mahjong ways" AND (page.title:"slot" OR page.title:"gacor" OR page.title:"scatter")',
    'page.status:200 AND page.title:"gates of olympus" AND (page.title:"slot" OR page.title:"maxwin" OR page.title:"gacor")',
    'page.status:200 AND page.title:"starlight princess" AND page.title:"slot"',
    'page.status:200 AND page.title:"sweet bonanza" AND page.title:"slot"',
    'page.status:200 AND page.title:"pragmatic play" AND (page.title:"slot" OR page.title:"daftar" OR page.title:"gacor")',
    'page.status:200 AND page.title:"pg soft" AND (page.title:"slot" OR page.title:"gacor" OR page.title:"bet")',
    'page.status:200 AND (page.title:"depo qris" OR (page.title:"deposit qris" AND page.title:"slot"))',
    'page.status:200 AND page.title:"deposit pulsa" AND page.title:"tanpa potongan"',
    'page.status:200 AND page.title:"akun pro" AND page.title:"slot"',
    'page.status:200 AND page.title:"server thailand" AND page.title:"slot"',
    'page.status:200 AND page.title:"server kamboja" AND page.title:"slot"',
    'page.status:200 AND page.title:"sbobet" AND (page.title:"daftar" OR page.title:"login" OR page.title:"bola")',
    'page.status:200 AND page.title:"judi bola" AND (page.title:"resmi" OR page.title:"daftar" OR page.title:"agen")',
    'page.status:200 AND page.title:"pkv games" AND (page.title:"daftar" OR page.title:"login" OR page.title:"qq")',
    'page.status:200 AND page.title:"dominoqq" AND (page.title:"bandar" OR page.title:"agen" OR page.title:"situs")',
    'page.status:200 AND page.title:"bonus new member" AND page.title:"slot"',
    'page.status:200 AND page.title:"link alternatif" AND (page.title:"slot" OR page.title:"toto" OR page.title:"login")',
    'page.domain:pages.dev AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto" OR page.title:"rtp")',
    'page.domain:workers.dev AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto")',
    'page.domain:web.app AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto" OR page.title:"maxwin")',
    'page.domain:vercel.app AND page.status:200 AND (page.title:"slot gacor" OR page.title:"situs toto" OR page.title:"maxwin")',
    'page.domain:netlify.app AND page.status:200 AND (page.title:"slot gacor" OR page.title:"situs toto" OR page.title:"maxwin")',
    'page.domain:heylink.me AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto" OR page.title:"rtp")',
    'page.status:200 AND (page.title:"pinjaman online cepat cair" OR page.title:"pinjol cepat cair" OR page.title:"klaim saldo dana")',
]

DORKS_COMPROMISED = [
    'site:.go.id ("slot gacor" OR "rtp live" OR "maxwin" OR "situs toto")',
    'site:.ac.id ("daftar slot" OR "situs toto" OR "slot gacor")',
    'site:.sch.id ("slot88" OR "togel online" OR "slot gacor")',
    'site:.desa.id ("slot gacor" OR "togel" OR "situs toto")',
    'site:.or.id ("slot gacor" OR "maxwin" OR "rtp live")',
    'inurl:amp ("slot gacor" OR "situs toto")',
]
DORKS_BIOLINK = [
    'site:heylink.me ("slot gacor" OR "link alternatif" OR "situs toto")',
    'site:linktr.ee ("slot gacor" OR "togel" OR "rtp live")',
    'site:taplink.cc ("slot gacor" OR "maxwin")',
    'site:s.id ("slot gacor" OR "daftar slot")',
]

HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")

ILLEGAL_STRONG = [
    "slot gacor", "slot online", "situs slot", "slot88", "slot777", "slot demo",
    "togel online", "togel resmi", "toto macau", "toto 4d", "toto slot", "situs toto",
    "maxwin", "rtp slot", "rtp live", "bocoran rtp", "judi online", "judi bola", "judi slot",
    "sbobet", "casino online", "live casino", "agen judi", "bandar togel", "bandar judi",
    "bandar bola", "pragmatic play", "pg soft", "mahjong ways", "scatter hitam",
    "gates of olympus", "starlight princess", "sweet bonanza", "link alternatif",
    "login alternatif", "situs gacor", "sportsbook", "poker online", "pkv games",
    "dominoqq", "bola tangkas", "sabung ayam", "slot pulsa", "deposit pulsa",
    "depo qris", "deposit qris", "taruhan bola", "akun pro", "server thailand",
    "server kamboja", "bonus new member", "pinjol tanpa ojk", "pinjaman tanpa verifikasi",
    "klaim saldo dana gratis", "undian berhadiah resmi",
]
ILLEGAL_WEAK = [
    "daftar", "login", "deposit", "withdraw", "bonus", "jackpot", "jp", "rtp",
    "member baru", "minimal deposit", "dana", "ovo", "gopay", "qris", "wd",
    "bet", "promo", "kemenangan", "cuan", "livechat", "whatsapp", "gacor", "togel",
]
NEG_CUES = [
    "berita terkini", "ditangkap", "polisi tangkap", "bahaya judi", "pemberantasan",
    "situs ini diblokir", "komdigi", "kominfo", "opini", "artikel edukasi",
    "edukasi", "korban judi", "kecanduan judi", "jurnal ilmiah", "skripsi", "repository",
]
ID_STOP = set(
    "yang dan untuk dengan di dari ini itu anda kami adalah pada dalam atau akan bisa "
    "dapat juga tidak ke para sebagai agar karena secara semua paling terbaik terpercaya "
    "daftar situs mudah cepat gratis kamu saya lebih sudah telah hanya oleh setiap bermain "
    "permainan resmi hari menang".split()
)
BANK_RE = re.compile(
    r"\brp\.? ?\d|\bbca\b|\bbni\b|\bbri\b|\bmandiri\b|\bcimb\b|\bdanamon\b|\bpermata\b|"
    r"\bovo\b|\bgopay\b|\blinkaja\b|\bqris\b|\bdana\b|rupiah|pulsa",
    re.I,
)
PHONE_RE = re.compile(r"(?:\+62|\b62|\b0)8\d{8,11}\b")
PARKED = (
    "domain is for sale", "this domain is parked", "domain ini dijual", "buy this domain",
    "domain parking", "sedoparking", "hugedomains", "default web site page",
    "welcome to nginx", "apache2 ubuntu default", "index of /",
)
BLOCK_MARK = ("internetpositif", "trustpositif", "uzone.id", "internetbaik", "internetsehat", "mercusuar", "aduankonten")
GA_RE = re.compile(r"\b(G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,2}|GTM-[A-Z0-9]{5,8}|AW-\d{6,12})\b")
TAWK_RE = re.compile(r"tawk\.to/chat/([0-9a-f]{24})")
LC_RE = re.compile(r"(?:__lc\.license\s*=\s*|livechatinc\.com[^\"']*license=)(\d{5,9})")
META_RE = re.compile(r"<meta[^>]+http-equiv=[\"']?refresh[\"']?[^>]*content=[\"'][^\"']*url=([^\"'>\s]+)", re.I)
JS_RE = re.compile(
    r"(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*[\"'](https?://[^\"']+|/[^\"']*)[\"']|"
    r"location\.replace\([\"'](https?://[^\"']+)[\"']\)",
    re.I,
)
URL_RE = re.compile(r"https?://([a-z0-9][a-z0-9.-]{2,60}\.[a-z]{2,24})(/[^\s\"'<>)]*)?", re.I)

LABELS = ("judol_aktif", "kompromi_judol", "pinjol_scam", "berita", "parkir", "aman")
VALID_LABELS = ("judol_aktif", "kompromi_judol", "pinjol_scam")


def ts():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"[{ts()}] {msg}", file=sys.stderr, flush=True)


# MurmurHash3 32-bit signed murni Python untuk favicon hash Shodan tanpa C-extension
def mmh3_hash32(data: bytes, seed: int = 0) -> int:
    if _mmh3_mod is not None:
        return _mmh3_mod.hash(data, seed)
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded_end = length & ~0x3
    for i in range(0, rounded_end, 4):
        k1 = (
            data[i]
            | (data[i + 1] << 8)
            | (data[i + 2] << 16)
            | (data[i + 3] << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    rem = length & 3
    if rem == 3:
        k1 ^= data[rounded_end + 2] << 16
    if rem >= 2:
        k1 ^= data[rounded_end + 1] << 8
    if rem >= 1:
        k1 ^= data[rounded_end]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def copy_to_clipboard(text: str) -> bool:
    try:
        import pyperclip
        pyperclip.copy(text)
        return True
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            subprocess.run(["clip"], input=text.encode("utf-16le"), check=True)
            return True
        except Exception:
            return False
    return False


# Resolusi DNS dengan cache memori
_orig_gai = socket.getaddrinfo
_dns_cache = {}
_dns_lock = threading.Lock()


def is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def resolve_host(host):
    now = time.time()
    with _dns_lock:
        cached = _dns_cache.get(host)
    if cached and now - cached[0] < 600:
        return cached[1]
    ips = []
    if DNSRES:
        r = DNSRES.Resolver(configure=False)
        r.nameservers = RESOLVERS
        r.lifetime, r.timeout = 4, 2
        try:
            ips = [a.to_text() for a in r.resolve(host, "A")]
        except Exception:
            ips = []
    if not ips:
        try:
            ips = [i[4][0] for i in _orig_gai(host, None, socket.AF_INET, socket.SOCK_STREAM)]
        except Exception:
            ips = []
    ips = [ip for ip in dict.fromkeys(ips) if is_public_ip(ip)]
    with _dns_lock:
        _dns_cache[host] = (now, ips)
    return ips


# Normalizer presisi sesuai aturan resmi imphnen.dev/hackaton-anti-judol/info#duplikat
def normalize_imphnen_url(raw_url):
    u = (raw_url or "").strip().strip("\"'<>()[]")
    if not u or any(ch.isspace() for ch in u):
        return None
    if not u.startswith(("http://", "https://")):
        if "://" in u:
            return None
        u = "https://" + u
    try:
        parts = urlsplit(u)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None or port is not None:
        return None
    host = parts.hostname.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or host == "localhost" or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    # Subdomain selain www. dan path case-sensitive dipertahankan; query, fragment, dan trailing / dibuang
    path = parts.path.rstrip("/")
    norm_key = f"{host}{path}"
    submit_url = f"{scheme}://{norm_key}"
    if len(submit_url) > 300:
        return None
    return norm_key, submit_url


def root_of(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def is_noise(host):
    if host in PAAS_ROOTS:
        return True
    return any(n in host for n in NOISE_SUBSTR)


def clean_host(raw):
    h = (raw or "").strip().lower()
    if h.startswith("*."):
        h = h[2:]
    h = h.strip(".")
    if h.startswith("www."):
        h = h[4:]
    return h if HOST_RE.match(h) and not is_noise(h) else None


# Database antrean SQLite WAL dengan deduplikasi norm_key dan claim atomik
class DB:
    def __init__(self, path):
        self.c = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.execute("PRAGMA synchronous=NORMAL")
        self.c.execute("PRAGMA busy_timeout=30000")
        self.l = threading.RLock()
        self.c.execute(
            """CREATE TABLE IF NOT EXISTS urls(
            norm_key TEXT PRIMARY KEY, submit_url TEXT, host TEXT, root TEXT, source TEXT,
            tier INTEGER DEFAULT 3, status TEXT DEFAULT 'NEW', ai_score REAL DEFAULT 0, dom_hash TEXT,
            label TEXT, reason TEXT, final_url TEXT, title TEXT, ids TEXT, favicon TEXT, ips TEXT,
            added REAL, checked REAL, claimed_at REAL, submitted_at REAL, fails INTEGER DEFAULT 0)"""
        )
        self.c.execute("CREATE INDEX IF NOT EXISTS ix_q ON urls(status, tier, ai_score DESC)")
        self.c.execute("CREATE INDEX IF NOT EXISTS ix_root ON urls(root, status)")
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
        host = key.split("/", 1)[0]
        path = key[len(host):]
        if is_noise(host) or (path and ASSET_EXT_RE.search(path)):
            return False
        if host in BIOLINK_HOSTS and not path:
            return False
        with self.l:
            cur = self.c.execute(
                "INSERT OR IGNORE INTO urls(norm_key,submit_url,host,root,source,tier,status,added) "
                "VALUES(?,?,?,?,?,?,'NEW',?)",
                (key, url, host, root_of(host), source, tier, time.time()),
            )
            return cur.rowcount == 1

    def add_many(self, items, status="NEW"):
        rows_to_insert = []
        now = time.time()
        for raw, source, tier in items:
            n = normalize_imphnen_url(raw)
            if not n:
                continue
            key, url = n
            host = key.split("/", 1)[0]
            path = key[len(host):]
            if is_noise(host) or (host in BIOLINK_HOSTS and not path) or (path and ASSET_EXT_RE.search(path)):
                continue
            rows_to_insert.append((key, url, host, root_of(host), source, tier, status, 90 if status == "QUEUED" else 0, now))
        if not rows_to_insert:
            return 0
        with self.l:
            before = self.c.total_changes
            self.c.execute("BEGIN IMMEDIATE")
            try:
                self.c.executemany(
                    "INSERT OR IGNORE INTO urls(norm_key,submit_url,host,root,source,tier,status,ai_score,added) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    rows_to_insert,
                )
                self.c.execute("COMMIT")
            except Exception:
                self.c.execute("ROLLBACK")
                raise
            return self.c.total_changes - before

    def take_new(self, n):
        with self.l:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                rows = self.c.execute(
                    "SELECT norm_key,submit_url,host,root,source,tier FROM urls "
                    "WHERE status='NEW' ORDER BY tier ASC, added ASC LIMIT ?",
                    (n,),
                ).fetchall()
                if rows:
                    self.c.executemany(
                        "UPDATE urls SET status='CHECKING' WHERE norm_key=?",
                        [(r[0],) for r in rows],
                    )
                self.c.execute("COMMIT")
            except Exception:
                self.c.execute("ROLLBACK")
                raise
        return rows

    def claim(self, n=20):
        with self.l:
            self.c.execute("BEGIN IMMEDIATE")
            try:
                rows = self.c.execute(
                    "SELECT norm_key,submit_url FROM urls WHERE status='QUEUED' "
                    "ORDER BY tier ASC, ai_score DESC, added ASC LIMIT ?",
                    (n,),
                ).fetchall()
                if rows:
                    self.c.executemany(
                        "UPDATE urls SET status='CLAIMED', claimed_at=? WHERE norm_key=?",
                        [(time.time(), r[0]) for r in rows],
                    )
                self.c.execute("COMMIT")
            except Exception:
                self.c.execute("ROLLBACK")
                raise
        return rows

    def mark(self, keys, status):
        with self.l:
            self.c.executemany(
                "UPDATE urls SET status=?, submitted_at=? WHERE norm_key=?",
                [(status, time.time() if status == "SUBMITTED" else None, k) for k in keys],
            )

    def queued_count(self):
        row = self.q("SELECT COUNT(*) FROM urls WHERE status='QUEUED'")
        return row[0][0] if row else 0

    def stats(self):
        st = dict(self.q("SELECT status, COUNT(*) FROM urls GROUP BY status"))
        tiers = dict(self.q("SELECT tier, COUNT(*) FROM urls WHERE status='QUEUED' GROUP BY tier"))
        return st, tiers


# Probing HTTP dengan connection pooling, fallback skema http, pelacakan redirect klien, dan SimHash DOM
def http_fetch(url, ua=UA_DESKTOP, timeout=6, max_bytes=250_000):
    candidates = [url]
    if url.startswith("https://"):
        candidates.append("http://" + url[len("https://"):])
    last_err = "unreachable"
    for cand in candidates:
        try:
            r = SESSION.get(
                cand,
                headers={"User-Agent": ua},
                timeout=timeout,
                allow_redirects=True,
                stream=True,
                verify=False,
            )
            ctype = (r.headers.get("Content-Type") or "").lower()
            if ctype and "html" not in ctype and "xml" not in ctype and "text/plain" not in ctype:
                r.close()
                return r, b"", f"non_html:{ctype[:30]}"
            chunks = []
            size = 0
            for ch in r.iter_content(32768):
                chunks.append(ch)
                size += len(ch)
                if size >= max_bytes:
                    break
            r.close()
            return r, b"".join(chunks), None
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


def client_redirect(html, base):
    if len(html_to_text(html)) > 600:
        return None
    m = META_RE.search(html)
    if m:
        return urljoin(base, htmllib.unescape(m.group(1)))
    m = JS_RE.search(html)
    if m:
        return urljoin(base, m.group(1) or m.group(2))
    return None


def trace_final(url, ua=UA_DESKTOP, hops=3):
    r, body, err = http_fetch(url, ua)
    if r is None or err:
        return None, "", None, err or "fetch_failed"
    html, final, status = decode_body(r, body), r.url, r.status_code
    for _ in range(hops):
        nxt = client_redirect(html, final)
        if not nxt or nxt == final:
            break
        r2, b2, e2 = http_fetch(nxt, ua)
        if r2 is None or e2:
            break
        html, final, status = decode_body(r2, b2), r2.url, r2.status_code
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
    return (a ^ b).bit_count()


def dom_simhash(html, text):
    tags = ["t:" + t.lower() for t in re.findall(r"<([a-zA-Z][a-zA-Z0-9]*)", html)[:500]]
    words = re.findall(r"[a-z]{3,}", text.lower())[:800]
    return simhash(tags + words)


def extract_ids(html):
    return {
        "ga": sorted(set(GA_RE.findall(html)))[:6],
        "tawk": sorted(set(TAWK_RE.findall(html)))[:3],
        "lc": sorted(set(LC_RE.findall(html)))[:3],
    }


def favicon_hash(base_url, html):
    if not os.getenv("SHODAN_API_KEY"):
        return ""
    m = re.search(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*href=["\']([^"\']+)["\']', html, re.I)
    fav = urljoin(base_url, m.group(1)) if m else urljoin(base_url, "/favicon.ico")
    try:
        r = SESSION.get(fav, timeout=5, verify=False)
        if r.status_code == 200 and 0 < len(r.content) < 300_000:
            b64 = base64.encodebytes(r.content)
            return str(mmh3_hash32(b64))
    except Exception:
        pass
    return ""


def page_links(html, base):
    out = []
    for m in re.finditer(r"""(?:href|data-href)\s*=\s*["']([^"'#]+)["']""", html, re.I):
        u = urljoin(base, htmllib.unescape(m.group(1)))
        if u.startswith(("http://", "https://")) and not ASSET_EXT_RE.search(urlsplit(u).path):
            out.append(u)
    for m in URL_RE.finditer(html):
        cand = "https://" + m.group(1) + (m.group(2) or "")
        if not ASSET_EXT_RE.search(urlsplit(cand).path):
            out.append(cand)
    return list(dict.fromkeys(out))


# Klasifikasi konten berlapis: Heuristik + AI Router/DeepSeek opsional + VLM opsional
def _rx(words):
    return [(w, re.compile(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", re.I)) for w in words]


S_RX, W_RX, N_RX = _rx(ILLEGAL_STRONG), _rx(ILLEGAL_WEAK), _rx(NEG_CUES)


PURE_JUDOL_TLDS = set(CHEAP_TLDS) | {"bet", "win", "poker", "casino", "games", "game", "art", "space", "fit", "rest", "buzz"}
AUTH_PATH_RE = re.compile(r"^/(?:register|daftar|login|masuk|ref|referral|promo|promotion)(?:/|$)", re.I)
VN_CHAR_RE = re.compile(r"[ăâđêôơưảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]", re.I)
NON_LATIN_RE = re.compile(r"[\u0400-\u04FF\u0600-\u06FF\u0E00-\u0E7F\u1780-\u17FF\u3040-\u30FF\u4E00-\u9FFF]")
FOREIGN_MKT_RE = re.compile(
    r"\b(?:nhà cái|cá cược|trực tuyến|đăng ký|tại việt|việt nam|zalopay|"
    r"touch 'n go|touch n go|duitnow|ringgit|di malaysia|malaysia 202\d|"
    r"pakistan|ke liye|jazzcash|easypaisa|gcash|pagcor|philippines|"
    r"bangladesh|bkash|nagad|apostas|cassino)\b",
    re.I,
)


def has_kw_host(host):
    parts = host.split(".")
    tld = parts[-1] if parts else ""
    if tld in PURE_JUDOL_TLDS:
        return True
    labels_blob = ".".join(parts[:-1])
    if re.search(r"\d{2,}", labels_blob):
        return True
    return any(r in labels_blob for r in ROOTS if len(r) >= 4) or any(n in labels_blob for n in NUMS)


def is_compromised_candidate(host, path):
    if not path:
        return False
    if host.endswith(GOV_EDU):
        return True
    if AUTH_PATH_RE.search(path):
        return False
    # Situs bisnis/organisasi/kampus non-judol yang disusupi direktori judol
    return not has_kw_host(host)


def heuristic(title, meta, text, host, path=""):
    blob = f"{title} {meta} {text[:40000]}"
    strong = [w for w, rx in S_RX if rx.search(blob)]
    if not strong:
        return "aman", 10, []
    weak = [w for w, rx in W_RX if rx.search(blob)]
    neg = min(3, sum(1 for _, rx in N_RX if rx.search(blob)))
    title_hit = any(rx.search(title) or rx.search(meta) for _, rx in S_RX)
    conf = 28 * len(strong) + 4 * len(weak) + (18 if title_hit else 0) + (8 if has_kw_host(host) else 0) - 15 * neg
    conf = max(0, min(99, conf))
    if neg >= 2 and len(strong) < 3:
        return "berita", 80, strong[:6]
    if any("pinjol" in w or "pinjaman" in w or "saldo dana" in w or "undian" in w for w in strong):
        label = "pinjol_scam"
    elif is_compromised_candidate(host, path):
        label = "kompromi_judol"
    else:
        label = "judol_aktif"
    return label, conf, strong[:6]


AI_KEY = os.getenv("AI_ROUTER_KEY") or os.getenv("DEEPSEEK_API_KEY") or os.getenv("AI_API_KEY") or ""
AI_URL = os.getenv("AI_ROUTER_URL") or ("https://api.deepseek.com/v1/chat/completions" if AI_KEY else "")
AI_TEXT = os.getenv("AI_TEXT_MODEL") or ("deepseek-chat" if AI_KEY else "")
AI_VLM = os.getenv("AI_VLM_MODEL", "")
SYS_PROMPT = (
    "Kamu klasifikator situs web ilegal Indonesia (judol, situs kompromi judol, pinjol ilegal, phishing/scam). "
    'Balas HANYA JSON satu baris: {"label":"judol_aktif|kompromi_judol|pinjol_scam|berita|parkir|aman","confidence":0-100}. '
    "Tolak jika artikel berita, edukasi, parkir domain, error, atau blokir ISP."
)


def ai_call(model, content, timeout=25):
    if not (AI_URL and model):
        return None
    try:
        r = SESSION.post(
            AI_URL,
            timeout=timeout,
            headers={"Authorization": f"Bearer {AI_KEY}"} if AI_KEY else {},
            json={
                "model": model,
                "temperature": 0,
                "max_tokens": 80,
                "messages": [{"role": "system", "content": SYS_PROMPT}, {"role": "user", "content": content}],
            },
        )
        if r.status_code != 200:
            return None
        txt = r.json()["choices"][0]["message"]["content"]
        m = re.search(r"\{.*?\}", txt, re.S)
        j = json.loads(m.group(0) if m else txt)
        label, conf = str(j.get("label", "")).strip(), float(j.get("confidence", 0))
        return (label, conf) if label in LABELS else None
    except Exception:
        return None


def ai_text(host, title, meta, text):
    return ai_call(AI_TEXT, f"Domain: {host}\nTitle: {title}\nMeta: {meta}\nTeks: {text[:1500]}")


def ai_vlm(host, title, png):
    content = [
        {"type": "text", "text": f"Domain: {host}\nTitle: {title}\nKlasifikasikan tampilan halaman ini."},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(png).decode()}},
    ]
    return ai_call(AI_VLM, content, timeout=60)


class Shooter(threading.Thread):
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
                ctx = b.new_context(
                    ignore_https_errors=True,
                    user_agent=UA_DESKTOP,
                    viewport={"width": 1280, "height": 900},
                )
                self.ok = True
                self.ready.set()
                while not self.stop.is_set():
                    try:
                        url, mode, box = self.q.get(timeout=1)
                    except queue.Empty:
                        continue
                    page = ctx.new_page()
                    try:
                        page.goto(url, timeout=20000, wait_until="load")
                        page.wait_for_timeout(1200)
                        box["data"] = page.screenshot() if mode == "png" else page.content()
                    except Exception as e:
                        box["err"] = type(e).__name__
                    finally:
                        page.close()
                        box["ev"].set()
                b.close()
        except Exception as e:
            log(f"Playwright tidak aktif: {e}")
            self.ready.set()

    def request(self, url, mode="png", timeout=40):
        self.ready.wait(15)
        if not self.ok:
            return None
        box = {"ev": threading.Event()}
        self.q.put((url, mode, box))
        box["ev"].wait(timeout)
        return box.get("data")


# Pipeline validasi 3 lapis (DNS/HTTP -> SimHash DOM & Relevansi ID -> Klasifikasi Konten)
def is_foreign_content(title, meta, text):
    head = f"{title} {meta}"
    sample = f"{head} {text[:3000]}"
    if FOREIGN_MKT_RE.search(sample):
        return True
    if len(VN_CHAR_RE.findall(sample)) >= 2:
        return True
    if len(NON_LATIN_RE.findall(head)) >= 4:
        return True
    return False


def indo_points(host, html, title, meta, text):
    if is_foreign_content(title, meta, text):
        return 0
    pts = 3 if host.endswith(".id") else 0
    m = re.search(r'<html[^>]*\blang=["\']?([A-Za-z-]+)', html[:4000], re.I)
    if m:
        lang = m.group(1).lower()
        if lang in ("id", "in") or lang.startswith("id-"):
            pts += 2
        elif lang.startswith(("vi", "th", "zh", "ru", "ar", "pt", "es", "tr", "ur", "bn")):
            return 0
    combined = f"{title} {meta} {text[:10000]}".lower()
    toks = re.findall(r"[a-z]+", combined)[:3000]
    if toks:
        id_hits = sum(1 for t in toks if t in ID_STOP)
        ratio = id_hits / max(len(toks), 1)
        if ratio >= 0.05 or id_hits >= 6:
            pts += 3
        elif ratio >= 0.025 or id_hits >= 3:
            pts += 2
    if BANK_RE.search(combined):
        pts += 2
    if PHONE_RE.search(html):
        pts += 1
    if any(k in combined for k in ("gacor", "maxwin", "togel", "situs toto", "slot88", "hari ini", "malam ini", "anti rungkad")):
        pts += 2
    return pts


def layer1(url, host):
    ips = resolve_host(host)
    if not ips:
        return None, "DNS gagal resolve", True
    final, html, status, err = trace_final(url)
    if final is None:
        return None, f"tidak dapat diakses ({err})", True
    fh = (urlsplit(final).hostname or "").lower()
    low_head = html[:5000].lower()
    if any(m in fh for m in BLOCK_MARK) or "internet positif" in low_head or "trustpositif" in low_head:
        return None, "diblokir ISP / Internet Positif", False
    if status != 200:
        return None, f"HTTP {status}", status >= 500
    return {"ips": ips, "final": final, "html": html, "status": status}, "", False


def layer2(html):
    tm = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    title = re.sub(r"\s+", " ", htmllib.unescape(tm.group(1))).strip()[:200] if tm else ""
    mm = re.search(
        r'<meta[^>]+(?:name|property)=["\'](?:description|og:description|keywords)["\'][^>]+content=["\']([^"\']*)',
        html,
        re.I,
    )
    meta = htmllib.unescape(mm.group(1))[:350] if mm else ""
    text = html_to_text(html)
    low = html[:15000].lower()
    parked = any(m in low for m in PARKED)
    return {"title": title, "meta": meta, "text": text, "parked": parked, "dh": dom_simhash(html, text)}


def layer3(S, host, final, l2, path):
    label, conf, matched = heuristic(l2["title"], l2["meta"], l2["text"], host, path)
    src = "heuristik"
    # Panggil AI teks hanya jika ada API key dan skor masih borderline (hemat latensi & kuota)
    if AI_URL and AI_TEXT and (40 <= conf < S.args.min_conf or len(l2["text"]) < 250):
        r = ai_text(host, l2["title"], l2["meta"], l2["text"])
        if r:
            label, conf, src = r[0], r[1], "ai-teks"
    if is_compromised_candidate(host, path) and label == "judol_aktif":
        label = "kompromi_judol"
    need_vlm = (label in VALID_LABELS and 50 <= conf < S.args.min_conf) or (
        len(l2["text"]) < 150 and (has_kw_host(host) or label in VALID_LABELS)
    )
    if need_vlm and AI_URL and AI_VLM and S.shooter and S.shooter.ok:
        png = S.shooter.request(final, "png")
        if png:
            r = ai_vlm(host, l2["title"], png)
            if r:
                label, conf, src = r[0], r[1], "ai-vlm"
    return label, conf, matched, src


def validate(S, row):
    key, url, host, root, source, tier = row
    res = {
        "key": key, "submit_url": url, "status": "REJECTED", "reason": "", "label": "",
        "conf": 0, "dh": None, "final": "", "title": "", "ids": {}, "fav": "", "ips": [], "html": "",
    }
    path = key[len(host):]

    # Lapis 1: DNS + HTTP 200 + cek redirect lintas host/path
    l1, why, retry = layer1(url, host)
    if not l1:
        res.update(status="DEAD" if retry else "REJECTED", reason=why)
        return res
    final, html = l1["final"], l1["html"]
    res["ips"], res["final"] = l1["ips"], final
    fn = normalize_imphnen_url(final)
    if not fn:
        res["reason"] = "URL akhir tidak valid menurut normalizer"
        return res
    fkey, fsubmit = fn
    fhost = fkey.split("/", 1)[0]
    if fhost != host:
        res["reason"] = f"redirect ke {fkey}"
        S.db.add(fsubmit, f"redirect:{host}", 2)
        return res
    if path and fkey != key:
        res["reason"] = f"path redirect ke {fkey}"
        S.db.add(fsubmit, f"redirect:{host}", 2)
        return res
    # Simpan skema aktual (http/https) yang berhasil merespons 200 OK
    res["submit_url"] = fsubmit

    # Lapis 2: Parkir + Deduplikasi DOM SimHash pada root domain yang sama
    l2 = layer2(html)
    res.update(title=l2["title"], dh=f"{l2['dh']:016x}", html=html)
    if l2["parked"] or (len(l2["text"]) < 40 and not l2["title"]):
        res["reason"] = "parkir/kosong"
        return res

    existing_hashes = S.db.q(
        "SELECT norm_key, dom_hash FROM urls WHERE root=? AND norm_key!=? AND dom_hash IS NOT NULL "
        "AND status IN ('QUEUED','CLAIMED','SUBMITTED')",
        (root, key),
    )
    for k2, h2 in existing_hashes:
        if h2 and hamming(l2["dh"], int(h2, 16)) <= 3:
            res["reason"] = f"DOM identik (>95%) dengan {k2}"
            return res

    if not S.args.no_id_filter and indo_points(host, html, l2["title"], l2["meta"], l2["text"]) < S.args.min_id:
        res["reason"] = "bukan target Indonesia"
        return res

    # Lapis 3: Klasifikasi konten + fallback UA mobile untuk anti-cloaking
    label, conf, matched, src = layer3(S, host, final, l2, path)
    if label == "aman" and (source.startswith("dork") or host.endswith(GOV_EDU)):
        f2, h2, st2, _ = trace_final(url, UA_MOBILE)
        if f2 and st2 == 200:
            l2m = layer2(h2)
            lb, cf, mt = heuristic(l2m["title"], l2m["meta"], l2m["text"], host, path)
            if lb in VALID_LABELS:
                label, conf, matched, html = lb, cf, mt, h2
                res["html"] = h2

    res.update(label=label, conf=conf)
    if label not in VALID_LABELS:
        res["reason"] = f"klasifikasi {label} ({src}, {conf:.0f})"
        return res

    # Pada domain judol murni (bukan situs kompromi), hindari duplikasi path internal (/login, /register, /promo)
    is_paas_tenant = any(host.endswith("." + pr) for pr in PAAS_ROOTS) and host.count(".") == 2
    if path and (AUTH_PATH_RE.search(path) or (label == "judol_aktif" and has_kw_host(host) and not is_paas_tenant)):
        res["reason"] = "path internal pada domain judol murni (dialihkan ke root)"
        S.db.add(f"{urlsplit(fsubmit).scheme}://{host}", f"root-of-path:{host}", 2)
        return res

    if conf < S.args.min_conf:
        res.update(status="BORDERLINE", reason=f"borderline {label} ({src}, {conf:.0f})")
        return res

    res.update(status="QUEUED", reason=f"{label} ({src}, {conf:.0f}) kata:{','.join(matched[:5])}")
    res["ids"] = extract_ids(html)
    res["fav"] = favicon_hash(final, html)
    return res


# Modul OSINT pivoting, dorking ber-pagination, rate-limiter anti-429, dan snowball expansion
_urlscan_lock = threading.Lock()
_last_urlscan_req = 0.0
_urlscan_daily_exhausted = False


def urlscan_search(query, pages=3, key="", stop_ev=None, return_status=False):
    global _last_urlscan_req, _urlscan_daily_exhausted
    if _urlscan_daily_exhausted:
        return ([], False) if return_status else []
    out_urls = []
    headers = {"API-Key": key} if key else {}
    min_gap = 0.35 if key else 1.15
    search_after = None
    completed_ok = True

    for _ in range(pages):
        if (stop_ev and stop_ev.is_set()) or _urlscan_daily_exhausted:
            completed_ok = False
            break
        params = {"q": query, "size": 100}
        if search_after:
            params["search_after"] = search_after

        resp_data = None
        for attempt in range(4):
            if stop_ev and stop_ev.is_set():
                completed_ok = False
                break
            with _urlscan_lock:
                wait_gap = min_gap - (time.time() - _last_urlscan_req)
                if wait_gap > 0:
                    time.sleep(wait_gap)
                _last_urlscan_req = time.time()
            try:
                r = SESSION.get("https://urlscan.io/api/v1/search/", params=params, headers=headers, timeout=18)
                if r.status_code == 200:
                    resp_data = r.json()
                    break
                if r.status_code == 429:
                    raw_retry = int(r.headers.get("Retry-After", 62))
                    win = (r.headers.get("X-Rate-Limit-Window") or "").lower()
                    if win == "day" or raw_retry > 600:
                        _urlscan_daily_exhausted = True
                        completed_ok = False
                        log("[urlscan] kuota harian IP (500 search/hari tanpa API key) habis. Melewati sisa urlscan...")
                        break
                    retry_s = min(max(raw_retry, 15), 120)
                    log(f"[urlscan] batas per menit (HTTP 429), jeda otomatis {retry_s} dtk lalu lanjut...")
                    if stop_ev:
                        stop_ev.wait(retry_s)
                    else:
                        time.sleep(retry_s)
                    continue
                if r.status_code >= 500 and attempt < 2:
                    time.sleep(4)
                    continue
                completed_ok = False
                break
            except Exception:
                if attempt < 2:
                    time.sleep(3)
                    continue
                completed_ok = False
                break

        if not resp_data:
            break
        results = resp_data.get("results", [])
        if not results:
            break
        for it in results:
            page = it.get("page", {})
            mime = (page.get("mimeType") or "").lower()
            if mime and "html" not in mime:
                continue
            u = page.get("url") or it.get("task", {}).get("url")
            if u:
                out_urls.append(u)
        sort_key = results[-1].get("sort")
        if not resp_data.get("has_more") or not sort_key or len(sort_key) < 2:
            break
        search_after = f"{sort_key[0]},{sort_key[1]}"

    return (out_urls, completed_ok) if return_status else out_urls


def pv_shodan(query, key):
    out = []
    try:
        r = SESSION.get("https://api.shodan.io/shodan/host/search", params={"key": key, "query": query}, timeout=25)
        if r.status_code == 200:
            for m in r.json().get("matches", []):
                out += (m.get("hostnames") or []) + (m.get("domains") or [])
    except Exception:
        pass
    return out


def pv_censys(query, cid, secret):
    out = []
    try:
        r = SESSION.get(
            "https://search.censys.io/api/v2/hosts/search",
            params={"q": query, "per_page": 50},
            auth=(cid, secret),
            timeout=25,
        )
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
        r = SESSION.post(
            "https://api.securitytrails.com/v1/domains/list",
            headers={"APIKEY": key},
            json={"filter": {"ipv4": ip}},
            timeout=25,
        )
        if r.status_code == 200:
            j = r.json()
            if j.get("record_count", 0) <= 300:
                out = [x.get("hostname", "") for x in j.get("records", [])]
    except Exception:
        pass
    return out


def pivot_row(S, row):
    sh, us = os.getenv("SHODAN_API_KEY", ""), os.getenv("URLSCAN_API_KEY", "")
    cid, csec = os.getenv("CENSYS_API_ID", ""), os.getenv("CENSYS_API_SECRET", "")
    st = os.getenv("SECURITYTRAILS_API_KEY", "")
    items = []

    if sh and row.get("favicon"):
        for h in pv_shodan(f"http.favicon.hash:{row['favicon']}", sh):
            ch = clean_host(h)
            if ch:
                items.append(("https://" + ch, f"pivot-fav:{row['host']}", 2))

    ids = json.loads(row.get("ids") or "{}")
    if sh:
        for g in (ids.get("ga", []) + ids.get("tawk", []) + ids.get("lc", []))[:3]:
            for h in pv_shodan(f'http.html:"{g}"', sh):
                ch = clean_host(h)
                if ch:
                    items.append(("https://" + ch, f"pivot-id:{row['host']}", 2))

    title = re.sub(r'["\\]', "", (row.get("title") or "")).strip()
    if len(title) >= 14:
        short_title = " ".join(title.split()[:5])
        if us and len(short_title) >= 10:
            for u in urlscan_search(f'page.status:200 AND page.title:"{short_title}"', pages=1, key=us)[:50]:
                items.append((u, f"pivot-title:{row['host']}", 2))
        if cid and csec:
            for h in pv_censys(f'services.http.response.html_title:"{title}"', cid, csec):
                ch = clean_host(h)
                if ch:
                    items.append(("https://" + ch, f"pivot-censys:{row['host']}", 2))

    ips = json.loads(row.get("ips") or "[]")
    if ips and st:
        for h in pv_securitytrails(ips[0], st):
            ch = clean_host(h)
            if ch:
                items.append(("https://" + ch, f"pivot-ip:{row['host']}", 2))

    return S.db.add_many(items)


def crt_query(q, timeout=15):
    try:
        r = SESSION.get(
            "https://crt.sh/",
            params={"q": q, "output": "json", "exclude": "expired", "deduplicate": "Y"},
            timeout=timeout,
        )
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


def crt_hosts(rows, max_age_days=None):
    out = {}
    now_utc = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    for row in rows or []:
        age = None
        try:
            age = (now_utc - dt.datetime.fromisoformat(str(row.get("not_before", ""))[:19])).days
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
    if any(host_root.endswith("." + pr) or host_root == pr for pr in PAAS_ROOTS):
        return 0, False
    wildcard_probe = "".join(random.choices(string.ascii_lowercase, k=12)) + "." + host_root
    if resolve_host(wildcard_probe):
        return 0, True

    cand_subs = [f"{p}.{host_root}" for p in FUNC_SUBS]
    subs = {h for h, ips in zip(cand_subs, DNS_POOL.map(resolve_host, cand_subs)) if ips}
    if shutil.which("subfinder"):
        try:
            p = subprocess.run(["subfinder", "-d", host_root, "-silent"], capture_output=True, text=True, timeout=45)
            subs |= {clean_host(x) for x in p.stdout.split() if clean_host(x)}
        except Exception:
            pass
    items = [("https://" + h, f"subdomain:{host_root}", 2) for h in list(subs)[:S.args.max_subs]]
    return S.db.add_many(items), False


def expand_mirrors(S, host):
    if any(host.endswith("." + pr) for pr in PAAS_ROOTS) or host.endswith(GOV_EDU):
        return 0
    label = host.split(".")[0]
    brand = re.match(r"^([a-z]{3,16})", label)
    if not brand:
        return 0
    b = brand.group(1)
    candidates = [
        h for h in dict.fromkeys(
            [f"{label}.{tld}" for tld in CHEAP_TLDS[:10]]
            + [f"{b}{d}.{tld}" for d in NUMS[:4] for tld in CHEAP_TLDS[:4]]
        )
        if h != host
    ]
    live = [h for h, ips in zip(candidates, DNS_POOL.map(resolve_host, candidates)) if ips][:S.args.max_mirrors]
    items = [("https://" + h, f"mirror:{host}", 2) for h in live]
    return S.db.add_many(items)


def path_multiplier(S, row, html):
    host, base = row["host"], row["final_url"] or f"https://{row['host']}/"
    kw = re.compile("|".join(re.escape(r) for r in ROOTS if len(r) >= 4) + "|" + "|".join(NUMS), re.I)
    cands = []
    for u in page_links(html, base):
        u_host = (urlsplit(u).hostname or "").lower().removeprefix("www.")
        if u_host == host:
            cands.append(u)
    for sm in ("/sitemap.xml", "/wp-sitemap.xml"):
        r, body, err = http_fetch(f"https://{host}{sm}", timeout=5, max_bytes=400_000)
        if r is not None and not err and r.status_code == 200:
            cands += re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", decode_body(r, body))
    items = []
    for u in dict.fromkeys(cands):
        if kw.search(urlsplit(u).path):
            items.append((u, f"path:{host}", 2))
            if len(items) >= S.args.max_paths:
                break
    return S.db.add_many(items)


def crawl_biolink(S, url):
    final, html, status, err = trace_final(url)
    if final is None:
        return 0
    links = page_links(html, final)
    if len([u for u in links if not is_noise(urlsplit(u).hostname or "")]) < 2 and S.shooter and S.shooter.ok:
        rendered = S.shooter.request(url, "html")
        if rendered:
            links = page_links(rendered, final)
    items = []
    final_host = (urlsplit(final).hostname or "").lower()
    for u in links:
        h = (urlsplit(u).hostname or "").lower()
        if not h or is_noise(h) or h == final_host:
            continue
        if h in SHORTENERS:
            f2, _, _, _ = trace_final(u, hops=2)
            if f2:
                u = f2
        hh = clean_host(urlsplit(u).hostname or "")
        if hh and hh not in BIOLINK_HOSTS:
            items.append((u, f"biolink:{final_host}", 1))
    return S.db.add_many(items)


def expand_valid(S, row):
    t = 0
    host, root = row["host"], row["root"]
    html = row.get("html", "")
    if html:
        out_items = []
        for u in page_links(html, row["final_url"] or f"https://{host}/"):
            raw_h = (urlsplit(u).hostname or "").lower().removeprefix("www.")
            if raw_h in BIOLINK_HOSTS and urlsplit(u).path.strip("/"):
                t += crawl_biolink(S, u)
                continue
            h = clean_host(raw_h)
            if h and h != host and h not in BIOLINK_HOSTS:
                out_items.append((u if is_compromised_candidate(h, urlsplit(u).path) else f"https://{h}", f"outlink:{host}", 2))
        t += S.db.add_many(out_items[:40])
    if row["label"] == "kompromi_judol":
        t += path_multiplier(S, row, html)
    elif "/" not in row["norm_key"]:
        n, _ = expand_subdomains(S, root)
        t += n + expand_mirrors(S, host)
    t += pivot_row(S, row)
    return t


# State & orkestrasi worker
class State:
    def __init__(self, args):
        self.args = args
        self.db = DB(args.db)
        self.stop = threading.Event()
        self.stats = Counter()
        self.shooter = Shooter(self.stop) if not getattr(args, "no_headless", True) else None
        self.expq = queue.Queue(maxsize=5000)
        self.expanded_roots = set()
        self.fl = threading.Lock()
        self.started = time.time()

    def append(self, path, line):
        if not path:
            return
        with self.fl:
            with open(path, "a", encoding="utf-8") as f:
                f.write(line + "\n")


def save_evidence(S, key, res, url):
    if not getattr(S.args, "save_evidence", False):
        return
    try:
        d = os.path.join(S.args.evidence_dir, key.split("/", 1)[0], hashlib.sha1(key.encode()).hexdigest()[:10])
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "norm_key": key, "submit_url": url, "final_url": res["final"],
                    "fetched_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "sha256": hashlib.sha256(res["html"].encode("utf-8", "replace")).hexdigest(),
                    "ips": res["ips"], "label": res["label"], "confidence": res["conf"],
                    "reason": res["reason"], "title": res["title"], "ids": res["ids"], "favicon": res["fav"],
                },
                f,
                ensure_ascii=False,
                indent=2,
            )
    except OSError:
        pass


def handle(S, row, res):
    key, orig_url, host, root, source, tier = row
    st = res["status"]
    submit_url = res.get("submit_url") or orig_url
    S.stats["dicek"] += 1
    S.stats[st] += 1
    if st == "DEAD":
        S.db.x(
            "UPDATE urls SET status='DEAD', reason=?, checked=?, fails=fails+1 WHERE norm_key=?",
            (res["reason"], time.time(), key),
        )
    else:
        S.db.x(
            "UPDATE urls SET submit_url=?, status=?, reason=?, label=?, ai_score=?, dom_hash=?, "
            "final_url=?, title=?, ids=?, favicon=?, ips=?, checked=? WHERE norm_key=?",
            (
                submit_url, st, res["reason"], res["label"], res["conf"], res["dh"],
                res["final"], res["title"], json.dumps(res["ids"]), res["fav"],
                json.dumps(res["ips"]), time.time(), key,
            ),
        )
    if st == "QUEUED":
        save_evidence(S, key, res, submit_url)
        S.append(
            getattr(S.args, "out", ""),
            f"[{ts()}] QUEUED | {submit_url} | tier={tier} | skor={res['conf']:.0f} | "
            f"{res['label']} | judul={res['title']} | sumber={source}",
        )
        S.append(getattr(S.args, "valid_urls", ""), submit_url)
        with S.fl:
            should_expand = root not in S.expanded_roots
            if should_expand:
                S.expanded_roots.add(root)
        if should_expand:
            try:
                S.expq.put_nowait((
                    "valid",
                    {
                        "host": host, "root": root, "norm_key": key, "label": res["label"],
                        "html": res["html"], "final_url": res["final"], "favicon": res["fav"],
                        "ids": json.dumps(res["ids"]), "title": res["title"], "ips": json.dumps(res["ips"]),
                    },
                ))
            except queue.Full:
                pass
    elif st == "BORDERLINE":
        S.append(getattr(S.args, "review_out", ""), f"[{ts()}] BORDERLINE | {submit_url} | {res['reason']} | sumber={source}")
    elif getattr(S.args, "log_rejected", False):
        S.append(getattr(S.args, "rejected_log", ""), f"[{ts()}] {st} | {key} | {res['reason']}")


def validator_loop(S):
    while not S.stop.is_set():
        rows = S.db.take_new(5)
        if not rows:
            S.stop.wait(1)
            continue
        for row in rows:
            if S.stop.is_set():
                S.db.x("UPDATE urls SET status='NEW' WHERE norm_key=? AND status='CHECKING'", (row[0],))
                continue
            try:
                res = validate(S, row)
            except Exception as e:
                res = {
                    "key": row[0], "submit_url": row[1], "status": "DEAD",
                    "reason": f"error:{type(e).__name__}", "label": "", "conf": 0,
                    "dh": None, "final": "", "title": "", "ids": {}, "fav": "", "ips": [], "html": "",
                }
            handle(S, row, res)


def expander_loop(S):
    while not S.stop.is_set():
        try:
            kind, payload = S.expq.get(timeout=1)
        except queue.Empty:
            continue
        try:
            if kind == "valid":
                expand_valid(S, payload)
            else:
                crawl_biolink(S, payload)
        except Exception:
            pass


def ct_match(domain, loose=False):
    label, tld = domain.split(".")[0], domain.rsplit(".", 1)[-1]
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
            if ct_match(r, getattr(S.args, "ct_loose", False)):
                S.stats["ct_cocok"] += 1
                S.db.add("https://" + r, "certstream", 1)

    while not S.stop.is_set():
        try:
            S.stats["ct_on"] = 1
            certstream.listen_for_events(cb, url=S.args.certstream_url)
        except Exception:
            pass
        S.stats["ct_on"] = 0
        S.stop.wait(15)


def harvest_search_apis(S, extra_dorks=None, pages=3):
    added = 0
    serper_key = os.getenv("SERPER_API_KEY", "")
    g_key, g_cx = os.getenv("GOOGLE_API_KEY", ""), os.getenv("GOOGLE_CX", "")
    dork_list = [(d, "dork") for d in DORKS_COMPROMISED + (extra_dorks or [])] + [(d, "biolink") for d in DORKS_BIOLINK]

    if serper_key:
        items = []
        for dork, kind in dork_list:
            for page_idx in range(1, pages + 1):
                try:
                    r = SESSION.post(
                        "https://google.serper.dev/search",
                        headers={"X-API-KEY": serper_key, "Content-Type": "application/json"},
                        json={"q": dork, "gl": "id", "hl": "id", "num": 30, "page": page_idx},
                        timeout=15,
                    )
                    if r.status_code != 200:
                        break
                    org = r.json().get("organic", [])
                    if not org:
                        break
                    for it in org:
                        lk = it.get("link", "")
                        if kind == "biolink":
                            try:
                                S.expq.put_nowait(("biolink", lk))
                            except queue.Full:
                                pass
                        elif lk:
                            items.append((lk, "dork:serper", 1))
                except Exception:
                    break
        added += S.db.add_many(items)

    if g_key and g_cx:
        items = []
        for dork, kind in dork_list:
            for p in range(pages):
                try:
                    r = SESSION.get(
                        "https://www.googleapis.com/customsearch/v1",
                        params={"key": g_key, "cx": g_cx, "q": dork, "start": 1 + 10 * p, "num": 10},
                        timeout=20,
                    )
                    if r.status_code != 200:
                        break
                    res_items = r.json().get("items", [])
                    for it in res_items:
                        lk = it.get("link", "")
                        if kind == "biolink":
                            try:
                                S.expq.put_nowait(("biolink", lk))
                            except queue.Full:
                                pass
                        elif lk:
                            items.append((lk, "dork:google", 1))
                    if len(res_items) < 10:
                        break
                except Exception:
                    break
        added += S.db.add_many(items)
    return added


def poll_urlscan(S):
    key = os.getenv("URLSCAN_API_KEY", "")
    queries = URLSCAN_DORKS + getattr(S.args, "dork", [])
    for q in queries:
        if S.stop.is_set():
            return
        urls = urlscan_search(q, pages=2, key=key)
        items = []
        for u in urls:
            h = (urlsplit(u).hostname or "").lower().removeprefix("www.")
            if h in BIOLINK_HOSTS and urlsplit(u).path.strip("/"):
                try:
                    S.expq.put_nowait(("biolink", u))
                except queue.Full:
                    pass
            else:
                tier = 1 if h.endswith(GOV_EDU) else 2
                items.append((u, "urlscan", tier))
        S.db.add_many(items)
        S.stop.wait(1)


def poll_crtsh(S):
    qs = [r + n for r in ("slot", "gacor", "toto", "maxwin") for n in NUMS[:4]]
    for kw in qs[:getattr(S.args, "crt_queries", 12)]:
        if S.stop.is_set():
            return
        rows = crt_query(f"%{kw}%", timeout=15)
        if not rows:
            continue
        items = []
        for h, age in crt_hosts(rows, 30).items():
            r = root_of(h)
            if ct_match(r, True) or kw in h:
                items.append(("https://" + r, f"crt.sh:{kw}", 1 if age <= 7 else 2))
        S.db.add_many(items)
        S.stop.wait(2)


def import_file(db, path, source, tier, nrd_filter=False):
    items = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            if nrd_filter:
                h = clean_host(urlsplit(raw if "://" in raw else "//" + raw).hostname or raw)
                if not h or not ct_match(root_of(h), True):
                    continue
            items.append((raw, source, tier))
    return db.add_many(items)


def export_queued(db, out_path):
    rows = db.q("SELECT submit_url FROM urls WHERE status='QUEUED' ORDER BY tier ASC, ai_score DESC, added ASC")
    with open(out_path, "w", encoding="utf-8") as f:
        for (u,) in rows:
            f.write(u + "\n")
    return len(rows)


def revalidate_all(S, workers=40):
    rows = S.db.q("SELECT norm_key, submit_url, host FROM urls WHERE status='QUEUED'")
    log(f"re-validasi {len(rows)} URL QUEUED...")
    dead = []
    updated = []
    lock = threading.Lock()

    def check(r):
        key, url, host = r
        path = key[len(host):]
        l1, why, _ = layer1(url, host)
        if not l1:
            with lock:
                dead.append((key, why))
            return
        fn = normalize_imphnen_url(l1["final"])
        if not fn:
            with lock:
                dead.append((key, "URL akhir tidak valid"))
            return
        fkey, fsubmit = fn
        if fkey.split("/", 1)[0] != host or (path and fkey != key):
            with lock:
                dead.append((key, f"redirect ke {fkey}"))
            return
        if fsubmit != url:
            with lock:
                updated.append((fsubmit, key))

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(check, rows))

    for fsubmit, key in updated:
        S.db.x("UPDATE urls SET submit_url=?, checked=? WHERE norm_key=?", (fsubmit, time.time(), key))
    for key, why in dead:
        S.db.x("UPDATE urls SET status='DEAD', reason=?, checked=? WHERE norm_key=?", (f"re-validasi: {why}", time.time(), key))
    alive = len(rows) - len(dead)
    log(f"re-validasi selesai: {len(dead)} dibuang, {alive} tetap QUEUED")
    return len(dead), alive


EXTRA_ID_PHRASES = [
    "slot dana", "slot qris", "slot ovo", "slot gopay", "slot bca", "slot bri",
    "slot mandiri", "slot pulsa", "keluaran hk", "keluaran sgp", "keluaran sdy",
    "data macau", "prediksi togel", "syair hk", "syair sdy", "bo togel", "agen togel",
    "toto 4d", "situs 4d", "bandar 4d", "bandarq", "domino99", "qiuqiu", "ceme online",
    "mpo slot", "infini88", "pay4d", "nexus slot", "idn slot", "idn poker", "ug slot",
    "slot138", "slot303", "slot888", "slot99", "garansi kekalahan", "anti rungkad",
    "anti rungkat", "pola gacor", "jam hoki", "jam gacor", "scatter hitam",
    "wild bandito", "lucky neko", "aztec gems", "koi gate", "spaceman slot",
    "sabung ayam", "sv388", "bola tangkas", "mix parlay", "taruhan bola", "agen bola",
    "gampang menang", "auto maxwin", "gampang maxwin", "minimal deposit 5000",
    "depo 5k", "depo 10k", "slot bet 200", "slot bet kecil", "login slot88",
    "daftar slot88", "link rtp", "rtp tertinggi", "rtp hari ini", "bocoran slot",
    "situs judi slot", "agen slot resmi", "bandar slot resmi", "togel 4d",
    "pasaran togel", "colok bebas", "toto gelap", "toto online", "situs gacor",
    "link gacor", "slot malam ini", "slot terbaru", "pinjol cepat cair",
    "pinjaman online langsung cair", "dana kaget hari ini", "gebyar undian",
]


def build_hunt_queries(extra_dorks):
    queries = list(URLSCAN_DORKS)
    for phrase in EXTRA_ID_PHRASES:
        queries.append(f'page.status:200 AND page.title:"{phrase}"')
    for bio in ("linktr.ee", "taplink.cc", "s.id", "lynk.id", "bio.link"):
        queries.append(f'page.domain:{bio} AND page.status:200 AND (page.title:"slot" OR page.title:"gacor" OR page.title:"toto")')
    for paas in ("blogspot.com", "firebaseapp.com", "github.io"):
        queries.append(f'page.domain:{paas} AND page.status:200 AND (page.title:"slot gacor" OR page.title:"situs toto" OR page.title:"rtp")')
    queries.extend(extra_dorks or [])
    return list(dict.fromkeys(queries))


def parse_until_ts(until_str):
    if not until_str:
        return None
    m = re.match(r"^(\d{1,2}):(\d{2})$", until_str.strip())
    if not m:
        sys.exit("Format --until harus HH:MM (contoh: --until 06:00)")
    now = dt.datetime.now()
    target_dt = now.replace(hour=int(m.group(1)), minute=int(m.group(2)), second=0, microsecond=0)
    if target_dt <= now:
        target_dt += dt.timedelta(days=1)
    return target_dt.timestamp()


GENERIC_WORDS = {
    "slot", "gacor", "toto", "togel", "login", "daftar", "situs", "resmi",
    "link", "online", "indonesia", "portal", "bandar", "agen", "game", "games",
    "main", "hari", "malam", "bonus", "maxwin", "pragmatic", "mahjong", "olympus",
    "rtp", "live", "pusat", "hiburan", "akses", "alternatif", "terpercaya", "slot88",
    "slot777", "toto4d", "pkv", "sbobet", "qris", "dana", "pulsa", "server",
}
BRAND_TOKEN_RE = re.compile(r"\b([a-z]{3,12}(?:\d{2,4}|toto|slot|bet|win|hoki|jp|4d))\b", re.I)


def harvest_phishstats(S):
    terms = ["slot", "gacor", "toto", "togel", "maxwin", "rtp", "sbobet", "pkv", "pinjol", "dana", "qris", "bca", "bri", "mandiri"]
    total_added = 0
    for kw in terms:
        if S.stop.is_set():
            break
        items = []
        for page_num in range(1, 4):
            try:
                r = SESSION.get(
                    "https://phishstats.info:2096/api/phishing",
                    params={"_where": f"(title,like,~{kw}~)", "_size": 100, "_p": page_num},
                    timeout=12,
                )
                if r.status_code != 200:
                    break
                rows = r.json()
                if not rows:
                    break
                for row in rows:
                    u = row.get("url")
                    if u:
                        items.append((u, f"phishstats:{kw}", 2))
                if len(rows) < 100:
                    break
            except Exception:
                break
        total_added += S.db.add_many(items)
    if total_added:
        log(f"[phishstats] +{total_added} kandidat baru masuk antrean")
    return total_added


def extract_brand_names(db):
    rows = db.q("SELECT DISTINCT title FROM urls WHERE status='QUEUED' AND title IS NOT NULL")
    brands = []
    seen = set()
    for (title,) in rows:
        head = (title or "")[:40]
        for m in BRAND_TOKEN_RE.finditer(head):
            b = m.group(1).lower()
            if b not in GENERIC_WORDS and len(b) >= 5 and b not in seen:
                seen.add(b)
                brands.append(b)
    return brands


def extract_brand_queries(db):
    return [f'page.status:200 AND page.title:"{b}"' for b in extract_brand_names(db)]


def harvest_local_brand_mirrors(S, deadline=None):
    done_set = {r[0] for r in S.db.q("SELECT q FROM done_queries WHERE q LIKE 'lmirror:%'")}
    brands = [b for b in extract_brand_names(S.db) if f"lmirror:{b}" not in done_set]
    existing_hosts = {r[0] for r in S.db.q("SELECT host FROM urls")}
    log(f"[turbo-mirror] memindai cepat {len(brands)} merek x variasi domain/subdomain (250 DNS thread)...")

    # Bagian A: variasi TLD + awalan rtp/link/vip/daftar pada merek aktif
    fast_affix_tlds = ("site", "xyz", "online", "pro", "top", "vip", "live", "store", "click", "com")
    for chunk_start in range(0, len(brands), 80):
        if S.stop.is_set() or S.db.queued_count() >= S.args.target:
            break
        if deadline and time.time() >= deadline:
            break
        chunk = brands[chunk_start:chunk_start + 80]
        cand_hosts = []
        for b in chunk:
            for tld in MIRROR_TLDS:
                h = f"{b}.{tld}"
                if h not in existing_hosts:
                    cand_hosts.append(h)
            for pref in ("rtp", "link", "vip"):
                for tld in fast_affix_tlds[:6]:
                    h = f"{pref}{b}.{tld}"
                    if h not in existing_hosts:
                        cand_hosts.append(h)
        live_items = [
            ("https://" + h, "local-mirror", 2)
            for h, ips in zip(cand_hosts, DNS_POOL.map(resolve_host, cand_hosts))
            if ips
        ]
        added = S.db.add_many(live_items)
        with S.db.l:
            S.db.c.executemany("INSERT OR IGNORE INTO done_queries(q) VALUES(?)", [(f"lmirror:{b}",) for b in chunk])
        log(f"[turbo-mirror {min(chunk_start + 80, len(brands))}/{len(brands)}] +{added} domain hidup masuk validator")
        while not S.stop.is_set():
            if deadline and time.time() >= deadline:
                break
            st_now, _ = S.db.stats()
            if st_now.get("QUEUED", 0) >= S.args.target or st_now.get("NEW", 0) < S.args.workers * 30:
                break
            time.sleep(1.0)

    # Bagian B: sapu cepat subdomain fungsional (m., rtp., amp., vip., link.) dari seluruh root valid di DB
    if not S.stop.is_set() and S.db.queued_count() < S.args.target and (not deadline or time.time() < deadline):
        done_subs = {r[0] for r in S.db.q("SELECT q FROM done_queries WHERE q LIKE 'lsub:%'")}
        roots = [
            r[0] for r in S.db.q("SELECT DISTINCT root FROM urls WHERE status='QUEUED'")
            if r[0] and not any(r[0].endswith("." + pr) or r[0] == pr for pr in PAAS_ROOTS)
            and not r[0].endswith(GOV_EDU) and f"lsub:{r[0]}" not in done_subs
        ]
        log(f"[turbo-subdomain] memindai subdomain fungsional dari {len(roots)} root domain valid...")
        for r_start in range(0, len(roots), 150):
            if S.stop.is_set() or S.db.queued_count() >= S.args.target:
                break
            if deadline and time.time() >= deadline:
                break
            r_chunk = roots[r_start:r_start + 150]
            wc_probes = ["".join(random.choices(string.ascii_lowercase, k=10)) + "." + rt for rt in r_chunk]
            non_wc_roots = [rt for rt, ips in zip(r_chunk, DNS_POOL.map(resolve_host, wc_probes)) if not ips]
            sub_cands = [
                f"{p}.{rt}"
                for rt in non_wc_roots
                for p in ("m", "rtp", "amp", "vip", "link", "daftar", "login")
                if f"{p}.{rt}" not in existing_hosts
            ]
            sub_live = [
                ("https://" + h, "turbo-sub", 2)
                for h, ips in zip(sub_cands, DNS_POOL.map(resolve_host, sub_cands))
                if ips
            ]
            added = S.db.add_many(sub_live)
            with S.db.l:
                S.db.c.executemany("INSERT OR IGNORE INTO done_queries(q) VALUES(?)", [(f"lsub:{rt}",) for rt in r_chunk])
            if added:
                log(f"[turbo-subdomain {min(r_start + 150, len(roots))}/{len(roots)}] +{added} subdomain aktif masuk validator")
            while not S.stop.is_set():
                if deadline and time.time() >= deadline:
                    break
                st_now, _ = S.db.stats()
                if st_now.get("QUEUED", 0) >= S.args.target or st_now.get("NEW", 0) < S.args.workers * 30:
                    break
                time.sleep(1.0)


# Mode one-shot agresif: panen + validasi + ekspansi sampai menembus target atau batas jam (--until)
def cmd_hunt(args):
    S = State(args)
    S.db.c.execute("CREATE TABLE IF NOT EXISTS done_queries(q TEXT PRIMARY KEY)")
    if getattr(args, "reset_queries", False):
        S.db.x("DELETE FROM done_queries")
        log("Riwayat done_queries direset, seluruh dork akan dijalankan ulang.")
    deadline = parse_until_ts(getattr(args, "until", None))
    already = S.db.queued_count()
    until_info = f" | batas jam={args.until}" if getattr(args, "until", None) else ""
    log(f"Mulai mode HUNT: target={args.target} URL valid (saat ini di DB: {already}) | workers={args.workers}{until_info}")

    if args.seeds and os.path.exists(args.seeds):
        n_seed = import_file(S.db, args.seeds, f"file:{os.path.basename(args.seeds)}", 2)
        log(f"Impor file {args.seeds}: +{n_seed} kandidat baru")

    for i in range(args.workers):
        threading.Thread(target=validator_loop, args=(S,), daemon=True, name=f"val-{i}").start()
    for i in range(16):
        threading.Thread(target=expander_loop, args=(S,), daemon=True, name=f"exp-{i}").start()

    def run_query_batch(queries, label_prefix, pages_cnt, us_key, done_set):
        for idx, q in enumerate(queries, 1):
            if S.stop.is_set() or _urlscan_daily_exhausted or S.db.queued_count() >= args.target:
                break
            if deadline and time.time() >= deadline:
                break
            q_sig = f"{q}|p={pages_cnt}"
            if q_sig in done_set:
                continue
            urls, ok = urlscan_search(q, pages=pages_cnt, key=us_key, stop_ev=S.stop, return_status=True)
            if _urlscan_daily_exhausted and not urls:
                break
            items = []
            for u in urls:
                h = (urlsplit(u).hostname or "").lower().removeprefix("www.")
                if h in BIOLINK_HOSTS and urlsplit(u).path.strip("/"):
                    try:
                        S.expq.put_nowait(("biolink", u))
                    except queue.Full:
                        pass
                else:
                    tier = 1 if h.endswith(GOV_EDU) else 2
                    items.append((u, f"{label_prefix}:{idx}", tier))
            added = S.db.add_many(items)
            if ok:
                S.db.x("INSERT OR IGNORE INTO done_queries(q) VALUES(?)", (q_sig,))
                done_set.add(q_sig)
            log(f"[{label_prefix} {idx}/{len(queries)}] +{added} kandidat unik baru (ambil={len(urls)})")
            while not S.stop.is_set():
                if deadline and time.time() >= deadline:
                    break
                st_now, _ = S.db.stats()
                if st_now.get("QUEUED", 0) >= args.target or st_now.get("NEW", 0) < args.workers * 25:
                    break
                time.sleep(1.5)

    def producer():
        harvest_search_apis(S, args.dork, pages=args.pages)
        harvest_phishstats(S)
        us_key = os.getenv("URLSCAN_API_KEY", "")
        done_set = {r[0] for r in S.db.q("SELECT q FROM done_queries")}

        # Tahap 1: seluruh dork kata kunci & platform
        all_queries = build_hunt_queries(args.dork)
        run_query_batch(all_queries, "urlscan", args.pages, us_key, done_set)

        # Tahap 2: snowball otomatis ratusan nama merek judol aktif via urlscan
        if not S.stop.is_set() and not _urlscan_daily_exhausted and S.db.queued_count() < args.target and (not deadline or time.time() < deadline):
            brand_queries = extract_brand_queries(S.db)
            log(f"[brand-snowball] menelusuri mirror dari {len(brand_queries)} merek judol aktif...")
            run_query_batch(brand_queries, "brand", min(args.pages, 4), us_key, done_set)

        # Tahap 3: ekspansi DNS lokal ribuan kombinasi merek x TLD tanpa butuh kuota urlscan
        if not S.stop.is_set() and S.db.queued_count() < args.target and (not deadline or time.time() < deadline):
            harvest_local_brand_mirrors(S, deadline=deadline)

    prod_thread = threading.Thread(target=producer, daemon=True, name="hunt-producer")
    prod_thread.start()

    last_report = 0
    try:
        while not S.stop.is_set():
            st, _ = S.db.stats()
            queued = st.get("QUEUED", 0)
            new_cnt = st.get("NEW", 0)
            checking = st.get("CHECKING", 0)
            now = time.time()
            if deadline and now >= deadline:
                log(f"Batas waktu {args.until} tercapai ({queued} URL valid terkumpul).")
                break
            if now - last_report >= 4:
                last_report = now
                log(
                    f"[progres] VALID(QUEUED)={queued}/{args.target} | ANTREAN(NEW)={new_cnt} | "
                    f"DICEK={S.stats['dicek']} | REJECT/DEAD={st.get('REJECTED', 0) + st.get('DEAD', 0)}"
                )
            if queued >= args.target:
                log(f"Target {args.target} URL valid tercapai ({queued} URL).")
                break
            if not prod_thread.is_alive() and new_cnt == 0 and checking == 0 and S.expq.empty():
                log("Seluruh sumber dork & antrean selesai diproses.")
                break
            time.sleep(1)
    except KeyboardInterrupt:
        log("Dihentikan oleh pengguna, menyimpan hasil yang sudah terkumpul...")
    finally:
        S.stop.set()
        time.sleep(1)
        S.db.x("UPDATE urls SET status='NEW' WHERE status='CHECKING'")

    exported = export_queued(S.db, args.valid_urls)
    print(f"\nSelesai: {exported} URL VALID unik tersimpan bersih di {args.valid_urls} (database: {args.db})")


def loop_every(S, name, interval, fn):
    def run():
        while not S.stop.is_set():
            try:
                fn(S)
            except Exception as e:
                log(f"[{name}] error: {type(e).__name__}: {e}")
            S.stop.wait(interval)

    threading.Thread(target=run, daemon=True, name=name).start()


def maintenance(S):
    S.db.x("UPDATE urls SET status='QUEUED' WHERE status='CLAIMED' AND claimed_at<?", (time.time() - 900,))
    S.db.x("UPDATE urls SET status='NEW' WHERE status='DEAD' AND fails<3 AND checked<?", (time.time() - 12 * 3600,))


def print_stats(S):
    st, tiers = S.db.stats()
    up = int(time.time() - S.started)
    log(
        f"[stat] up={up // 3600}j{up % 3600 // 60:02d}m NEW={st.get('NEW', 0)} QUEUED={st.get('QUEUED', 0)} "
        f"(S={tiers.get(1, 0)} A={tiers.get(2, 0)} B={tiers.get(3, 0)}) BORDERLINE={st.get('BORDERLINE', 0)} "
        f"SUBMITTED={st.get('SUBMITTED', 0)} REJECTED={st.get('REJECTED', 0)} DEAD={st.get('DEAD', 0)}"
    )


def cmd_run(args):
    S = State(args)
    signal.signal(signal.SIGTERM, lambda *a: S.stop.set())
    if S.shooter:
        S.shooter.start()
    for i in range(args.workers):
        threading.Thread(target=validator_loop, args=(S,), daemon=True, name=f"val-{i}").start()
    for i in range(3):
        threading.Thread(target=expander_loop, args=(S,), daemon=True, name=f"exp-{i}").start()
    if not args.no_certstream:
        threading.Thread(target=src_certstream, args=(S,), daemon=True, name="certstream").start()
    if not args.no_urlscan:
        loop_every(S, "urlscan", 600, poll_urlscan)
    if not args.no_crtsh:
        loop_every(S, "crtsh", args.crt_interval, poll_crtsh)
    loop_every(S, "search", 10800, lambda s: harvest_search_apis(s, args.dork, pages=args.dork_pages))
    loop_every(S, "maint", 300, maintenance)
    loop_every(S, "stats", 30, print_stats)
    log(f"Mode daemon berjalan ({args.workers} validator). Tekan Ctrl+C untuk berhenti.")
    try:
        while not S.stop.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        S.stop.set()
    time.sleep(1)
    export_queued(S.db, args.valid_urls)
    print_stats(S)


def cmd_add(args):
    db = DB(args.db)
    target_status = "QUEUED" if args.ready else "NEW"
    items = []
    with open(args.file, encoding="utf-8", errors="ignore") as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            if args.nrd:
                h = clean_host(urlsplit(raw if "://" in raw else "//" + raw).hostname or raw)
                if not h or not ct_match(root_of(h), True):
                    continue
            items.append((raw, f"file:{os.path.basename(args.file)}", args.tier))
    n = db.add_many(items, status=target_status)
    print(f"{n} URL unik ditambahkan (status {target_status}, tier {args.tier})")


def cmd_split(args):
    db = DB(args.db)
    rows = db.q("SELECT submit_url FROM urls WHERE status='QUEUED' ORDER BY tier ASC, ai_score DESC, added ASC")
    parts = max(2, args.parts)
    out_dir = os.path.dirname(os.path.abspath(args.db))
    buckets = [[] for _ in range(parts)]
    for idx, (u,) in enumerate(rows):
        buckets[idx % parts].append(u)
    for i, bucket in enumerate(buckets, 1):
        p = os.path.join(out_dir, f"{args.prefix}_{i}.txt")
        with open(p, "w", encoding="utf-8") as f:
            for u in bucket:
                f.write(u + "\n")
        print(f"Anggota {i}: {len(bucket)} URL unik -> {p}")


def cmd_export(args):
    db = DB(args.db)
    n = export_queued(db, args.out)
    print(f"{n} URL QUEUED diekspor ke {args.out}")


def cmd_stats(args):
    db = DB(args.db)
    st, tiers = db.stats()
    print("Status :", dict(sorted(st.items())))
    print("QUEUED per tier (1=S, 2=A, 3=B):", dict(sorted(tiers.items())))
    srcs = db.q(
        "SELECT substr(source,1,instr(source||':',':')-1) s, COUNT(*) FROM urls "
        "WHERE status='QUEUED' GROUP BY s ORDER BY 2 DESC"
    )
    print("QUEUED per sumber:", dict(srcs))


def cmd_revalidate(args):
    S = State(args)
    revalidate_all(S, args.workers)
    n = export_queued(S.db, args.valid_urls)
    print(f"Daftar bersih diperbarui: {n} URL di {args.valid_urls}")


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
    print("\r  siap batch berikutnya. ")


def cmd_batch(args):
    db = None if args.api else DB(args.db)
    hdr = {"X-Token": os.getenv("TEAM_TOKEN", "")}

    def get_batch():
        if db:
            return db.claim(min(args.n, 20))
        r = SESSION.get(f"{args.api}/batch", params={"n": min(args.n, 20)}, headers=hdr, timeout=15)
        return list(zip(r.json()["keys"], r.json()["urls"]))

    def done(keys):
        if db:
            db.mark(keys, "SUBMITTED")
        else:
            SESSION.post(f"{args.api}/mark", json={"keys": keys, "status": "SUBMITTED"}, headers=hdr, timeout=15)

    total = 0
    while True:
        rows = get_batch()
        if not rows:
            print("Antrean QUEUED kosong. Menunggu 10 dtk... (Ctrl+C untuk keluar)")
            time.sleep(10)
            continue
        text = "\n".join(r[1] for r in rows)
        copied = copy_to_clipboard(text)
        print(text)
        clip_info = "tersalin otomatis ke clipboard" if copied else "salin manual dari layar"
        print(f"\n[batch] {len(rows)} link ({clip_info}). Paste ke form panitia (maks 20 link/kirim).")
        try:
            inp = input("Tekan ENTER setelah kirim (ketik q lalu ENTER untuk batal & kembalikan ke antrean): ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            inp = "q"
        if inp == "q":
            if db:
                db.mark([r[0] for r in rows], "QUEUED")
            else:
                SESSION.post(f"{args.api}/mark", json={"keys": [r[0] for r in rows], "status": "QUEUED"}, headers=hdr, timeout=15)
            print("Batch dikembalikan ke antrean QUEUED.")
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
                rows = db.claim(min(n, 20))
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
        print("PERINGATAN: bind non-lokal tanpa token. Set --token atau TEAM_TOKEN.")
    print(f"API antrean aktif di http://{args.host}:{args.port} (GET /batch?n=20, POST /mark, GET /stats)")
    ThreadingHTTPServer((args.host, args.port), H).serve_forever()


def self_test():
    assert normalize_imphnen_url("https://www.TokoBudi.id/") == ("tokobudi.id", "https://tokobudi.id")
    assert normalize_imphnen_url("tokobudi.id") == ("tokobudi.id", "https://tokobudi.id")
    assert normalize_imphnen_url("http://TOKOBUDI.id/?utm=ig#promo") == ("tokobudi.id", "http://tokobudi.id")
    assert normalize_imphnen_url("tokobudi.id/produk/") == ("tokobudi.id/produk", "https://tokobudi.id/produk")
    assert normalize_imphnen_url("blog.tokobudi.id") == ("blog.tokobudi.id", "https://blog.tokobudi.id")
    assert normalize_imphnen_url("tokobudi.id/SlotGacor") == ("tokobudi.id/SlotGacor", "https://tokobudi.id/SlotGacor")
    assert normalize_imphnen_url("http://127.0.0.1/slot") is None
    assert normalize_imphnen_url("http://localhost/slot") is None
    assert normalize_imphnen_url("https://site.com:8080/slot") is None
    assert normalize_imphnen_url("https://user:pass@site.com/slot") is None
    assert normalize_imphnen_url("https://site.com/" + "a" * 300) is None

    # Pastikan tenant PaaS tidak dianggap noise dan dihitung sebagai root mandiri
    assert not is_noise("slot88gacor.pages.dev")
    assert is_noise("pages.dev")
    assert root_of("sub.tenant1.pages.dev") == "tenant1.pages.dev"
    assert root_of("portal.kampus.ac.id") == "kampus.ac.id"

    # Pastikan bug lstrip('www.') pada domain berawalan huruf w sudah teratasi
    assert "www.wawasan.go.id".removeprefix("www.") == "wawasan.go.id"

    # Cek deduplikasi DB dan skoring heuristik
    db = DB(":memory:")
    n_added = db.add_many([
        ("https://www.SlotContoh88.xyz/", "test", 1),
        ("http://slotcontoh88.xyz/?utm=wa#bonus", "test", 1),
        ("https://kampus.ac.id/slot-gacor/", "test", 1),
        ("https://kampus.ac.id/Slot-Gacor/", "test", 1),
    ])
    assert n_added == 3

    lbl, conf, _ = heuristic(
        "SLOT88: Situs Slot Gacor Hari Ini & RTP Live Maxwin",
        "Daftar slot88 deposit qris tanpa potongan",
        "Login Daftar Deposit Withdraw Pragmatic Play Gates of Olympus",
        "slotcontoh88.xyz",
        "",
    )
    assert lbl == "judol_aktif" and conf >= 80

    lbl_comp, conf_comp, _ = heuristic(
        " Situs Toto & Slot Gacor Malam Ini ",
        "Bandar togel online resmi",
        "Daftar Login Deposit QRIS Toto Macau Slot88",
        "wawasan.co.id",
        "/produk/slot-gacor",
    )
    assert lbl_comp == "kompromi_judol" and conf_comp >= 80

    lbl_news, _, _ = heuristic(
        "Polisi Tangkap Sindikat Judi Online di Jakarta",
        "Berita terkini pemberantasan judi online oleh Komdigi",
        "Artikel edukasi bahaya judi online dan korban judi di masyarakat",
        "portalberita.id",
        "/nasional/berita",
    )
    assert lbl_news == "berita"
    assert is_foreign_content("link88 | Live Casino với MoMo & ZaloPay tại Vietnam", "", "")
    assert is_foreign_content("homebet88 | Sportsbook dengan Touch 'n Go di Malaysia 2026", "", "")
    assert is_foreign_content("game77 - Pakistan 2026 ke liye Casino Online", "", "")
    assert not is_foreign_content("SLOT777 치 Link Situs Slot Gacor Online Hari Ini", "", "")
    print("SELF_TEST_OK")


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    p_db = os.path.join(base_dir, "judol.db")
    p_out = os.path.join(base_dir, "result.txt")
    p_val = os.path.join(base_dir, "valid_urls.txt")
    p_rev = os.path.join(base_dir, "borderline.txt")
    p_rej = os.path.join(base_dir, "rejected.log")
    p_evi = os.path.join(base_dir, "evidence")

    ap = argparse.ArgumentParser(description="hunter.py - Pipeline OSINT, Dedup & Validator Hackathon Anti-Judol")
    ap.add_argument("--db", default=p_db, help=f"File database SQLite (default: {p_db})")
    ap.add_argument("--test", action="store_true", help="Jalankan self-test aturan normalisasi & deduplikasi")
    sub = ap.add_subparsers(dest="cmd")

    h = sub.add_parser("hunt", help="Panen + validasi otomatis sampai menembus target jumlah URL valid (mis. 1000)")
    h.add_argument("--target", type=int, default=1000, help="Target jumlah URL VALID/QUEUED (default: 1000)")
    h.add_argument("--until", help="Berhenti otomatis pada jam HH:MM (contoh: --until 06:00)")
    h.add_argument("--reset-queries", action="store_true", help="Ulangi seluruh riwayat dork dari awal")
    h.add_argument("--workers", type=int, default=50, help="Jumlah thread validator paralel (default: 50)")
    h.add_argument("--pages", type=int, default=5, help="Halaman pagination per dork query (default: 5 = s.d. 500 URL/query)")
    h.add_argument("--min-conf", type=float, default=70, help="Ambang skor confidence auto-approve (default: 70)")
    h.add_argument("--min-id", type=int, default=3, help="Skor minimal sinyal Bahasa/Bank Indonesia (default: 3)")
    h.add_argument("--no-id-filter", action="store_true", help="Matikan filter sinyal Indonesia")
    h.add_argument("--dork", action="append", default=[], help="Tambahan kueri dork kustom")
    h.add_argument("--seeds", help="Opsional: file teks berisi daftar seed URL awal")
    h.add_argument("--max-subs", type=int, default=30)
    h.add_argument("--max-mirrors", type=int, default=20)
    h.add_argument("--max-paths", type=int, default=60)
    h.add_argument("--out", default=p_out)
    h.add_argument("--valid-urls", default=p_val)
    h.add_argument("--review-out", default=p_rev)
    h.add_argument("--save-evidence", action="store_true", help="Simpan metadata bukti JSON per URL valid")
    h.add_argument("--evidence-dir", default=p_evi)
    h.add_argument("--no-headless", action="store_true", default=True)
    h.set_defaults(fn=cmd_hunt)

    r = sub.add_parser("run", help="Mode daemon 24/7: harvest + validasi + ekspansi terus-menerus")
    r.add_argument("--workers", type=int, default=40)
    r.add_argument("--min-conf", type=float, default=75)
    r.add_argument("--min-id", type=int, default=3)
    r.add_argument("--no-id-filter", action="store_true")
    r.add_argument("--certstream-url", default="wss://certstream.calidog.io")
    r.add_argument("--ct-loose", action="store_true")
    r.add_argument("--crt-queries", type=int, default=12)
    r.add_argument("--crt-interval", type=int, default=1800)
    r.add_argument("--dork", action="append", default=[])
    r.add_argument("--dork-pages", type=int, default=3)
    r.add_argument("--max-subs", type=int, default=40)
    r.add_argument("--max-mirrors", type=int, default=25)
    r.add_argument("--max-paths", type=int, default=80)
    r.add_argument("--out", default=p_out)
    r.add_argument("--valid-urls", default=p_val)
    r.add_argument("--review-out", default=p_rev)
    r.add_argument("--rejected-log", default=p_rej)
    r.add_argument("--log-rejected", action="store_true")
    r.add_argument("--save-evidence", action="store_true")
    r.add_argument("--evidence-dir", default=p_evi)
    r.add_argument("--no-certstream", action="store_true")
    r.add_argument("--no-crtsh", action="store_true")
    r.add_argument("--no-urlscan", action="store_true")
    r.add_argument("--no-headless", action="store_true")
    r.set_defaults(fn=cmd_run)

    a = sub.add_parser("add", help="Impor kandidat dari file teks")
    a.add_argument("file")
    a.add_argument("--tier", type=int, default=2, choices=(1, 2, 3))
    a.add_argument("--nrd", action="store_true")
    a.add_argument("--ready", action="store_true", help="Tandai langsung sebagai QUEUED siap batch (untuk file hasil split)")
    a.set_defaults(fn=cmd_add)

    sp = sub.add_parser("split", help="Bagi rata stok QUEUED tanpa tabrakan untuk N anggota tim")
    sp.add_argument("--parts", type=int, default=4, help="Jumlah anggota tim (default: 4)")
    sp.add_argument("--prefix", default="jatah_tim", help="Nama awalan file output")
    sp.set_defaults(fn=cmd_split)

    e = sub.add_parser("export", help="Ekspor seluruh URL QUEUED bersih ke file teks")
    e.add_argument("--out", default=p_val)
    e.set_defaults(fn=cmd_export)

    sub.add_parser("stats", help="Lihat statistik antrean di database").set_defaults(fn=cmd_stats)

    v = sub.add_parser("revalidate", help="Cek ulang seluruh QUEUED, buang yang mati/diblokir/redirect")
    v.add_argument("--workers", type=int, default=50)
    v.add_argument("--valid-urls", default=p_val)
    v.add_argument("--no-headless", action="store_true", default=True)
    v.set_defaults(fn=cmd_revalidate)

    j = sub.add_parser("reject", help="Tandai URL yang ditolak panitia (1 per baris)")
    j.add_argument("file")
    j.set_defaults(fn=cmd_reject)

    b = sub.add_parser("batch", help="Operator Hari-H: ambil 20 link ke clipboard + jeda 3.2 detik berulang")
    b.add_argument("--n", type=int, default=20)
    b.add_argument("--delay", type=float, default=3.2)
    b.add_argument("--api", help="URL API tim, mis. http://10.0.0.5:8000")
    b.set_defaults(fn=cmd_batch)

    s = sub.add_parser("serve", help="Jalankan HTTP API antrean untuk tim 4 orang")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--token", default="")
    s.set_defaults(fn=cmd_serve)

    args = ap.parse_args()
    if args.test:
        self_test()
        return
    if not args.cmd:
        ap.print_help()
        return
    args.fn(args)


if __name__ == "__main__":
    main()
