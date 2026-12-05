#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dossier_builder.py - Triase kandidat judol -> klaster -> claims.json + dossier PDF
                      sesuai "Hackathon 303 - Handbook Peserta v1.0".

ALUR 3 FASE (karena satu submission = 1 seed domain + claims.json + 1 PDF, bukan bulk link):
  scan     - cek hidup/mati + ambil sinyal ringan untuk SEMUA kandidat (cepat, paralel)
  cluster  - kelompokkan jadi klaster dengan >=2 kelas sinyal independen (konten/sertifikat),
             infra (NS/IP) hanya anotasi lemah sesuai Bagian 8 & Lampiran A.2 handbook
  build    - untuk submission terpilih: ambil bukti lebih dalam (DNS, RDAP, SAN, mirror,
             tracker/ads, instrumen pembayaran dari halaman publik), lalu tulis
             dossiers/<seed>/claims.json dan dossiers/<seed>/dossier.pdf

TIDAK MENGOTOMATISASI (dan tidak akan ditambahkan meski diminta):
  DEEP_ENV, DEEP_GIT, DEEP_SQL, DEEP_PMA, DEEP_DATA, DEEP_WRITE (Lampiran A.3)
  Semua item itu memerlukan mengakses atau mengubah sistem pihak lain tanpa izin
  (kredensial yang bocor, dump database, bukti akses tulis). Itu tetap akses ilegal
  menurut UU ITE walau targetnya situs judi ilegal, jadi ini di luar lingkup tool ini.
  ACT_* (tiket abuse, status blokir) juga tidak diotomatisasi karena itu tindakan nyata
  (mengirim aduan) yang sebaiknya dilakukan sadar oleh manusia, bukan oleh script.

INSTALASI
  pip install requests reportlab
  Opsional: pip install dnspython mmh3 playwright && playwright install chromium

PENGGUNAAN
  python dossier_builder.py scan --result-file result.txt --out scan.db --workers 50
  python dossier_builder.py scan --urls-file valid_urls.txt --out scan.db --workers 50
  python dossier_builder.py cluster --db scan.db --out clusters.json
  python dossier_builder.py build --db scan.db --clusters clusters.json --top 60 --out dossiers/
  python dossier_builder.py build --db scan.db --clusters clusters.json --seed contoh-slot123.xyz --out dossiers/
  python dossier_builder.py mark-submitted contoh-slot123.xyz --state submit_state.json
  python dossier_builder.py pace --state submit_state.json

CATATAN JUJUR
  - "tools_used" di claims.json diisi otomatis dengan tool yang BENAR dipakai script ini.
  - "ai_used" sengaja dikosongkan: isi sendiri sesuai yang benar-benar Anda pakai (handbook
    Bagian 9.2 #14 melarang klaim AI tanpa bukti nyata).
  - Semua hasil di sini bahan mentah. Anda tetap wajib cek manual sebelum submit (screenshot,
    kutipan, dan nomor yang diklaim harus benar-benar ada di halaman, sesuai Bagian 6.3).
"""
import argparse
import codecs
import datetime as dt
import hashlib
import html as htmllib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit, urljoin

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    sys.exit("Modul 'requests' belum terpasang: pip install requests")
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                                     Image as RLImage, PageBreak)
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
except ImportError:
    sys.exit("Modul 'reportlab' belum terpasang (untuk membuat PDF): pip install reportlab")
try:
    import dns.resolver as DNSRES
except ImportError:
    DNSRES = None
try:
    import mmh3
except ImportError:
    mmh3 = None

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
RESOLVERS = ["1.1.1.1", "8.8.8.8"]
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": UA, "Accept-Language": "id-ID,id;q=0.9,en;q=0.7"})

SECOND_LEVEL = {"co.id", "or.id", "web.id", "ac.id", "go.id", "sch.id", "my.id", "biz.id", "net.id",
                "mil.id", "desa.id", "ponpes.id", "co.uk", "com.au", "com.sg", "com.my"}
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
NOISE = ("google.", "gstatic", "googleapis", "cloudflare", "jsdelivr", "cdnjs", "facebook.", "fb.com",
         "instagram.", "youtube.", "tiktok.", "whatsapp.", "wa.me", "t.me", "apple.com", "microsoft.",
         "amazon", "unpkg", "sentry", "doubleclick", "wikipedia.", "linkedin.")

GA_RE = re.compile(r"\b(G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,2})\b")
GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{5,8})\b")
ADSENSE_RE = re.compile(r"\b(ca-pub-\d{10,})\b")
PIXEL_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,16})['\"]")
BANK_NAMES = ["bca", "bni", "bri", "mandiri", "cimb", "danamon", "permata", "btn", "btpn"]
EWALLET_NAMES = ["dana", "ovo", "gopay", "linkaja", "shopeepay"]
BANK_RE = re.compile(r"\b(" + "|".join(BANK_NAMES) + r")\b[^0-9]{0,15}([0-9][0-9 .\-]{7,20}[0-9])", re.I)
EWALLET_RE = re.compile(r"\b(" + "|".join(EWALLET_NAMES) + r")\b[^0-9]{0,15}((?:\+62|62|0)8[0-9 \-]{8,13}[0-9])", re.I)
QRIS_RE = re.compile(r"\bNMID\s*[:\-]?\s*([A-Z0-9]{10,20})\b", re.I)
VA_RE = re.compile(r"\bvirtual account\b[^0-9]{0,20}([0-9]{4,6})\b", re.I)
LICENSE_RE = re.compile(r"(PAGCOR|lisensi resmi|first cagayan|curacao|malta gaming)", re.I)
TOS_RE = re.compile(r'href=["\']([^"\']*(?:terms|syarat|ketentuan)[^"\']*)["\']', re.I)
MIRROR_PAGE_RE = re.compile(r"link[\s_-]?alternatif|mirror|alternative[\s_-]?link", re.I)
JUDOL_KW = ["slot gacor", "slot online", "situs slot", "togel", "maxwin", "rtp live", "rtp slot",
            "judi online", "sbobet", "casino online", "bandar togel", "link alternatif",
            "deposit pulsa", "gates of olympus", "situs toto"]

ITEM_POINTS = {  # item_code: (poin, kelas). ACT_* & DEEP_* sengaja tidak dicantumkan (lihat docstring).
    "EVID_BASIC": 1, "EVID_ACTIVE": 1, "EVID_KEYWORD": 1, "EVID_FINGERPRINT": 1, "LINK_ALT": 2,
    "KLASTER_SIG1": 1, "KLASTER_SIG2": 2, "KLASTER_3": 3, "KLASTER_10": 3, "KLASTER_DOSSIER": 3,
    "LEGAL_CLAIM": 2, "ADS_NETWORK": 3, "ADS_REDIRECT": 3, "ADS_AUDIT": 3, "ADS_STORE": 3,
    "PAY_BANK": 4, "PAY_EWALLET": 4, "PAY_QRIS": 4, "PAY_VA": 4, "PAY_MAP": 4,
}
CAP_PER_CLUSTER = 20


def ts():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"[{ts()}] {msg}", file=sys.stderr, flush=True)


# ============================================================================
# Normalisasi host (persis gaya aturan panitia: tanpa www/path/port, huruf kecil)
# ============================================================================
def clean_host(raw):
    h = (raw or "").strip().lower()
    if "://" in h:
        h = urlsplit(h).hostname or ""
    h = h.split("/")[0].split(":")[0].lstrip("*.").strip(".")
    if h.startswith("www."):
        h = h[4:]
    if not h or not HOST_RE.match(h) or any(n in h for n in NOISE):
        return None
    return h


def root_of(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ============================================================================
# DNS publik (hindari hasil keliru akibat DNS ISP/blokir lokal)
# ============================================================================
def dns_a(host):
    if DNSRES:
        r = DNSRES.Resolver(configure=False)
        r.nameservers, r.lifetime, r.timeout = RESOLVERS, 5, 3
        try:
            return [a.to_text() for a in r.resolve(host, "A")]
        except Exception:
            return []
    try:
        return list({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET)})
    except Exception:
        return []


def is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ============================================================================
# Fetch & ekstraksi (semua PASIF: GET halaman publik saja)
# ============================================================================
def fetch(url, timeout=10, max_bytes=1_200_000):
    try:
        r = SESSION.get(url, timeout=timeout, allow_redirects=True, stream=True, verify=False)
        body = b""
        for ch in r.iter_content(65536):
            body += ch
            if len(body) > max_bytes:
                break
        r.close()
        return r, body
    except Exception:
        return None, b""


def decode(r, body):
    enc = r.encoding if r and r.encoding and r.encoding.lower() != "iso-8859-1" else "utf-8"
    try:
        return body.decode(enc, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def html_to_text(h):
    h = re.sub(r"(?is)<(script|style|noscript).*?</\1>", " ", h)
    h = re.sub(r"(?s)<[^>]+>", " ", h)
    return re.sub(r"\s+", " ", htmllib.unescape(h)).strip()


def page_title(html):
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    return re.sub(r"\s+", " ", htmllib.unescape(m.group(1))).strip()[:160] if m else ""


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


def extract_trackers(html):
    return {"ga": sorted(set(GA_RE.findall(html)))[:4], "gtm": sorted(set(GTM_RE.findall(html)))[:4],
            "adsense": sorted(set(ADSENSE_RE.findall(html)))[:4], "pixel": sorted(set(PIXEL_RE.findall(html)))[:4]}


def content_key(tr, fav):
    """Kunci kelas 'konten': kombinasi tracker/favicon. None kalau tidak ada sinyal sama sekali."""
    ids = tr["ga"] + tr["gtm"] + tr["adsense"] + tr["pixel"]
    if ids:
        return "trk:" + ids[0]
    if fav:
        return "fav:" + fav
    return None


# ============================================================================
# FASE 1: scan - liveness + sinyal ringan untuk semua kandidat (paralel, cepat)
# ============================================================================
def open_scan_db(path):
    c = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("""CREATE TABLE IF NOT EXISTS scan(
        host TEXT PRIMARY KEY, seed TEXT, alive INT, status INT, final_url TEXT, title TEXT,
        favicon TEXT, ga TEXT, gtm TEXT, adsense TEXT, pixel TEXT, text_len INT, checked REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_seed ON scan(seed)")
    return c


def load_candidate_hosts(args):
    hosts = set()
    if args.result_file:                      # format result.txt dari hunter_live.py
        with open(args.result_file, encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = re.search(r"https?://[^\s|]+", line)
                if m:
                    h = clean_host(m.group(0))
                    if h:
                        hosts.add(h)
    if args.urls_file:                         # satu URL/domain per baris (valid_urls.txt, dsb.)
        with open(args.urls_file, encoding="utf-8", errors="ignore") as f:
            for line in f:
                h = clean_host(line.strip())
                if h:
                    hosts.add(h)
    return hosts


def scan_one(host):
    row = {"host": host, "seed": root_of(host), "alive": 0, "status": None, "final_url": "",
           "title": "", "favicon": "", "ga": "", "gtm": "", "adsense": "", "pixel": "", "text_len": 0}
    for scheme in ("https://", "http://"):
        r, body = fetch(scheme + host + "/", timeout=8)
        if r is not None:
            break
    if r is None:
        return row
    html = decode(r, body)
    row.update(alive=1, status=r.status_code, final_url=r.url, title=page_title(html),
               text_len=len(html_to_text(html)))
    tr = extract_trackers(html)
    row.update(ga=",".join(tr["ga"]), gtm=",".join(tr["gtm"]), adsense=",".join(tr["adsense"]),
               pixel=",".join(tr["pixel"]), favicon=favicon_hash(r.url, html))
    return row


def cmd_scan(args):
    hosts = load_candidate_hosts(args)
    if not hosts:
        sys.exit("Tidak ada kandidat. Berikan --result-file atau --urls-file.")
    log(f"{len(hosts)} host unik akan di-scan dengan {args.workers} worker")
    db = open_scan_db(args.out)
    done, alive = 0, 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(scan_one, h): h for h in hosts}
        for fut in as_completed(futs):
            row = fut.result()
            db.execute("""INSERT OR REPLACE INTO scan
                (host,seed,alive,status,final_url,title,favicon,ga,gtm,adsense,pixel,text_len,checked)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (row["host"], row["seed"], row["alive"], row["status"], row["final_url"],
                        row["title"], row["favicon"], row["ga"], row["gtm"], row["adsense"],
                        row["pixel"], row["text_len"], time.time()))
            done += 1
            alive += row["alive"]
            if done % 200 == 0:
                log(f"scan {done}/{len(hosts)} (hidup: {alive})")
    log(f"selesai: {done} dicek, {alive} hidup -> {args.out}")


# ============================================================================
# FASE 2: cluster - union-find pada kelas 'konten' (tracker/favicon); 'sertifikat'
#         (SAN crt.sh) dipakai untuk menguatkan independensi, bukan untuk menyatukan.
# ============================================================================
def crt_san(domain):
    """Ambil SAN sertifikat terbaru untuk domain. Dipakai sebagai kelas sinyal KEDUA (independen)."""
    try:
        r = SESSION.get("https://crt.sh/", params={"q": domain, "output": "json", "exclude": "expired"}, timeout=40)
        if r.status_code != 200:
            return set()
        rows = r.json()
        rows.sort(key=lambda x: x.get("id", 0), reverse=True)
        out = set()
        for row in rows[:5]:
            for n in str(row.get("name_value", "")).split("\n"):
                h = clean_host(n)
                if h:
                    out.add(h)
        return out
    except Exception:
        return set()


def build_clusters(db, san_cache_limit=40):
    rows = db.execute("SELECT host,seed,favicon,ga,gtm,adsense,pixel,title FROM scan WHERE alive=1").fetchall()
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        parent[find(a)] = find(b)

    by_key = defaultdict(list)
    host_tr = {}
    for host, seed, fav, ga, gtm, ads, px, title in rows:
        find(host)
        tr = {"ga": ga.split(",") if ga else [], "gtm": gtm.split(",") if gtm else [],
              "adsense": ads.split(",") if ads else [], "pixel": px.split(",") if px else []}
        host_tr[host] = (tr, fav, title)
        k = content_key(tr, fav)
        if k:
            by_key[k].append(host)
    for members in by_key.values():
        for m in members[1:]:
            union(members[0], m)

    groups = defaultdict(list)
    for host, *_ in rows:
        groups[find(host)].append(host)

    # kelas 'sertifikat' (SAN): cek sampel klaster terbesar dulu, batasi jumlah query crt.sh
    clusters = []
    sized = sorted(groups.values(), key=len, reverse=True)
    for i, members in enumerate(sized):
        if len(members) < 2:
            continue
        cert_confirmed = False
        san = set()
        if i < san_cache_limit:                         # batasi beban ke crt.sh
            san = crt_san(members[0])
            cert_confirmed = len(san & set(members)) >= 1
        classes = ["konten"]
        if cert_confirmed:
            classes.append("sertifikat")
        clusters.append({
            "members": sorted(members), "classes": classes, "san_sample": sorted(san)[:15],
            "seeds": sorted({root_of(h) for h in members}),
            "titles": sorted({host_tr[h][2] for h in members if host_tr[h][2]})[:5],
        })
    clusters.sort(key=lambda c: (len(c["classes"]) >= 2, len(c["members"])), reverse=True)
    return clusters


def estimate_cluster_items(cluster):
    """Perkiraan item_code yang masuk akal diklaim untuk klaster ini (sebelum pengecekan mendalam di fase build)."""
    n, classes = len(cluster["members"]), cluster["classes"]
    items = ["EVID_BASIC"]
    if n >= 2:
        items.append("KLASTER_SIG1")
    if n >= 2 and len(classes) >= 2:
        items.append("KLASTER_SIG2")
    if n >= 3 and len(classes) >= 2:
        items.append("KLASTER_3")
    if n >= 10:
        items.append("KLASTER_10")
    return items


def score_items(items):
    total, seen = 0, set()
    for it in items:
        if it not in seen:
            seen.add(it)
            total += ITEM_POINTS.get(it, 0)
    return min(total, CAP_PER_CLUSTER)


def cmd_cluster(args):
    db = open_scan_db(args.db)
    clusters = build_clusters(db)
    for c in clusters:
        c["estimasi_item"] = estimate_cluster_items(c)
        c["estimasi_poin"] = score_items(c["estimasi_item"])
    clusters.sort(key=lambda c: -c["estimasi_poin"])
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(clusters, f, ensure_ascii=False, indent=2)
    multi = [c for c in clusters if len(c["members"]) >= 2]
    singles = len(clusters) - len(multi)
    log(f"{len(clusters)} kelompok ({len(multi)} klaster >=2 domain, {singles} domain tunggal) -> {args.out}")
    print("\nTop 10 klaster (urut estimasi poin, cap 20/klaster):")
    for c in clusters[:10]:
        print(f"  seed={c['seeds'][0]:<28} anggota={len(c['members']):<4} kelas={c['classes']} "
              f"estimasi={c['estimasi_poin']} item={c['estimasi_item']}")


# ============================================================================
# FASE 3: build - bukti lebih dalam + claims.json + dossier.pdf untuk submission terpilih
# ============================================================================
def rdap_whois(host):
    try:
        r = SESSION.get(f"https://rdap.org/domain/{host}", timeout=15)
        if r.status_code == 200:
            j = r.json()
            reg = next((e.get("vcardArray", [None, []])[1] for e in j.get("entities", [])
                       if "registrar" in e.get("roles", [])), None)
            events = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
            return {"registrar_hint": bool(reg), "created": events.get("registration", ""),
                    "updated": events.get("last changed", "")}
    except Exception:
        pass
    return {"registrar_hint": False, "created": "", "updated": ""}


def find_mirrors(host, html, base):
    """Cari halaman link-alternatif / daftar mirror. LINK_ALT butuh >=2 mirror."""
    mirrors = set()
    candidate_paths = ["/link-alternatif", "/alternatif", "/mirror", "/linkalternatif"]
    pages = [html] if MIRROR_PAGE_RE.search(html) else []
    for p in candidate_paths:
        r, body = fetch(urljoin(base, p), timeout=8)
        if r is not None and r.status_code == 200:
            pages.append(decode(r, body))
    for pg in pages:
        for m in re.finditer(r"""href=["\']([^"\']+)["\']""", pg, re.I):
            h = clean_host(urljoin(base, m.group(1)))
            if h and h != host:
                mirrors.add(h)
    return sorted(mirrors)[:20]


def extract_payment(text):
    pay = {"bank": [], "ewallet": [], "qris": [], "va": []}
    for name, num in BANK_RE.findall(text):
        pay["bank"].append(f"{name.upper()} {re.sub(r'[^0-9]', '', num)}")
    for name, num in EWALLET_RE.findall(text):
        pay["ewallet"].append(f"{name.upper()} {num}")
    for nmid in QRIS_RE.findall(text):
        pay["qris"].append(nmid)
    for prefix in VA_RE.findall(text):
        pay["va"].append(prefix)
    for k in pay:
        pay[k] = sorted(set(pay[k]))[:10]
    return pay


def extract_ads(html, trackers):
    ads = []
    if trackers["ga"] or trackers["gtm"]:
        ads.append("ADS_AUDIT")
    if trackers["adsense"]:
        ads.append("ADS_NETWORK")
    return ads


def legal_signals(html):
    out = {"license_claim": bool(LICENSE_RE.search(html)), "tos_link": bool(TOS_RE.search(html))}
    return out


def gather_evidence(host):
    """Pengambilan bukti lebih dalam untuk SATU seed domain. Semua lewat GET halaman publik."""
    ev = {"host": host, "alive": False}
    r, body = None, b""
    for scheme in ("https://", "http://"):
        r, body = fetch(scheme + host + "/", timeout=12)
        if r is not None:
            break
    if r is None:
        return ev
    html = decode(r, body)
    text = html_to_text(html)
    ev.update(alive=True, status=r.status_code, final_url=r.url, title=page_title(html),
              server=r.headers.get("Server", ""), cf_ray=r.headers.get("cf-ray", ""))
    ev["ips"] = [ip for ip in dns_a(host) if is_public_ip(ip)]
    ev["whois"] = rdap_whois(host)
    ev["favicon"] = favicon_hash(r.url, html)
    ev["trackers"] = extract_trackers(html)
    ev["mirrors"] = find_mirrors(host, html, r.url)
    ev["payment"] = extract_payment(text)
    ev["ads_items"] = extract_ads(html, ev["trackers"])
    ev["legal"] = legal_signals(html)
    ev["keywords"] = sorted({k for k in JUDOL_KW if k in text.lower()})
    ev["san"] = sorted(crt_san(host))[:15]
    ev["html_excerpt"] = text[:1200]
    return ev


def build_item_list(ev, cluster):
    items = ["EVID_BASIC"]
    if ev.get("whois", {}).get("created") or ev.get("ips"):
        items.append("EVID_ACTIVE")
    if ev.get("keywords"):
        items.append("EVID_KEYWORD")
    if ev.get("server"):
        items.append("EVID_FINGERPRINT")
    if len(ev.get("mirrors", [])) >= 2:
        items.append("LINK_ALT")
    if cluster:
        n, classes = len(cluster["members"]), cluster["classes"]
        if n >= 2:
            items.append("KLASTER_SIG1")
        if n >= 2 and len(classes) >= 2:
            items.append("KLASTER_SIG2")
        if n >= 3 and len(classes) >= 2:
            items.append("KLASTER_3")
        if n >= 10:
            items.append("KLASTER_10")
    items += ev.get("ads_items", [])
    pay = ev.get("payment", {})
    if pay.get("bank"):
        items.append("PAY_BANK")
    if pay.get("ewallet"):
        items.append("PAY_EWALLET")
    if pay.get("qris"):
        items.append("PAY_QRIS")
    if pay.get("va"):
        items.append("PAY_VA")
    if sum(bool(pay.get(k)) for k in ("bank", "ewallet", "qris", "va")) >= 3:
        items.append("PAY_MAP")
    if ev.get("legal", {}).get("license_claim") or ev.get("legal", {}).get("tos_link"):
        items.append("LEGAL_CLAIM")
    # dedup jaga urutan
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def build_claims_json(host, ev, cluster, page_map):
    claims = [{"item_code": it, "evidence_page": page_map.get(it, 3)} for it in build_item_list(ev, cluster)]
    return {
        "submission_id": "",
        "team": "",
        "seed_domain": host,
        "category_claim": "judol",
        "found_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "claims": claims,
        "cluster_claim": [m for m in (cluster["members"] if cluster else []) if m != host][:12],
        "tools_used": ["requests (GET halaman publik)", "crt.sh (SAN sertifikat)", "rdap.org (WHOIS/RDAP)",
                       "resolver DNS publik (1.1.1.1/8.8.8.8)" + (" via dnspython" if DNSRES else ""),
                       "mmh3 favicon hash" if mmh3 else None],
        "ai_used": [],  # WAJIB diisi sendiri, jujur, sesuai yang benar-benar dipakai (lihat docstring)
        "contact": "",
    }


# ---- PDF dossier (Lampiran D) ------------------------------------------------
def build_pdf(path, host, ev, cluster, claims, estimated_score):
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], spaceBefore=10, spaceAfter=4)
    body = styles["BodyText"]
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=8, textColor=colors.grey)
    doc = SimpleDocTemplate(path, pagesize=A4, topMargin=18 * mm, bottomMargin=16 * mm,
                            leftMargin=16 * mm, rightMargin=16 * mm)
    S = []

    def table(rows, widths=None):
        t = Table(rows, colWidths=widths, hAlign="LEFT")
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.whitesmoke),
                               ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    # Hal 1: sampul
    S.append(Paragraph(f"Dossier Temuan - {host}", h1))
    S.append(Paragraph(f"Seed domain: {host} &nbsp;|&nbsp; Kategori: Judi daring (judol) &nbsp;|&nbsp; "
                       f"Waktu dossier dibuat: {ts()}", body))
    S.append(Paragraph(f"Estimasi skor klaster (cap 20): <b>{estimated_score}</b>", body))
    S.append(Spacer(1, 6))
    S.append(Paragraph("Ringkasan", h2))
    kw = ", ".join(ev.get("keywords", [])) or "(tidak terdeteksi otomatis - cek manual)"
    S.append(Paragraph(f"Judul halaman: {htmllib.escape(ev.get('title',''))}. Kata kunci judol yang terdeteksi "
                       f"pada teks halaman: {htmllib.escape(kw)}.", body))
    S.append(Paragraph("Daftar klaim item dan halaman bukti", h2))
    rows = [["item_code", "poin", "halaman"]] + [[c["item_code"], str(ITEM_POINTS.get(c["item_code"], "-")),
                                                   str(c["evidence_page"])] for c in claims["claims"]]
    S.append(table(rows, widths=[55 * mm, 20 * mm, 25 * mm]))
    S.append(Spacer(1, 6))
    S.append(Paragraph("Pernyataan integritas", h2))
    S.append(Paragraph("Seluruh bukti pada dossier ini diambil langsung dari respons GET publik situs target pada "
                       "waktu pengambilan di atas. Tidak ada elemen yang diedit. Nama pemilik rekening/e-wallet "
                       "yang dicantumkan adalah yang memang terpampang terbuka di halaman situs, bukan diambil "
                       "dari sumber lain.", body))
    S.append(PageBreak())

    # Hal 2: blok claims.json
    S.append(Paragraph("1. Blok claims.json", h2))
    S.append(Paragraph("<font face='Courier'>" + htmllib.escape(json.dumps(claims, ensure_ascii=False, indent=2))
                       .replace("\n", "<br/>").replace(" ", "&nbsp;") + "</font>",
                       ParagraphStyle("mono", parent=body, fontSize=7, leading=9)))
    S.append(PageBreak())

    # Hal 3: bukti aktif
    S.append(Paragraph("2. Bukti situs aktif saat diperiksa", h2))
    rows = [["Field", "Nilai"],
            ["URL final", ev.get("final_url", "")],
            ["Status HTTP", str(ev.get("status", ""))],
            ["Server header", ev.get("server", "")],
            ["IP publik", ", ".join(ev.get("ips", []))],
            ["Registrar terdeteksi (RDAP)", "ya" if ev.get("whois", {}).get("registrar_hint") else "tidak"],
            ["Tanggal registrasi (RDAP)", ev.get("whois", {}).get("created", "")],
            ["SAN sertifikat (crt.sh, sampel)", ", ".join(ev.get("san", [])[:8])]]
    S.append(table(rows, widths=[55 * mm, 110 * mm]))
    S.append(Spacer(1, 6))
    S.append(Paragraph("Cuplikan teks halaman (ringkas, bukan dump penuh sesuai anjuran 5.4 handbook):", body))
    S.append(Paragraph(htmllib.escape(ev.get("html_excerpt", ""))[:900], small))
    S.append(PageBreak())

    # Hal 4: klaster
    S.append(Paragraph("3. Klaster operator", h2))
    if cluster:
        S.append(Paragraph(f"Jumlah anggota klaster: {len(cluster['members'])}. Kelas sinyal independen: "
                           f"{', '.join(cluster['classes'])}.", body))
        S.append(table([["Domain anggota"]] + [[m] for m in cluster["members"][:25]], widths=[150 * mm]))
        S.append(Paragraph("Peringatan metodologis: NS pair dan IP bersama TIDAK dipakai sebagai dasar "
                           "penyatuan klaster di sini (hanya sinyal lemah). Penyatuan memakai favicon/ID "
                           "tracker (kelas konten) dan kecocokan SAN sertifikat (kelas sertifikat) bila ada.",
                           small))
    else:
        S.append(Paragraph("Tidak ada anggota klaster lain yang ditemukan secara otomatis untuk domain ini.", body))
    S.append(PageBreak())

    # Hal 5: pembayaran
    S.append(Paragraph("4. Instrumen pembayaran (dari halaman publik)", h2))
    pay = ev.get("payment", {})
    if any(pay.values()):
        rows = [["Jenis", "Detail terdeteksi"]]
        for label, key in (("Bank", "bank"), ("E-wallet", "ewallet"), ("QRIS (NMID)", "qris"), ("Prefix VA", "va")):
            if pay.get(key):
                rows.append([label, ", ".join(pay[key])])
        S.append(table(rows, widths=[35 * mm, 125 * mm]))
        S.append(Paragraph("Catatan: hasil regex otomatis. WAJIB dicocokkan manual dengan screenshot halaman "
                           "deposit sebelum diklaim, sesuai Bagian 6.3 (uji bukti kutipan).", small))
    else:
        S.append(Paragraph("Tidak ada instrumen pembayaran yang terdeteksi otomatis di halaman utama. Cek manual "
                           "halaman /deposit atau sejenisnya bila ada.", body))
    S.append(PageBreak())

    # Hal 6: iklan & legal
    S.append(Paragraph("5. Jaringan iklan, pelacak, dan klaim legal", h2))
    tr = ev.get("trackers", {})
    rows = [["Jenis", "ID"]]
    for label, key in (("Google Analytics", "ga"), ("Google Tag Manager", "gtm"),
                       ("Google AdSense", "adsense"), ("Meta Pixel", "pixel")):
        if tr.get(key):
            rows.append([label, ", ".join(tr[key])])
    if len(rows) > 1:
        S.append(table(rows, widths=[55 * mm, 105 * mm]))
    else:
        S.append(Paragraph("Tidak ada ID tracker yang terdeteksi otomatis.", body))
    leg = ev.get("legal", {})
    S.append(Paragraph(f"Klaim lisensi terdeteksi di teks: {'ya' if leg.get('license_claim') else 'tidak'}. "
                       f"Tautan Syarat/ToS terdeteksi: {'ya' if leg.get('tos_link') else 'tidak'}.", body))
    S.append(PageBreak())

    # Hal 7: mirror
    S.append(Paragraph("6. Mirror / link alternatif", h2))
    if ev.get("mirrors"):
        S.append(table([["Domain mirror"]] + [[m] for m in ev["mirrors"]], widths=[150 * mm]))
    else:
        S.append(Paragraph("Tidak ditemukan halaman link alternatif/mirror secara otomatis.", body))
    S.append(Spacer(1, 10))
    S.append(Paragraph("Penutup", h2))
    S.append(Paragraph("Dossier ini dihasilkan otomatis sebagai bahan mentah. Tim wajib memverifikasi manual "
                       "setiap klaim (screenshot, kutipan, nomor) sebelum submit, dan mengisi field "
                       "submission_id, team, contact, serta ai_used pada claims.json dengan jujur.", body))
    doc.build(S)


# ---- CLI build ---------------------------------------------------------------
def load_clusters(path):
    with open(path, encoding="utf-8") as f:
        clusters = json.load(f)
    by_member = {}
    for c in clusters:
        for m in c["members"]:
            by_member[m] = c
    return clusters, by_member


def pick_targets(db, clusters, by_member, args):
    if args.seed:
        return [args.seed]
    rows = db.execute("SELECT host FROM scan WHERE alive=1").fetchall()
    scored = []
    for (host,) in rows:
        c = by_member.get(host)
        n, cls = (len(c["members"]), len(c["classes"])) if c else (1, 1)
        scored.append((n * 10 + cls * 5, host))
    scored.sort(reverse=True)
    picked, seen_seed = [], set()
    for _, host in scored:
        seed = root_of(host)
        if seed in seen_seed:        # satu submission per seed domain (idempoten, Bagian 5.3)
            continue
        seen_seed.add(seed)
        picked.append(host)
        if len(picked) >= args.top:
            break
    return picked


def cmd_build(args):
    db = open_scan_db(args.db)
    clusters, by_member = load_clusters(args.clusters) if args.clusters else ([], {})
    targets = pick_targets(db, clusters, by_member, args)
    log(f"membangun dossier untuk {len(targets)} seed domain -> {args.out}")
    os.makedirs(args.out, exist_ok=True)
    index = []
    for host in targets:
        seed = root_of(host)
        d = os.path.join(args.out, seed)
        os.makedirs(d, exist_ok=True)
        try:
            ev = gather_evidence(host)
        except Exception as e:
            log(f"gagal mengambil bukti {host}: {type(e).__name__}")
            continue
        if not ev.get("alive"):
            log(f"{host}: tidak hidup saat build, dilewati")
            continue
        cluster = by_member.get(host)
        page_map = {"EVID_BASIC": 3, "EVID_ACTIVE": 3, "EVID_KEYWORD": 3, "EVID_FINGERPRINT": 3, "LINK_ALT": 6,
                   "KLASTER_SIG1": 4, "KLASTER_SIG2": 4, "KLASTER_3": 4, "KLASTER_10": 4,
                   "PAY_BANK": 5, "PAY_EWALLET": 5, "PAY_QRIS": 5, "PAY_VA": 5, "PAY_MAP": 5,
                   "ADS_NETWORK": 6, "ADS_AUDIT": 6, "LEGAL_CLAIM": 6}
        claims = build_claims_json(host, ev, cluster, page_map)
        score = score_items([c["item_code"] for c in claims["claims"]])
        with open(os.path.join(d, "claims.json"), "w", encoding="utf-8") as f:
            json.dump(claims, f, ensure_ascii=False, indent=2)
        with open(os.path.join(d, "evidence.json"), "w", encoding="utf-8") as f:
            json.dump(ev, f, ensure_ascii=False, indent=2)
        try:
            build_pdf(os.path.join(d, "dossier.pdf"), host, ev, cluster, claims, score)
        except Exception as e:
            log(f"gagal membuat PDF {host}: {type(e).__name__}: {e}")
            continue
        index.append({"seed": seed, "estimasi_poin": score, "folder": d,
                      "item_count": len(claims["claims"]), "cluster_size": len(cluster["members"]) if cluster else 1})
        print(f"[+] {seed:<28} estimasi={score:<4} -> {d}/")
    index.sort(key=lambda x: -x["estimasi_poin"])
    with open(os.path.join(args.out, "index.csv"), "w", encoding="utf-8") as f:
        f.write("seed,estimasi_poin,jumlah_item,ukuran_klaster,folder\n")
        for r in index:
            f.write(f"{r['seed']},{r['estimasi_poin']},{r['item_count']},{r['cluster_size']},{r['folder']}\n")
    log(f"selesai: {len(index)} dossier dibuat. Ringkasan -> {args.out}/index.csv")
    print("\nIngat: submission berpoin penuh dibatasi 60/tim (Bagian 5.3). Pilih yang estimasi poinnya "
          "tertinggi dulu dari index.csv, lalu verifikasi manual sebelum submit.")


# ---- Pacing 5 menit (Bagian 5.3) ---------------------------------------------
def cmd_mark_submitted(args):
    state = {}
    if os.path.exists(args.state):
        with open(args.state, encoding="utf-8") as f:
            state = json.load(f)
    state[args.seed] = time.time()
    with open(args.state, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    print(f"Tercatat: {args.seed} disubmit pada {ts()}")


def cmd_pace(args):
    if not os.path.exists(args.state):
        print("Belum ada submission tercatat. Aman untuk submit.")
        return
    with open(args.state, encoding="utf-8") as f:
        state = json.load(f)
    if not state:
        print("Belum ada submission tercatat. Aman untuk submit.")
        return
    last_seed, last_t = max(state.items(), key=lambda kv: kv[1])
    wait = 300 - (time.time() - last_t)
    if wait <= 0:
        print(f"Submission terakhir: {last_seed}. Jeda 5 menit sudah lewat - aman untuk submit lagi.")
    else:
        print(f"Submission terakhir: {last_seed}. Tunggu {int(wait)} detik lagi sebelum submit baru.")


def main():
    ap = argparse.ArgumentParser(description="dossier_builder - triase & dossier generator (Hackathon 303)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="cek hidup/mati + sinyal ringan untuk semua kandidat")
    s.add_argument("--result-file", help="result.txt (format hunter_live.py)")
    s.add_argument("--urls-file", help="daftar URL/domain, satu per baris")
    s.add_argument("--out", default="scan.db")
    s.add_argument("--workers", type=int, default=50)
    s.set_defaults(fn=cmd_scan)

    c = sub.add_parser("cluster", help="kelompokkan domain jadi klaster (sinyal independen)")
    c.add_argument("--db", default="scan.db")
    c.add_argument("--out", default="clusters.json")
    c.set_defaults(fn=cmd_cluster)

    b = sub.add_parser("build", help="buat claims.json + dossier.pdf untuk submission terpilih")
    b.add_argument("--db", default="scan.db")
    b.add_argument("--clusters", default="clusters.json")
    b.add_argument("--out", default="dossiers")
    b.add_argument("--top", type=int, default=60, help="jumlah seed domain (sesuai cap 60 poin penuh)")
    b.add_argument("--seed", help="hanya bangun untuk satu seed domain ini")
    b.set_defaults(fn=cmd_build)

    m = sub.add_parser("mark-submitted", help="catat waktu submit (untuk pacing 5 menit)")
    m.add_argument("seed")
    m.add_argument("--state", default="submit_state.json")
    m.set_defaults(fn=cmd_mark_submitted)

    p = sub.add_parser("pace", help="cek apakah jeda 5 menit sejak submission terakhir sudah lewat")
    p.add_argument("--state", default="submit_state.json")
    p.set_defaults(fn=cmd_pace)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
