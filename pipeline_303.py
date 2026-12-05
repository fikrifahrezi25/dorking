#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pipeline_303.py - Orkestrasi toolkit resmi Hackathon 303 (OSINT PASIF, satu file).

MEMANGGIL TOOLS (via subprocess, dipasang lewat install.sh):
  dnsx       - resolusi DNS publik -> kandidat benar-benar hidup
  httpx      - status/judul/tech/favicon hash dalam skala besar (cepat untuk 20rb+ host)
  gowitness  - screenshot ber-timestamp (otomatis, menggantikan langkah manual sebelumnya)
Ditambah (murni Python, lewat GET publik):
  crt.sh     - SAN sertifikat (kelas sinyal 'sertifikat')
  RDAP       - WHOIS ringkas
  requests   - ekstraksi tracker/pembayaran/mirror/legal dari body halaman

ALUR 3 FASE (karena satu submission = 1 seed domain + claims.json + 1 PDF):
  scan     python pipeline_303.py scan    --result-file result.txt --out scan.db
  cluster  python pipeline_303.py cluster --db scan.db --out clusters.json
  build    python pipeline_303.py build   --db scan.db --clusters clusters.json --top 60 --out dossiers/

TIDAK MENGOTOMATISASI (dan tidak akan ditambahkan meski diminta lagi):
  DEEP_ENV/DEEP_GIT/DEEP_SQL/DEEP_PMA/DEEP_DATA/DEEP_WRITE - itu mengakses/mengubah sistem
  pihak lain tanpa izin (kredensial, source code privat, isi database, bukti tulis). Tetap
  ilegal menurut UU ITE walau targetnya situs judi ilegal, terlepas dari status HTTP-nya.
  ACT_* (tiket abuse, status blokir) juga tidak diotomatisasi - itu tindakan nyata yang harus
  dilakukan dan dicatat sendiri oleh tim.

PRASYARAT: jalankan install.sh dulu di VPS, lalu `source ~/.bashrc`.
"""
import argparse
import codecs
import datetime as dt
import glob
import html as htmllib
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from urllib.parse import urlsplit, urljoin

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    sys.exit("Modul 'requests' belum terpasang: pip3 install requests")
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                                     Image as RLImage, PageBreak)
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
except ImportError:
    sys.exit("Modul 'reportlab' belum terpasang: pip3 install reportlab")
try:
    import dns.resolver as DNSRES
except ImportError:
    DNSRES = None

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

ITEM_POINTS = {  # ACT_* & DEEP_* sengaja tidak dicantumkan - lihat docstring.
    "EVID_BASIC": 1, "EVID_ACTIVE": 1, "EVID_KEYWORD": 1, "EVID_FINGERPRINT": 1, "LINK_ALT": 2,
    "KLASTER_SIG1": 1, "KLASTER_SIG2": 2, "KLASTER_3": 3, "KLASTER_10": 3,
    "LEGAL_CLAIM": 2, "ADS_NETWORK": 3, "ADS_AUDIT": 3,
    "PAY_BANK": 4, "PAY_EWALLET": 4, "PAY_QRIS": 4, "PAY_VA": 4, "PAY_MAP": 4,
}
CAP_PER_CLUSTER = 20


def ts():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"[{ts()}] {msg}", file=sys.stderr, flush=True)


def which_or_warn(tool, why):
    path = shutil.which(tool)
    if not path:
        log(f"PERINGATAN: '{tool}' tidak ditemukan di PATH ({why}). Jalankan install.sh, lalu "
            f"`source ~/.bashrc`. Fase ini akan melewati bagian yang butuh {tool}.")
    return path


# ============================================================================
# Normalisasi host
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


def is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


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


# ============================================================================
# Wrapper subprocess untuk toolkit resmi (dnsx, httpx, gowitness)
# ============================================================================
def run_tool(args, stdin_text=None, timeout=None):
    try:
        p = subprocess.run(args, input=stdin_text, capture_output=True, text=True, timeout=timeout)
        return p.stdout, p.stderr, p.returncode
    except FileNotFoundError:
        return "", f"{args[0]} tidak ditemukan", 127
    except subprocess.TimeoutExpired:
        return "", f"{args[0]} timeout", 124


def dnsx_resolve(hosts_path, out_path, rate=300):
    """dnsx: saring hanya host yang benar-benar hidup (A record ada)."""
    tool = which_or_warn("dnsx", "resolusi DNS massal")
    if not tool:
        shutil.copy(hosts_path, out_path)   # fallback: anggap semua lolos, httpx yang menyaring
        return
    out, err, rc = run_tool([tool, "-l", hosts_path, "-silent", "-a", "-resp-only",
                              "-r", ",".join(RESOLVERS), "-rl", str(rate), "-o", out_path])
    if rc not in (0, None):
        log(f"dnsx selesai dengan rc={rc}: {err.strip()[:200]}")


def httpx_probe(hosts_path, out_jsonl, rate=200, threads=100):
    """httpx: status, judul, tech, favicon hash (mmh3) - semua lewat GET biasa."""
    tool = which_or_warn("httpx", "probing HTTP massal")
    if not tool:
        return []
    args = [tool, "-l", hosts_path, "-silent", "-json", "-status-code", "-title",
            "-tech-detect", "-favicon", "-ip", "-timeout", "8", "-threads", str(threads),
            "-rl", str(rate), "-o", out_jsonl]
    out, err, rc = run_tool(args, timeout=None)
    rows = []
    if os.path.exists(out_jsonl):
        with open(out_jsonl, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    if rc not in (0, None):
        log(f"httpx selesai dengan rc={rc}: {err.strip()[:200]}")
    return rows


def gowitness_screenshot(url, dest_dir):
    """gowitness: screenshot ber-timestamp untuk satu URL. Return path PNG atau None."""
    tool = which_or_warn("gowitness", "screenshot otomatis")
    if not tool:
        return None
    os.makedirs(dest_dir, exist_ok=True)
    before = set(glob.glob(os.path.join(dest_dir, "*.png")))
    for args in (
        [tool, "scan", "single", "--url", url, "--screenshot-path", dest_dir, "--no-save-html"],
        [tool, "single", "--url", url, "-d", dest_dir],   # fallback versi lama
    ):
        out, err, rc = run_tool(args, timeout=60)
        if rc == 0:
            break
    after = set(glob.glob(os.path.join(dest_dir, "*.png")))
    new = after - before
    if new:
        return sorted(new)[0]
    return sorted(after)[-1] if after else None


def subfinder_expand(root, limit=200):
    """subfinder: ekspansi subdomain pasif untuk SATU seed domain terpilih (bukan semua 20rb)."""
    tool = which_or_warn("subfinder", "ekspansi subdomain")
    if not tool:
        return []
    out, err, rc = run_tool([tool, "-d", root, "-silent"], timeout=90)
    hosts = [clean_host(h) for h in out.split()]
    return sorted({h for h in hosts if h})[:limit]


# ============================================================================
# Fetch & ekstraksi body (PASIF: GET halaman publik). Dipakai hanya di fase build
# untuk kandidat terpilih - bukan untuk 20rb kandidat (itu tugas httpx di fase scan).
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


def extract_trackers(html):
    return {"ga": sorted(set(GA_RE.findall(html)))[:4], "gtm": sorted(set(GTM_RE.findall(html)))[:4],
            "adsense": sorted(set(ADSENSE_RE.findall(html)))[:4], "pixel": sorted(set(PIXEL_RE.findall(html)))[:4]}


def find_mirrors(host, html, base):
    mirrors = set()
    pages = [html] if MIRROR_PAGE_RE.search(html) else []
    for p in ("/link-alternatif", "/alternatif", "/mirror", "/linkalternatif"):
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


def legal_signals(html):
    return {"license_claim": bool(LICENSE_RE.search(html)), "tos_link": bool(TOS_RE.search(html))}


def crt_san(domain):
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


def rdap_whois(host):
    try:
        r = SESSION.get(f"https://rdap.org/domain/{host}", timeout=15)
        if r.status_code == 200:
            j = r.json()
            reg = next((e.get("vcardArray") for e in j.get("entities", [])
                       if "registrar" in e.get("roles", [])), None)
            events = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
            return {"registrar_hint": bool(reg), "created": events.get("registration", ""),
                    "updated": events.get("last changed", "")}
    except Exception:
        pass
    return {"registrar_hint": False, "created": "", "updated": ""}


# ============================================================================
# FASE 1: scan - dnsx (liveness) + httpx (status/judul/tech/favicon) untuk SEMUA kandidat
# ============================================================================
def open_scan_db(path):
    c = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("""CREATE TABLE IF NOT EXISTS scan(
        host TEXT PRIMARY KEY, seed TEXT, alive INT, status INT, title TEXT, favicon TEXT,
        webserver TEXT, tech TEXT, ip TEXT, checked REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_seed ON scan(seed)")
    return c


def load_candidate_hosts(args):
    hosts = set()
    if args.result_file:
        with open(args.result_file, encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = re.search(r"https?://[^\s|]+", line)
                if m:
                    h = clean_host(m.group(0))
                    if h:
                        hosts.add(h)
    if args.urls_file:
        with open(args.urls_file, encoding="utf-8", errors="ignore") as f:
            for line in f:
                h = clean_host(line.strip())
                if h:
                    hosts.add(h)
    return hosts


def cmd_scan(args):
    hosts = load_candidate_hosts(args)
    if not hosts:
        sys.exit("Tidak ada kandidat. Berikan --result-file atau --urls-file.")
    log(f"{len(hosts)} host unik akan diproses lewat dnsx + httpx")
    log(f"dnsx binary  : {shutil.which('dnsx') or 'TIDAK DITEMUKAN di PATH'}")
    log(f"httpx binary : {shutil.which('httpx') or 'TIDAK DITEMUKAN di PATH'}")
    sample = sorted(hosts)[:3]
    log(f"contoh host  : {sample}")

    tmp = tempfile.mkdtemp(prefix="p303_")
    hosts_path = os.path.join(tmp, "hosts.txt")
    with open(hosts_path, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(hosts)))

    alive_path = os.path.join(tmp, "alive.txt")
    log("menjalankan dnsx (saring host yang benar-benar hidup di DNS)...")
    dnsx_resolve(hosts_path, alive_path, rate=args.rate)
    alive_hosts = [clean_host(h) for h in open(alive_path, encoding="utf-8", errors="ignore") if h.strip()]
    alive_hosts = sorted({h for h in alive_hosts if h})
    log(f"dnsx: {len(alive_hosts)} host hidup dari {len(hosts)} (contoh: {alive_hosts[:3]})")
    with open(alive_path, "w", encoding="utf-8") as f:
        f.write("\n".join(alive_hosts))

    if not alive_hosts:
        log("STOP: dnsx tidak meloloskan satupun host. Tidak lanjut ke httpx.")
        log(f"File mentah disimpan di {tmp} untuk didiagnosis (tidak dihapus karena hasil kosong).")
        log("Coba jalankan manual: dnsx -l " + hosts_path + " -silent -a -resp-only")
        db = open_scan_db(args.out)
        return

    log("menjalankan httpx (status, judul, tech, favicon hash)...")
    jsonl_path = os.path.join(tmp, "httpx.jsonl")
    rows = httpx_probe(alive_path, jsonl_path, rate=args.rate, threads=args.threads)
    log(f"httpx: {len(rows)} host merespons HTTP (dari {len(alive_hosts)} yang dicoba)")

    db = open_scan_db(args.out)
    n_live = 0
    for r in rows:
        host = clean_host(r.get("host") or r.get("input") or r.get("url", ""))
        if not host:
            continue
        status = r.get("status_code") or r.get("status-code")
        alive = 1 if status else 0
        n_live += alive
        db.execute("""INSERT OR REPLACE INTO scan(host,seed,alive,status,title,favicon,webserver,tech,ip,checked)
                      VALUES(?,?,?,?,?,?,?,?,?,?)""",
                   (host, root_of(host), alive, status, r.get("title", ""), str(r.get("favicon", "")),
                    r.get("webserver", ""), ",".join(r.get("tech", []) or []),
                    ",".join(r.get("a", []) or []), time.time()))
    if n_live == 0:
        log(f"STOP: httpx juga tidak menghasilkan apa pun. File mentah disimpan di {tmp} untuk didiagnosis.")
        log(f"Coba jalankan manual: httpx -l {alive_path} -silent -json -status-code | head")
    else:
        shutil.rmtree(tmp, ignore_errors=True)
    log(f"selesai: {n_live} host hidup tercatat -> {args.out}")


# ============================================================================
# FASE 2: cluster - union-find pada favicon hash (httpx), dikuatkan SAN crt.sh nanti di build
# ============================================================================
def build_clusters(db):
    rows = db.execute("SELECT host,seed,favicon,title FROM scan WHERE alive=1").fetchall()
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        parent[find(a)] = find(b)

    by_fav = defaultdict(list)
    for host, seed, fav, title in rows:
        find(host)
        if fav and fav not in ("0", ""):
            by_fav[fav].append(host)
    for members in by_fav.values():
        for m in members[1:]:
            union(members[0], m)

    groups = defaultdict(list)
    for host, *_ in rows:
        groups[find(host)].append(host)

    clusters = []
    for members in groups.values():
        if len(members) < 2:
            continue
        clusters.append({"members": sorted(members), "classes": ["konten"],   # 'sertifikat' dicek nanti di build
                         "seeds": sorted({root_of(h) for h in members})})
    clusters.sort(key=lambda c: len(c["members"]), reverse=True)
    return clusters


def estimate_cluster_items(cluster):
    n, classes = len(cluster["members"]), cluster["classes"]
    items = ["EVID_BASIC"]
    if n >= 2:
        items.append("KLASTER_SIG1")
    if n >= 3:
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
    log(f"{len(clusters)} klaster (>=2 domain berbagi favicon) -> {args.out}")
    print("\nTop 10 klaster (estimasi awal, akan dikuatkan sinyal SAN saat --build):")
    for c in clusters[:10]:
        print(f"  seed={c['seeds'][0]:<28} anggota={len(c['members']):<4} estimasi={c['estimasi_poin']}")


# ============================================================================
# FASE 3: build - gowitness (screenshot) + crt.sh/RDAP + ekstraksi body -> claims + PDF
# ============================================================================
def gather_evidence(host, screenshot_dir):
    ev = {"host": host, "alive": False, "screenshot": None}
    r, body = None, b""
    for scheme in ("https://", "http://"):
        r, body = fetch(scheme + host + "/", timeout=12)
        if r is not None:
            break
    if r is None:
        return ev
    html = decode(r, body)
    text = html_to_text(html)
    tm = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    title = re.sub(r"\s+", " ", htmllib.unescape(tm.group(1))).strip()[:160] if tm else ""
    ev.update(alive=True, status=r.status_code, final_url=r.url, title=title,
              server=r.headers.get("Server", ""))
    ev["ips"] = [ip for ip in dns_a(host) if is_public_ip(ip)]
    ev["whois"] = rdap_whois(host)
    ev["trackers"] = extract_trackers(html)
    ev["mirrors"] = find_mirrors(host, html, r.url)
    ev["payment"] = extract_payment(text)
    ev["legal"] = legal_signals(html)
    ev["keywords"] = sorted({k for k in JUDOL_KW if k in text.lower()})
    ev["san"] = sorted(crt_san(host))[:15]
    ev["html_excerpt"] = text[:1200]
    ev["screenshot"] = gowitness_screenshot(r.url, screenshot_dir)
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
    tr = ev.get("trackers", {})
    if tr.get("ga") or tr.get("gtm"):
        items.append("ADS_AUDIT")
    if tr.get("adsense"):
        items.append("ADS_NETWORK")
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
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def build_claims_json(host, ev, cluster, page_map):
    claims = [{"item_code": it, "evidence_page": page_map.get(it, 3)} for it in build_item_list(ev, cluster)]
    tools = ["dnsx (resolusi DNS)", "httpx (probing HTTP/judul/tech/favicon)",
             "gowitness (screenshot)" if ev.get("screenshot") else None,
             "crt.sh (SAN sertifikat)", "rdap.org (WHOIS/RDAP)", "requests (GET halaman publik)"]
    return {
        "submission_id": "", "team": "", "seed_domain": host, "category_claim": "judol",
        "found_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "claims": claims,
        "cluster_claim": [m for m in (cluster["members"] if cluster else []) if m != host][:12],
        "tools_used": [t for t in tools if t],
        "ai_used": [],  # WAJIB diisi sendiri, jujur, sesuai AI yang BENAR-BENAR dipakai
        "contact": "",
    }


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

    S.append(Paragraph(f"Dossier Temuan - {host}", h1))
    S.append(Paragraph(f"Seed domain: {host} | Kategori: Judi daring (judol) | "
                       f"Waktu dossier dibuat: {ts()}", body))
    S.append(Paragraph(f"Estimasi skor klaster (cap 20): <b>{estimated_score}</b>", body))
    S.append(Spacer(1, 6))
    S.append(Paragraph("Daftar klaim item dan halaman bukti", h2))
    rows = [["item_code", "poin", "halaman"]] + [[c["item_code"], str(ITEM_POINTS.get(c["item_code"], "-")),
                                                   str(c["evidence_page"])] for c in claims["claims"]]
    S.append(table(rows, widths=[55 * mm, 20 * mm, 25 * mm]))
    S.append(Spacer(1, 6))
    S.append(Paragraph("Pernyataan integritas", h2))
    S.append(Paragraph("Bukti diambil dari dnsx/httpx/gowitness/crt.sh/RDAP dan GET halaman publik pada "
                       "waktu di atas. Tidak ada elemen yang diedit; tidak ada sistem yang diakses di "
                       "luar halaman publik.", body))
    S.append(PageBreak())

    S.append(Paragraph("1. Blok claims.json", h2))
    S.append(Paragraph("<font face='Courier'>" + htmllib.escape(json.dumps(claims, ensure_ascii=False, indent=2))
                       .replace("\n", "<br/>").replace(" ", "&nbsp;") + "</font>",
                       ParagraphStyle("mono", parent=body, fontSize=7, leading=9)))
    S.append(PageBreak())

    S.append(Paragraph("2. Bukti situs aktif saat diperiksa", h2))
    rows = [["Field", "Nilai"],
            ["URL final", ev.get("final_url", "")], ["Status HTTP", str(ev.get("status", ""))],
            ["Server header", ev.get("server", "")], ["IP publik", ", ".join(ev.get("ips", []))],
            ["Tanggal registrasi (RDAP)", ev.get("whois", {}).get("created", "")],
            ["SAN sertifikat (crt.sh, sampel)", ", ".join(ev.get("san", [])[:8])]]
    S.append(table(rows, widths=[55 * mm, 110 * mm]))
    if ev.get("screenshot") and os.path.exists(ev["screenshot"]):
        S.append(Spacer(1, 8))
        S.append(Paragraph(f"Screenshot (gowitness, diambil {ts()}):", small))
        try:
            S.append(RLImage(ev["screenshot"], width=150 * mm, height=95 * mm, kind="proportional"))
        except Exception:
            S.append(Paragraph("(gagal menyisipkan screenshot, lihat file terpisah)", small))
    S.append(Spacer(1, 6))
    S.append(Paragraph(htmllib.escape(ev.get("html_excerpt", ""))[:900], small))
    S.append(PageBreak())

    S.append(Paragraph("3. Klaster operator", h2))
    if cluster:
        S.append(Paragraph(f"Jumlah anggota klaster: {len(cluster['members'])}. Kelas sinyal: "
                           f"{', '.join(cluster['classes'])}.", body))
        S.append(table([["Domain anggota"]] + [[m] for m in cluster["members"][:25]], widths=[150 * mm]))
    else:
        S.append(Paragraph("Tidak ada anggota klaster lain ditemukan otomatis untuk domain ini.", body))
    S.append(PageBreak())

    S.append(Paragraph("4. Instrumen pembayaran (dari halaman publik)", h2))
    pay = ev.get("payment", {})
    if any(pay.values()):
        rows = [["Jenis", "Detail terdeteksi"]]
        for label, key in (("Bank", "bank"), ("E-wallet", "ewallet"), ("QRIS (NMID)", "qris"), ("Prefix VA", "va")):
            if pay.get(key):
                rows.append([label, ", ".join(pay[key])])
        S.append(table(rows, widths=[35 * mm, 125 * mm]))
        S.append(Paragraph("Hasil regex otomatis - cocokkan manual dengan screenshot sebelum diklaim.", small))
    else:
        S.append(Paragraph("Tidak ada instrumen pembayaran terdeteksi otomatis di halaman utama.", body))
    S.append(PageBreak())

    S.append(Paragraph("5. Jaringan iklan, pelacak, dan klaim legal", h2))
    tr = ev.get("trackers", {})
    rows = [["Jenis", "ID"]]
    for label, key in (("Google Analytics", "ga"), ("Google Tag Manager", "gtm"),
                       ("Google AdSense", "adsense"), ("Meta Pixel", "pixel")):
        if tr.get(key):
            rows.append([label, ", ".join(tr[key])])
    S.append(table(rows, widths=[55 * mm, 105 * mm]) if len(rows) > 1
             else Paragraph("Tidak ada ID tracker terdeteksi otomatis.", body))
    leg = ev.get("legal", {})
    S.append(Paragraph(f"Klaim lisensi terdeteksi: {'ya' if leg.get('license_claim') else 'tidak'}. "
                       f"Tautan ToS terdeteksi: {'ya' if leg.get('tos_link') else 'tidak'}.", body))
    S.append(PageBreak())

    S.append(Paragraph("6. Mirror / link alternatif", h2))
    if ev.get("mirrors"):
        S.append(table([["Domain mirror"]] + [[m] for m in ev["mirrors"]], widths=[150 * mm]))
    else:
        S.append(Paragraph("Tidak ditemukan halaman link alternatif/mirror secara otomatis.", body))
    S.append(Spacer(1, 10))
    S.append(Paragraph("Penutup", h2))
    S.append(Paragraph("Dossier ini bahan mentah. Wajib verifikasi manual tiap klaim, dan isi "
                       "submission_id/team/contact/ai_used pada claims.json dengan jujur sebelum submit.", body))
    doc.build(S)


def load_clusters(path):
    with open(path, encoding="utf-8") as f:
        clusters = json.load(f)
    by_member = {}
    for c in clusters:
        for m in c["members"]:
            by_member[m] = c
    return clusters, by_member


def pick_targets(db, by_member, args):
    if args.seed:
        return [args.seed]
    rows = db.execute("SELECT host FROM scan WHERE alive=1").fetchall()
    scored = []
    for (host,) in rows:
        c = by_member.get(host)
        n = len(c["members"]) if c else 1
        scored.append((n, host))
    scored.sort(reverse=True)
    picked, seen_seed = [], set()
    for _, host in scored:
        seed = root_of(host)
        if seed in seen_seed:
            continue
        seen_seed.add(seed)
        picked.append(host)
        if len(picked) >= args.top:
            break
    return picked


def cmd_build(args):
    db = open_scan_db(args.db)
    _, by_member = load_clusters(args.clusters) if args.clusters and os.path.exists(args.clusters) else ([], {})
    targets = pick_targets(db, by_member, args)
    log(f"membangun dossier untuk {len(targets)} seed domain -> {args.out}")
    os.makedirs(args.out, exist_ok=True)
    index = []
    for host in targets:
        seed = root_of(host)
        d = os.path.join(args.out, seed)
        shots = os.path.join(d, "screenshots")
        os.makedirs(d, exist_ok=True)
        try:
            ev = gather_evidence(host, shots)
        except Exception as e:
            log(f"gagal mengambil bukti {host}: {type(e).__name__}")
            continue
        if not ev.get("alive"):
            log(f"{host}: tidak hidup saat build, dilewati")
            continue
        cluster = by_member.get(host)
        if cluster and not args.no_cert_class:
            san = crt_san(host)
            if len(san & set(cluster["members"])) >= 1 and "sertifikat" not in cluster["classes"]:
                cluster["classes"].append("sertifikat")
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
                      "item_count": len(claims["claims"]), "cluster_size": len(cluster["members"]) if cluster else 1,
                      "screenshot": bool(ev.get("screenshot"))})
        print(f"[+] {seed:<28} estimasi={score:<4} screenshot={'ya' if ev.get('screenshot') else 'tidak'} -> {d}/")
    index.sort(key=lambda x: -x["estimasi_poin"])
    with open(os.path.join(args.out, "index.csv"), "w", encoding="utf-8") as f:
        f.write("seed,estimasi_poin,jumlah_item,ukuran_klaster,screenshot,folder\n")
        for r in index:
            f.write(f"{r['seed']},{r['estimasi_poin']},{r['item_count']},{r['cluster_size']},"
                    f"{r['screenshot']},{r['folder']}\n")
    log(f"selesai: {len(index)} dossier dibuat. Ringkasan -> {args.out}/index.csv")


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
        print(f"Submission terakhir: {last_seed}. Tunggu {int(wait)} detik lagi.")


def main():
    ap = argparse.ArgumentParser(description="pipeline_303 - orkestrasi toolkit resmi Hackathon 303")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="dnsx + httpx untuk semua kandidat")
    s.add_argument("--result-file", help="result.txt (format hunter_live.py)")
    s.add_argument("--urls-file", help="daftar URL/domain, satu per baris")
    s.add_argument("--out", default="scan.db")
    s.add_argument("--rate", type=int, default=200, help="request/detik untuk dnsx & httpx")
    s.add_argument("--threads", type=int, default=100)
    s.set_defaults(fn=cmd_scan)

    c = sub.add_parser("cluster", help="kelompokkan via favicon hash (httpx)")
    c.add_argument("--db", default="scan.db")
    c.add_argument("--out", default="clusters.json")
    c.set_defaults(fn=cmd_cluster)

    b = sub.add_parser("build", help="gowitness + crt.sh/RDAP + body -> claims.json + dossier.pdf")
    b.add_argument("--db", default="scan.db")
    b.add_argument("--clusters", default="clusters.json")
    b.add_argument("--out", default="dossiers")
    b.add_argument("--top", type=int, default=60)
    b.add_argument("--seed", help="hanya bangun untuk satu seed domain ini")
    b.add_argument("--no-cert-class", action="store_true", help="lewati pengecekan SAN crt.sh (lebih cepat)")
    b.set_defaults(fn=cmd_build)

    m = sub.add_parser("mark-submitted", help="catat waktu submit (pacing 5 menit)")
    m.add_argument("seed")
    m.add_argument("--state", default="submit_state.json")
    m.set_defaults(fn=cmd_mark_submitted)

    p = sub.add_parser("pace", help="cek jeda 5 menit sejak submission terakhir")
    p.add_argument("--state", default="submit_state.json")
    p.set_defaults(fn=cmd_pace)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
