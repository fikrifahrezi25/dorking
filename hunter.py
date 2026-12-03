import base64
import json
import os
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup

OUTPUT_FILE = "result.txt"
REJECTED_LOG_FILE = "rejected_log.txt"

REQUEST_TIMEOUT = 15
CT_TIMEOUT = 45
VERIFY_TIMEOUT = 10
VERIFY_WORKERS = 12

# Batas maksimal domain pada satu IP saat reverse IP agar tidak menyedot shared hosting / CDN raksasa
MAX_DOMAINS_PER_IP = 40

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
}

IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# Karakter non-Latin yang dominan di situs luar negeri (Jepang, Mandarin, Korea, Thai, Arab, Cyrillic)
FOREIGN_SCRIPT_REGEX = re.compile(
    r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\u0e00-\u0e7f\u0600-\u06ff\u0400-\u04ff]"
)

BLOCKED_DOMAINS = {
    "bing.com",
    "www.bing.com",
    "duckduckgo.com",
    "html.duckduckgo.com",
    "google.com",
    "www.google.com",
    "yahoo.com",
    "search.yahoo.com",
    "blockpage.xlaxiata.id",
    "internetpositif.id",
    "trustpositif.kominfo.go.id",
}

SSL_VERIFY = os.getenv("SSL_VERIFY", "1").strip().lower() not in ("0", "false", "no")
if not SSL_VERIFY:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PROXY_URL = os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or ""
PROXIES = {"http": PROXY_URL, "https": PROXY_URL} if PROXY_URL else None

# ==============================================================================
# DAFTAR KEYWORD TARGET INDONESIA (JUDOL & PENIPUAN/PHISHING)
# ==============================================================================
ID_SCAM_KEYWORDS = [
    # Slot & kasino online Indonesia
    "slot gacor",
    "slot gacor hari ini",
    "slot gacor malam ini",
    "slot gacor terbaru",
    "slot gacor gampang menang",
    "slot gacor 2026",
    "slot online",
    "slot online terpercaya",
    "slot online gampang maxwin",
    "slot resmi",
    "slot vip",
    "slot77",
    "slot777",
    "slot88",
    "slot138",
    "slot303",
    "slot5000",
    "maxwin",
    "anti rungkad",
    "anti kalah",
    "rungkad",
    "gampang maxwin",
    "pasti maxwin",
    "jackpot paus",
    "jackpot besar",
    "scatter hitam",
    "mahjong ways",
    "mahjong ways 2",
    "mahjong ways 3",
    "olympus",
    "gates of olympus",
    "kakek zeus",
    "starlight princess",
    "sweet bonanza",
    "bonanza 1000",
    "wild bounty",
    "wild bandito",
    "lucky neko",
    "koi gate",
    "aztec gems",
    "spaceman",
    "rtp live",
    "bocoran rtp",
    "rtp slot gacor",
    "pola slot",
    "pola gacor",
    "pola main",
    "jam gacor",
    "jam hoki",
    "casino online",
    "live casino",
    "judi slot",
    "judi online",
    "agen judi",
    "bandar judi",
    "situs judi",
    "taruhan bola",
    "judi bola",
    "sbobet",
    "parlay",
    "mix parlay",
    "poker online",
    "dominoqq",
    "bandarq",
    "aduq",
    "capsa susun",
    "tembak ikan",
    "sabung ayam",
    "sv388",
    # Togel & toto gelap
    "situs toto",
    "bandar toto",
    "toto gelap",
    "togel online",
    "bandar togel",
    "bo togel",
    "prediksi togel",
    "syair togel",
    "colok bebas",
    "colok jitu",
    "bbfs",
    "toto macau",
    "keluaran togel",
    "pengeluaran togel",
    "data sgp",
    "data hk",
    "data sdy",
    # Provider populer di situs judol ID
    "pragmatic play",
    "pragmatic",
    "pg soft",
    "habanero",
    "joker123",
    "joker gaming",
    "microgaming",
    "ion casino",
    "idn poker",
    "idnslot",
    "spadegaming",
    "cq9",
    "red tiger",
    "nolimit city",
    "hacksaw",
    "playtech",
    "sexy gaming",
    "evolution gaming",
    # Deposit, bonus & ajakan khas ID
    "deposit pulsa",
    "deposit pulsa tanpa potongan",
    "deposit dana",
    "deposit ovo",
    "deposit gopay",
    "deposit linkaja",
    "deposit qris",
    "via dana",
    "via ovo",
    "via gopay",
    "via pulsa",
    "via qris",
    "min depo",
    "minimal deposit",
    "depo 5k",
    "depo 10k",
    "depo 20k",
    "depo 25k",
    "withdraw cepat",
    "proses wd",
    "wd kilat",
    "anti blokir",
    "link alternatif",
    "link resmi",
    "daftar akun",
    "daftar sekarang",
    "daftar vip",
    "bonus new member",
    "bonus member baru",
    "freespin",
    "free spin",
    "cashback",
    "rollingan",
    "rebate",
    "turnover",
    "to kecil",
    "tanpa to",
    "tanpa potongan",
    "garansi kekalahan",
    # Penipuan / phishing / undian / bansos / e-wallet palsu ID
    "dana kaget",
    "klaim dana kaget",
    "link dana kaget",
    "klaim saldo",
    "saldo gratis",
    "hadiah langsung",
    "undian berhadiah",
    "kupon berhadiah",
    "pemenang undian",
    "cek bansos",
    "bantuan sosial",
    "pkh",
    "blt",
    "bpnt",
    "bantuan langsung tunai",
    "kartu prakerja",
    "pendaftaran bansos",
    "formulir bantuan",
    "aktivasi rekening",
    "blokir rekening",
    "perbarui data",
    "verifikasi akun",
    "surat tilang",
    "tilang elektronik",
    "etle",
    "kurir paket",
    "resi paket",
    "lowongan kerja palsu",
    "gaji harian",
    "tugas like",
    "komisi harian",
]

# Kata pendek yang wajib dicek dengan word-boundary (\b...\b) agar tidak false positive
SHORT_WORD_KEYWORDS = ["2d", "3d", "4d", "login", "slot", "togel", "judi", "maxwin", "gacor"]

# Indikator bahasa asing yang sering muncul pada hasil global
FOREIGN_REJECT_KEYWORDS = [
    # Vietnam
    "đăng ký",
    "đăng nhập",
    "nhà cái",
    "thể thao",
    "nổ hũ",
    "bắn cá",
    "xổ số",
    "khuyến mãi",
    "hướng dẫn",
    "cá cược",
    "sòng bạc",
    "tài xỉu",
    "lô đề",
    "trang chủ",
    "nạp tiền",
    "rút tiền",
    "cược thể thao",
    # Thailand
    "สล็อต",
    "คาสิโน",
    "บาคาร่า",
    "แทงบอล",
    "เว็บตรง",
    "สมัครสมาชิก",
    "เข้าสู่ระบบ",
    "ฝากถอน",
    "เครดิตฟรี",
    "ยูฟ่าเบท",
    # Mandarin (Simplified & Traditional)
    "赌场",
    "博彩",
    "老虎机",
    "真人娱乐",
    "体育投注",
    "彩票",
    "注册",
    "登录",
    "立即开户",
    "优惠活动",
    "返水",
    "棋牌",
    "賭場",
    "老虎機",
    "註冊",
    "登入",
    # Melayu / Inggris non-ID spesifik
    "cuci mata",
    "pusat tuisyen",
    "kerajaan malaysia",
    "bantuan rakyat",
    "sportsbook",
    "racebook",
    "bingo",
    "sweepstakes",
    "paylines",
    "wagering requirements",
    "welcome bonus",
    # Jepang / Korea
    "パチンコ",
    "スロット",
    "オンラインカジノ",
    "会員登録",
    "ログイン",
    "카지노",
    "슬롯",
    "바카라",
    "토토",
    "회원가입",
    "로그인",
    # Arab / Rusia / Spanyol / Portugis
    "رهانات",
    "كازينو",
    "سلوتس",
    "казино",
    "слоты",
    "ставки",
    "регистрация",
    "apuestas",
    "tragamonedas",
    "apostas",
    "caça-níqueis",
]

DEAD_PAGE_PHRASES = [
    "not found",
    "404 not found",
    "this site can't be reached",
    "err_connection_reset",
    "domain parked",
    "buy this domain",
    "coming soon",
    "index of /",
    "internet positif",
    "situs diblokir",
]


# ==============================================================================
# 1. NORMALISASI & VALIDASI FORMAT SESUAI ATURAN LOMBA
# ==============================================================================
def is_valid_host(host: str) -> bool:
    if not host or "." not in host:
        return False
    if ":" in host:
        return False
    host_only = host.lower().strip(".")
    if host_only == "localhost" or host_only.endswith(".localhost"):
        return False
    if IP_REGEX.match(host_only):
        return False
    if host_only in BLOCKED_DOMAINS or host_only.startswith("blockpage."):
        return False
    return True


def decode_bing_u_param(u_val: str) -> str:
    if not u_val:
        return ""
    raw = unquote(u_val).strip()
    if raw.startswith(("http://", "https://")):
        return raw

    b64_part = raw[2:] if raw.startswith("a1") else raw
    b64_part = b64_part.replace("-", "+").replace("_", "/")
    padding = (-len(b64_part)) % 4
    b64_part += "=" * padding

    try:
        decoded = base64.b64decode(b64_part, validate=False).decode("utf-8", errors="ignore").strip()
        if decoded.startswith(("http://", "https://")):
            return decoded
    except Exception:
        pass
    return ""


def unwrap_redirect_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        return ""
    if url.startswith("//"):
        url = "https:" + url
    if url.startswith("/"):
        url = "https://www.bing.com" + url

    try:
        parsed = urlparse(url)
        host_lower = (parsed.netloc or "").lower()

        if "bing.com" in host_lower and "/ck/a" in (parsed.path or ""):
            qs = parse_qs(parsed.query)
            if "u" in qs and qs["u"]:
                decoded_u = decode_bing_u_param(qs["u"][0])
                if decoded_u:
                    return decoded_u

        qs = parse_qs(parsed.query)
        for key in ("uddg", "u", "url", "q"):
            if key in qs and qs[key]:
                candidate = unquote(qs[key][0]).strip()
                if candidate.startswith(("http://", "https://")):
                    return candidate
                if key == "u":
                    decoded_u = decode_bing_u_param(candidate)
                    if decoded_u:
                        return decoded_u
    except Exception:
        pass
    return url


def normalize_url(raw_url: str) -> str | None:
    if not raw_url:
        return None

    candidate = unwrap_redirect_url(raw_url).strip().strip('"').strip("'")
    if not candidate:
        return None

    if not candidate.startswith(("http://", "https://")):
        candidate = "http://" + candidate

    try:
        parsed = urlparse(candidate)
    except Exception:
        return None

    if parsed.username or parsed.password:
        return None

    netloc = parsed.netloc or ""
    if "@" in netloc:
        netloc = netloc.split("@", 1)[1]
    if ":" in netloc:
        return None

    domain = netloc.lower()
    if domain.startswith("www."):
        domain = domain[4:]

    if not is_valid_host(domain):
        return None

    path = (parsed.path or "").rstrip("/")
    normalized = f"{domain}{path}"
    if len(normalized) > 300:
        return None

    return normalized


def load_existing_lines(filepath: str) -> set[str]:
    existing = set()
    if os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                clean = line.split("\t#", 1)[0].strip()
                if clean and not clean.startswith("#"):
                    existing.add(clean)
    return existing


# ==============================================================================
# 2. HELPER HTTP DENGAN RETRY & BACKOFF
# ==============================================================================
def fetch_with_retry(
    method: str,
    url: str,
    max_retries: int = 3,
    timeout: int = REQUEST_TIMEOUT,
    base_backoff: int = 4,
    **kwargs,
) -> requests.Response | None:
    kwargs.setdefault("headers", HEADERS)
    kwargs.setdefault("timeout", timeout)
    kwargs.setdefault("verify", SSL_VERIFY)
    if PROXIES:
        kwargs.setdefault("proxies", PROXIES)

    for attempt in range(1, max_retries + 1):
        try:
            resp = requests.request(method, url, **kwargs)
            if resp.status_code == 200:
                return resp
            if resp.status_code in (429, 502, 503, 504):
                sleep_s = attempt * base_backoff
                print(f"[HTTP {resp.status_code}] Percobaan {attempt}/{max_retries}, tunggu {sleep_s}s...")
                time.sleep(sleep_s)
            else:
                return None
        except requests.exceptions.SSLError as e:
            print(f"[SSL-ERR] Percobaan {attempt}/{max_retries} ({url}): {e}")
            time.sleep(attempt * 2)
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
            print(f"[NET-ERR] Percobaan {attempt}/{max_retries} ({url}): {e}")
            time.sleep(attempt * 2)
    return None


# ==============================================================================
# 3. METODE 1: GOOGLE DORKING (GOOGLE CSE -> BING -> DUCKDUCKGO)
# ==============================================================================
def dork_google_cse(dork_query: str, api_key: str, cx: str, num: int = 10) -> set[str]:
    found = set()
    endpoint = "https://www.googleapis.com/customsearch/v1"
    params = {"key": api_key, "cx": cx, "q": dork_query, "num": min(num, 10)}
    resp = fetch_with_retry("GET", endpoint, max_retries=2, params=params)
    if not resp:
        return found
    try:
        payload = resp.json()
        for item in payload.get("items", []):
            norm = normalize_url(item.get("link", ""))
            if norm:
                found.add(norm)
    except Exception as e:
        print(f"[GOOGLE-CSE][ERR] Parse JSON: {e}")
    return found


def dork_bing(dork_query: str, max_pages: int = 2) -> set[str]:
    found = set()
    for page in range(max_pages):
        first = page * 10 + 1
        url = f"https://www.bing.com/search?q={quote_plus(dork_query)}&first={first}"
        resp = fetch_with_retry("GET", url, max_retries=2)
        if not resp:
            break
        soup = BeautifulSoup(resp.text, "html.parser")
        links = soup.select("li.b_algo h2 a")
        if not links:
            break
        for a in links:
            norm = normalize_url(a.get("href", ""))
            if norm:
                found.add(norm)
        time.sleep(3.0)
    return found


def dork_duckduckgo(dork_query: str, max_pages: int = 2) -> set[str]:
    found = set()
    url = "https://html.duckduckgo.com/html/"
    for page in range(max_pages):
        data = {"q": dork_query, "s": str(page * 30)}
        resp = fetch_with_retry("POST", url, max_retries=1, data=data)
        if not resp:
            break
        soup = BeautifulSoup(resp.text, "html.parser")
        links = soup.select("a.result__a")
        if not links:
            break
        for a in links:
            norm = normalize_url(a.get("href", ""))
            if norm:
                found.add(norm)
        time.sleep(3.0)
    return found


def run_google_dorking(dorks: list[str], google_api_key: str = "", google_cx: str = "") -> set[str]:
    collected = set()
    for dork in dorks:
        print(f"[DORK] Menjalankan: {dork}")
        if google_api_key and google_cx:
            res = dork_google_cse(dork, google_api_key, google_cx)
        else:
            res = dork_bing(dork, max_pages=2)
            if not res:
                print(f"[DORK] Fallback ke DuckDuckGo untuk: {dork}")
                res = dork_duckduckgo(dork, max_pages=1)
        print(f"[DORK] Ditemukan {len(res)} kandidat dari dork ini.")
        collected.update(res)
    return collected


# ==============================================================================
# 4. METODE 2: CERTIFICATE TRANSPARENCY LOGS (crt.sh)
# ==============================================================================
def run_ct_logs(patterns: list[str]) -> set[str]:
    collected = set()
    for pattern in patterns:
        print(f"[CT-LOGS] Query crt.sh untuk pattern: {pattern}")
        url = f"https://crt.sh/?q={quote_plus(pattern)}&output=json"
        resp = fetch_with_retry("GET", url, max_retries=3, timeout=CT_TIMEOUT, base_backoff=12)
        if not resp:
            print(f"[CT-LOGS] Lewati pattern {pattern} (gagal ambil data).")
            time.sleep(6.0)
            continue

        try:
            entries = resp.json()
            before_count = len(collected)
            for entry in entries:
                name_value = entry.get("name_value", "")
                for line in name_value.splitlines():
                    domain = line.strip().lstrip("*.")
                    norm = normalize_url(domain)
                    if norm:
                        collected.add(norm)
            print(f"[CT-LOGS] +{len(collected) - before_count} domain unik dari {pattern}")
        except json.JSONDecodeError:
            print(f"[CT-LOGS] Respons bukan JSON valid untuk {pattern}.")
        except Exception as e:
            print(f"[CT-LOGS][ERR] {pattern}: {e}")

        time.sleep(6.0)
    return collected


# ==============================================================================
# 5. METODE 3: INFRASTRUCTURE PIVOTING (IP / REVERSE IP)
# ==============================================================================
def resolve_ipv4(domain: str) -> str | None:
    root_host = domain.split("/", 1)[0]
    try:
        return socket.gethostbyname(root_host)
    except Exception:
        return None


def reverse_ip_hackertarget(ip_addr: str) -> set[str]:
    found = set()
    url = f"https://api.hackertarget.com/reverseiplookup/?q={quote_plus(ip_addr)}"
    resp = fetch_with_retry("GET", url, max_retries=2, timeout=REQUEST_TIMEOUT, base_backoff=5)
    if not resp:
        return found

    body = resp.text.strip()
    if not body or "API count exceeded" in body or "error" in body.lower():
        return found

    lines = [line.strip().split(",")[0] for line in body.splitlines() if line.strip()]
    # Jika satu IP memiliki terlalu banyak domain, kemungkinan besar shared hosting / CDN umum
    if len(lines) > MAX_DOMAINS_PER_IP:
        print(f"[PIVOT] Skip IP {ip_addr} karena terlalu banyak domain ({len(lines)} > {MAX_DOMAINS_PER_IP}, kemungkinan CDN/shared hosting).")
        return found

    for host in lines:
        norm = normalize_url(host)
        if norm:
            found.add(norm)
    return found


def run_infrastructure_pivoting(seed_domains: set[str], max_seeds: int = 15) -> set[str]:
    collected = set()
    ip_to_domains: dict[str, list[str]] = {}

    root_hosts = sorted({d.split("/", 1)[0] for d in seed_domains})[:max_seeds]
    print(f"[PIVOT] Memetakan IP untuk {len(root_hosts)} seed host...")

    for host in root_hosts:
        ip = resolve_ipv4(host)
        if ip:
            ip_to_domains.setdefault(ip, []).append(host)

    print(f"[PIVOT] Ditemukan {len(ip_to_domains)} IP unik.")
    for ip, hosts in ip_to_domains.items():
        print(f"[PIVOT] Reverse IP {ip} (dari {hosts[0]})...")
        related = reverse_ip_hackertarget(ip)
        print(f"[PIVOT] Ditemukan {len(related)} domain terkait di IP {ip}.")
        collected.update(related)
        time.sleep(3.0)

    return collected


# ==============================================================================
# 6. VERIFIKASI & PENYARINGAN OTOMATIS KONTEN INDONESIA
# ==============================================================================
def build_candidate_urls(entry: str) -> list[str]:
    entry = entry.strip()
    if not entry:
        return []
    if entry.startswith(("http://", "https://")):
        return [entry]
    return [f"https://{entry}", f"http://{entry}"]


def extract_page_content(html: str) -> tuple[str, str]:
    soup = BeautifulSoup(html, "html.parser")
    meta_parts = []
    for meta in soup.find_all("meta"):
        content = (meta.get("content") or "").strip()
        if content:
            meta_parts.append(content)

    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    title = (soup.title.string or "").strip().lower() if soup.title and soup.title.string else ""
    body_text = " ".join(soup.get_text(" ", strip=True).lower().split())
    meta_text = " ".join(meta_parts).lower()
    combined = f"{title} {meta_text} {body_text}".strip()
    return title, combined


def count_id_scam_hits(combined_text: str) -> int:
    hits = 0
    for kw in ID_SCAM_KEYWORDS:
        if kw in combined_text:
            hits += 1
    for word in SHORT_WORD_KEYWORDS:
        if re.search(rf"\b{re.escape(word)}\b", combined_text):
            hits += 1
    return hits


def evaluate_candidate(entry: str) -> tuple[bool, str, str]:
    """
    Mengembalikan: (is_valid_id_target, entry, alasan)
    """
    urls = build_candidate_urls(entry)
    if not urls:
        return False, entry, "kosong"

    last_reason = "tidak_dapat_diakses"

    for url in urls:
        try:
            resp = requests.get(
                url,
                headers=HEADERS,
                timeout=VERIFY_TIMEOUT,
                verify=SSL_VERIFY,
                proxies=PROXIES,
                allow_redirects=True,
            )
            if resp.status_code >= 400:
                last_reason = f"http_{resp.status_code}"
                continue

            final_host = (urlparse(resp.url).hostname or "").lower()
            if not is_valid_host(final_host):
                last_reason = f"redirect_blokir_atau_tidak_valid({final_host})"
                continue

            title, combined = extract_page_content(resp.text)
            if len(combined.strip()) < 25:
                last_reason = "konten_terlalu_pendek"
                continue

            if any(phrase in combined for phrase in DEAD_PAGE_PHRASES) and len(combined) < 250:
                last_reason = "halaman_error_atau_parkir"
                continue

            foreign_kw_hits = sum(1 for kw in FOREIGN_REJECT_KEYWORDS if kw in combined)
            has_foreign_script = bool(FOREIGN_SCRIPT_REGEX.search(f"{title} {combined[:2000]}"))
            id_hits = count_id_scam_hits(combined)

            # Tolak jika mengandung skrip bahasa asing (Jepang/Mandarin/Korea/dll.) atau keyword judol asing tanpa indikasi ID
            if (has_foreign_script or foreign_kw_hits >= 1) and id_hits == 0:
                return False, entry, f"situs_asing(script={has_foreign_script},foreign_kw={foreign_kw_hits})"

            # Jika domain institusi .go.id / .ac.id / .sch.id dan tidak ada indikasi konten judol/penipuan -> sudah bersih/normal
            if final_host.endswith((".go.id", ".ac.id", ".sch.id")) and id_hits == 0:
                return False, entry, "institusi_sudah_normal_bukan_web_ilegal"

            # Wajib ada minimal 1 indikator keyword target Indonesia
            if id_hits >= 1:
                return True, entry, f"valid_id_target(hits={id_hits},final_url={resp.url})"

            return False, entry, "tidak_ada_indikasi_konten_ilegal_indonesia"

        except requests.exceptions.Timeout:
            last_reason = "timeout"
        except requests.exceptions.ConnectionError:
            last_reason = "connection_error"
        except Exception as e:
            last_reason = f"error:{type(e).__name__}"

    return False, entry, last_reason


def verify_and_filter_candidates(candidates: set[str]) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    valid_list: list[tuple[str, str]] = []
    rejected_list: list[tuple[str, str]] = []

    ordered = sorted(candidates)
    print(f"[VERIFY] Memverifikasi {len(ordered)} kandidat secara otomatis...")

    with ThreadPoolExecutor(max_workers=VERIFY_WORKERS) as executor:
        futures = {executor.submit(evaluate_candidate, item): item for item in ordered}
        done = 0
        for future in as_completed(futures):
            done += 1
            is_valid, entry, reason = future.result()
            if is_valid:
                valid_list.append((entry, reason))
            else:
                rejected_list.append((entry, reason))
            if done % 100 == 0 or done == len(ordered):
                print(f"[VERIFY] Progress {done}/{len(ordered)} | Valid ID: {len(valid_list)} | Ditolak: {len(rejected_list)}")

    valid_list.sort(key=lambda x: x[0])
    rejected_list.sort(key=lambda x: x[0])
    return valid_list, rejected_list


# ==============================================================================
# 7. EKSEKUSI UTAMA (HUNTER + VERIFIER -> result.txt)
# ==============================================================================
def main():
    dork_queries = [
        'intitle:"slot gacor" OR intitle:"maxwin"',
        'inurl:daftar intext:"deposit pulsa"',
        'intext:"deposit dana" "rtp live" OR "slot gacor"',
        'intext:"situs toto" OR intext:"bandar togel" "deposit"',
        'intext:"klaim dana kaget" OR intext:"cek bansos" -site:go.id',
        'site:.ac.id intext:"slot gacor" OR intext:"maxwin"',
        'site:.go.id inurl:slot OR inurl:gacor',
    ]

    ct_patterns = [
        "%gacor88%",
        "%slotmaxwin%",
        "%rtplive%",
        "%sittoto%",
        "%danakaget%",
    ]

    google_api_key = os.getenv("GOOGLE_CSE_API_KEY", "").strip()
    google_cx = os.getenv("GOOGLE_CSE_CX", "").strip()

    print(f"[INIT] SSL_VERIFY={SSL_VERIFY} | PROXY={'SET' if PROXY_URL else 'NONE'}")

    # 1. Hunting
    candidates: set[str] = set()
    candidates.update(run_google_dorking(dork_queries, google_api_key, google_cx))
    candidates.update(run_ct_logs(ct_patterns))

    seeds = set(candidates)
    candidates.update(run_infrastructure_pivoting(seeds, max_seeds=15))
    print(f"[HUNT] Total kandidat unik terkumpul sebelum verifikasi: {len(candidates)}")

    # 2. Verifikasi & penyaringan otomatis
    valid_items, rejected_items = verify_and_filter_candidates(candidates)

    existing_valid = load_existing_lines(OUTPUT_FILE)
    new_valid_count = 0

    with open(OUTPUT_FILE, "a", encoding="utf-8") as f_out:
        for entry, reason in valid_items:
            if entry not in existing_valid:
                f_out.write(f"{entry}\n")
                existing_valid.add(entry)
                new_valid_count += 1

    with open(REJECTED_LOG_FILE, "w", encoding="utf-8") as f_rej:
        for entry, reason in rejected_items:
            f_rej.write(f"{entry}\t# {reason}\n")

    print("[DONE]")
    print(f"  - Entri baru valid Indonesia ditambahkan ke {OUTPUT_FILE} : {new_valid_count}")
    print(f"  - Total entri unik di {OUTPUT_FILE}                        : {len(existing_valid)}")
    print(f"  - Entri tereliminasi (mati/asing/sudah bersih) di {REJECTED_LOG_FILE}: {len(rejected_items)}")


if __name__ == "__main__":
    main()
