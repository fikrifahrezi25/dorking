import base64
import json
import os
import re
import socket
import time
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup

OUTPUT_FILE = "result.txt"
REQUEST_TIMEOUT = 15
CT_TIMEOUT = 45
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
}

IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
BLOCKED_DOMAINS = {
    "bing.com",
    "duckduckgo.com",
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
    """Decode parameter 'u' pada link /ck/a?... milik Bing (umumnya diawali 'a1' + base64)."""
    if not u_val:
        return ""
    raw = unquote(u_val).strip()
    if raw.startswith(("http://", "https://")):
        return raw

    b64_part = raw[2:] if raw.startswith("a1") else raw
    # Konversi URL-safe base64 & tambahkan padding '=' jika kurang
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

        # Khusus redirect Bing /ck/a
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


def load_existing_results(filepath: str = OUTPUT_FILE) -> set[str]:
    existing = set()
    if os.path.exists(filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                clean = line.strip()
                if clean and not clean.startswith("#"):
                    existing.add(clean)
    return existing


def append_results(filepath: str, items: set[str], seen: set[str]) -> int:
    new_items = sorted(item for item in items if item not in seen)
    if not new_items:
        return 0
    with open(filepath, "a", encoding="utf-8") as f:
        for item in new_items:
            f.write(f"{item}\n")
            seen.add(item)
    return len(new_items)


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
                print(f"[HTTP {resp.status_code}] untuk {url}")
                return None
        except requests.exceptions.SSLError as e:
            print(f"[SSL-ERR] Percobaan {attempt}/{max_retries} ({url}): {e}")
            time.sleep(attempt * 2)
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
            print(f"[NET-ERR] Percobaan {attempt}/{max_retries} ({url}): {e}")
            time.sleep(attempt * 2)
    return None


# ==============================================================================
# 3. METODE 1: DORKING (GOOGLE CSE -> BING -> DUCKDUCKGO)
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
            # Prioritaskan Bing karena lebih jarang reset koneksi di jaringan ID dibanding html.duckduckgo.com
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

    for line in body.splitlines():
        host = line.strip().split(",")[0]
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
# 6. EKSEKUSI UTAMA
# ==============================================================================
def main():
    dork_queries = [
        'intitle:"slot gacor" OR intitle:"maxwin"',
        'inurl:daftar intext:"deposit pulsa"',
        'site:.ac.id intext:"slot gacor" OR intext:"maxwin"',
        'site:.go.id inurl:slot OR inurl:gacor',
    ]

    ct_patterns = [
        "%gacor88%",
        "%slotmaxwin%",
    ]

    google_api_key = os.getenv("GOOGLE_CSE_API_KEY", "").strip()
    google_cx = os.getenv("GOOGLE_CSE_CX", "").strip()

    seen = load_existing_results(OUTPUT_FILE)
    print(f"[INIT] Memuat {len(seen)} entri yang sudah ada di {OUTPUT_FILE}.")
    print(f"[INIT] SSL_VERIFY={SSL_VERIFY} | PROXY={'SET' if PROXY_URL else 'NONE'}")

    # Kosongkan dulu hasil lama yang keliru jika ingin mulai bersih dari awal
    dork_results = run_google_dorking(dork_queries, google_api_key, google_cx)
    added_dork = append_results(OUTPUT_FILE, dork_results, seen)
    print(f"[SAVE] +{added_dork} entri baru dari Dorking.")

    ct_results = run_ct_logs(ct_patterns)
    added_ct = append_results(OUTPUT_FILE, ct_results, seen)
    print(f"[SAVE] +{added_ct} entri baru dari Certificate Transparency Logs.")

    seeds = dork_results | ct_results
    pivot_results = run_infrastructure_pivoting(seeds, max_seeds=15)
    added_pivot = append_results(OUTPUT_FILE, pivot_results, seen)
    print(f"[SAVE] +{added_pivot} entri baru dari Infrastructure Pivoting.")

    print(f"[DONE] Total entri unik tersimpan di {OUTPUT_FILE}: {len(seen)}")


if __name__ == "__main__":
    main()
