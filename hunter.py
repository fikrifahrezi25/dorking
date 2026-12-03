import json
import os
import re
import socket
import time
from urllib.parse import quote_plus, urlparse

import requests
from bs4 import BeautifulSoup

OUTPUT_FILE = "result.txt"
REQUEST_TIMEOUT = 15
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
}

IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


# ==============================================================================
# 1. NORMALISASI & VALIDASI FORMAT SESUAI ATURAN LOMBA
# ==============================================================================
def is_valid_host(host: str) -> bool:
    """Tolak IP address, localhost, port, atau host kosong."""
    if not host or "." not in host:
        return False
    if ":" in host:  # cegah port atau IPv6 berport
        return False
    host_only = host.lower().strip(".")
    if host_only == "localhost" or host_only.endswith(".localhost"):
        return False
    if IP_REGEX.match(host_only):
        return False
    return True


def normalize_url(raw_url: str) -> str | None:
    """
    Normalisasi sesuai aturan:
    - Hapus http/https, www., query (?), fragment (#), dan trailing slash (/)
    - Domain lowercase, path tetap case-sensitive
    - Maksimal 300 karakter, tanpa IP/port/kredensial
    """
    if not raw_url:
        return None

    candidate = raw_url.strip().strip('"').strip("'")
    if not candidate:
        return None

    if not candidate.startswith(("http://", "https://")):
        candidate = "http://" + candidate

    try:
        parsed = urlparse(candidate)
    except Exception:
        return None

    # Tolak jika ada username/password
    if parsed.username or parsed.password:
        return None

    # Ambil netloc tanpa port
    netloc = parsed.netloc or ""
    if "@" in netloc:
        netloc = netloc.split("@", 1)[1]
    if ":" in netloc:
        return None  # aturan: tanpa port

    domain = netloc.lower()
    if domain.startswith("www."):
        domain = domain[4:]

    if not is_valid_host(domain):
        return None

    # Path tetap peka huruf besar-kecil, buang trailing slash
    path = parsed.path or ""
    path = path.rstrip("/")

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
# 2. METODE 1: GOOGLE DORKING
# ==============================================================================
def dork_duckduckgo(dork_query: str, max_pages: int = 2) -> set[str]:
    """Mengambil URL hasil dork lewat endpoint HTML DuckDuckGo (lebih ramah rate-limit)."""
    found = set()
    url = "https://html.duckduckgo.com/html/"
    for page in range(max_pages):
        data = {"q": dork_query, "s": str(page * 30)}
        try:
            resp = requests.post(url, data=data, headers=HEADERS, timeout=REQUEST_TIMEOUT)
            if resp.status_code != 200:
                print(f"[DORK] Status {resp.status_code} untuk query: {dork_query}")
                break
            soup = BeautifulSoup(resp.text, "html.parser")
            links = soup.select("a.result__a")
            if not links:
                break
            for a in links:
                href = a.get("href", "")
                norm = normalize_url(href)
                if norm:
                    found.add(norm)
            time.sleep(2.5)
        except Exception as e:
            print(f"[DORK][ERR] {dork_query}: {e}")
            break
    return found


def dork_google_cse(dork_query: str, api_key: str, cx: str, num: int = 10) -> set[str]:
    """Opsional: gunakan Google Custom Search JSON API jika punya API key + CX."""
    found = set()
    endpoint = "https://www.googleapis.com/customsearch/v1"
    params = {"key": api_key, "cx": cx, "q": dork_query, "num": min(num, 10)}
    try:
        resp = requests.get(endpoint, params=params, headers=HEADERS, timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            payload = resp.json()
            for item in payload.get("items", []):
                norm = normalize_url(item.get("link", ""))
                if norm:
                    found.add(norm)
        else:
            print(f"[GOOGLE-CSE] Status {resp.status_code}: {resp.text[:150]}")
    except Exception as e:
        print(f"[GOOGLE-CSE][ERR] {e}")
    return found


def run_google_dorking(dorks: list[str], google_api_key: str = "", google_cx: str = "") -> set[str]:
    collected = set()
    for dork in dorks:
        print(f"[DORK] Menjalankan: {dork}")
        if google_api_key and google_cx:
            res = dork_google_cse(dork, google_api_key, google_cx)
        else:
            res = dork_duckduckgo(dork, max_pages=2)
        print(f"[DORK] Ditemukan {len(res)} kandidat dari dork ini.")
        collected.update(res)
    return collected


# ==============================================================================
# 3. METODE 2: CERTIFICATE TRANSPARENCY LOGS (crt.sh)
# ==============================================================================
def run_ct_logs(patterns: list[str]) -> set[str]:
    """
    Mencari domain & subdomain dari Certificate Transparency Logs (crt.sh).
    Contoh pattern: '%slotgacor%', '%maxwin88%'
    """
    collected = set()
    for pattern in patterns:
        print(f"[CT-LOGS] Query crt.sh untuk pattern: {pattern}")
        url = f"https://crt.sh/?q={quote_plus(pattern)}&output=json"
        try:
            resp = requests.get(url, headers=HEADERS, timeout=25)
            if resp.status_code != 200:
                print(f"[CT-LOGS] Status {resp.status_code} untuk {pattern}")
                continue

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
            time.sleep(2.0)
        except json.JSONDecodeError:
            print(f"[CT-LOGS] Respons bukan JSON valid untuk {pattern} (mungkin rate-limit/timeout).")
        except Exception as e:
            print(f"[CT-LOGS][ERR] {pattern}: {e}")
    return collected


# ==============================================================================
# 4. METODE 3: INFRASTRUCTURE PIVOTING (IP / DNS / REVERSE IP)
# ==============================================================================
def resolve_ipv4(domain: str) -> str | None:
    root_host = domain.split("/", 1)[0]
    try:
        return socket.gethostbyname(root_host)
    except Exception:
        return None


def reverse_ip_hackertarget(ip_addr: str) -> set[str]:
    """Reverse IP lookup gratis via HackerTarget."""
    found = set()
    url = f"https://api.hackertarget.com/reverseiplookup/?q={quote_plus(ip_addr)}"
    try:
        resp = requests.get(url, headers=HEADERS, timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200 and "API count exceeded" not in resp.text and "error" not in resp.text.lower():
            for line in resp.text.splitlines():
                host = line.strip().split(",")[0]
                norm = normalize_url(host)
                if norm:
                    found.add(norm)
    except Exception as e:
        print(f"[PIVOT][ERR] Reverse IP {ip_addr}: {e}")
    return found


def run_infrastructure_pivoting(seed_domains: set[str], max_seeds: int = 20) -> set[str]:
    """
    Mengambil IP dari domain seed, lalu melakukan reverse IP lookup
    untuk menemukan domain lain yang berada di infrastruktur/server yang sama.
    """
    collected = set()
    ip_to_domains: dict[str, list[str]] = {}

    # Ambil host root unik saja
    root_hosts = sorted({d.split("/", 1)[0] for d in seed_domains})[:max_seeds]
    print(f"[PIVOT] Memetakan IP untuk {len(root_hosts)} seed host...")

    for host in root_hosts:
        ip = resolve_ipv4(host)
        if ip:
            ip_to_domains.setdefault(ip, []).append(host)

    print(f"[PIVOT] Ditemukan {len(ip_to_domains)} IP unik.")
    for ip, hosts in ip_to_domains.items():
        # Hindari shared hosting raksasa yang terlalu umum jika perlu, atau batasi hasil
        print(f"[PIVOT] Reverse IP {ip} (dari {hosts[0]})...")
        related = reverse_ip_hackertarget(ip)
        print(f"[PIVOT] Ditemukan {len(related)} domain terkait di IP {ip}.")
        collected.update(related)
        time.sleep(2.0)

    return collected


# ==============================================================================
# 5. EKSEKUSI UTAMA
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

    # Isi jika menggunakan Google Custom Search API; kosongkan untuk memakai DuckDuckGo HTML
    google_api_key = os.getenv("GOOGLE_CSE_API_KEY", "")
    google_cx = os.getenv("GOOGLE_CSE_CX", "")

    seen = load_existing_results(OUTPUT_FILE)
    print(f"[INIT] Memuat {len(seen)} entri yang sudah ada di {OUTPUT_FILE}.")

    # 1. Google Dorking
    dork_results = run_google_dorking(dork_queries, google_api_key, google_cx)
    added_dork = append_results(OUTPUT_FILE, dork_results, seen)
    print(f"[SAVE] +{added_dork} entri baru dari Google Dorking.")

    # 2. Certificate Transparency Logs
    ct_results = run_ct_logs(ct_patterns)
    added_ct = append_results(OUTPUT_FILE, ct_results, seen)
    print(f"[SAVE] +{added_ct} entri baru dari Certificate Transparency Logs.")

    # 3. Infrastructure Pivoting (menggunakan hasil dari Dorking + CT Logs sebagai seed)
    seeds = dork_results | ct_results
    pivot_results = run_infrastructure_pivoting(seeds, max_seeds=15)
    added_pivot = append_results(OUTPUT_FILE, pivot_results, seen)
    print(f"[SAVE] +{added_pivot} entri baru dari Infrastructure Pivoting.")

    print(f"[DONE] Total entri unik tersimpan di {OUTPUT_FILE}: {len(seen)}")


if __name__ == "__main__":
    main()
