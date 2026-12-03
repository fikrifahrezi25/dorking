from pathlib import Path

INPUT_FILES = ["valid1.txt", "valid2.txt"]
OUTPUT_FILE = "valid_fix.txt"


def main():
    seen = set()
    merged = []
    total_raw = 0

    for filename in INPUT_FILES:
        path = Path(filename)
        if not path.exists():
            print(f"[WARN] File {filename} tidak ditemukan, dilewati.")
            continue

        with path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                # Bersihkan spasi berlebih dan komentar inline jika ada (mis. "url.com\t# alasan")
                clean = line.split("\t#", 1)[0].strip()
                if not clean or clean.startswith("#"):
                    continue

                total_raw += 1
                if clean not in seen:
                    seen.add(clean)
                    merged.append(clean)

    with Path(OUTPUT_FILE).open("w", encoding="utf-8") as out:
        for url in merged:
            out.write(f"{url}\n")

    duplicates_removed = total_raw - len(merged)
    print(f"[DONE] Total baris terbaca : {total_raw}")
    print(f"[DONE] Duplikat dihapus    : {duplicates_removed}")
    print(f"[DONE] Link unik tersimpan  : {len(merged)} -> {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
