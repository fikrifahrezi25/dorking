# dossier_builder.py

Mengubah daftar kandidat situs judol menjadi paket bukti siap submit untuk
**Hackathon 303** (seed domain + `claims.json` + `dossier.pdf` per submission),
bukan daftar link mentah.

## Instalasi

```bash
pip install requests reportlab
pip install dnspython mmh3   # opsional, memperbaiki akurasi DNS & favicon hash
```

## Alur kerja (3 tahap)

| Tahap | Perintah | Fungsi |
|---|---|---|
| 1. Scan | `scan` | Cek hidup/mati + sinyal ringan (favicon, GA/GTM/AdSense/Pixel) untuk semua kandidat, paralel. Hasil -> `scan.db` |
| 2. Cluster | `cluster` | Kelompokkan domain berdasarkan >=2 kelas sinyal independen (konten + sertifikat). Hasil -> `clusters.json`, terurut dari estimasi poin tertinggi |
| 3. Build | `build` | Ambil bukti lebih dalam (DNS, WHOIS/RDAP, SAN, mirror, pembayaran publik) untuk domain terpilih, lalu buat `claims.json` + `dossier.pdf`. Hasil -> folder `dossiers/<domain>/` + `index.csv` |

## Cara menjalankan

```bash
# 1) scan dari result.txt (output hunter_live.py)
python dossier_builder.py scan --result-file result.txt --out scan.db --workers 50
# atau dari daftar URL polos
python dossier_builder.py scan --urls-file valid_urls.txt --out scan.db --workers 50

# 2) bentuk klaster
python dossier_builder.py cluster --db scan.db --out clusters.json

# 3) bangun dossier untuk 60 submission terbaik (sesuai batas poin penuh)
python dossier_builder.py build --db scan.db --clusters clusters.json --top 60 --out dossiers/

# bangun untuk satu domain tertentu saja
python dossier_builder.py build --db scan.db --clusters clusters.json --seed contoh-slot123.xyz --out dossiers/

# setelah benar-benar submit satu dossier di web panitia
python dossier_builder.py mark-submitted contoh-slot123.xyz
python dossier_builder.py pace   # cek apakah jeda 5 menit sudah lewat
```

Buka `dossiers/index.csv` untuk melihat domain mana yang estimasi skornya
tertinggi, lalu buka folder `dossiers/<domain>/` untuk `claims.json` dan
`dossier.pdf`-nya.

## Wajib dicek manual sebelum submit

- Cocokkan tiap klaim (screenshot, kutipan, nomor rekening/QRIS) dengan halaman
  aslinya — regex pembayaran di sini hanya pencocokan kasar.
- Tambahkan screenshot asli ke dossier (belum disertakan otomatis).
- Isi `submission_id`, `team`, `contact`, dan **`ai_used`** di tiap `claims.json`
  secara jujur — sengaja dikosongkan, isi sesuai AI yang benar-benar Anda pakai.
- Item `ACT_*` (tiket abuse, status blokir) harus Anda kirim dan catat sendiri.

## Di luar lingkup (sengaja tidak dibuat)

Item `DEEP_ENV`, `DEEP_GIT`, `DEEP_SQL`, `DEEP_PMA`, `DEEP_DATA`, `DEEP_WRITE`
tidak diotomatisasi. Semua itu memerlukan mengakses atau mengubah sistem pihak
lain tanpa izin, yang tetap termasuk akses ilegal menurut UU ITE walau
targetnya situs judi ilegal.
