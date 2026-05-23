# Seraphim Audit

`seraphim-audit` adalah command-line tool untuk audit keamanan website secara
resmi, non-destruktif, dan dapat dipaketkan sebagai Debian package. Tool ini
dibuat untuk membantu pemilik sistem melihat risiko umum pada permukaan web:
DNS, TLS, HTTP security headers, cookies, CORS, form HTML, mixed content,
indikasi directory listing, komentar sensitif, dan pola secret yang tidak
sengaja ikut terkirim ke client.

Author: **Barik (seraphimhub)**  
Package name: **seraphim-audit**  
Versi: **1.0.0**

## Batasan Legal dan Etika

Gunakan hanya pada aset yang Anda miliki, kelola, atau memiliki izin tertulis
untuk diuji. `seraphim-audit` tidak dibuat untuk membobol website pihak ketiga,
tidak melakukan eksploitasi, tidak melakukan brute force, tidak melakukan
payload injection, tidak mencoba bypass autentikasi, dan tidak memiliki fitur
stealth. CLI membutuhkan flag `--authorized` sebagai konfirmasi izin.

Tidak ada tool yang secara etis dan teknis dapat menjamin "semua website pasti
terkena" atau "tidak ada yang dapat disembunyikan". Seraphim Audit dibuat untuk
audit defensif yang kuat, transparan, dan dapat dipertanggungjawabkan.

## Fitur Utama

- Audit DNS resolution dan inventaris alamat IP.
- Audit TLS: handshake, validitas sertifikat, masa berlaku sertifikat, hostname
  mismatch, dan indikasi protokol TLS lama.
- Audit HTTP security headers: HSTS, CSP, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, X-Frame-Options atau `frame-ancestors`.
- Audit CORS dan kombinasi konfigurasi yang berisiko.
- Audit cookie flags: `Secure`, `HttpOnly`, dan `SameSite`.
- Audit konten HTML: form password over HTTP, autocomplete password, token CSRF
  secara heuristik, mixed content, meta generator, komentar HTML sensitif,
  directory listing, dan pola secret yang disensor pada laporan.
- Same-origin crawler ringan dengan batas halaman dan delay.
- Output `text`, `json`, dan `markdown`.
- Scoring 0-100 dan ringkasan severity.
- Packaging `.deb` dan local APT repository agar bisa dipasang dengan
  `sudo apt install seraphim-audit`.

## Struktur Proyek

```text
.
├── seraphim_audit/
│   ├── auditor.py
│   ├── cli.py
│   ├── models.py
│   ├── report.py
│   ├── safety.py
│   └── checks/
│       ├── content.py
│       ├── crawler.py
│       ├── dns.py
│       ├── http.py
│       ├── scoring.py
│       └── tls.py
├── scripts/
│   ├── build_deb.sh
│   ├── build_local_apt_repo.sh
│   └── smoke_test.sh
├── tests/
│   ├── fixture_server.py
│   ├── run_smoke.py
│   ├── test_cli.py
│   ├── test_content.py
│   ├── test_safety.py
│   └── test_scoring.py
├── CHANGELOG.md
├── LICENSE
├── Makefile
├── pyproject.toml
├── README.md
└── SECURITY.md
```

## Kebutuhan Sistem

- Linux berbasis Debian/Ubuntu untuk paket `.deb`.
- Python 3.10 atau lebih baru.
- `dpkg-deb` untuk membuat paket `.deb`.
- `dpkg-dev` untuk membuat local APT repository melalui `dpkg-scanpackages`.

Instal kebutuhan build pada Debian/Ubuntu:

```bash
sudo apt update
sudo apt install python3 dpkg-dev make
```

## Instalasi

### Opsi 1: Jalankan dari Source

```bash
git clone <repo-anda>/seraphim-audit.git
cd seraphim-audit
python3 -m seraphim_audit --version
python3 -m seraphim_audit https://example.com --authorized
```

### Opsi 2: Install Langsung dari File `.deb`

Build paket:

```bash
make deb
```

Install paket lokal:

```bash
sudo apt install ./dist/seraphim-audit_1.0.0_all.deb
```

Verifikasi:

```bash
seraphim-audit --version
```

### Opsi 3: Install dengan `sudo apt install seraphim-audit`

Untuk bisa menjalankan `sudo apt install seraphim-audit`, paket harus tersedia
di repository APT. Script berikut membuat local APT repository dari paket `.deb`.

```bash
make apt-repo
sudo mkdir -p /opt/seraphim-audit/repo
sudo cp -r dist/aptrepo/* /opt/seraphim-audit/repo/
echo "deb [trusted=yes] file:/opt/seraphim-audit/repo ./" | sudo tee /etc/apt/sources.list.d/seraphim-audit.list
sudo apt update
sudo apt install seraphim-audit
```

Setelah itu perintah ini akan tersedia:

```bash
seraphim-audit --version
```

Uninstall:

```bash
sudo apt remove seraphim-audit
```

## Cara Menjalankan

Audit default pada target yang Anda miliki atau sudah mendapatkan izin:

```bash
seraphim-audit https://example.com --authorized
```

Batasi crawl menjadi 3 halaman:

```bash
seraphim-audit https://example.com --authorized --max-pages 3
```

Audit satu halaman saja tanpa crawl:

```bash
seraphim-audit https://example.com --authorized --no-crawl
```

Simpan laporan JSON:

```bash
seraphim-audit https://example.com --authorized --format json --output report.json
```

Simpan laporan Markdown:

```bash
seraphim-audit https://example.com --authorized --format markdown --output report.md
```

Gunakan User-Agent khusus:

```bash
seraphim-audit https://example.com --authorized --user-agent "CompanySecurityAudit/2026"
```

## Opsi CLI

```text
usage: seraphim-audit [-h] [--authorized] [--format {text,json,markdown}]
                      [--output OUTPUT] [--max-pages MAX_PAGES]
                      [--timeout TIMEOUT] [--delay DELAY] [--no-crawl]
                      [--user-agent USER_AGENT] [--version]
                      [target]
```

| Opsi | Keterangan |
| --- | --- |
| `target` | URL atau hostname target. Jika skema tidak diberikan, default menjadi `https://`. |
| `--authorized` | Wajib. Konfirmasi bahwa Anda memiliki izin audit. |
| `--format` | Format laporan: `text`, `json`, atau `markdown`. |
| `--output`, `-o` | Simpan laporan ke file. |
| `--max-pages` | Batas crawl same-origin. Default `5`, maksimum `50`. |
| `--timeout` | Timeout jaringan dalam detik. Default `8`. |
| `--delay` | Delay antar request crawl. Default `0.2`. |
| `--no-crawl` | Audit hanya halaman pertama. |
| `--user-agent` | User-Agent khusus untuk audit resmi. |
| `--version` | Tampilkan versi tool. |

## Severity dan Scoring

Seraphim Audit memulai score dari `100`, lalu mengurangi score berdasarkan
finding:

| Severity | Penalti |
| --- | ---: |
| `critical` | 25 |
| `high` | 15 |
| `medium` | 8 |
| `low` | 3 |
| `info` | 0 |

Score adalah indikator prioritas awal, bukan pengganti validasi manual. Finding
perlu diperiksa sesuai konteks aplikasi, arsitektur, dan risk appetite pemilik
sistem.

## Exit Code

| Exit code | Arti |
| ---: | --- |
| `0` | Audit selesai. |
| `2` | Input tidak valid, target kosong, atau `--authorized` tidak diberikan. |
| `130` | Audit dibatalkan dengan `Ctrl+C`. |

## Development

Jalankan unit test:

```bash
make test
```

Jalankan smoke test dengan fixture server lokal:

```bash
make smoke
```

Bersihkan artefak build:

```bash
make clean
```

## Bukti Terminal

Bukti berikut dijalankan pada fixture server lokal yang sengaja dibuat memiliki
konfigurasi lemah. Ini aman karena target berjalan di `127.0.0.1` dan tidak
menyentuh website pihak ketiga.

### Unit Test

```text
$ python3 -m unittest discover -s tests -p 'test_*.py'
......
----------------------------------------------------------------------
Ran 6 tests in 0.017s

OK
```

### Smoke Test

```text
$ python3 -m seraphim_audit http://127.0.0.1:33793/ --authorized --max-pages 3 --delay 0 --timeout 3
seraphim-audit v1.0.0
Author: Barik (seraphimhub)
Target: http://127.0.0.1:33793/
Score: 0/100
Duration: 0.15s
Summary: critical=0 high=4 medium=3 low=7 info=4 total=18

Pages:
- [200] http://127.0.0.1:33793/ title='Fixture Home'
- [200] http://127.0.0.1:33793/login title='Login'

Findings:
- [HIGH] Pola secret terlihat pada response
  ID: content.secret_pattern
  Category: content
  URL: http://127.0.0.1:33793/
  Evidence: secret assignment-like value: api_ke...[redacted]...ken"
  Recommendation: Cabut secret yang terekspos, rotasi credential, dan pindahkan secret ke server-side storage.
- [HIGH] Form password menuju kanal non-HTTPS
  ID: forms.password_over_http
  Category: forms
  URL: http://127.0.0.1:33793/login
  Evidence: method=post, action=http://127.0.0.1/login
  Recommendation: Pastikan seluruh form autentikasi dikirim melalui HTTPS.
- [HIGH] HTTPS tidak digunakan
  ID: tls.not_used
  Category: tls
  URL: http://127.0.0.1:33793/
  Evidence: http://127.0.0.1:33793/
  Recommendation: Gunakan HTTPS untuk seluruh halaman dan resource.
- [HIGH] HTTP tidak dialihkan ke HTTPS
  ID: http.no_https_redirect
  Category: transport
  URL: http://127.0.0.1:33793/
  Evidence: http://127.0.0.1:33793/ -> http://127.0.0.1:33793/
  Recommendation: Alihkan seluruh HTTP ke HTTPS dengan status 301/308.
```

Output smoke test di atas dipotong setelah finding high agar README tetap
ringkas. Jalankan `make smoke` untuk melihat seluruh finding.

### Build Paket Debian

```text
$ make deb
bash scripts/build_deb.sh
dpkg-deb: building package 'seraphim-audit' in '/mnt/c/Users/barik/Documents/Codex/2026-05-23/buatkan-tools-yang-sangat-powerfull-untuk/dist/seraphim-audit_1.0.0_all.deb'.
/mnt/c/Users/barik/Documents/Codex/2026-05-23/buatkan-tools-yang-sangat-powerfull-untuk/dist/seraphim-audit_1.0.0_all.deb
```

### Build Local APT Repository

```text
$ make apt-repo
bash scripts/build_local_apt_repo.sh
dpkg-scanpackages: warning: Packages in archive but missing from override file:
dpkg-scanpackages: warning:   seraphim-audit
dpkg-scanpackages: info: Wrote 1 entries to output Packages file.
/mnt/c/Users/barik/Documents/Codex/2026-05-23/buatkan-tools-yang-sangat-powerfull-untuk/dist/aptrepo
```

## Catatan Keamanan Operasional

- Simpan laporan JSON/Markdown di lokasi yang aman karena dapat berisi metadata
  internal target.
- Nilai secret yang terdeteksi akan disensor di laporan, tetapi tetap perlakukan
  laporan sebagai data sensitif.
- Jalankan audit dengan rate yang wajar. Gunakan `--delay` dan `--max-pages`
  sesuai kapasitas sistem target.
- Validasi finding secara manual sebelum membuat keputusan produksi.

## Lisensi

MIT License. Lihat `LICENSE`.
