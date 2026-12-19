# Panduan Cloudflare WAF & Zero Trust untuk `mances-pc`

Karena aplikasi publik Anda lewat **Cloudflare Tunnel (`cloudflared`)**, serangan web seperti **SQL Injection, React2Shell / Next.js RSC RCE, Node2Shell, PHP RCE, dan AI Bot Scanner** paling cepat diblokir di **Cloudflare Edge** (< 1 milidetik, **0 MB RAM** di server).

---

## 1. Blokir SQLi, RCE, React2Shell & Bot Scanner (Gratis di Cloudflare)
Buka **Cloudflare Dashboard → pilih Domain Anda → Security**:

1. **Security → Bots → Bot Fight Mode:**
   - Aktifkan **`Bot Fight Mode = ON`** (memblokir scanner & bot otomatis).
2. **Security → Settings:**
   - **Security Level:** `Medium` (atau `High` jika sedang diserang).
   - **Browser Integrity Check:** `ON`.
3. **Security → WAF → Custom Rules (Gratis hingga 5 rule):**
   - **Rule 1 — Blokir Payload RCE / SQLi / Backdoor Umum:**
     - Field: `URI Path` / `URI Query String`
     - Blokir jika mengandung pola serangan umum:
       - `..%2f` atau `../` (Path Traversal)
       - `.env`, `wp-login.php`, `xmlrpc.php`, `phpmyadmin`, `.git/config`
       - `union select`, `information_schema`, `sleep(`, `benchmark(`
       - `base64_decode`, `shell_exec`, `/bin/sh`, `child_process`
     - Action: **`Block`** (atau `Managed Challenge`).
   - **Rule 2 — Blokir Ekstensi Berbahaya yang Diakses Langsung:**
     - Blokir request dengan URI berakhiran `.bak`, `.sql`, `.tar.gz`, `.env`, `.exe`, `.bat`, `.asp`, `.aspx`, `.jsp`.
   - **Rule 3 — Geo / Country Challenge (Opsional jika pengguna hanya dari Indonesia):**
     - Jika `Country` **is not in** `{Indonesia}` pada endpoint sensitif (`/login`, `/admin`, `/api/auth`) → Action: **`Managed Challenge`** (langsung mematahkan 90%+ brute-force & AI scanner global!).
4. **Security → WAF → Rate Limiting Rules (Gratis 1 rule):**
   - Path contains `/login` atau `/api/auth` → jika **> 15 request / 10 detik** dari 1 IP → Action: **`Block`** selama 1 menit.
5. **Managed WAF (Jika pakai Cloudflare Pro):**
   - Aktifkan **Cloudflare Managed Ruleset** + **OWASP Core Ruleset** (sudah otomatis punya signature terbaru untuk CVE **React2Shell / Next.js RSC, Log4Shell, PHP CGI RCE, SQLi**).

---

## 2. Kunci Panel Admin dengan Cloudflare Zero Trust Access (Gratis hingga 50 User!)
Untuk panel sensitif (`Portainer`, `CasaOS`, `Mikhmon`, `Dozzle`, `BookStack`, `Outline`, `9Router`):
1. Buka **Zero Trust Dashboard → Access → Applications → Add an Application → Self-hosted**.
2. Masukkan subdomain panel admin Anda (misal `mikhmon.domainanda.com`).
3. Policy: **Allow** hanya `Emails = email_pribadi_anda@gmail.com` (login pakai **One-Time PIN ke email**).
4. **Hasilnya:** Sebelum request HTTP menyentuh `mances-pc`, penyerang dihadang halaman autentikasi Cloudflare — **mustahil kena SQLi, brute-force, atau RCE** pada aplikasi di belakangnya!

---

## 3. Patch Rutin (Obat Utama CVE Baru seperti React2Shell / Node2Shell)
WAF adalah perisai luar, sedangkan **update image Docker** menutup celah aslinya:
- Cek berkala update image aplikasi web publik (Next.js/React, Immich, Outline, BookStack, Gowa) dan pastikan container web **tidak diberi mount `docker.sock`**.
