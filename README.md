# Server Guardian Monitor & Active SOC Kit

Monitoring + Pertahanan Aktif (Red/Blue/Purple Team) berbasis Python 3 stdlib (**< 25 MB RAM**, tanpa dependency eksternal, tanpa AI) yang berjalan otomatis 24/7 via `cron`.

## 🚀 1-Click Setup di Server Baru (Interaktif)
Cukup salin / clone folder ini ke server Ubuntu/Debian baru, lalu jalankan:
```bash
bash install.sh
```
Installer akan meminta inputan (Nama Server, Token Bot Telegram, Chat ID, CIDR terpercaya, Auto-Mitigasi, Healthchecks.io, Fail2Ban), langsung memasang semua jadwal `cron`, inisialisasi baseline, menjalankan 22 unit test keamanan, dan mengetes pengiriman live ke Telegram Anda!

## Fitur
1. **Alert Resource >= 90% (Independen / OR) + Analisa Penyebab**
   - **Salah satu saja mencapai >= 90% langsung melapor** (tidak menunggu semua penuh):
     - **CPU >= 90%** → Top 5 proses CPU + Top 5 Docker Container CPU + analisa beban.
     - **RAM >= 90%** → Top 5 proses RAM + Top 5 Docker Container RAM + analisa tekanan memori.
     - **Swap >= 90%** → Top 5 proses RAM + Top 5 Docker Container RAM + peringatan thrashing/OOM.
     - **Disk `/` atau `/home` >= 90%** → Top 5 folder terbesar di partisi terkait + ringkasan storage Docker.
   - Menggunakan cooldown 15 menit agar tidak spam, dan mengirim notifikasi **RECOVERED** saat resource turun kembali di bawah 80%.
2. **Monitor Kesehatan Container Docker**
   - Melapor otomatis jika ada container Docker yang masuk status `unhealthy` atau `restarting`, serta mengirim notifikasi recovery saat kembali sehat.
3. **Deteksi SSH Brute-Force, Fail2Ban Auto-Ban & Login IP Asing**
   - Membaca `/var/log/auth.log` secara inkremental (tahan rotasi log).
   - **Fail2Ban Auto-Ban** (`setup-fail2ban.sh`) memblokir otomatis IP brute-force di firewall (Tailscale di-whitelist) + notif Telegram.
   - **Alert CRITICAL (tanpa cooldown)**: Jika terjadi **login SSH berhasil** setelah percobaan gagal / gelombang brute-force, atau login dari luar jaringan Tailscale.
4. **Active SOC Watcher & Auto-Mitigation (`security_watcher.py`)**
   - **AUTO-KILL (`SIGKILL`) + AUTO-PAUSE Container:** Reverse shell, crypto-miner, obfuscated download-and-execute stager (`curl|bash`, `c''url`, PowerShell `'Down'+'load'+'File'`, `'Amsi'+'Utils'`), DNS tunneling/callback exfiltration (`nslookup/dig @<foreign_ip>`), dan binary ilegal di `/tmp`, `/dev/shm`, `memfd:`.
   - **AUTO-KARANTINA (`chmod 000` reversibel):** Double-extension (`.php.xlsx`, `.xlsx.php`), ekstensi terlarang (`.exe/.bat/.asp/.aspx/.jsp/.ps1`), magic-byte palsu (`<?php`/EXE/ELF di dalam `.xlsx/.jpg`), dan signature webshell/Node2Shell.
   - **Deteksi Serangan Web & PrivEsc & FIM:** SQLi/React2Shell/Node2Shell di log web, container Docker asing berisiko tinggi (auto-pause), sudo abuse, dan perubahan integritas (`authorized_keys`, `crontab`, `.bashrc`, `/etc/passwd`).
5. **Notifikasi `@reboot` Otomatis + External Heartbeat (Healthchecks.io)**
   - Mengirim laporan ~45 detik pasca reboot/mati lampu + ping Healthchecks.io tiap 1 menit.
6. **Offsite Backup Terenkripsi AES-256 ke Telegram (`03:45 WITA`) + Weekly Digest (`Senin 08:00 WITA`)**
   - Enkripsi AES-256-CBC + PBKDF2 + auto-split 45 MB tanpa menghapus backup lokal (rotasi 7 hari / 8→1 tetap aman). Panduan dekripsi: [`/DATA/AppData/_backups/RESTORE-TELEGRAM.md`](file:///DATA/AppData/_backups/RESTORE-TELEGRAM.md).

## Cara Aktivasi Manual (Alternatif selain `bash install.sh`)
1. Buat bot di `@BotFather`, lalu buka chat bot tersebut dan tekan **Start** (`/start`).
2. Salin `.env.example` menjadi `.env` (`chmod 600`) dan isi `TELEGRAM_BOT_TOKEN` & `TELEGRAM_CHAT_ID`.
3. Uji kirim pesan ke Telegram:
   ```bash
   python3 monitor.py --test-telegram
   ```

## Cara Dekripsi Backup Telegram (AES-256)
- **Config (`*.tar.gz.enc`):**
  ```bash
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -in server-config-YYYY-MM-DD.tar.gz.enc -out server-config.tar.gz
  tar -xzf server-config.tar.gz
  ```
- **Database Multi-Part (`*.tar.enc.part*`):**
  ```bash
  cat server-db-YYYY-MM-DD.tar.enc.part* > server-db.tar.enc
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -in server-db.tar.enc -out server-db.tar
  tar -xf server-db.tar
  ```

## Perintah Berguna
- Cek status live tanpa kirim Telegram:
  ```bash
  python3 monitor.py --status
  ```
- Simulasi alert Resource/SSH (`cpu`, `ram`, `disk`, `docker`, `bruteforce`, `compromise`, `foreign_ssh`, `backup_fail`, `weekly`, `reboot`, `all`):
  ```bash
  python3 monitor.py --simulate cpu --send
  ```
- Simulasi alert SOC (`revshell`, `dropper`, `webshell`, `c2_net`, `web_attack`, `docker_rogue`, `privesc`, `fim`, `all`):
  ```bash
  python3 security_watcher.py --simulate all --send
  ```
- Jalankan seluruh unit test Red/Blue/Purple Team:
  ```bash
  python3 -m unittest discover -v
  ```
