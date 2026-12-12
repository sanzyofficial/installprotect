<div align="center">

# 🛡️ Sanzy Protect

**Proteksi multi-admin & sistem role bertingkat untuk Pterodactyl Panel**

![Pterodactyl](https://img.shields.io/badge/Pterodactyl-1.x-blue)
![PHP](https://img.shields.io/badge/PHP-8.x-777BB4)
![License](https://img.shields.io/badge/License-<isi>-green)

</div>

---

## 📖 Tentang

**Sanzy Protect** mengubah Pterodactyl yang defaultnya "semua admin bisa melihat dan mengubah semuanya" menjadi sistem **multi-tenant yang terisolasi**. Cocok untuk kamu yang menjual panel atau punya banyak reseller/admin, tapi tidak mau data dan server satu admin terlihat oleh admin lain.

Satu perintah, semua proteksi terpasang.

---

## ✨ Fitur

### 👑 Perlindungan Admin Utama
- Akun **Admin Utama** (ID diatur lewat config) tidak terlihat oleh admin lain. Akses langsung ke profilnya akan menghasilkan `404`.
- Admin Utama tidak bisa menghapus akunnya sendiri dan tidak bisa mencabut hak adminnya sendiri.
- Hanya Admin Utama yang boleh **memindahkan kepemilikan server**.

### 🧱 Isolasi Data Antar Admin
- **Isolasi user:** admin biasa hanya melihat user yang **dia buat sendiri**. User biasa hanya melihat dirinya sendiri.
- **Isolasi server:** admin hanya melihat server miliknya dan server milik user yang dia buat.
- **Pelacakan pembuat akun:** setiap akun baru otomatis mencatat `creator_id`. Jika seorang admin dihapus, user buatannya otomatis dialihkan ke Admin Utama.

### 🎚️ Sistem Role Bertingkat

| Role | Level | Wewenang |
|------|-------|----------|
| Admin Panel | 1 | Kelola user dan server miliknya. Tidak bisa membuat admin baru |
| Partner Panel | 2 | Bisa membuat user sampai Level 1 |
| Owner Panel | 3 | Bisa membuat user sampai Level 2 dan mengakses halaman manajemen Role |

- Admin hanya bisa membuat atau mengangkat user **satu level di bawahnya**.
- Admin tidak bisa mengedit user dengan level **setara atau lebih tinggi**.
- Hanya Admin Utama yang bisa **membuat, mengubah, dan menghapus** role.
- Role yang masih punya anggota tidak bisa dihapus.
- Admin tidak bisa memindahkan role akunnya sendiri.
- Tersedia role kustom selain 3 role bawaan.

### 🔒 Proteksi Akses Server
- Server hanya bisa diakses oleh **Admin Utama, pemilik server, dan subuser**.
- Admin yang membuat akun pemilik server **tidak otomatis bisa masuk** ke server tersebut. Ia hanya bisa melihat resource usage.
- Subuser tetap bisa ditambahkan walau akunnya di luar scope admin.

### 🚧 Pembatasan Panel Admin & API
- Admin non-utama hanya bisa mengakses menu **Users, Servers, API**, dan halaman Roles (sesuai level).
- Menu sensitif seperti **Nodes, Locations, Nests, Eggs** hanya bisa **diubah** oleh Admin Utama (akses baca tetap diizinkan lewat API).
- Application API ikut terisolasi: admin hanya bisa mengakses user buatannya sendiri.

### 🇮🇩 Lainnya
- Pesan error berbahasa Indonesia yang jelas.
- Migrasi database otomatis (`creator_id`, `panel_role_id`, tabel `panel_roles`) dan seeder role bawaan.
- Instalasi satu file, bisa dijalankan ulang.

---

## 📦 Persyaratan

- Pterodactyl Panel **<versi yang kamu uji>** di `/var/www/pterodactyl`
- Akses **root**
- PHP 8.x dan database yang sudah berjalan
- Nilai `main_admin_id` di config Pterodactyl (lihat bagian Konfigurasi)

---

## 🚀 Instalasi

> ⚠️ **Script ini menimpa file inti Pterodactyl** (Model, Kernel, Controller, Service). **Backup panel dan database dulu** sebelum menjalankannya.

```bash
# Backup dulu
cp -r /var/www/pterodactyl /var/www/pterodactyl-backup
mysqldump -u root panel > panel-backup.sql

# Pasang
bash <(curl -s https://raw.githubusercontent.com/<username>/<repo>/main/installmaster.sh)
```

Script akan membuat file proteksi, menjalankan migrasi, mengisi role bawaan, lalu membersihkan cache.

---

## ⚙️ Konfigurasi

Atur ID Admin Utama di `config/pterodactyl.php`:

```php
'main_admin_id' => 1,
```

Lalu jalankan:

```bash
cd /var/www/pterodactyl && php artisan config:clear
```

---

## 🔄 Update Pterodactyl

Karena Sanzy Protect menimpa file inti, **update Pterodactyl bisa menghapus proteksi**. Setelah update panel, jalankan ulang script instalasi.

---

## ⚠️ Disclaimer

Script ini dibuat untuk kebutuhan pribadi dan tidak berafiliasi dengan Pterodactyl. Gunakan dengan risiko sendiri dan selalu simpan backup.

---
> **📞 Bantuan & Dukungan**<br>
> Punya pertanyaan? Menemukan bug/eror? Jangan ragu untuk menghubungi saya. Gunakan script ini dengan bijak!
- Telegram Chat: [HUBUNGI ADMIN](https://t.me/Sanzyoffc)

<div align="center">

**Dibuat oleh <Sanzyofficial>**

</div>
