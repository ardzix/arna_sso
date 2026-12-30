# Verifikasi nomor HP di Arna SSO

Saat `SSO_REQUIRE_VERIFIED_PHONE=true`, akun manusia harus punya nomor WhatsApp Indonesia yang terverifikasi sebelum mendapat token atau sesi aplikasi. Akun baru dan akun lama mengikuti aturan yang sama. SSO meminta verifikasi ketika pengguna yang belum memenuhi syarat kembali ke halaman login. Aplikasi web yang memakai login pusat tetap memakai PKCE yang sama.

- Email dan password. `POST /api/auth/register/` membuat akun yang menunggu verifikasi email. Setelah aktivasi email, pengguna masuk dan menyelesaikan verifikasi WhatsApp.
- Google dan passkey. Setelah autentikasi berhasil, pengguna memasukkan nomor WhatsApp jika belum ada nomor terverifikasi di akun SSO.
- MFA. SSO menyelesaikan MFA terlebih dahulu sebelum meminta nomor.
- WhatsApp. Verifikasi OTP WhatsApp saat login atau registrasi dapat memenuhi syarat nomor. Registrasi WhatsApp memakai identitas SSO berbasis nomor. Alamat email yang dikirim bersama permintaan WhatsApp tidak otomatis dihubungkan ke akun tersebut.

## Integrasi klien yang memakai API login langsung

Respons autentikasi yang memerlukan nomor berisi `phone_verification_required: true` dan `phone_enrollment_token`. Simpan token ini dalam memori selama verifikasi. Saat registrasi email masih menunggu aktivasi, respons awal tidak berisi `phone_enrollment_token`.

1. Kirim `phone_enrollment_token` dan `phone_number` ke `POST /api/auth/phone-enrollment/request/`. SSO menyiapkan kode di webhook reverse OTP n8n dan mengembalikan `method: "reverse"` dan `whatsapp_url`.
2. Buka `whatsapp_url` dan kirim pesan **OTP** dari nomor yang didaftarkan. WhatsApp membalas dengan kode.
3. Kirim `phone_enrollment_token` dan kode `otp` ke `POST /api/auth/phone-enrollment/verify/`.
4. Gunakan `access` dan `refresh` dari respons verifikasi yang berhasil untuk melanjutkan login. Untuk browser pusat, lanjutkan `POST /login/session/` dengan konteks PKCE dan pilihan Remember me.

Jika sesi verifikasi berakhir, ulangi login. Jika respons menyertakan `Retry-After`, tunggu sesuai nilainya. Ikuti pesan respons ketika kode kedaluwarsa atau layanan WhatsApp sedang tidak tersedia.

Satu nomor hanya bisa terhubung ke satu akun. Jika nomor sudah dipakai, masuk dengan akun yang memiliki nomor tersebut. Selesaikan satu alur reverse OTP sebelum memulai alur lain dengan nomor yang sama karena webhook n8n menyiapkan kode berdasarkan nomor.

## Aktivasi deployment

Terapkan migrasi database dan uji alur reverse OTP sebelum menetapkan `SSO_REQUIRE_VERIFIED_PHONE=true` pada environment SSO. Alur ini menggunakan konfigurasi yang sama dengan login reverse WhatsApp, yaitu `N8N_WEBHOOK_URL`, `N8N_WEBHOOK_ID`, `N8N_WEBHOOK_AUTH_TOKEN` dan `SSO_REVERSE_WHATSAPP_NUMBER`. Default kebijakan adalah `false` agar migrasi dan pembaruan klien API langsung dapat dirilis sebelum penegakan dimulai. Pastikan semua replika API dan worker memakai versi baru, lalu beri waktu 10 menit agar OTP dari versi lama kedaluwarsa.

Sesi pusat dan refresh pengguna yang belum terverifikasi ditolak setelah aktivasi. Access token yang sudah diterbitkan sebelumnya masih dapat berlaku di service yang memverifikasi token secara lokal sampai waktu kedaluwarsa aslinya.
