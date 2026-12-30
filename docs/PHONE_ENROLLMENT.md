# Verifikasi nomor HP opsional di Arna SSO

Pengguna dapat mendaftar dengan email tanpa mengisi nomor WhatsApp atau memasukkan OTP WhatsApp. Aktivasi akun email tetap memakai verifikasi email. Di halaman masuk SSO pusat, pengguna yang ingin menambahkan nomor dapat memilih verifikasi WhatsApp. Mereka dapat melewati langkah itu dan tetap masuk ke aplikasi.

- Email dan password. `POST /api/auth/register/` menerima email dan password. Setelah aktivasi email, pengguna dapat masuk dan memilih untuk memverifikasi nomor.
- Google, passkey, dan MFA. Opsi verifikasi WhatsApp muncul hanya jika dipilih dan metode autentikasi yang digunakan sudah selesai.
- WhatsApp. Pengguna yang memilih WhatsApp sebagai metode registrasi atau login tetap perlu membuktikan kepemilikan nomor dengan OTP.

## Integrasi klien yang memakai API login langsung

Respons login yang berhasil tetap mengembalikan `access` dan `refresh`. Klien dapat meminta opsi verifikasi dengan menambahkan boolean `offer_phone_enrollment: true` pada permintaan login password, Google, penyelesaian passkey, atau verifikasi MFA. Jika akun aktif belum memiliki nomor yang terverifikasi, respons juga menyertakan `phone_enrollment_token`. Simpan token ini dalam memori selama langkah opsional.

1. Kirim `phone_enrollment_token` dan `phone_number` ke `POST /api/auth/phone-enrollment/request/`. SSO menyiapkan kode di webhook reverse OTP n8n dan mengembalikan `method: "reverse"` dan `whatsapp_url`.
2. Buka `whatsapp_url` dan kirim pesan **OTP** dari nomor yang didaftarkan. WhatsApp membalas dengan kode.
3. Kirim `phone_enrollment_token` dan kode `otp` ke `POST /api/auth/phone-enrollment/verify/`.
4. Gunakan `access` dan `refresh` dari respons verifikasi jika aplikasi membutuhkan klaim nomor terbaru. Browser pusat sudah membentuk sesi dengan pilihan Remember me sebelum menampilkan verifikasi opsional. SSO melanjutkan PKCE setelah pengguna selesai atau melewati verifikasi.

Jika verifikasi kedaluwarsa atau reverse OTP tidak tersedia, pengguna tetap dapat melanjutkan dengan sesi yang sudah aktif. Jika respons menyertakan `Retry-After`, tunggu sesuai nilainya sebelum meminta kode lagi.

Satu nomor hanya bisa terhubung ke satu akun. Jika nomor sudah dipakai, masuk dengan akun yang memiliki nomor tersebut. Selesaikan satu alur reverse OTP sebelum memulai alur lain dengan nomor yang sama karena webhook n8n menyiapkan kode berdasarkan nomor.

## Aktivasi deployment

Terapkan migrasi `0021_phone_enrollment` dan `0022_account_identity_change`. Uji alur email dan reverse OTP. Alur WhatsApp memakai konfigurasi yang sama dengan login reverse WhatsApp, yaitu `N8N_WEBHOOK_URL`, `N8N_WEBHOOK_ID`, `N8N_WEBHOOK_AUTH_TOKEN`, dan `SSO_REVERSE_WHATSAPP_NUMBER`.

Migrasi `0023_accounting_app_callback` mendaftarkan callback portal Accounting yang persis. Klien `arna-accounting` bertukar kode PKCE untuk sesi aplikasi di backend.

## Login pusat dan keamanan akun

- `/login/` dan `/register/` menggunakan callback PKCE apabila aplikasi mengirim parameter yang valid. Setelah login atau aktivasi pendaftaran tanpa callback, tujuan bawaannya adalah `https://account.arnatech.id/`. Account memulai PKCE sendiri bila belum memiliki sesi lokal. Kelola sesi pusat melalui `/login/?session=1`.
- Account membaca email masuk dan status nomor WhatsApp melalui GET `/api/auth/identity/`. Nama, bio, foto, dan preferensi tetap memakai API profil. Nomor kontak lama di profil memiliki kegunaan terpisah dari nomor login.
- Untuk mengganti email atau nomor masuk, buka `/account/security/`, masuk kembali dengan metode SSO, lalu verifikasi kode dari email atau WhatsApp baru. Pergantian mencabut sesi browser dan sesi aplikasi yang terikat ke SSO. PATCH `/api/auth/me/` tidak lagi menerima perubahan kredensial langsung.
