# Remember me di Arna SSO

## Penggunaan

1. Buka aplikasi Arna dan ikuti redirect ke halaman login SSO.
2. Pada perangkat pribadi, centang **Ingat saya di perangkat ini**. Pilihan ini awalnya tidak dicentang.
3. Login memakai email/password, Google, passkey, atau WhatsApp. Jika akun meminta MFA, selesaikan MFA seperti biasa. Pilihan Remember me tetap tersimpan selama pergantian metode dan langkah MFA pada halaman tersebut.
4. Setelah sesi aplikasi berakhir, aplikasi dapat mengarahkan browser kembali ke SSO. Selama Remember me masih valid, SSO membuat sesi baru tanpa meminta kredensial lagi, lalu kembali ke aplikasi melalui PKCE.

Jangan centang pilihan ini di komputer bersama atau perangkat publik. Menutup browser bukan pengganti logout; browser tertentu dapat memulihkan sesi tab sebelumnya.

## Masa berlaku dan logout

| Pilihan | Perilaku |
| --- | --- |
| Tidak dicentang | Cookie sesi browser; batas sesi di server 8 jam. |
| Dicentang | Sesi biasa tetap 8 jam; kredensial Remember me dapat memulihkannya selama maksimal 30 hari sejak login awal. |
| Tidak aktif 7 hari | Remember me berakhir dan pengguna perlu login kembali. |
| Keluar dari Arna SSO | Sesi pusat dan Remember me browser tersebut dicabut. Aplikasi yang memvalidasi sesi pusat juga kehilangan akses. |
| Keluar dari semua perangkat | Sesi pusat, sesi aplikasi, dan Remember me untuk akun tersebut dicabut di semua browser/perangkat. |

Pemulihan sesi tidak menggeser batas absolut 30 hari. Perubahan password/faktor MFA, penonaktifan akun, pencabutan sesi, atau penggunaan ulang kredensial yang terdeteksi dapat mengakhiri Remember me lebih awal.

Remember me berbeda dari fitur **percayai perangkat untuk MFA**. Fitur ini tidak mengubah kebijakan MFA; layanan tetap perlu menerapkan autentikasi ulang untuk tindakan sensitif sesuai kebijakannya.

## Kontrak untuk developer

Halaman login pusat menggunakan endpoint yang sama untuk menyelesaikan semua metode autentikasi:

```http
POST /login/session/
Content-Type: application/json
X-CSRFToken: <CSRF halaman login>
Authorization: Bearer <access token hasil login interaktif yang baru selesai>
```

Bridge `/login/session/` memerlukan bukti login interaktif baru untuk **kedua pilihan**, baik `remember_me: true` maupun `false`. SSO menambahkan bukti ini hanya pada access token setelah password, Google, passkey, WhatsApp, atau verifikasi MFA benar-benar selesai. Bukti berlaku maksimal 5 menit dan hanya dapat dipakai sekali untuk membuat sesi browser. Client cukup meneruskan access token hasil login; jangan membuat atau menyisipkan bukti sendiri.

Access token biasa dari refresh API, sesi BFF, atau token layanan tidak dapat dipakai membuka sesi pusat baru. Access token yang diperoleh sebelum rilis fitur ini mungkin belum memiliki bukti tersebut; jika ditolak saat menyelesaikan login, ulangi login dari halaman SSO. Sesi SSO pusat yang sudah valid tetap dapat digunakan dan tidak diputus hanya karena rilis ini.

Tambahkan boolean JSON `remember_me`. Jika tidak dikirim, nilainya `false`.

```json
{
  "remember_me": true
}
```

Jika login berasal dari aplikasi, field PKCE yang sudah ada (`client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`) tetap ikut dikirim. Jangan mengirim string `"true"`/`"false"`; backend menerima boolean saja. Token pra-MFA bukan bukti autentikasi lengkap.

Pilihan ini ditangani SSO pusat. Aplikasi konsumen tetap memakai authorization code + PKCE dan cookie sesi lokal `HttpOnly` masing-masing; tidak perlu menyalin cookie SSO ke domain aplikasi. Sesi aplikasi tidak diperpanjang menjadi 30 hari. Saat habis, gunakan alur redirect SSO yang sudah ada.

Tombol **Keluar dari semua perangkat** pada SSO mengirim POST ke `/login/logout/` dengan CSRF dan field form `all=true`. Ini berbeda dari kontrak BFF `/api/auth/sso/app-session/revoke/` dengan JSON `all: true`: kontrak BFF tersebut tetap mencabut keluarga sesi browser pusat sumbernya, bukan seluruh perangkat pengguna.

## Penyimpanan dan pengujian

- Cookie pusat dan Remember me bersifat host-only, `Secure`, `HttpOnly`, dan `SameSite=Lax`.
- Kredensial Remember me berupa nilai acak; database menyimpan hash dan status masa berlakunya. Kredensial berotasi saat dipakai memulihkan sesi.
- JWT akses layanan tetap berumur pendek. Jangan menyimpan password, JWT, refresh token, atau kredensial Remember me di localStorage/sessionStorage.
- Untuk uji UI lokal: `node --test scripts/test_sso_login_ui.mjs`. Tes ini memakai respons sintetis, tanpa akun, OTP, atau pengiriman WhatsApp production.
- PIC menjalankan tes backend, migrasi pada lingkungan terisolasi, dan verifikasi production sebelum menyatakan rilis selesai.
