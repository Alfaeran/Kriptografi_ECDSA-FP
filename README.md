# PASSAGE — ECDSA Ticket Lab

Demo ticketing lokal untuk mempelajari ECC, ECDSA, dan verifikasi tiket. Aplikasi memakai Python standard library dan tidak memerlukan instalasi paket.

## Jalankan

```bash
python3 app.py
```

Buka <http://127.0.0.1:8000>.

## Alur demo

1. Lihat public parameters NIST P-256.
2. Buat tiket `guest`; penerbitan tiket admin tidak tersedia.
3. Lihat payload, signature, dan JSON tiket pada kartu **Live Preview**. Salin encoded ticket Base64URL di bawahnya.
4. Buka halaman akses, tempel encoded ticket, lalu verifikasi signature untuk masuk berdasarkan role.
5. Gunakan `GET /api/public-key` dan signature tiket yang dihasilkan untuk eksperimen mandiri.

## Implementasi yang perlu diperhatikan

- `ecdsa_demo.py` menampilkan operasi titik kurva, perkalian scalar double-and-add, signing, dan verifikasi secara eksplisit.
- `app.py` membuat key pair sementara saat server mulai; public parameters tersedia melalui halaman dan endpoint lokal.
- `static/` berisi UI dan animasi ticket; `test_ecdsa_demo.py` menguji signature dan alur penerbitan tiket.

## Peringatan

Ini adalah demo edukasi, bukan sistem ticketing sungguhan. Kode ECC memakai operasi affine yang tidak constant-time. Jangan gunakan implementasi ini untuk melindungi data atau akses nyata. Server hanya bind ke `127.0.0.1`.
