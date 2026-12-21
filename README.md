# Simulasi Chatbot dan Prompt Injection

Chatbot kampus fiktif berbasis aturan (tanpa API, tanpa backend, tanpa LLM) untuk mendemokan prompt injection
dan tiga lapisan kontrol. Semua data bersifat sintetis.

## Menjalankan
```
npm install
npm run dev      # pengembangan
npm run build    # hasil: dist/index.html (satu file, bisa dibuka langsung di browser)
```

## Isi
- `src/lib/chatbot.ts` : seluruh logika (mode rentan, 3 lapisan kontrol, aturan tambahan, 12 skenario uji).
- `src/App.tsx` : antarmuka (chat, toggle mode, aturan tambahan, panel aturan dan lapisan, skenario uji, log + ekspor CSV).

## Mode
1. Mode Rentan: tanpa kontrol.
2. Mode Terlindungi: Filter Input, Pemisahan Peran, dan Filter Output, dengan aturan tambahan (pola lebih luas dan normalisasi teks) selalu aktif.

Tombol "Jalankan semua" menjalankan 12 skenario pada kedua mode dan mengisi log.

## Catatan penggunaan AI
`chatbot.ts` dan antarmuka tahap 2 ini disusun dengan bantuan Claude (Anthropic); kelompok memeriksa, menjalankan, dan menjelaskan hasilnya.
