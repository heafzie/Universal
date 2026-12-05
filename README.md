# Universal Game Inspector (All Android Engines)

Alat *runtime memory scanner*, *AOB/Offset patcher*, dan *ImGui overlay* universal untuk game Android berbasis **ARM64 (`arm64-v8a`)**.

## Engine yang Didukung
- **Unreal Engine 4 & 5** (`libUE4.so`, `libUnreal.so`)
- **Cocos2d-x / Cocos Creator** (`libcocos2dcpp.so`, `libcocos2djs.so`)
- **Godot Engine** (`libgodot_android.so`)
- **Unity** (`libil2cpp.so`, `libmono.so`)
- **Native C++ / Custom Engine**

## Cara Build Otomatis di GitHub Actions
1. Upload seluruh isi proyek ini ke repositori GitHub Anda.
2. Buka tab **Actions** pada repositori GitHub.
3. Pilih workflow **Build UniversalTool Android ARM64**, lalu klik **Run workflow**.
4. Setelah proses selesai (centang hijau), buka hasil build dan unduh artefak **`UniversalTool-arm64-v8a`** yang berisi file **`libUniversalTool.so`**.
