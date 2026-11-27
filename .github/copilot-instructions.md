# IntentGuard — Geliştirme ve Güvenlik Kuralları

## Proje Tanımı
IntentGuard, AI ajanları ile MCP (Model Context Protocol) sunucuları arasına giren, çift yönlü kirlilik takibi (bidirectional taint tracking) ve deterministik politika denetimi yapan yerel bir güvenlik vekilidir (runtime security proxy).

## Teknoloji Yığını ve Standartlar
- Dil: Python 3.11+ (tam tip kontrolü / type hints zorunlu, Windows ve Linux uyumlu)
- Asenkron Yapı: `asyncio`
- Veri Doğrulama: `pydantic` v2, `PyYAML`
- Veritabanı: Standart kütüphane `sqlite3` (harici ORM kullanma)
- Arayüz: `fastapi` + `uvicorn` + `websockets` (yalnızca yerel dashboard için)
- Test: `pytest`, `pytest-asyncio`

## Temel Komutlar
- Testleri çalıştır: `pytest -v`
- Tek modül testi: `pytest tests/test_shell_ast.py -v`
- Tip ve sözdizimi kontrolü: `python -m compileall src/`

## Değişmez Güvenlik Kuralları (Security Invariants)
1. **STDOUT İzolasyonu:** MCP `stdio` akışında `stdout` yalnızca geçerli JSON-RPC 2.0 mesajları için ayrılmıştır. Loglar, hatalar ve kullanıcı onay istemleri ASLA `stdout`'a yazılmamalıdır; yalnızca `stderr`, platform bağımsız konsol (`CONIN$` / `/dev/tty`) veya SQLite/WebSocket kullanılmalıdır.
2. **Yol Çözümleme (Canonicalization):** Herhangi bir dosya yolu kural motoruna girmeden önce mutlaka `os.path.realpath()` ile çözümlenmelidir. Çalışma dizini (workspace) dışına işaret eden sembolik bağ (symlink) oluşturma girişimleri varsayılan olarak reddedilmelidir.
3. **Regex Yasağı (Shell Analizi):** Kabuk komutları asla tek başına regex ile denetlenmemelidir. `src/intentguard/engine/shell_ast.py` içinde token tabanlı ayrıştırma kullanılmalı; oturum kirliyken subshell (`$()`, backtick), pipe (`|`), `eval` ve tek-satır yorumlayıcı bayrakları (`python -c`, `node -e`, `sh -c`) yakalanmalıdır.
4. **Taint Laundering Koruması:** Hassas bir dosya okunduğunda çıkarılan yüksek entropili değerler bellekte ham, ters çevrilmiş (`[::-1]`), Base64 ve Hex formatlarında parmak izi (canary) olarak tutulmalı; giden tüm parametrelerde bu parmak izleri aranmalıdır.
5. **Red-Team Test Zorunluluğu:** Yazılan her güvenlik modülü için `tests/` altında hem normal kullanım (false-positive önleme) hem de atlatma saldırısı (bypass denemesi) içeren birim testleri yazılmalıdır.

## İlerleme Takibi
Tamamlanan her faz sonrasında mimari durumu ve kalan adımları kök dizindeki `PROGRESS.md` dosyasına kısaca kaydet.