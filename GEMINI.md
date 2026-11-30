# IntentGuard: Proje ve Ajan Talimatları

## Proje
IntentGuard (`intentguard-mcp`), AI ajanları ile MCP sunucuları arasında çalışan yerel ve deterministik bir güvenlik proxy'sidir. Her araç çağrısı için ALLOW / ASK_USER / DENY kararı verir. Python 3.11+, pydantic v2, PyYAML, FastAPI/Starlette/uvicorn, httpx. Testler pytest + pytest-asyncio.

## Mimari
- `src/intentguard/engine/`: policy_engine.py (karar), state.py (taint durumu), canary.py, canonicalizer.py, shell_ast.py, provenance.py
- `src/intentguard/shell_guard.py`: shell komut analizi
- `src/intentguard/proxy/`: interceptor.py (MCP mesaj denetimi), mcp_stdio.py, http_streamable.py, jsonrpc.py
- `src/intentguard/hitl/`: dashboard.py (web onay paneli), tty_prompt.py
- `src/intentguard/storage/audit_db.py`: SQLite denetim kaydı ve paylaşılan taint
- Politika: `src/intentguard/policies/default_policy.yaml` (paket içi varsayılan) ve `policies/default_policy.yaml` (kök kopya). İkisi aynı kalmalı; bunu doğrulayan bir test yoksa ekle.

## Değişmez ilkeler (asla gevşetme)
1. Fail-closed: belirsiz, ayrıştırılamayan veya hata veren her durumda DENY ya da ASK_USER. Asla sessiz ALLOW.
2. SECRET_TAINT hiçbir onayla declassify edilemez.
3. Güvenlik kararları deterministiktir. Bir LLM çağrısı kararın yerine geçemez; LLM yalnızca öneri üretebilir, uygulama kuralı deterministik kalır.
4. Ajan; politika dosyalarını, denetim veritabanını ve onay token'ını ne okuyabilir ne değiştirebilir.
5. Dashboard yalnızca 127.0.0.1'e bağlanır. Yeni ağ çağrısı eklenmez (loopback dashboard hariç). Yeni çalışma zamanı bağımlılığı eklemeden önce gerekçesini yaz.
6. Mevcut bir güvenlik testini silme veya gevşetme. Test başarısızsa kodu düzelt.

## Çalışma kuralları
- Önce başarısız olan regresyon testini yaz (bulguyu yeniden üret), sonra düzelt.
- Küçük ve odaklı değişiklik yap; kapsam dışı refactor yapma.
- Kurulum: `python -m pip install -e ".[test]"`. Sonra `pytest -q`. Yeşil olmadan görevi bitmiş sayma.
- Linter yapılandırılmamış. Stil: `from __future__ import annotations`, tip ipuçları, mevcut dosyaların adlandırması.
- Kod, test ve commit mesajları İngilizce; README ve kullanıcıya dönük dokümantasyon Türkçe.
- Davranış değişen her değişiklikte README'yi ve `CHANGELOG.md`'yi güncelle (yoksa oluştur). Sürümü yalnızca istenirse artır.
- Yeni politika anahtarı: `PolicyConfig` (pydantic, `extra="forbid"`), iki YAML kopyası, README bölümü ve test birlikte gelir.
- Güvenlik açısından belirsiz kaldığında varsayım yapma; özet/PR açıklamasında "Açık sorular" başlığı altında yaz.

## Bitirirken
Değiştirilen dosyaların, çalıştırılan test komutunun ve sonucunun, bilinen sınırların kısa bir özetini ver.

## Git Kapanış Akışı ("main'e al ve push et" dendiğinde)
Kullanıcı "main'e al ve push et" (veya "kapat ve push et") dediğinde şu sırayı izle:
1. `git status` kontrol et; ilgisiz/geçici dosya yoksa mevcut dalda Conventional Commit at.
2. `main` dalına geçip aktif özellik dalını `--no-ff` veya fast-forward ile birleştir; merge çakışması olursa dur.
3. `cmp -s policies/default_policy.yaml src/intentguard/policies/default_policy.yaml` ve `.venv/bin/pytest -q` doğrulamasını çalıştır; hata varsa push yapma.
4. `git push origin main` çalıştır (asla `--force` kullanma).
5. Push başarılıysa birleştirilmiş yerel dalı yalnızca `git branch -d` ile temizle ve son 3 commit özetini göster.
