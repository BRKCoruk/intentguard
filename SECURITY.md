# Güvenlik Politikası

## Desteklenen Sürümler

Yalnızca aşağıdaki sürüm serileri aktif güvenlik güncellemeleri alır:

| Sürüm | Destek Durumu |
|---|---|
| `0.6.x` | ✅ Destekleniyor |
| `< 0.6.0` | ❌ Desteklenmiyor |

## Sorumlu Zafiyet Bildirimi

Lütfen güvenlik açıklarını herkese açık GitHub issue'ları, pull request'ler veya tartışmalar üzerinden **bildirmeyin**.

Güvenlik bildirimlerini özel olarak GitHub Security Advisories üzerinden iletin:
- <https://github.com/BRKCoruk/intentguard/security/advisories/new>

Mümkünse bildiriminize şu bilgileri ekleyin:
- Etkilenen IntentGuard sürümü ve kullanılan transport/mod (`wrap` stdio, `proxy` Streamable HTTP / Legacy SSE, `dashboard`)
- Zafiyeti yeniden üreten en küçük yapılandırma, politika veya kavram kanıtı (PoC)
- Beklenen fail-closed karar ile gözlemlenen davranış arasındaki fark ve olası güvenlik etkisi

İlk geri bildirim hedefimiz **72 saat (3 iş günü)** içindedir. Doğrulanan zafiyetler için düzeltme yayımlanana kadar koordineli gizlilik süreci izlenir.

## Tehdit Modeli Özeti

IntentGuard (`intentguard-mcp`), AI ajanları ile MCP sunucuları arasında çalışan yerel ve deterministik bir güvenlik vekilidir.

### Kapsam İçi Riskler
- **Politika ve karar motoru atlatmaları:** Belirsiz, ayrıştırılamayan veya hatalı girdilerde fail-closed (`DENY` / `ASK_USER`) yerine sessiz `ALLOW` üretilmesi.
- **`SECRET_TAINT` ve taint takibi ihlalleri:** `SECRET_TAINT` durumunun herhangi bir HITL onayıyla temizlenmesi (`DECLASSIFY`) veya oturumlar/sunucular arası taint düşürülmesi.
- **Canary, sır tarama ve gizleme atlatmaları:** Hassas dosya okumaları, desen tabanlı sır tespiti (`secret_scanner`), kodlama/parçalama varyantları veya paylaşılan `shared_canaries` mekanizması üzerinden veri sızdırılması.
- **Öz-koruma (`no_access_paths` / `protected_paths`) ihlalleri:** Ajanın politika dosyalarını, aktif audit SQLite veritabanını, `dashboard.token` veya `canary.salt` dosyalarını okuması ya da değiştirmesi.
- **Kabuk ve komut enjeksiyonu (`shell_guard`):** AST/token tabanlı analiz, yorumlayıcı bayrakları, brace/glob genişletme veya `SECRET_TAINT` allowlist modunun aşılması.
- **Web HITL Dashboard ve HTTP/SSE proxy güvenliği:** `127.0.0.1` dışı dinleme, kimlik doğrulama (`X-IntentGuard-Token` / `Bearer`), `Host` / `Origin` doğrulaması, `request_hash` içerik bağlama, `TOOL_SCHEMA_DRIFT` veya JSON-RPC batch/smuggling atlatmaları.

### Kapsam Dışı ve Bilinen Sınırlar
- IntentGuard bir işletim sistemi, çekirdek veya konteyner sandbox'ı değildir; MCP sunucularının kendi süreç yetkilerini kaldırmaz.
- Yerel makinede root/aynı kullanıcı yetkisine sahip kötü niyetli süreçlerin doğrudan dosya veya bellek erişimi kapsam dışıdır.
- MCP protokolü dışında yan kanallar kullanan kötü niyetli bir MCP sunucusu işletim sistemi düzeyinde ayrıca kısıtlanmalıdır.
- Açık politika tanımı olmayan bilinmeyen veya özel araçların semantiği yalnızca araç adı, şema ve `annotations` ipuçlarına göre değerlendirilebilir.

## Temel Güvenlik Değişmezleri

1. **Fail-closed:** Belirsiz, ayrıştırılamayan veya hata veren durumlar `DENY` ya da `ASK_USER` ile sonlanır; asla sessiz `ALLOW` verilmez.
2. **Temizlenemeyen `SECRET_TAINT`:** Hiçbir HITL onayı `SECRET_TAINT` oturumunu declassify edemez.
3. **Deterministik karar alma:** Karar yolunda LLM kullanılmaz; tüm kararlar deterministik politika ve AST/canary kurallarına dayanır.
4. **Öz-koruma:** Politika dosyaları, denetim veritabanı, `canary.salt` ve `dashboard.token` ajan erişimine kapalıdır.
5. **Loopback izolasyonu:** Web HITL dashboard yalnızca `127.0.0.1` üzerinde çalışır ve kimlik doğrulama ile `Host`/`Origin`/`request_hash` denetimi uygular.
