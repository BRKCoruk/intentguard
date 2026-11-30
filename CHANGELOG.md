# Değişiklik Günlüğü (Changelog)

Bu proje [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) biçimini izler.

## [Unreleased]

### Güvenlik
- **Dashboard token izolasyonu, rotasyonu ve kapanış temizliği:** Dashboard onay
  token'ı çalışma alanındaki `.intentguard/dashboard.token` konumundan
  çıkarılarak kullanıcıya özel çalışma dizinine taşındı (Linux/macOS:
  `$XDG_RUNTIME_DIR/intentguard/<workspace-hash>/dashboard.token` veya
  `~/.intentguard/run/<workspace-hash>/dashboard.token`, `0700` dizin / `0600`
  dosya izinleri; Windows: `%USERPROFILE%\.intentguard\run\<workspace-hash>\dashboard.token`).
  Token her dashboard başlangıcında yeniden üretilir ve `DashboardServer.stop()`
  sırasında token dosyası diskten silinir (`unlink(missing_ok=True)`).
- **`no_access_paths` politika kuralı:** `PolicyConfig` ve her iki
  `default_policy.yaml` kopyasına `no_access_paths` eklendi (varsayılan:
  `policies/**`, `.intentguard/**`, `~/.intentguard/run/**`,
  `**/dashboard.token`, `**/audit.sqlite3*` ile aktif `--policy` dosyası,
  dinamik token dizini ve aktif audit veritabanı). Bu yollara araç adı,
  annotation veya salt-okunur sezgisi ne olursa olsun okuma, yazma,
  `resources/read`, `resources/subscribe` ve shell komutlarıyla erişim doğrudan
  `DENY` ile engellenir; `protected_paths` (yazma yasağı) ile ayrıştırıldı.
- **Tüm dashboard uçlarında kimlik doğrulama ve `Host` kontrolü:** `GET /api/state`,
  `GET /api/events`, `GET /api/audit`, `GET /api/approvals`, tüm `POST /api/*`
  uçları ve `/ws` WebSocket bağlantısı `Authorization: Bearer` veya
  `X-IntentGuard-Token` doğrulaması (`hmac.compare_digest`) gerektirir.
  Dashboard ve HTTP proxy ortak `is_allowed_host_header` doğrulamasını paylaşır;
  yalnızca `127.0.0.1` ve `localhost` (isteğe bağlı portla) kabul edilir, diğer
  tüm `Host` başlıkları `403` ile reddedilir.
- **İçeriğe bağlı onay kararları (`request_hash`):** Her HITL onayı
  (`session_id`, `tool_name` ve kanonik `arguments` üzerinden hesaplanan)
  SHA-256 özetine bağlandı; hem `POST /api/approvals/{id}/decision` hem de
  `GET /api/approvals/{id}/wait` uçları eşleşen `request_hash` gerektirir.
  Dashboard API'si, audit veritabanı, `DashboardApprovalClient` ve
  `MCPInterceptor` eksik, uyuşmayan veya farklı bir çağrıya ait onayları
  reddeder.
