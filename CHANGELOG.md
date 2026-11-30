# Değişiklik Günlüğü (Changelog)

Bu proje [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) biçimini izler.

## [Unreleased]

### Eklenenler
- **Denetim kayıtları için JSON/CSV dışa aktarma (`intentguard audit export` & `/api/audit/export`):**
  `AuditDB.query_decisions(limit, decision, server_name, since, until)` ve yeni
  `src/intentguard/storage/audit_export.py` modülü eklendi. `intentguard audit export`
  komutu (`--format json|csv`, `--output`, `--limit`, `--decision`, `--server-name`,
  `--since`, `--until`) ile Dashboard `GET /api/audit/export` ucu ve Denetim Geçmişi
  sekmesindeki `JSON İndir` / `CSV İndir` düğmeleri eklendi. Tüm dışa aktarımlar
  `redact_sensitive_data()` uygular; CSV çıktısı RFC 4180 uyumludur ve `=`, `+`,
  `-`, `@`, `\t`, `\r` önekli hücrelere karşı formül enjeksiyonu koruması (`'`)
  sağlar. Dashboard indirmeleri `X-IntentGuard-Token` başlığı ile `Blob` üzerinden
  yapılır ve token URL query'ye yazılmaz.
- **Opsiyonel yapılandırılmış JSONL SIEM dosya sink'i (`--audit-jsonl`):**
  `AuditDB(..., jsonl_sink_path=...)` ile `wrap`, `proxy` ve `dashboard`
  komutlarına `--audit-jsonl PATH` desteği eklendi. Her karar sonrasında
  `redact_sensitive_data()` uygulanmış tek satır JSON (`timestamp`, `session_id`,
  `server_name`, `transport`, `tool_name`, `decision`, `reason`,
  `session_state_before`, `session_state_after`, `event_hash`) eklenir (`0600`
  dosya izni, `O_NOFOLLOW` sembolik bağ reddi). Çalışma alanı içindeki aktif
  `jsonl_sink_path` yolu `PolicyEngine._is_no_access_path()` tarafından ajan
  erişimine kapatılır.
- **Politika doğrulama ve kuru çalıştırma CLI komutları (`intentguard policy check` / `explain`):**
  `src/intentguard/policy_cli.py` ve `cli.py` üzerinden YAML söz dizimi, Pydantic
  şeması (`extra="forbid"`) ve hijyen uyarılarını (`*token*` gibi aşırı geniş
  desenler, boş `no_access_paths`, çakışan veya etkisiz `allowed_domains`
  kalıpları) denetleyen `intentguard policy check [--policy PATH]` ile sunucu/ağ
  başlatmadan `CLEAN`/`UNTRUSTED_INPUT`/`SECRET_TAINT` durumlarında
  `PolicyEngine.evaluate()` kararını ve nedenini (`--json` dahil) raporlayan
  `intentguard policy explain` eklendi.
- **Dış ağ alan adı izin listesi (`allowed_domains`):**
  `PolicyConfig` ve her iki `default_policy.yaml` kopyasına `allowed_domains`
  (varsayılan `[]`) eklendi. Dolu olduğunda dış ağ araçları (`external_network_tools`
  veya `openWorldHint: true`) ve HTTP(S) `resources/read` çağrılarındaki tüm URL
  host'ları doğrulanır; geçersiz URL, kullanıcı bilgisi (`user:pass@`) veya
  izin verilmeyen domain `CLEAN` oturumda bile fail-closed `DENY` alır. Taint
  (`UNTRUSTED_INPUT` / `SECRET_TAINT`) ve canary blokajları her zaman önceliklidir.
- **Sunucu bazlı politika özelleştirme (`per_server_overrides`):**
  `PolicyRequest.server_name` ve `Interceptor` üzerinden `server_name` bağlamı
  politika motoruna taşındı; `per_server_overrides` ile sunucuya özel
  `allowed_domains`, eklemeli `external_network_tools` / `sensitive_file_patterns`,
  `tool_guard` ve `shell_guard` kuralları tanımlanabilir hâle getirildi. Sunucu
  özelleştirmeleri `no_access_paths`, `protected_paths`, `deny_workspace_escape`,
  global `allowed_domains` veya `SECRET_TAINT` değişmezlerini gevşetemez.

### Güvenlik
- **Politika alt şemalarının `extra="forbid"` ile sıkılaştırılması:**
  `ToolPinningConfig`, `CrossServerTaintConfig` ve `ShellGuardConfig` modellerine
  `ConfigDict(extra="forbid")` eklenerek yanlış yazılan politika alt anahtarlarının
  sessizce yok sayılması engellendi.

## [0.5.0] - 2026-11-30

### Eklenenler
- **Çoklu platform CI matrisi, statik analiz ve yayın doğrulaması:**
  `.github/workflows/ci.yml` içine `ubuntu-latest` (`3.11`, `3.12`, `3.13`),
  `macos-latest` (`3.12`) ve `windows-latest` (`3.12`) test matrisi, platform
  bağımsız politika bayt eşitliği kontrolü ve `static-analysis` işi (`compileall`,
  `ruff`, `mypy`; `dev` opsiyonel bağımlılık grubu altında) eklendi.
  `.github/workflows/publish.yml` ise paket oluşturma ve PyPI yayını öncesinde
  git tag / `pyproject.toml` / `intentguard.__version__` tutarlılığını, politika
  eşliğini, tam test suite'ini ve üretilen wheel içindeki paket verilerini doğrular.
- **`SECURITY.md` eklendi:** Desteklenen sürüm politikası, GitHub Security
  Advisories üzerinden sorumlu zafiyet bildirimi süreci ve kapsam içi/dışı
  tehdit modeli özeti belgelendi.
- **Çoklu MCP sunucusu için paylaşılan Dashboard istemci modu:**
  `intentguard wrap` ve `intentguard proxy` komutlarına `--dashboard-connect [PORT]`
  eklendi; `--dashboard [PORT]` ise port hâlihazırda çalışan doğrulanmış bir
  IntentGuard dashboard'u tarafından dinleniyorsa port/token çakışması yaratmadan
  mevcut `dashboard.token` üzerinden `DashboardApprovalClient` + `POST /api/events`
  ile o dashboard'a bağlanır. İkincil süreçler kendi `DashboardServer` örneğini
  başlatmaz ve kapanırken ortak `dashboard.token` dosyasını silmez.
- **`intentguard install --dashboard [PORT]` desteği:**
  `install` komutu ve `install_config()` isteğe bağlı `--dashboard [PORT]`
  parametresiyle hem sarmalanan stdio `wrap` argümanlarına hem de üretilen uzak
  `proxy` komutlarına `--dashboard <PORT>` ekler ve uzak proxy portlarını
  dashboard portuyla çakışmayacak şekilde ayırır; `uninstall` temiz geri yükler.

### Değiştirilenler
- **Dashboard HTML/CSS/JS şablonu ayrı paket dosyasına taşındı:**
  `src/intentguard/hitl/dashboard.py` içindeki gömülü `_DASHBOARD_HTML` şablonu
  `src/intentguard/hitl/static/dashboard.html` dosyasına ayrıştırılarak
  `importlib.resources` üzerinden yüklenir hâle getirildi ve `pyproject.toml`
  `[tool.setuptools.package-data]` listesine `hitl/static/*.html` eklendi.

### Düzeltilenler
- **Windows `$HOME` ters eğik çizgi kaçış hatası, `normcase` ayracı ve sürücü yolu çıkarımı:**
  `PolicyEngine._expand_shell_path_vars()` içindeki `_HOME_VAR_RE.sub` çağrısı
  Windows `C:\Users\...` yollarında `re.error: bad escape \U` hatasını önlemek
  için lambda değiştirmeye alındı; `shell_guard.analyze_command()` ham Windows
  sürücü yollarını (`C:\...`, tırnaklı ve tırnaksız) `extracted_paths` içine
  koruyarak çıkarır; `PolicyEngine._glob_matches_sensitive_pattern()`,
  `canonicalizer.is_sensitive_path()` ve `MCPInterceptor._matches_untrusted_path()`
  içinde `os.path.normcase()` çağrısı POSIX `/` dönüştürmesinden önceye alındı.
- **HTTP/SSE oturum TTL, LRU kapasite sınırı ve kopan SSE akışı temizliği:**
  `create_http_proxy_app` içine `session_ttl_seconds: float = 3600.0` ve
  `max_sessions: int = 256` parametreleri eklendi. Her Streamable HTTP ve
  Legacy SSE oturumu için `last_seen` zaman damgası tutulur; süresi dolan
  oturumlar temizlenir ve `max_sessions` sınırı aşılırsa en eski boşta kalan
  oturum (LRU) çıkarılır (çıkarılan oturumların `TaintStateMachine` taint
  durumu korunur). Kopan, iptal edilen veya reddedilen Legacy SSE bağlantıları
  `finally` bloğunda yalnızca kendi `legacy_message_endpoints` ve
  `legacy_interceptors` girişlerini temizler.
- **Engellenen istemci→sunucu yanıtlarında sentetik `-32001` hata yanıtı:**
  `sampling/createMessage`, `elicitation/create` ve `roots/list` gibi sunucu
  kaynaklı isteklere verilen istemci yanıtları canary içerdiğinde yanıt sessizce
  düşürülmek yerine `Interceptor.pop_synthetic_upstream_error()` üzerinden
  `mcp_stdio` ve `http_streamable` proxy'leri aracılığıyla sunucuya aynı istek
  ID'siyle sentetik JSON-RPC `-32001` hata yanıtı gönderilir; böylece sunucu
  zaman aşımına kadar asılı kalmaz ve hassas veri sızdırılmaz.
- **Dashboard bağlanma doğrulaması (fail-closed) ve atomik token yönetimi:**
  `DashboardServer.start()` önce `127.0.0.1:<port>` soketini bağlar, token'ı
  atomik olarak yazar ve `stop()` yalnızca kendi token'ını temizler.
  `_fetch_dashboard_token()` ve `acquire_dashboard()` yalnızca `127.0.0.1`
  üzerinde HTTP yönlendirmesi/proxy olmadan önce tokensiz `GET /api/state`
  (`403 {"detail": "Forbidden"}`), ardından `X-IntentGuard-Token` ile `200`
  doğrulaması yapar; yabancı servislere token sızdırmadan fail-closed reddeder.
- **Dashboard UI ve `SECRET_DETECTED` tutarlılığı:**
  `DashboardEvent`, `DashboardHub.recent_events()`, `<select id="audit-decision">`
  ve CSS rozet stillerine `SECRET_DETECTED` eklendi; `"No active sessions"` ve
  `"No policy events yet"` gibi İngilizce kalan boş-durum metinleri Türkçe
  (`"Etkin oturum yok"`, `"Henüz politika olayı yok"`) ile tutarlı hâle getirildi.

### Güvenlik
- **JSON-RPC 2.0 batch isteklerinin fail-closed reddi:**
  MCP 2025-06 spesifikasyonuyla uyumlu olarak hem `mcp_stdio` hem de
  `http_streamable` (`/mcp` ve `/messages`) katmanlarında JSON-RPC batch (dizi)
  istekleri `-32600` (`"JSON-RPC batch requests are not supported by IntentGuard."`)
  hatasıyla deterministik ve fail-closed biçimde reddedilir; upstream'den gelen
  batch yanıtları da HTTP proxy'de `502` / `-32603` ile, stdio'da ise tanı
  günlüğüne düşürülerek engellenir.
- **Çapraz sunucu canary paylaşımı (`shared_canaries` & `canary.salt`):**
  `AuditDB` içine TTL'li `shared_canaries` tablosu eklendi; tabloya hiçbir
  zaman ham sır veya çözülebilir kopya yazılmaz, yalnızca kullanıcıya özel
  çalışma dizininde (`0700` dizin, `0600` izinli `canary.salt`, symlink
  korumalı ve `no_access_paths` kapsamında) tutulan yerel salt ile hesaplanan
  tek yönlü HMAC-SHA256 özetleri saklanır. Güçlü canary'lerin ham, küçük harf,
  ters, Base64, URL-safe Base64, Base32, ROT13 ve Hex varyantları sunucular
  arasında paylaşılır; böylece `external_network_tools` dışındaki araçlardan
  yapılan sızdırmalar da diğer sunucularda `DENY` ile engellenir
  (`cross_server_taint.enabled: false` iken paylaşım kapalıdır).
- **`tool_guard` politikası ve MCP `annotations` desteği:**
  `PolicyConfig` ve her iki `default_policy.yaml` kopyasına `tool_guard`
  (`secret_taint_mode: denylist | allowlist`, `secret_taint_unlisted`,
  `secret_taint_allowed_tools`, `respect_annotations`) eklendi. `Interceptor`,
  `tools/list` yanıtlarından öğrendiği (ve `tool_pinning` ile sabitlediği)
  `annotations` bilgilerini koruyucu drift birleştirmesiyle `PolicyEngine`'e
  iletir: `openWorldHint: true` araçlar dış ağ aracı gibi (`CLEAN` → `ASK_USER`,
  taint'li → `DENY`, yanıtları `UNTRUSTED_INPUT`), `destructiveHint: true`
  araçlar `UNTRUSTED_INPUT`'ta `ASK_USER`, `SECRET_TAINT`'te `DENY` alır;
  `readOnlyHint: true` hiçbir güvenlik kuralını gevşetmez.
- **Canary ve sır tarama güçlendirmesi (`secret_scanner` & yapısal ayrıştırıcı):**
  `PolicyConfig` ve her iki `default_policy.yaml` kopyasına `secret_scanner.enabled`
  (varsayılan `true`) ile `secret_scanner.mark_taint` (varsayılan `false`)
  eklendi. AWS, GitHub, Slack, OpenAI/Anthropic, Stripe, Google API, JWT ve PEM
  desenleri tüm araç yanıtlarına uygulanır; bilinen örnekler yok sayılır, PEM
  anahtarları her zaman `SECRET_TAINT` işaretler ve audit kaydına yalnızca
  12 karakterlik SHA-256 öneki (`SECRET_DETECTED`) yazılır. Hassas dosya
  okumalarında `dotenv`, `ini`, `json`, `yaml`, `netrc`, `pgpass` ve `tfvars`
  biçimleri ayrıştırılarak 6+ karakterli kısa sırlar (önemsiz değerler hariç)
  kelime sınırıyla canary yapılır.
- **Atlatma varyantları, parçalı sızdırma ve yanlış pozitif düzeltmeleri:**
  Base32, ROT13, büyük/küçük harf dönüşümü, padding'siz URL-safe Base64 ve
  24+ karakterli sırlar için ayırıcıya duyarsız karşılaştırma eklendi.
  `SECRET_TAINT` durumunda 8 KB giden halka tamponu ile parçalı sızdırma ve
  yüksek entropili veya desen tarayıcısıyla (`scan_secrets`) yakalanan
  canary'ler için 12+ karakterlik parça engellemesi uygulanır. Bağlamsız 64
  haneli hex özetleri, UUID'ler, çok segmentli dosya yolları ve `@scope/paket`
  adları canary dışı bırakıldı.
- **MCP metot kapsamı, ID izolasyonu ve yeni hassas dosya kalıpları:**
  Canary denetimi `prompts/get`, `completion/complete`, `resources/subscribe`,
  `resources/unsubscribe`, `notifications/*` parametrelerine ve sunucu kaynaklı
  isteklere (`sampling/createMessage`, `elicitation/create`, `roots/list`)
  verilen istemci yanıtlarına eklendi; sunucu kaynaklı istek ID'leri `self.pending`
  ile çakışmayacak şekilde `server_pending` içinde izlenir.
  `sensitive_file_patterns` listesine `.netrc`, `.pgpass`, `*.tfvars`, `*.tfstate`,
  `**/.config/gh/hosts.yml`, `kubeconfig`, `*service-account*.json`,
  `.vault-token`, `*.kdbx`, `*.keystore`, `*.jks`, `.s3cfg`, `.boto` ve
  `**/.gnupg/**` eklendi; `.git/config` için uzak URL kimlik bilgisi taraması
  eklendi.
- **`SECRET_TAINT` kabuk allowlist modu ve argüman seviyesi analiz:**
  `ShellGuardConfig` ve her iki `default_policy.yaml` kopyasına
  `shell_guard.secret_taint_mode` (varsayılan `allowlist`),
  `shell_guard.secret_taint_unlisted` (varsayılan `DENY`) ve
  `shell_guard.secret_taint_allowed_commands` (`ls`, `cat`, `head`, `tail`,
  `wc`, `grep`, `rg`, `sort`, `uniq`, `diff`, `pwd`, `echo`, `stat`, `file`,
  `-exec`/`-execdir`/`-ok`/`-delete` olmadan `find` ve `-c`/`--exec-path`
  olmadan `git status`/`diff`/`log`/`show`) eklendi. Boru hattındaki her aşama
  ayrı denetlenir; alt kabuk, `eval`, backtick ve süreç ikamesi her zaman
  `DENY` alır.
- **Yorumlayıcı, yüksek riskli yapı ve dinamik komut sıkılaştırması:**
  `shell_interpreters` tablosuna `perl` (`-e`, `-E`), `ruby` (`-e`), `php`
  (`-r`, `-R`, `-B`, `-E`), `lua` (`-e`), `Rscript` (`-e`) ve `node`/`bun`
  için `-p`/`--print` eklendi; `python`, `node`, `ruby` ve `perl` için değer
  alan seçenekler (`-W`, `-X`, `-r`/`--require`/`--import`/`--loader`, `-I`,
  `-M`) ve birleşik kısa bayraklar tablo tabanlı çözümlenerek betik ve satır
  içi kod bayrakları doğru yakalanır. `awk`/`gawk`/`mawk` içinde `system(`,
  `find -exec`/`-execdir`/`-ok` ve `xargs` yüksek riskli sayılır. Komut
  konumunda değişken (`$X`, `${X}`), `eval`, backtick ve `<(...)` temiz
  oturumda `ASK_USER`, taint'li oturumlarda `DENY` alır.
- **Brace, dosya sistemi glob ve `$HOME` genişletme:** Yol argümanlarında
  `{a,b}` süslü parantez desenleri açıkça genişletilir; glob'lar çalışma alanı
  dosya listesine göre en fazla 200 eşleşmeye kadar çözümlenir (200 üzeri
  `ASK_USER`) ve eşleşme olmadığında `?` dahil metin yedek kontrolü çalışır.
  `~`, `$HOME` ve `${HOME}` genişletilir; çözülemeyen değişken/ikame içeren
  yollar temiz oturumda `ASK_USER`, taint'li oturumda `DENY` alır.
- **Kirli artifact yürütme koruması:** `ProvenanceTracker` taint altında
  yazılan dosyaları `is_tainted_artifact` ile izler; bu dosyaların yorumlayıcı
  argümanı, `bash`/`sh` veya `./x` olarak çalıştırılması `SECRET_TAINT`
  oturumda `DENY`, `UNTRUSTED_INPUT` oturumda `ASK_USER` ile engellenir.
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
