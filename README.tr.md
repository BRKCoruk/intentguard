# IntentGuard

[![PyPI](https://img.shields.io/pypi/v/intentguard-mcp)](https://pypi.org/project/intentguard-mcp/)
[![CI](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-6A5ACD)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**AI ajanları ile MCP sunucuları arasında çalışan yerel ve deterministik çalışma zamanı güvenlik vekili.**

IntentGuard (`intentguard-mcp`), `stdio`, Streamable HTTP (`/mcp`) ve Legacy HTTP+SSE (`/sse` + `/messages`) Model Context Protocol trafiğini tek bir politika çekirdeğinde denetler; oturum ve sunucular arası taint (`CLEAN`, `UNTRUSTED_INPUT`, `SECRET_TAINT`) takibi uygular ve her çağrıyı `ALLOW`, `ASK_USER` veya `DENY` olarak değerlendirir.

[English](README.md) · [Türkçe](README.tr.md) · [Architecture](docs/architecture.md) · [Threat Model & Guards](docs/threat-model-and-guards.md) · [Policy Reference](docs/policy-reference.md) · [Operations & SIEM](docs/operations-and-siem.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

## Neden IntentGuard?

- **LLM kullanmayan deterministik denetim:** Tüm kararlar katı Pydantic politika kuralları (`extra="forbid"`), yol kanonikleştirme ve AST/canary analizine dayanır; belirsiz veya ayrıştırılamayan girdilerde fail-closed çalışır (`-32600` batch reddi, sentetik `-32001` upstream hataları).
- **Temizlenemeyen `SECRET_TAINT` ve çok katmanlı canary motoru:** Sıfır genişlikli Unicode karakterlerini temizler, zincirleme kodlamaları açar (sınırlı BFS: Base64, Base32, Hex, ROT13, URL, reverse), 8 KB halka tamponla parçalı sızdırmayı yakalar, yapısal sır dosyalarını ayrıştırır ve yanıtları `secret_scanner` ile tarar.
- **Token/aşama tabanlı `shell_guard`, `tool_guard` ve TOFU şema sabitleme:** Brace/glob/`$HOME` genişletir, yorumlayıcı bayrakları ve kirli artifact yürütmesini denetler, `SECRET_TAINT` kabuk allowlist'i uygular, MCP `annotations` (`openWorldHint`, `destructiveHint`) ipuçlarını değerlendirir ve araç şemalarını rug-pull değişimlerine karşı sabitler.
- **Öz-koruma ve loopback Web HITL:** Politikalar, audit DB, `dashboard.token` ve `canary.salt` dosyalarına tüm ajan erişimlerini engeller (`no_access_paths`); `127.0.0.1` üzerinde `request_hash` bağlı onay paneli sunar.
- **Çapraz sunucu taint, HMAC-SHA256 zincirli denetim ve isteğe bağlı OS sandbox:** Sarmalanan sunucular arasında taint kaynağını ve tuzlanmış HMAC-SHA256 `shared_canaries` özetlerini paylaşır; anahtarlı HMAC-SHA256 hash zincirli SQLite kaydı (`audit.hmac.key`) tutar, maskelenmiş JSON/CSV dışa aktarır, `--audit-jsonl` SIEM akışı yazar ve `--sandbox auto|strict` ile Linux (`bubblewrap`), macOS (`sandbox-exec`) ve Windows (`AppContainer` + Job Object) izolasyonu ekler.

## Hızlı Başlangıç

Python 3.11 veya üzeri gereklidir.

### Kurulum ve MCP Sunucusunu Sarma

```console
# PyPI'dan kurulum (veya isteğe bağlı OpenTelemetry OTLP desteğiyle, ya da uvx ile kurulumsuz çalıştırma)
pip install intentguard-mcp
pip install "intentguard-mcp[otel]"
uvx --from intentguard-mcp intentguard --help

# Veya yerel geliştirme için kaynak koddan kurulum
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
python -m pip install -e ".[test]"

# Herhangi bir stdio MCP sunucusunu yerel Web HITL dashboard ile sarma (varsayılan veya strict profil)
intentguard wrap --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --profile strict --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
```

`ASK_USER` isteklerini incelemek için kullanıcıya özel çalışma dizinindeki token ile `http://127.0.0.1:8765/?token=<dashboard-token>` adresini açın. `--dashboard` verilmezse onaylar etkileşimli TTY'ye gider veya fail-closed reddedilir. (`npx` örneği için `PATH` üzerinde Node.js/npm bulunmalıdır.)

### İstemci Yapılandırması ve Red-Team Demosu

Mevcut VS Code (`servers`), Claude Desktop veya Cursor (`mcpServers`) yapılandırmalarını otomatik olarak sarın:

```console
intentguard install --config path/to/mcp.json --policy policies/default_policy.yaml --dashboard 8765
intentguard uninstall --config path/to/mcp.json
```

İzole red-team simülasyonunu çalıştırın (veya ayrı terminalde çalışan `intentguard dashboard --port 8765` örneğine bağlayın):

```console
python examples/redteam_demo.py
python examples/redteam_demo.py --dashboard 8765
```

## Nasıl Çalışır?

```mermaid
flowchart LR
    Client["MCP İstemcisi<br/>VS Code / Claude / Cursor"]
    Stdio["intentguard wrap<br/>stdio / NDJSON"]
    Http["intentguard proxy<br/>Streamable HTTP /mcp"]
    Sse["intentguard proxy<br/>Legacy HTTP+SSE"]
    Core["Transport-Bağımsız Interceptor"]
    Canon["Canonicalizer"]
    State["Taint State Machine<br/>CLEAN / UNTRUSTED_INPUT / SECRET_TAINT"]
    Policy["Policy Engine"]
    Canary["Canary Scanner"]
    DB[("Provenance & Audit<br/>SQLite")]
    Server["Hedef MCP Sunucusu<br/>stdio / HTTP / SSE"]
    Dashboard["Loopback Web HITL<br/>127.0.0.1"]

    Client <-->|"stdio / HTTP / SSE"| Stdio & Http & Sse
    Stdio & Http & Sse <-->|"JSON-RPC"| Core
    Core <-->|"MCP"| Server
    Core --> Canon --> Policy
    Core <--> State
    Core --> Canary
    Core <--> DB
    Policy -->|"ALLOW / DENY"| Core
    Policy -->|"ASK_USER"| Dashboard
    Dashboard -->|"Approve / Deny"| Core
```

| Karar | Davranış |
|---|---|
| `ALLOW` | İstek tüm politika, taint, yol ve canary denetimlerini geçer ve hedef MCP sunucusuna iletilir. |
| `ASK_USER` | Hassas okuma, dış ağ erişimi, taint'li yazma veya şema drift'i `127.0.0.1` Web HITL panelinde (veya TTY'de) kullanıcı onayına sunulur. Erişilemezse fail-closed reddedilir. |
| `DENY` | İstek hedef sunucuya iletilmeden engellenir, hash zincirli denetim veritabanına yazılır ve JSON-RPC `-32001` (batch dizileri için `-32600`) ile reddedilir. |

> **Katı Taint Değişmezi:** `Approve Once` yalnızca bekleyen çağrıya izin verir ve oturum taint'ini temizlemez. `Approve & Declassify` yalnızca `UNTRUSTED_INPUT` durumunu `CLEAN` yapabilir; **`SECRET_TAINT` hiçbir HITL onayıyla declassify edilemez** (hem arayüzde hem backend'de engellenir).

## Web HITL Paneli ve Denetim İzi

![IntentGuard Web HITL Paneli](docs/dashboard.png)

*Web HITL Karar Destek Paneli risk ve transport (`STDIO`/`HTTP`/`SSE`) rozetlerini, üç parçalı karar özetini, 5 olaylık oturum zaman çizelgesini ve `SECRET_TAINT` durumunda kilitli declassify seçeneğini gösterir.*

![IntentGuard Denetim Geçmişi](docs/audit-log.png)

*Filtrelenebilir Denetim Geçmişi sekmesi karar (`SECRET_DETECTED` dahil) ve sunucu adına göre arama yapmayı, ayrıca kimlik doğrulamalı JSON ve RFC 4180 CSV dışa aktarmayı sağlar.*

## CLI Hızlı Başvuru

```console
# Streamable HTTP ve Legacy HTTP+SSE vekilleri (ortak dashboard ve izinli upstream listesiyle)
intentguard proxy --target https://mcp.example.com/mcp --listen 127.0.0.1:8766 --allowed-upstream mcp.example.com --dashboard 8765
intentguard proxy --target https://mcp.example.com/sse --listen 127.0.0.1:8767 --allowed-upstream "*.example.com" --dashboard-connect 8765

# Birden fazla sarmalanmış stdio sunucusunu tek bir ortak dashboard'a bağlama (isteğe bağlı OS sandbox ile)
intentguard wrap --server-name filesystem --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --server-name github --dashboard-connect 8765 --sandbox strict --sandbox-no-network -- npx -y @modelcontextprotocol/server-github

# Sunucu başlatmadan ortam tanılama, politika/strict profil doğrulama, kuru çalıştırma ve çevrimdışı replay
intentguard doctor --strict --db .intentguard/audit.sqlite3
intentguard policy check --profile strict
intentguard policy explain --policy path/to/custom-policy.yaml --tool fetch --args '{"url":"https://api.github.com/repos"}' --state SECRET_TAINT --json
intentguard policy replay --profile strict --baseline-profile default --db .intentguard/audit.sqlite3

# Taint kilidinden yalnızca insan onayıyla denetimli sıfırlama (hash zincirli SESSION_RESET)
intentguard session reset --db .intentguard/audit.sqlite3 --all --confirm

# Tek başına dashboard (isteğe bağlı masaüstü bildirimiyle) ve denetim kayıtlarını listeleme, doğrulama, dışa aktarma, SIEM JSONL / OTel
intentguard dashboard --port 8765 --notify --audit-jsonl .intentguard/siem.jsonl
intentguard wrap --dashboard 8765 --notify -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --otel --otel-endpoint http://127.0.0.1:4318 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard audit --limit 50 --db .intentguard/audit.sqlite3
intentguard audit verify --db .intentguard/audit.sqlite3
intentguard audit export --db .intentguard/audit.sqlite3 --format csv --decision DENY --since 2026-11-30T00:00:00Z --output audit.csv
intentguard wrap --audit-jsonl .intentguard/siem.jsonl -- npx -y @modelcontextprotocol/server-filesystem .

# Tüm test paketini çalıştırma
pytest -v
```

## VS Code MCP Örneği

`.vscode/mcp.json` dosyasına ekleyin (`intentguard` komutunun `PATH` üzerinde olduğundan emin olun veya `python -m intentguard.cli` / `uvx --from intentguard-mcp intentguard` kullanın):

```json
{
  "servers": {
    "intentguard-fs": {
      "type": "stdio",
      "command": "intentguard",
      "args": [
        "wrap", "--dashboard", "8765", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem",
        "${workspaceFolder}"
      ]
    }
  }
}
```

Aynı `--dashboard 8765` portuyla başlatılan sonraki `wrap` veya `proxy` süreçleri, ortak `dashboard.token` ile bağlanmadan önce tokensiz yoklama ile çalışan IntentGuard dashboard'unu doğrular.

## Performans ve Tespit Karnesi

Gerçek üretim kod yolları üzerinde ağsız benchmark sonuçları (`Python 3.14.4`, `Intel Core Ultra 7 255H`, `warmup=50`, `iterations=300`):

- **PolicyEngine `CLEAN` değerlendirmesi:** `0.20 ms` p50 (`0.26 ms` p99 · `4,707 req/s`)
- **Uçtan uca `MCPInterceptor` + SQLite WAL denetim kaydı:** `CLEAN` çağrılarda `0.96 ms` p50 (`1.11 ms` p99 · `1,037 req/s`); gizlenmiş `SECRET_TAINT` canary sızdırmasını engellemede `0.62 ms` p50 (`0.69 ms` p99)
- **ShellGuard karmaşık boru hattı / allowlist:** `1.74–2.90 ms` p50
- **Red-Team Tespit Matrisi:** 9 kategoride **`37 / 37` (`100.0%`) saldırı engellendi**, zararsız kontrol kümesinde **`0 / 15` (`0.0%`) yanlış pozitif**

Tüm yüzdelik tablolar ve yerel çalıştırma komutları (`python benchmarks/run_benchmarks.py --markdown`) için [docs/benchmarks.md](docs/benchmarks.md) sayfasına bakın.

## Dokümantasyon

Ayrıntılı teknik referans belgeleri (İngilizce):

| Kılavuz | İçerik |
|---|---|
| [Architecture & Transport Layer](docs/architecture.md) | `stdio` / Streamable HTTP `/mcp` / Legacy SSE `/sse` + `/messages`, genişletilmiş MCP metot kapsamı, `-32600` batch reddi, sentetik `-32001` upstream hataları, TTL/LRU sınırlı oturumlar ve Linux `bwrap` / macOS Seatbelt / Windows `AppContainer` OS sandbox'ları. |
| [Threat Model & Guards](docs/threat-model-and-guards.md) | Çok katmanlı canary ve BFS gizleme motoru, 8 KB halka tampon, yapısal sır ayrıştırıcılar, `secret_scanner`, çapraz sunucu HMAC-SHA256 `shared_canaries`, `shell_guard` ve TOFU şema sabitleme. |
| [Policy Reference](docs/policy-reference.md) | Katı `extra="forbid"` şeması, `no_access_paths` vs `protected_paths`, `tool_guard` ve MCP `annotations` önceliği, `allowed_domains`, tek yönlü daraltan `per_server_overrides` ve `policy check` / `explain` / `replay`. |
| [Operations, HITL & SIEM](docs/operations-and-siem.md) | Loopback dashboard sıkılaştırması (`Host`/`Origin`/`dashboard.token`/`request_hash`), `--dashboard-connect`, `--notify` masaüstü bildirimleri, `install`/`uninstall`, `doctor`, `audit verify`, maskelenmiş CSV/JSON dışa aktarma, `--audit-jsonl` SIEM sink'i ve isteğe bağlı `--otel` OpenTelemetry izleme/metrikleri. |
| [Benchmarks & Security Evaluation](docs/benchmarks.md) | Tekrarlanabilir ağsız gecikme ölçümleri (`p50`/`p95`/`p99`) ve 37 saldırı / 15 zararsız kontrol içeren red-team tespit matrisi. |

## Güvenlik Kapsamı

IntentGuard birincil olarak bir **uygulama katmanı MCP güvenlik vekilidir** ve isteğe bağlı `--sandbox auto|strict` ile işletim sistemi düzeyinde alt süreç izolasyonu ekler (Linux `bubblewrap`, macOS `sandbox-exec` Seatbelt ve Windows `AppContainer` + Job Object; bkz. [docs/architecture.md](docs/architecture.md)). `--sandbox off` (varsayılan) modunda veya desteklenmeyen diğer platformlarda MCP sunucu süreçlerinin işletim sistemi yetkilerini kaldırmaz ve MCP protokolü dışındaki yan kanalları engelleyemez. MCP sunucularını en az ayrıcalıkla çalıştırın ve politikaları araç şemalarınıza göre gözden geçirin.

Desteklenen sürümler ve sorumlu zafiyet bildirimi için [`SECURITY.md`](SECURITY.md) dosyasına bakın.

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile dağıtılır.
