# IntentGuard

[![PyPI](https://img.shields.io/pypi/v/intentguard-mcp)](https://pypi.org/project/intentguard-mcp/)
[![CI](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-6A5ACD)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**AI ajanları ile MCP sunucuları arasında çalışan yerel ve deterministik çalışma zamanı güvenlik vekili.**

IntentGuard (`intentguard-mcp`), `stdio` (`wrap`) ve Streamable HTTP (`/mcp`, `proxy`) Model Context Protocol trafiğini tek bir politika çekirdeğinde denetler; oturum ve sunucular arası taint (`CLEAN`, `UNTRUSTED_INPUT`, `SECRET_TAINT`) takibi uygular ve her çağrıyı `ALLOW`, `ASK_USER` veya `DENY` olarak değerlendirir.

[English](README.md) · [Türkçe](README.tr.md) · [Architecture](docs/architecture.md) · [Threat Model & Guards](docs/threat-model-and-guards.md) · [Policy Reference](docs/policy-reference.md) · [Operations & Audit](docs/operations-and-siem.md) · [Benchmarks](docs/benchmarks.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

## Neden IntentGuard?

- **LLM kullanmayan deterministik denetim:** Tüm kararlar katı Pydantic politika kuralları (`extra="forbid"`), yol kanonikleştirme ve AST/canary analizine dayanır; belirsiz veya ayrıştırılamayan girdilerde fail-closed çalışır (`-32600` batch reddi, sentetik `-32001` upstream hataları).
- **Temizlenemeyen `SECRET_TAINT` ve çok katmanlı canary motoru:** Sıfır genişlikli Unicode karakterlerini temizler, zincirleme kodlamaları açar (sınırlı BFS: Base64, Base32, Hex, ROT13, URL, reverse), 8 KB halka tamponla parçalı sızdırmayı yakalar, yapısal sır dosyalarını ayrıştırır ve yanıtları `secret_scanner` ile tarar.
- **Token/aşama tabanlı `shell_guard`, `tool_guard` ve TOFU şema sabitleme:** Brace/glob/`$HOME` genişletir, yorumlayıcı bayrakları ve kirli artifact yürütmesini denetler, `SECRET_TAINT` kabuk allowlist'i uygular, MCP `annotations` ipuçlarını yalnızca kısıtlayıcı yönde değerlendirir ve araç şemalarını rug-pull değişimlerine karşı sabitler.
- **Öz-koruma ve loopback Web HITL:** Politikalar, audit DB, `dashboard.token` ve `canary.salt` dosyalarına tüm ajan erişimlerini engeller (`no_access_paths`); `127.0.0.1` üzerinde `request_hash` bağlı onay paneli sunar.
- **Çapraz sunucu taint ve doğrulanabilir denetim zinciri:** Sarmalanan sunucular arasında taint kaynağını ve tuzlanmış HMAC-SHA256 `shared_canaries` özetlerini paylaşır; anahtarlı HMAC-SHA256 hash zincirli SQLite kaydı (`audit.hmac.key`) tutar ve maskelenmiş CLI sorgusu (`audit --json`) ile zincir doğrulaması (`audit verify`) sağlar.

## Hızlı Başlangıç

Python 3.11 veya üzeri gereklidir.

### Kurulum ve MCP Sunucusunu Sarma

```console
# PyPI'dan kurulum (veya uvx ile kurulumsuz çalıştırma)
pip install intentguard-mcp
uvx --from intentguard-mcp intentguard --help

# Veya yerel geliştirme için kaynak koddan kurulum
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"

# Herhangi bir stdio MCP sunucusunu yerel Web HITL dashboard ile sarma (varsayılan veya strict profil)
intentguard wrap --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --profile strict --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
```

`ASK_USER` isteklerini incelemek için kullanıcıya özel çalışma dizinindeki token ile `http://127.0.0.1:8765/?token=<dashboard-token>` adresini açın. `--dashboard` verilmezse onaylar etkileşimli TTY'ye gider veya fail-closed reddedilir. (`npx` örneği için `PATH` üzerinde Node.js/npm bulunmalıdır.)

### Red-Team Simülasyonunu Çalıştırma

İzole red-team simülasyonunu yerel olarak çalıştırın (veya ayrı terminalde çalışan `intentguard dashboard --port 8765` örneğine bağlayın):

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
    Core["Transport-Bağımsız Interceptor"]
    Canon["Canonicalizer"]
    State["Taint State Machine<br/>CLEAN / UNTRUSTED_INPUT / SECRET_TAINT"]
    Policy["Policy Engine"]
    Canary["Canary Scanner"]
    DB[("Provenance & Audit<br/>SQLite")]
    Server["Hedef MCP Sunucusu<br/>stdio / HTTP"]
    Dashboard["Loopback Web HITL<br/>127.0.0.1"]

    Client <-->|"stdio / HTTP"| Stdio & Http
    Stdio & Http <-->|"JSON-RPC"| Core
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

*Web HITL Karar Destek Paneli risk ve transport (`STDIO`/`HTTP`) rozetlerini, üç parçalı karar özetini, 5 olaylık oturum zaman çizelgesini ve `SECRET_TAINT` durumunda kilitli declassify seçeneğini gösterir.*

![IntentGuard Denetim Geçmişi](docs/audit-log.png)

*Filtrelenebilir Denetim Geçmişi sekmesi karar (`SECRET_DETECTED` dahil) ve sunucu adına göre doğrudan hash zincirli SQLite veritabanından arama yapmayı sağlar.*

## CLI Hızlı Başvuru (6 Çekirdek Komut)

```console
# 1. stdio MCP sunucularını sarma ve ortak dashboard'a bağlama
intentguard wrap --server-name filesystem --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
intentguard wrap --server-name github --dashboard-connect 8765 -- npx -y @modelcontextprotocol/server-github

# 2. Streamable HTTP (/mcp) vekili (ortak dashboard ve izinli upstream listesiyle)
intentguard proxy --target https://mcp.example.com/mcp --listen 127.0.0.1:8766 --allowed-upstream mcp.example.com --dashboard 8765

# 3. Tek başına loopback Web HITL dashboard çalıştırma
intentguard dashboard --port 8765

# 4. Politika/strict profil doğrulama ve kuru karar açıklaması
intentguard policy check --profile strict
intentguard policy explain --policy path/to/custom-policy.yaml --tool fetch --args '{"url":"https://api.github.com/repos"}' --state SECRET_TAINT --json

# 5. Maskelenmiş denetim kayıtlarını listeleme (tablo veya --json) ve HMAC-SHA256 zincir doğrulama
intentguard audit --limit 50 --db .intentguard/audit.sqlite3
intentguard audit --limit 50 --json --db .intentguard/audit.sqlite3
intentguard audit verify --db .intentguard/audit.sqlite3

# 6. Taint kilidinden yalnızca insan onayıyla denetimli sıfırlama (hash zincirli SESSION_RESET)
intentguard session reset --db .intentguard/audit.sqlite3 --all --confirm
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

## Performans ve Güvenlik Regresyon Paketi

Gerçek üretim kod yolları üzerinde ağsız yerel ölçümler (`warmup=50`, `iterations=300`):

- **PolicyEngine `CLEAN` değerlendirmesi:** ~`0.20 ms` p50
- **Uçtan uca `MCPInterceptor` + SQLite WAL denetim kaydı:** `CLEAN` çağrılarda ve gizlenmiş `SECRET_TAINT` canary engellemelerinde < `1 ms` p50
- **ShellGuard karmaşık boru hattı / allowlist:** ~`1.7–2.9 ms` p50
- **Deterministik Güvenlik Regresyon Paketi:** `benchmarks/security_matrix.py`, 9 kategoride **`36` bilinen saldırı senaryosu** ve **`15` zararsız geliştirici kontrolü** ile zorunlu CI regresyon kapısı olarak çalışır (`python benchmarks/run_benchmarks.py --suite security --assert-strict`). Bu sayılar bilinen test vektörlerine karşı regresyon kapsamını ölçer; gerçek dünyadaki tüm yeni saldırılara karşı evrensel tespit iddiası değildir.

Tüm yüzdelik tablolar ve yerel çalıştırma komutları (`python benchmarks/run_benchmarks.py --markdown`) için [docs/benchmarks.md](docs/benchmarks.md) sayfasına bakın.

## Tehdit Modeli ve Bilinen Sınırlar

IntentGuard bir **uygulama katmanı MCP güvenlik vekilidir**; işletim sistemi, çekirdek veya konteyner sandbox'ı değildir. Kullanmadan önce şu sınırları bilin:

- **İşletim sistemi düzeyinde süreç izolasyonu yapmaz:** Sarmalanan MCP sunucu süreçlerinin işletim sistemi yetkilerini kaldırmaz. OS düzeyinde dosya sistemi, ağ veya syscall izolasyonu için MCP sunucularını Docker, Linux `bubblewrap` veya en az ayrıcalıklı yerel kullanıcı hesapları içinde çalıştırın.
- **MCP dışı yan kanalları göremez:** Bir MCP sunucusunun MCP JSON-RPC hattı dışından doğrudan yaptığı dosya veya ağ erişimleri IntentGuard tarafından yakalanamaz.
- **Özel/bilinmeyen araç semantiği:** Politika YAML'ında açıkça tanımlanmamış araçlar yalnızca araç adı, argüman içeriği, kanonik dosya yolları, sabitlenmiş şema ve MCP `annotations` üzerinden değerlendirilir. Sunucu kaynaklı `annotations` yalnızca kısıtlamaları sıkılaştırabilir (`openWorldHint`, `destructiveHint`); `SECRET_TAINT` allowlist'ini veya `no_access_paths` kurallarını asla gevşetemez.
- **Deterministik analiz derinliği sınırlıdır:** Canary gizleme çözümleyici milisaniye altı gecikmeyi korumak için sınırlı BFS (`max_depth=3`, `max_variants=64`) ve 8 KB halka tampon kullanır; özel şifreleme veya MCP dışı çok adımlı dönüşümler deterministik taramanın kapsamı dışındadır.

Desteklenen sürümler ve sorumlu zafiyet bildirimi için [`SECURITY.md`](SECURITY.md) dosyasına bakın.

## Dokümantasyon

Ayrıntılı teknik referans belgeleri (İngilizce):

| Kılavuz | İçerik |
|---|---|
| [Architecture & Transport Layer](docs/architecture.md) | `stdio` (`wrap`) ve Streamable HTTP (`/mcp`, `proxy`), genişletilmiş MCP metot kapsamı, `-32600` batch reddi, sentetik `-32001` upstream hataları ve TTL/LRU sınırlı oturumlar. |
| [Threat Model & Guards](docs/threat-model-and-guards.md) | Çok katmanlı canary ve BFS gizleme motoru, 8 KB halka tampon, yapısal sır ayrıştırıcılar, `secret_scanner`, çapraz sunucu HMAC-SHA256 `shared_canaries`, `shell_guard` ve TOFU şema sabitleme. |
| [Policy Reference](docs/policy-reference.md) | Katı `extra="forbid"` şeması, `no_access_paths` vs `protected_paths`, `tool_guard` ve tek yönlü sıkılaştıran MCP `annotations`, `allowed_domains`, tek yönlü daraltan `per_server_overrides` ve `policy check` / `explain`. |
| [Operations, HITL & Audit](docs/operations-and-siem.md) | Loopback dashboard sıkılaştırması (`Host`/`Origin`/`dashboard.token`/`request_hash`), `--dashboard-connect`, `session reset`, SQLite WAL eşzamanlılığı, `audit --json` ve `audit verify`. |
| [Benchmarks & Security Evaluation](docs/benchmarks.md) | Tekrarlanabilir ağsız gecikme ölçümleri (`p50`/`p95`/`p99`) ve 36 saldırı / 15 zararsız kontrol içeren deterministik regresyon paketi. |

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile dağıtılır.
