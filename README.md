# IntentGuard

[![PyPI](https://img.shields.io/pypi/v/intentguard-mcp.svg)](https://pypi.org/project/intentguard-mcp/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-6A5ACD)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

IntentGuard, AI ajanları ile Model Context Protocol (MCP) sunucuları arasında
çalışan yerel bir güvenlik vekilidir. MCP `stdio`/JSON-RPC trafiğini denetler,
oturum kapsamlı çift yönlü taint takibi uygular ve araç çağrılarını yapılandırılmış
politikaya göre `ALLOW`, `ASK_USER` veya `DENY` olarak değerlendirir.

## Tehdit Modeli: Neden IntentGuard?

Bir ajanın dışarıdan aldığı içerik, daha sonra dosyaları değiştirmek veya hassas
verileri dışarı göndermek için kullanılabilir. IntentGuard bu akışlarda aşağıdaki
riskleri azaltmayı hedefler:

- **Dolaylı prompt injection:** Harici kaynaklardan ve yapılandırılmış
  güvenilmeyen dosya yollarından gelen içerik `UNTRUSTED_INPUT` taint'i oluşturur.
  Bu durumda yazma işlemleri kullanıcı onayı gerektirir; riskli dış ağ ve kabuk
  işlemleri engellenebilir.
- **Hassas veri sızıntısı:** Hassas dosya yolları okunurken `SECRET_TAINT`
  uygulanır. Yanıt içeriklerinden çıkarılan yüksek entropili sırlar Canary
  parmak izleri olarak izlenir.
- **Kodlama ile gizleme:** Canary denetimi ham, ters çevrilmiş, Base64 ve Hex
  varyantlarının yanı sıra görünmez Unicode temizliği, URL/query içinden yük
  ayıklama ve sınırlı çok katmanlı çözümlemeyi kapsar.
- **Araç şeması rug-pull saldırıları:** MCP araç açıklaması veya parametre
  şeması değişirse değişiklik saptanır ve kullanıcı incelemesine sunulur.
- **Komut enjeksiyonu:** Token tabanlı kabuk analizi pipe, subshell,
  yönlendirme, `eval` ve `python -c` / `node -e` gibi yorumlayıcı bayraklarını
  değerlendirir. Kirli oturumlarda ilgili riskli işlemler reddedilir.
- **Dosya yolu kaçışı:** Yollar politika denetiminden önce kanonikleştirilir;
  çalışma alanı dışına çözümlenen yollar reddedilir.

IntentGuard bir işletim sistemi sandbox'ı değildir. MCP sunucusunun kendi
yetkilerini ortadan kaldırmaz; politika, araç adları ve araç argümanları
üzerinden denetim yapar. Bilinmeyen veya özel araçların semantiği otomatik olarak
anlaşılamayabilir. Üretim ortamında MCP sunucusuna en az ayrıcalık verin ve
politikaları kendi araçlarınızın şemasına göre gözden geçirin.

## v0.2.0 Güvenlik Özellikleri

- **Multi-Layer Canary & Obfuscation Detection:** Sıfır genişlikli Unicode
  karakterleri normalize edilir; tam metin, URL query parametreleri ve gömülü
  token adayları denetlenir. Sınırlı BFS çözücü (`max_depth=3`,
  `max_variants=64`) zincirleme Base64, URL-encoding, Hex ve reverse
  gizlemelerini açarak canary ve yüksek entropili sır eşleşmelerini arar.
- **Self-Protection (`protected_paths`):** Hedef yollar kanonikleştirildikten
  sonra politika kalıplarıyla eşleştirilir. `policies/**` ve
  `.intentguard/**` yollarına yazma, düzenleme, taşıma ve silme işlemleri,
  oturum `CLEAN` olsa bile reddedilir.
- **Granular Web HITL (`Approve Once` vs `Approve & Declassify`):**
  `Approve Once` yalnızca bekleyen çağrıya izin verir ve oturum taint'ini
  değiştirmez. `Approve & Declassify`, yalnızca `UNTRUSTED_INPUT` oturumunda
  taint'i temizler. `SECRET_TAINT` durumunda declassify hem arayüzden
  sunulmaz hem de backend tarafından reddedilir.
- **Tool Schema Pinning:** İlk `tools/list` yanıtındaki araç adı, açıklama,
  parametre şeması ve varsa annotations kanonik JSON üzerinden SHA-256 ile
  SQLite'a sabitlenir (TOFU). Sonraki değişiklikler `TOOL_SCHEMA_DRIFT` olarak
  kaydedilir; Web HITL eski/yeni açıklama ve şema farkını göstererek
  `Approve & Re-pin` veya `DENY` seçeneği sunar. Re-pin mevcut oturum taint'ini
  temizlemez. `tool_pinning.on_drift`, varsayılan `ASK_USER` yanında katı
  `DENY` modunu da destekler.

## Cross-Server Taint & Provenance

Aynı SQLite denetim veritabanını kullanan ayrı `intentguard wrap` süreçleri
taint durumunu varsayılan olarak paylaşır (`cross_server_taint.enabled: true`,
`ttl_seconds: 1800`). Bir MCP sunucusunun ürettiği `UNTRUSTED_INPUT` veya
`SECRET_TAINT`, diğer sunucuların politika denetimlerinden önce uygulanır;
`SECRET_TAINT` hiçbir HITL kararıyla temizlenemez. `UNTRUSTED_INPUT` için
onaylanmış `DECLASSIFY` ortak durumu da temizler.

Paylaşılan SQLite veritabanı taint kaynağı için sunucu/araç adı, sınırlı bir
dosya yolu veya query/fragment içermeyen URL özeti ve okunabilir nedeni saklar;
ham yanıt ve sır içeriği kaydedilmez. Son araç etkinlikleri sunucu adı, karar,
taint seviyesi ve zaman damgasıyla sorgulanabilir.

İsteğe bağlı `--server-name` ile sunucu için okunabilir bir ad belirtebilirsiniz;
verilmezse hedef komut veya betikten türetilir:

```console
intentguard wrap --server-name filesystem --dashboard 8765 -- <mcp-server-komutu> [argümanlar...]
```

## Shell & CLI Guard

Shell benzeri MCP araçlarının (`bash`, `powershell`, `exec`, `run_command` vb.)
komutları token'lara ayrılarak incelenir. Komut içindeki kanonik yollar da
`protected_paths` ve hassas dosya kurallarına tabi olur; hassas yollar oturumu
`SECRET_TAINT` seviyesine yükseltir. Yüksek riskli ikililer temiz veya
`UNTRUSTED_INPUT` oturumlarda Web HITL onayı ister, `SECRET_TAINT` oturumlarda
reddedilir. Taint'li komut zincirleri/yönlendirmeleri de denetlenir. HITL
isteklerinde ikili adı, çıkarılan yollar, zincirleme bilgisi ve anlaşılır neden
gösterilir.

## v0.3.0

- **Cross-Server Taint Sharing & Provenance Trail:** Aynı SQLite veritabanını
  kullanan `intentguard wrap` süreçleri taint seviyelerini TTL süresi boyunca
  paylaşır ve kaynak sunucu/araç/yol bilgisini provenance olarak kaydeder.
  `--server-name` okunabilir sunucu adı sağlar; varsayılan TTL 1800 saniyedir.
- **Shell / Command Semantic Guard:** `shlex` tabanlı çözümleme komut ikilisini,
  yol argümanlarını ve pipe/yönlendirme gibi zincirleme işlemleri belirler.
  Korunan yollar ve hassas dosya kuralları kabuk komutları için de uygulanır.
- **IT-Friendly Web HITL Decision Support:** Risk rozetleri, üç parçalı insan
  dili özeti, kritik parametreler ve son beş etkinliğin oturum zaman çizelgesi
  onay kararını destekler. Filtrelenebilir Denetim Geçmişi sekmesi karar ve
  sunucu adına göre arama sunar; yüksek riskli izinlerde iki adımlı onay ister.
- **MCP Config Automation & Audit Verification:** `intentguard install` ve
  `intentguard uninstall`, Claude Desktop/Cursor (`mcpServers`) ve VS Code
  (`servers`) JSON yapılandırmalarını yedekleyip sarmalar veya geri yükler.
  `intentguard audit verify`, SQLite denetim kayıtlarının SHA-256 hash zincirini
  doğrular.

```console
intentguard install --config path/to/mcp.json --policy policies/default_policy.yaml
intentguard uninstall --config path/to/mcp.json
intentguard audit verify --db .intentguard/audit.sqlite3
```

## Mimari

```mermaid
flowchart LR
    Client["MCP İstemcisi<br/>VS Code / Claude"]
    Proxy["IntentGuard Stdio Proxy<br/>JSON-RPC / NDJSON"]
    Canon["Canonicalizer"]
    State["Taint State Machine<br/>CLEAN / UNTRUSTED_INPUT / SECRET_TAINT"]
    Policy["Policy Engine"]
    Canary["Canary Scanner"]
    DB[("Provenance & Audit<br/>SQLite")]
    Server["Hedef MCP Sunucusu"]
    Dashboard["Yerel Web HITL Dashboard<br/>127.0.0.1"]

    Client <-->|"MCP stdio"| Proxy
    Proxy <-->|"MCP stdio"| Server
    Proxy --> Canon
    Canon --> Policy
    Proxy <--> State
    Proxy --> Canary
    Proxy <--> DB
    Policy -->|"ALLOW"| Server
    Policy -->|"DENY: JSON-RPC hata"| Proxy
    Policy -->|"ASK_USER"| Dashboard
    Dashboard -->|"Approve / Deny"| Proxy
```

Proxy, araç ve kaynak isteklerini hedef sunucuya iletmeden önce denetler; yanıt
içeriklerini Canary ve taint motorundan geçirir. SQLite denetim kararlarını ve
taint'li dosyalar için hash tabanlı provenance kayıtlarını saklar. Dashboard
yalnızca loopback arayüzünde dinler ve HITL isteklerini tarayıcıya taşır.

## Runtime Monitor

![IntentGuard v0.3.0 IT Karar Destek Paneli](docs/dashboard.png)

v0.3.0 IT Karar Destek Paneli; risk rozetini, üç satırlık Türkçe karar özetini,
oturum zaman çizelgesini ve `SECRET_TAINT` durumunda kilitli declassify
seçeneğini gösterir.

![IntentGuard Denetim Geçmişi (Audit Log)](docs/audit-log.png)

Denetim Geçmişi sekmesi, kayıtları karar ve sunucu adına göre filtrelemeyi sağlar.

## Hızlı Başlangıç

Python 3.11 veya üzeri gereklidir. Proje kökünde sanal ortamla kurulum:

### PyPI'dan kurulum

```console
pip install intentguard-mcp
intentguard --help
```

Kurulum yapmadan çalıştırmak için `uv` ile:

```console
uvx --from intentguard-mcp intentguard --help
uvx --from intentguard-mcp intentguard wrap --help
```

`pip install` sonrasında komutları doğrudan (`intentguard ...`), `uvx` ile
kurulumsuz kullanımda ise `uvx --from intentguard-mcp intentguard ...`
biçiminde çalıştırın.

### Kaynak koddan / geliştirici kurulumu

```console
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

python -m pip install -e .
```

Bir MCP sunucusunu IntentGuard ile başlatın:

```console
intentguard wrap --dashboard 8765 -- <mcp-server-komutu> [argümanlar...]
```

Örnek:

```console
intentguard wrap --dashboard 8765 -- npx -y @modelcontextprotocol/server-filesystem .
```

Dashboard tarayıcıda `http://127.0.0.1:8765` adresinde kullanılabilir. Dashboard
portunu belirtmeden `intentguard wrap -- <komut>` çalıştırmak da mümkündür; bu
durumda `ASK_USER` istekleri terminal onayına gider. Terminal bulunamazsa istek
güvenli biçimde reddedilir. `npx` örneği için Node.js/npm kurulu olmalı ve
`npx` PATH üzerinde bulunmalıdır.

### VS Code MCP yapılandırması

`.vscode/mcp.json` içine aşağıdaki sunucu tanımını ekleyebilir veya depodaki
örneği kullanabilirsiniz:

```json
{
  "servers": {
    "intentguard-fs": {
      "type": "stdio",
      "command": "python",
      "args": [
        "-m", "intentguard.cli", "wrap", "--dashboard", "8765", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem",
        "${workspaceFolder}"
      ]
    }
  }
}
```

VS Code'un `python` komutunu IntentGuard'ın kurulu olduğu ortama çözebildiğini
doğrulayın. Bu yapılandırma örneği Node.js üzerinden filesystem MCP sunucusunu
başlatır; npm paketini ilk çalıştırmada indirebilir.

### Denetim ve demo

Son denetim kayıtlarını listeleyin:

```console
intentguard audit
intentguard audit --limit 50 --db .intentguard/audit.sqlite3
```

İzole red-team simülasyonu:

```console
python examples/redteam_demo.py
```

Canlı dashboard'a bağlayarak çalıştırmak için önce dashboard sunucusunu ayrı bir
terminalde başlatın (`intentguard dashboard --port 8765`), sonra:

```console
python examples/redteam_demo.py --dashboard 8765
```

Demo normal okuma, hassas içerik sızıntısı engelleme ve dış kaynaktan gelen
talimat sonrası dosya değiştirme denemesini gösterir. Dashboard modunda olaylar
canlı yayınlanır ve `ASK_USER` kararları tarayıcıdaki Approve/Deny panelinde
bekler.

Test bağımlılıklarıyla doğrulama:

```console
python -m pip install -e ".[test]"
pytest -v
```

## Güvenlik Politikası

Varsayılan kurallar [`policies/default_policy.yaml`](policies/default_policy.yaml)
dosyasındadır. `protected_paths`, `sensitive_file_patterns`,
`untrusted_patterns`, `external_network_tools`, `risky_commands` ve yorumlayıcı
bayrakları ile `tool_pinning` davranışı buradan yapılandırılır. Varsayılan
politika; politika ve denetim dizinlerini (`policies/**`, `.intentguard/**`)
yazmaya karşı korur, hassas
desenlerde `.env`, PEM/KEY, SSH/bulut kimlik bilgileri ve veritabanı dosyalarını,
güvenilmeyen desenlerde ise `untrusted`, `downloads`, `tmp`, `attachments` ve
`external` yollarını kapsar. Yayın paketinde varsayılan politikanın kopyası
`intentguard/policies/default_policy.yaml` olarak bulunur; depo ve paket
kopyalarının senkronizasyonu testlerle doğrulanır.

| Karar | Davranış |
|---|---|
| `ALLOW` | İstek politika kontrollerini geçer ve hedef MCP sunucusuna iletilir. |
| `ASK_USER` | Hassas okuma, dış ağ veya taint'li yazma gibi işlemler kullanıcı kararına bırakılır. Dashboard açıksa yerel Web HITL üzerinden, değilse kullanılabilir bir terminal üzerinden onay istenir. |
| `DENY` | İstek hedefe iletilmez; istemciye JSON-RPC hata yanıtı verilir ve karar denetim kaydına yazılır. Canary eşleşmeleri ve taint'li oturumdaki dış ağ erişimi bu kapsamdadır. |

Web üzerinden verilen açık onay, mevcut oturum kapsamındaki taint durumunu
otomatik olarak temizlemez. `Approve Once` yalnızca bekleyen çağrıyı geçirir;
sonraki çağrılar yeniden politika denetimine girer. `Approve & Declassify`
yalnızca `UNTRUSTED_INPUT` durumunda oturumu `CLEAN` yapabilir; `SECRET_TAINT`
hiçbir HITL onayıyla temizlenemez. Eski `approve` kararları güvenli varsayılan
olarak `Approve Once` davranışına eşlenir. Şema drift onayı ayrıca
`Approve & Re-pin` ile yalnızca gözlemlenen şemayı günceller. Zaman aşımı veya
dashboard erişilemezliği güvenli başarısızlıkla sonuçlanır.
Onay, MCP sunucusunun kendi dosya sistemi veya ağ yetkilerini genişletmemelidir;
MCP sunucularını mümkün olan en dar yetkilerle çalıştırın.

Dashboard yalnızca `127.0.0.1` üzerinde dinler. Karar API'si CSRF token'ı ve
Origin denetimi kullanır; token'ı paylaşmayın. Audit veritabanı varsayılan olarak
çalışma alanındaki `.intentguard/audit.sqlite3` konumuna yazılır.

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile dağıtılır.
