# IntentGuard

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

![IntentGuard Runtime Monitor](docs/dashboard.png)

## Hızlı Başlangıç

Python 3.11 veya üzeri gereklidir. Proje kökünde sanal ortamla kurulum:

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
`external` yollarını kapsar.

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
