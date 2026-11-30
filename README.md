# IntentGuard

[![PyPI](https://img.shields.io/pypi/v/intentguard-mcp?v=0.5.0)](https://pypi.org/project/intentguard-mcp/)
[![CI](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/BRKCoruk/intentguard/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP Compatible](https://img.shields.io/badge/MCP-Compatible-6A5ACD)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

IntentGuard, AI ajanları ile Model Context Protocol (MCP) sunucuları arasında
çalışan yerel ve deterministik bir güvenlik vekilidir. `stdio`, Streamable HTTP
(`/mcp`) ve Legacy HTTP+SSE (`/sse` + `/messages`) trafiğini aynı politika
çekirdeğinde denetler; oturum kapsamlı taint takibi uygular ve araç çağrılarını
`ALLOW`, `ASK_USER` veya `DENY` olarak değerlendirir.

**Hızlı Gezinti:** [Tehdit Modeli](#tehdit-modeli-neden-intentguard) · [Özellikler](#özellikler) · [Mimari](#mimari) · [Hızlı Başlangıç](#hızlı-başlangıç) · [Güvenlik Politikası](#güvenlik-politikası) · [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md)

### v0.5.0 Öne Çıkanlar

- **`SECRET_TAINT` kabuk allowlist ve kapsamlı yol analizi:** `shell_guard.secret_taint_mode: allowlist` varsayılanı, yorumlayıcı bayrak çözümleme, brace/`$HOME`/glob genişletme ve taint altında yazılan kirli artifact'ların yürütülmesini engelleme.
- **Gelişmiş sır tarama ve çapraz sunucu canary paylaşımı:** Desen tabanlı `secret_scanner`, yapısal hassas dosya ayrıştırıcısı ve tuzlanmış tek yönlü HMAC-SHA256 özetleriyle (`shared_canaries`) sunucular arası sızdırma engelleme.
- **`tool_guard` politikası ve MCP `annotations` denetimi:** `openWorldHint`, `destructiveHint` ve `readOnlyHint` ipuçlarının güvenli varsayılanlarla politika motoruna bağlanması.
- **Öz-koruma ve paylaşılan Web HITL Dashboard:** `no_access_paths` ile politika, audit DB, `dashboard.token` ve `canary.salt` erişim yasağı; `request_hash` bağlı onaylar ve çoklu MCP sunucusu için `--dashboard` / `--dashboard-connect` / `install --dashboard`.
- **Sertleştirilmiş MCP Proxy & Sürüm Altyapısı:** JSON-RPC 2.0 batch fail-closed reddi (`-32600`), TTL/LRU sınırlı HTTP/SSE oturumları, sentetik `-32001` upstream hata dönüşü, çoklu platform CI (Linux/macOS/Windows), paket içi ayrı `dashboard.html` ve [`SECURITY.md`](SECURITY.md).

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

## Özellikler

### Temel güvenlik ve HITL korumaları

- **Multi-Layer Canary & Obfuscation Detection:** Sıfır genişlikli Unicode
  karakterleri normalize edilir; tam metin, URL query parametreleri ve gömülü
  token adayları denetlenir. Sınırlı BFS çözücü (`max_depth=3`,
  `max_variants=64`) zincirleme Base64, padding'siz URL-safe Base64, Base32,
  ROT13, büyük/küçük harf dönüşümü, URL-encoding, Hex ve reverse
  gizlemelerini açar; 24+ karakterli sırlarda ayırıcıya duyarsız (boşluk, `.`,
  `-`, `_`, `:`, `,`, `|`, `/`) eşleşme yapar. Hassas dosyalarda biçime duyarlı
  ayrıştırıcı (`dotenv`, `ini`, `json`, `yaml`, `netrc`, `pgpass`, `tfvars`)
  6+ karakterli kısa sırları kelime sınırıyla canary olarak kaydeder. Desen
  tabanlı sır tarayıcı (`secret_scanner`: AWS, GitHub, Slack, OpenAI/Anthropic,
  Stripe, Google API, JWT, PEM ve `.git/config` URL kimlik bilgileri) tüm araç
  yanıtlarına uygulanır ve ham sır yerine yalnızca SHA-256 önek özetini
  audit'e yazar. `SECRET_TAINT` altında giden metin için 8 KB halka tamponla
  parçalı sızdırma ve yüksek entropili veya desen tarayıcısıyla
  (`scan_secrets`) yakalanan canary'ler için 12+ karakterlik parça engellemesi
  uygulanır; bağlamsız 40/64 haneli hex özetleri, UUID'ler ve `@scope/paket`
  adları yanlış pozitif olarak elenir.
- **Genişletilmiş MCP Metot Denetimi:** Canary kontrolü `tools/call` yanında
  `prompts/get`, `completion/complete`, `resources/subscribe`,
  `resources/unsubscribe`, `notifications/*` parametrelerine ve sunucu
  kaynaklı isteklere (`sampling/createMessage`, `elicitation/create`,
  `roots/list`) verilen istemci yanıtlarına da uygulanır; sunucu kaynaklı
  istek ID'leri ayrı eşlemede tutulur. Sunucu kaynaklı bir isteğe verilen
  istemci yanıtı canary nedeniyle engellendiğinde, yanıt bekleyen MCP
  sunucusunun asılı kalmasını önlemek için upstream'e ham içerik yerine
  sentetik bir JSON-RPC `-32001` hata yanıtı iletilir. JSON-RPC 2.0 batch
  (dizi) istekleri MCP 2025-06 ile uyumlu olarak fail-closed `-32600` ile
  reddedilir.
- **Self-Protection (`no_access_paths` ve `protected_paths`):** Hedef yollar
  kanonikleştirildikten sonra politika kalıplarıyla eşleştirilir.
  `no_access_paths` (`policies/**`, aktif `--policy` dosyası, `.intentguard/**`,
  kullanıcıya özel token çalışma dizini, `**/dashboard.token` ve audit
  veritabanı) için araç adı, annotation veya salt-okunur sezgisi ne olursa olsun
  hem okuma hem yazma, `resources/read`, `resources/subscribe` ve shell erişimi
  `DENY` ile engellenir. `protected_paths` (`policies/**`, `.intentguard/**` ve
  aktif `--policy` dosyası) yollarına yazma, düzenleme, taşıma ve silme
  işlemleri de oturum `CLEAN` olsa bile reddedilir.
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

### Cross-Server Taint & Provenance

Aynı SQLite denetim veritabanını kullanan `intentguard wrap` ve `intentguard proxy`
süreçleri taint durumunu varsayılan olarak paylaşır (`cross_server_taint.enabled: true`,
`ttl_seconds: 1800`). Bir MCP sunucusunun ürettiği `UNTRUSTED_INPUT` veya
`SECRET_TAINT`, diğer sunucuların politika denetimlerinden önce uygulanır;
`SECRET_TAINT` hiçbir HITL kararıyla temizlenemez. `UNTRUSTED_INPUT` için
onaylanmış `DECLASSIFY` ortak durumu da temizler.

Paylaşılan SQLite veritabanı taint kaynağı için sunucu/araç adı, sınırlı bir
dosya yolu veya query/fragment içermeyen URL özeti ve okunabilir nedeni saklar;
ham yanıt ve sır içeriği kaydedilmez. Ek olarak güçlü (yüksek entropili veya
`scan_secrets` ile yakalanan) canary'lerin ham, küçük harf, ters, Base64,
URL-safe Base64, Base32, ROT13 ve Hex formları yalnızca tek yönlü tuzlanmış
HMAC-SHA256 özetleri olarak TTL'li `shared_canaries` tablosunda paylaşılır; salt
çalışma alanı dışındaki kullanıcıya özel çalışma dizininde (`0600` izinli
`canary.salt`) tutulur ve `no_access_paths` ile korunur. Böylece bir sunucu
`.env` okuduğunda, diğer sunucu `external_network_tools` listesinde olmayan bir
araç (`post_message`, `create_issue` vb.) üzerinden sızdırma yapmaya çalışsa bile
`DENY` ile engellenir (`cross_server_taint.enabled: false` iken paylaşım
kapalıdır). Son araç etkinlikleri sunucu adı, karar, taint seviyesi ve zaman
damgasıyla sorgulanabilir.

İsteğe bağlı `--server-name` ile sunucu için okunabilir bir ad belirtebilirsiniz;
verilmezse hedef komut veya betikten türetilir. Aynı `--dashboard [PORT]`
parametresiyle başlatılan birden fazla `wrap` veya `proxy` süreci ortak bir
yerel dashboard'u paylaşabilir; ayrıca `--dashboard-connect [PORT]` yalnızca
hâlihazırda çalışan doğrulanmış bir dashboard'a bağlanır (yoksa güvenli biçimde
hata verir):

```console
intentguard wrap --server-name filesystem --dashboard 8765 -- <mcp-server-komutu> [argümanlar...]
intentguard wrap --server-name github --dashboard-connect 8765 -- <mcp-server-komutu> [argümanlar...]
```

### Shell & CLI Guard

Shell benzeri MCP araçlarının (`bash`, `powershell`, `exec`, `run_command` vb.)
komutları token ve aşama (stage) tabanlı olarak incelenir:

- **Yol, glob ve değişken çözümleme:** Komut içindeki yol argümanlarında
  `{a,b}` süslü parantez desenleri açıkça genişletilir, ardından `*`, `?`,
  `[...]` glob'ları çalışma alanı dosya sistemine karşı en fazla 200 eşleşmeyle
  çözülür (200 üstü eşleşmeler `ASK_USER` olur). `~`, `$HOME` ve `${HOME}`
  genişletilir; çözülemeyen değişken (`$VAR`, `${VAR}`) veya komut ikamesi
  (`$(...)`) içeren yollar `CLEAN` oturumda `ASK_USER`, taint'li oturumlarda
  `DENY` alır. Eşleşme bulunamadığında metin tabanlı hassas desen/`no_access`
  denetimi `?` jokerleri dahil sürdürülür.
- **Dinamik yürütme ve argüman analizi:** Komut konumunda değişken (`$X`,
  `${X}`), `eval`, backtick (`` `...` ``) ve süreç ikamesi (`<(...)`, `>(...)`)
  `CLEAN` durumda `ASK_USER`, taint'li durumlarda `DENY` ile engellenir.
  Yorumlayıcılar (`python`, `node`, `bun`, `deno`, `perl`, `ruby`, `php`, `lua`,
  `Rscript`) için değer alan seçenekler (`-W`, `-X`, `-r`/`--require`, `-I`,
  `-M` vb.) ve birleşik kısa bayraklar atlanarak hem satır içi kod bayrakları
  (`-c`, `-e`, `-E`, `-r`, `-p`, `--print`) hem betik argümanları doğru saptanır;
  `awk`/`gawk`/`mawk` içinde `system(`, `find -exec`/`-execdir`/`-ok` ve `xargs`
  yüksek riskli yapı olarak işaretlenir.
- **`SECRET_TAINT` allowlist modu:** Varsayılan olarak
  `shell_guard.secret_taint_mode: allowlist` etkindir. Yalnızca
  `shell_guard.secret_taint_allowed_commands` içindeki komutlara (`ls`, `cat`,
  `head`, `tail`, `wc`, `grep`, `rg`, `sort`, `uniq`, `diff`, `pwd`, `echo`,
  `stat`, `file`, `-exec`/`-execdir`/`-ok`/`-delete` olmayan `find` ve `-c`/
  `--exec-path` olmadan `git status`/`diff`/`log`/`show`) izin verilir. Boru
  hattındaki her aşama ayrı denetlenir; listede olmayan komutlar, yol nitelikli
  çalıştırmalar (`./x`, `bash dosya`) ve yorumlayıcılar `secret_taint_unlisted`
  (`DENY` veya `ASK_USER`) ayarına göre işlenir; alt kabuk, `eval`, backtick ve
  süreç ikamesi bu modda her zaman `DENY` alır.
- **Kirli artifact koruması:** Taint altında yazılan dosyalar provenance
  veritabanında izlenir; bu dosyaların yorumlayıcı, `bash`/`sh` veya `./x`
  üzerinden çalıştırılması `SECRET_TAINT` oturumda `DENY`, `UNTRUSTED_INPUT`
  oturumda `ASK_USER` olur.

HITL isteklerinde ikili adı, çıkarılan yollar, zincirleme bilgisi ve anlaşılır
neden gösterilir.

### IT-Friendly Web HITL Decision Support

Risk ve transport rozetleri, üç parçalı insan dili özeti, kritik parametreler
ve son beş etkinliğin oturum zaman çizelgesi onay kararını destekler.
Filtrelenebilir Denetim Geçmişi sekmesi karar (`SECRET_DETECTED` dahil) ve sunucu
adına göre arama, ayrıca etkin filtrelerle `JSON İndir` ve `CSV İndir`
düğmeleri sunar (`/api/audit/export`, token yalnızca `X-IntentGuard-Token` /
`Authorization: Bearer` başlığında gönderilir, URL query'ye yazılmaz); sunucu
adının yanında `STDIO`, `HTTP` veya `SSE` rozetini gösterir. Yüksek riskli
izinlerde yanlış tıklamayı önlemek için iki adımlı onay ister.

### Yapılandırma otomasyonu ve audit doğrulaması

`intentguard install` ve `intentguard uninstall`, Claude Desktop/Cursor
(`mcpServers`) ve VS Code (`servers`) JSON yapılandırmalarını yedekleyip
sarmalar veya geri yükler. Yerel `command` tanımları `intentguard wrap` ile
korunur; uzak `/mcp` ve `/sse` URL'leri benzersiz `127.0.0.1` portlarına
yönlendirilir. İsteğe bağlı `--dashboard [PORT]` seçeneği verildiğinde hem
sarmalanan `wrap` argümanlarına hem de yazdırılan `proxy` komutlarına
`--dashboard <PORT>` eklenir; bu sayede VS Code / Claude Desktop gibi TTY
bulunmayan istemcilerde `ASK_USER` kararları sessizce `DENY` olmak yerine Web
HITL paneline yönlendirilir (uzak proxy portları dashboard portuyla çakışmaz).
Kurulum, her uzak sunucu için çalıştırılması gereken `proxy` komutlarını
listeler; `uninstall` URL'leri `.bak` yedeğinden geri yükler.
`intentguard audit verify`, SQLite denetim kayıtlarının SHA-256 hash zincirini
doğrular.

```console
intentguard install --config path/to/mcp.json --policy policies/default_policy.yaml --dashboard 8765
intentguard uninstall --config path/to/mcp.json
intentguard audit verify --db .intentguard/audit.sqlite3
```

Uzak sunucular için kurulumdan sonra yazdırılan komutları ayrı terminallerde
çalıştırın. Portlar varsayılan olarak `8766`'dan başlayıp her sunucu için artar;
`--proxy-port` başlangıç portunu değiştirebilir. Örnek:

```console
intentguard install --config path/to/mcp.json --proxy-port 8766
intentguard proxy --target https://mcp.example.com/mcp --listen 127.0.0.1:8766 --allowed-upstream mcp.example.com
```

### HTTP Proxy: Streamable ve Legacy SSE

`intentguard proxy`, bir Streamable HTTP (`/mcp`) veya Legacy HTTP+SSE
(`/sse` ve `/messages`) MCP upstream'ini aynı politika, canary, taint, schema
pinning, audit ve Web HITL denetiminden geçirir. Legacy `event: endpoint`
adresleri yerel proxy yoluna yeniden yazılır ve upstream origin'i doğrulanır.
Varsayılan dinleme adresi yalnızca yerel makinedir (`127.0.0.1:8766`);
HTTPS upstream bağlantılarında TLS sertifikası doğrulaması açıktır.
`create_http_proxy_app`, oturum belleğinin sınırsız büyümesini önlemek için
varsayılan `session_ttl_seconds=3600.0` ve `max_sessions=256` sınırlarıyla
boşta kalan oturumları TTL ve LRU üzerinden temizler (çıkarılan oturumların
`SECRET_TAINT` dahil taint durumu korunur); kopan veya iptal edilen Legacy SSE
bağlantıları yalnızca kendi oturum kayıtlarını temizler. İstemciden gelen
JSON-RPC 2.0 batch (dizi) istekleri MCP 2025-06 spesifikasyonuyla uyumlu
biçimde `-32600` hatasıyla fail-closed reddedilir.

```console
intentguard proxy --target http://127.0.0.1:8080/mcp --dashboard 8765
```

Legacy SSE için upstream `/sse` URL'sini verin; proxy istemcinin
`/messages` isteklerini de aynı oturum üzerinden yönlendirir:

```console
intentguard proxy --target https://mcp.example.com/sse --listen 127.0.0.1:8767 --allowed-upstream mcp.example.com --dashboard 8765
```

Proxy'nin dış ağa bağlanmasını kısıtlamak için izin verilen hostları
belirtebilirsiniz (tekrar edilebilir ve `*.example.com` gibi glob kabul eder):

```console
intentguard proxy --target https://mcp.example.com/mcp --allowed-upstream mcp.example.com
```

## Mimari

```mermaid
flowchart LR
    Client["MCP İstemcisi<br/>VS Code / Claude"]
    Stdio["intentguard wrap<br/>stdio / NDJSON"]
    Http["intentguard proxy<br/>Streamable HTTP /mcp"]
    Sse["intentguard proxy<br/>Legacy HTTP+SSE"]
    Core["Transport-Bağımsız Interceptor"]
    Canon["Canonicalizer"]
    State["Taint State Machine<br/>CLEAN / UNTRUSTED_INPUT / SECRET_TAINT"]
    Policy["Policy Engine"]
    Canary["Canary Scanner"]
    DB[("Provenance & Audit<br/>SQLite")]
    StdioServer["stdio MCP Sunucusu"]
    HttpServer["HTTP MCP Upstream"]
    SseServer["Legacy SSE Upstream<br/>/sse + /messages"]
    Dashboard["Yerel Web HITL Dashboard<br/>127.0.0.1"]

    Client <-->|"MCP stdio"| Stdio
    Stdio <-->|"JSON-RPC"| Core
    Core <-->|"MCP stdio"| StdioServer
    Client <-->|"HTTP /mcp"| Http
    Http <-->|"JSON-RPC"| Core
    Core <-->|"HTTP /mcp"| HttpServer
    Client <-->|"GET /sse · POST /messages"| Sse
    Sse <-->|"JSON-RPC events"| Core
    Core <-->|"HTTP+SSE"| SseServer
    Core --> Canon
    Canon --> Policy
    Core <--> State
    Core --> Canary
    Core <--> DB
    Policy -->|"ALLOW / DENY"| Core
    Policy -->|"ASK_USER"| Dashboard
    Dashboard -->|"Approve / Deny"| Core
```

Proxy, araç ve kaynak isteklerini hedef sunucuya iletmeden önce denetler; yanıt
içeriklerini Canary ve taint motorundan geçirir. SQLite denetim kararlarını ve
taint'li dosyalar için hash tabanlı provenance kayıtlarını saklar. Dashboard
yalnızca loopback arayüzünde dinler ve HITL isteklerini tarayıcıya taşır.

## Runtime Monitor

![IntentGuard IT Karar Destek Paneli](docs/dashboard.png)

IT Karar Destek Paneli; risk ve `STDIO`/`HTTP`/`SSE` transport rozetlerini, üç
satırlık Türkçe karar özetini, oturum zaman çizelgesini ve `SECRET_TAINT`
durumunda kilitli declassify seçeneğini gösterir.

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

Dashboard tarayıcıda `http://127.0.0.1:8765/?token=<dashboard-token>`
adresinde (kullanıcıya özel çalışma dizinindeki `dashboard.token` değeriyle)
kullanılabilir. Dashboard
portunu belirtmeden `intentguard wrap -- <komut>` çalıştırmak da mümkündür; bu
durumda `ASK_USER` istekleri terminal onayına gider. Terminal bulunamazsa istek
güvenli biçimde reddedilir. `npx` örneği için Node.js/npm kurulu olmalı ve
`npx` PATH üzerinde bulunmalıdır.

### VS Code MCP yapılandırması

`.vscode/mcp.json` içine aşağıdaki sunucu tanımını ekleyebilir veya depodaki
örneği kullanabilirsiniz. Önce `pip install intentguard-mcp` ile kurun ve
VS Code'un `intentguard` komutunu PATH üzerinden bulabildiğini doğrulayın:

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

Dashboard `127.0.0.1:8765` üzerinde dinler. Aynı portu kullanan sonraki `wrap`
veya `proxy` süreçleri, portta çalışan doğrulanmış bir IntentGuard dashboard'u
bulursa aynı `dashboard.token` ile ona istemci olarak bağlanır (kendi sunucusunu
başlatmaz ve kapanırken token dosyasını silmez); yalnızca bağlanmak için
`--dashboard-connect 8765` kullanılabilir.
Bu yapılandırma örneği Node.js üzerinden filesystem MCP sunucusunu başlatır;
npm paketini ilk çalıştırmada indirebilir. `intentguard` PATH'te değilse
`command: "python"` ve `"-m", "intentguard.cli"` biçimini kullanabilir; tek
seferlik çalıştırma için `uvx --from intentguard-mcp intentguard wrap ...`
seçeneği de vardır.

### Denetim, dışa aktarma, SIEM JSONL sink ve politika doğrulama

Son denetim kayıtlarını listeleyin, hash zincirini doğrulayın veya JSON/CSV
olarak dışa aktarın (`redact_sensitive_data` uygulanır; CSV çıktısında RFC 4180
biçimi ve `=`, `+`, `-`, `@`, `\t`, `\r` formül enjeksiyonu koruması bulunur):

```console
intentguard audit
intentguard audit --limit 50 --db .intentguard/audit.sqlite3
intentguard audit verify --db .intentguard/audit.sqlite3
intentguard audit export --db .intentguard/audit.sqlite3 --format json --decision DENY --limit 100
intentguard audit export --db .intentguard/audit.sqlite3 --format csv --server-name fetch --since 2026-11-30T00:00:00Z --output audit.csv
```

Kurumsal SIEM / log toplayıcılar için `wrap`, `proxy` ve `dashboard`
komutlarına `--audit-jsonl PATH` vererek her politika kararının ardından tek
satır yapılandırılmış ve maskelenmiş JSONL kaydı yazabilirsiniz (`0600` dosya
izinleri, `O_NOFOLLOW` ile sembolik bağ reddi; çalışma alanı içindeki sink yolu
`no_access_paths` ile ajan erişimine kapatılır):

```console
intentguard wrap --audit-jsonl .intentguard/siem.jsonl -- <mcp-server-komutu> [argümanlar...]
intentguard proxy --target https://mcp.example.com/mcp --audit-jsonl /var/log/intentguard/siem.jsonl
intentguard dashboard --port 8765 --audit-jsonl .intentguard/siem.jsonl
```

(`ASK_USER` kararları tarayıcıdaki Approve/Deny panelinde
bekler.)

Politika YAML dosyalarını başlatmadan önce doğrulayın ve tekil araç çağrıları için kuru çalıştırma (dry-run) kararı alın:

```console
intentguard policy check
intentguard policy check --policy path/to/custom-policy.yaml
intentguard policy explain --policy path/to/custom-policy.yaml --tool fetch --args '{"url":"https://api.github.com/repos"}' --state CLEAN --server-name github
intentguard policy explain --tool fetch --args '{"url":"https://api.github.com/repos"}' --state SECRET_TAINT --json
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

Varsayılan kurallar paket içindeki
[`intentguard/policies/default_policy.yaml`](src/intentguard/policies/default_policy.yaml)
dosyasından yüklenir; çalışma dizinindeki dosya otomatik seçilmez. `--policy`
ile açıkça belirtilen dosya kullanılabilir. `policies/**`, aktif `--policy`
dosyası, `.intentguard/**`, kullanıcıya özel token çalışma dizini ve aktif audit
veritabanı her durumda okuma ve yazmaya tamamen kapalıdır (`no_access_paths`).
`no_access_paths`, `protected_paths`, `sensitive_file_patterns`,
`untrusted_patterns`, `external_network_tools`, `allowed_domains`,
`per_server_overrides`, `risky_commands` ve yorumlayıcı
bayrakları ile `tool_pinning` davranışı buradan yapılandırılır. `PolicyConfig`
ve tüm alt yapılandırma modelleri (`tool_pinning`, `cross_server_taint`,
`shell_guard`, `secret_scanner`, `tool_guard`, `per_server_overrides`)
`extra="forbid"` ile doğrulanır; yanlış yazılan veya bilinmeyen anahtarlar
sessizce yok sayılmak yerine `intentguard policy check` ve yükleme sırasında
hata verir. Varsayılan politika:
- `no_access_paths` ile `policies/**`, aktif `--policy` dosyası,
  `.intentguard/**`, `~/.intentguard/run/**`, `**/dashboard.token`,
  `**/canary.salt`, `**/audit.sqlite3*` ile dinamik çalışma zamanı token dizinine
  ve aktif audit veritabanına tüm araçlardan (okuma, yazma, `resources/read`,
  `resources/subscribe` ve shell komutları dahil) erişimi `DENY` ile engeller;
  araç adı veya salt-okunur sezgisi (`readOnlyHint` dahil) bu yasağı aşamaz.
- `protected_paths` ile politika ve denetim dizinlerini (`policies/**`,
  `.intentguard/**` ve aktif `--policy` dosyası) ek katman olarak yazmaya karşı
  korur (hem okuma hem yazmayı yasaklayan `no_access_paths` ile ayrıdır).
- Hassas desenlerde `.env`, PEM/KEY, SSH/bulut kimlik bilgileri, `.netrc`,
  `.pgpass`, `*.tfvars`, `*.tfstate`, `**/.config/gh/hosts.yml`, `kubeconfig`,
  `*service-account*.json`, `.vault-token`, `*.kdbx`, `*.keystore`, `*.jks`,
  `.s3cfg`, `.boto`, `**/.gnupg/**` ve veritabanı dosyalarını (`.git/config`
  için ise gömülü URL kimlik bilgisi taramasıyla), güvenilmeyen desenlerde ise
  `untrusted`, `downloads`, `tmp`, `attachments` ve `external` yollarını kapsar.
- `secret_scanner` altında `enabled` (varsayılan `true`) ve `mark_taint`
  (varsayılan `false`) ayarları bulunur; PEM özel anahtarları ve `.git/config`
  kimlik bilgileri her durumda `SECRET_TAINT` işaretler, bilinen örnek
  değerler yok sayılır.
- `shell_guard` altında `secret_taint_mode` (`allowlist` | `denylist`,
  varsayılan `allowlist`), `secret_taint_unlisted` (`DENY` | `ASK_USER`,
  varsayılan `DENY`) ve `secret_taint_allowed_commands` (`ls`, `cat`, `head`,
  `tail`, `wc`, `grep`, `rg`, `sort`, `uniq`, `diff`, `pwd`, `echo`, `stat`,
  `file`, `find`, `git status`, `git diff`, `git log`, `git show`)
  yapılandırılabilir. Eski politika dosyaları bu yeni anahtarlar olmadan da
  geriye dönük uyumlu biçimde güvenli varsayılanlarla yüklenir.
- `tool_guard` altında:
  - `secret_taint_mode`: `denylist` (geriye dönük uyumlu varsayılan) veya
    `allowlist`. `allowlist` modunda `SECRET_TAINT` oturumunda yalnızca
    `secret_taint_allowed_tools` listesindeki yerel araçlara veya açıkça
    `readOnlyHint: true` + `openWorldHint: false` (ve `destructiveHint`
    olmayan) salt-okunur yerel araçlara izin verilir; diğer tüm araçlar
    `secret_taint_unlisted` (`DENY` veya `ASK_USER`, varsayılan `DENY`)
    kararını alır.
  - `respect_annotations` (varsayılan `true`): `tools/list` yanıtından
    sabitlenerek öğrenilen MCP `annotations` ipuçlarını karar motoruna taşır
    (şema drift'i durumunda sabitlenmiş güvenli olmayan ipuçları düşürülmez):
    - `openWorldHint: true` taşıyan araçlar `external_network_tools` listesinde
      olmasa bile dış ağ aracı sayılır (`CLEAN` → `ASK_USER`, taint'li → `DENY`,
      yanıtları `UNTRUSTED_INPUT` işaretler).
    - `destructiveHint: true` taşıyan araçlar `UNTRUSTED_INPUT` oturumunda
      `ASK_USER`, `SECRET_TAINT` oturumunda `DENY` alır.
    - `readOnlyHint: true` **ASLA** `no_access_paths`, `protected_paths`,
      çalışma alanı kaçışı, canary veya `shell_guard` kurallarını gevşetmez;
      `allowlist` modunda tek başına (açık `openWorldHint: false` olmadan)
      sessiz `ALLOW` sağlamaz.
- `allowed_domains` (varsayılan `[]`): Boş bırakıldığında mevcut dış ağ
  davranışı korunur. Doldurulduğunda, dış ağ araçları (`external_network_tools`
  veya `openWorldHint: true`) ve HTTP(S) `resources/read` isteklerindeki tüm
  URL host'ları doğrulanır (büyük/küçük harf duyarsız tam eşleşme veya
  `*.example.com` alt alan adı glob'u). Geçersiz URL, host eksikliği,
  `user:pass@` kimlik bilgisi veya liste dışı domain durumunda oturum `CLEAN`
  olsa bile `DENY` verilir. `UNTRUSTED_INPUT` ve `SECRET_TAINT` blokajları ile
  canary kontrolleri her zaman `allowed_domains`'ten önce uygulanır; izinli bir
  domain dahi kirli oturumda sızdırmaya açılmaz.
- `per_server_overrides` (varsayılan `{}`): `--server-name` ile eşleşen MCP
  sunucusuna özel kurallar tanımlar (`allowed_domains`, eklemeli
  `external_network_tools`, eklemeli `sensitive_file_patterns`, `tool_guard`
  ve `shell_guard`). Sunucu özelleştirmeleri **ASLA** `no_access_paths`,
  `protected_paths`, `deny_workspace_escape`, global `allowed_domains` veya
  `SECRET_TAINT` kilidini gevşetemez; yalnızca ek daraltma veya sunucuya özel
  allowlist uygular.
- `intentguard policy check [--policy PATH]` komutu YAML söz dizimini, şemayı
  (`extra="forbid"`) ve politika hijyen uyarılarını (`*token*` gibi aşırı geniş
  hassas desenler, boş `no_access_paths`, çakışan/etkisiz `allowed_domains`
  kalıpları) denetler; `intentguard policy explain` ise hiçbir MCP sunucusu veya
  ağ çağrısı başlatmadan belirtilen taint durumu için deterministik kuru
  çalıştırma kararı (`--json` destekli) üretir.

Yayın paketinde varsayılan politikanın kopyası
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

Dashboard yalnızca `127.0.0.1` üzerinde dinler; hem dashboard hem de HTTP
proxy `is_allowed_host_header` üzerinden `Host` başlığında yalnızca `127.0.0.1`
ve `localhost` değerlerini (isteğe bağlı portla) kabul eder, geçersiz `Host`
başlıklarına `403` döner. Dashboard token'ı çalışma alanı dışındaki kullanıcıya
özel çalışma dizinine yazılır (Linux/macOS:
`$XDG_RUNTIME_DIR/intentguard/<workspace-hash>/dashboard.token` veya
`~/.intentguard/run/<workspace-hash>/dashboard.token`, dizin `0700` ve dosya
`0600` izinleriyle; Windows'ta kullanıcı profil dizini altında), her dashboard
başlangıcında yenilenir ve `DashboardServer.stop()` çağrıldığında yalnızca sahip olduğu token eşleşiyorsa
diskten silinir. Birden fazla `wrap`/`proxy` süreci aynı dashboard portunu
paylaşırken ikincil süreçler önce `http://127.0.0.1:<port>/api/state` ucunu
tokensiz yoklayıp IntentGuard kimlik doğrulaması istediğini doğrular (HTTP
yönlendirmeleri ve sistem vekili devre dışıdır; yetkisiz/yabancı bir servise
token gönderilmez), ardından `dashboard.token` ile `200` yanıtını doğrulayarak
`POST /api/events` ve HITL onay uçlarına bağlanır; ikincil süreçler kapandığında
ortak `dashboard.token` dosyasına dokunmaz. Ana sayfa, tüm `GET`/`POST /api/*` uçları
(`/api/state`, `/api/events`, `/api/audit`, `/api/audit/export`, `/api/approvals`, karar ve bekleme
uçları) ile `/ws` WebSocket bağlantısı token doğrulaması (`Authorization: Bearer`
veya `X-IntentGuard-Token`; sabit zamanlı `hmac.compare_digest` karşılaştırması)
gerektirir. Karar API'si ayrıca `Origin` denetimi yapar ve her onay kararını
onaylanan çağrının (`session_id` + araç adı + kanonik argümanlar) SHA-256
özetine (`request_hash`) bağlar; hem `POST /api/approvals/{id}/decision` hem de
`GET /api/approvals/{id}/wait` uçları eşleşen `request_hash` parametresini
zorunlu kılar, bu nedenle başka bir çağrı aynı `approval_id` ile onaylanamaz.
Token'ı paylaşmayın. Audit veritabanı varsayılan olarak çalışma alanındaki
`.intentguard/audit.sqlite3` konumuna yazılır.

Güvenlik açığı bildirimi, desteklenen sürümler ve tehdit modeli özeti için
[`SECURITY.md`](SECURITY.md) dosyasına bakın.

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile dağıtılır.
