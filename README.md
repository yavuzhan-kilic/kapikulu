# Kapıkulu

Windows (WinDivert) ve Linux (nftables + NFQUEUE) için yerel çalışan bir DPI (Deep Packet Inspection) atlatma aracı.
VPN veya proxy kullanmaz. Bilgisayarınızdan çıkan ve bilgisayarınıza gelen paketleri yerinde değiştirerek
ISS'lerin HTTP `Host` ve TLS SNI'ye bakarak yaptığı engellemeleri atlatmayı dener.

Bilinen DPI atlatma tekniklerini uygular. Kod sıfırdan Rust ile yazıldı.

> **Önemli:** DPI atlatma ISS'ye, kullanılan DPI cihazına ve zamana göre değişir.
> Hiçbir profilin her yerde çalışacağı garanti edilemez. Aşağıdaki değerler başlangıç noktasıdır.
> Bu araç trafiğinizi şifrelemez ve gizlemez; yalnızca DPI'ın alan adını okumasını zorlaştırır.

> **Deneme aşamasında:** `--preset turkey` şimdilik sadece birkaç farklı ağda denendi.
> Windows servisi henüz az test edildi. Sorunları GitHub Issues'a `-v` günlüğüyle bildirin.

> **Kullanmadan önce [Sorumluluk reddi](#sorumluluk-reddi) bölümünü okuyun.** Yazılımın kullanımından ve
> yasalara uygunluğundan kullanıcı sorumludur.

## İçindekiler

- [Gereksinimler](#gereksinimler)
- [WinDivert dosyaları](#windivert-dosyaları)
- [Derleme](#derleme)
- [Tepsi uygulaması (en kolayı)](#tepsi-uygulaması-en-kolayı)
- [Kullanım](#kullanım)
- [Profiller](#profiller)
- [Tüm seçenekler](#tüm-seçenekler)
- [Teknikler nasıl çalışır](#teknikler-nasıl-çalışır)
- [Windows servisi](#windows-servisi)
- [Linux (Ubuntu)](#linux-ubuntu)
- [Sorun giderme](#sorun-giderme)
- [Geliştirme](#geliştirme)
- [Sorumluluk reddi](#sorumluluk-reddi)
- [Lisans notları](#lisans-notları)

## Gereksinimler

- Windows 10 veya 11, 64 bit
- Yönetici yetkisi. Exe'ye `requireAdministrator` manifesti gömülüdür, ayrıca yetki çalışma anında da denetlenir.
- WinDivert 2.2.x (`WinDivert.dll` + `WinDivert64.sys`)
- Derlemek için: Rust (MSVC araç zinciri, `x86_64-pc-windows-msvc`)

## WinDivert dosyaları

Kapıkulu, WinDivert'i **çalışma anında** yükler. Derleme için WinDivert gerekmez, ama exe'nin çalışması için
iki dosya exe ile **aynı klasörde** olmalıdır:

| Dosya | Açıklama |
|---|---|
| `WinDivert.dll` | Kullanıcı modu kütüphanesi |
| `WinDivert64.sys` | İmzalı çekirdek sürücüsü |

1. <https://github.com/basil00/WinDivert/releases> adresinden **WinDivert 2.2.2** sürümünü indirin (`WinDivert-2.2.2-A.zip`).
2. Zip'in içindeki `x64` klasöründen `WinDivert.dll` ve `WinDivert64.sys` dosyalarını alın.
3. Bu iki dosyayı proje içinde `vendor/windivert/x64/` klasörüne koyun.
   `cargo build` bunları otomatik olarak `target/debug/` veya `target/release/` altına, exe'nin yanına kopyalar.
   - Dosyalar başka bir yerdeyse `WINDIVERT_PATH` ortam değişkeniyle o klasörü gösterebilirsiniz.
   - Hazır bir exe kullanıyorsanız iki dosyayı doğrudan `kapikulu.exe` ile aynı klasöre koymanız yeterli.

> **Windows Defender uyarısı:** Bazı antivirüs yazılımları ve Windows Defender, WinDivert'i
> "HackTool" veya "istenmeyebilecek uygulama (PUA)" olarak işaretler. Sebebi, WinDivert'in paketleri
> yakalayıp değiştirebilen bir sürücü olmasıdır. Zip'i yalnızca **resmi GitHub sürüm sayfasından** indirin.
> Engellenirse karar sizin: Defender'da yalnızca bu klasör için bir istisna tanımlayabilirsiniz.
>
> İzin vermeye karar verirseniz, **yönetici PowerShell'de**:
>
> ```powershell
> # 1) Yalnızca WinDivert dosyalarının duracağı klasörlere istisna ekleyin
> Add-MpPreference -ExclusionPath "C:\yol\kapikulu\vendor\windivert"
> Add-MpPreference -ExclusionPath "C:\yol\kapikulu\target"
> # 2) Zip'i tekrar indirip açın ve x64 dosyalarını vendor\windivert\x64\ içine koyun
> # 3) Sürücü imzasını doğrulayın: Status "Valid" olmalı
> Get-AuthenticodeSignature .\vendor\windivert\x64\WinDivert64.sys | Format-List Status, SignerCertificate
> ```
>
> Defender dosyayı karantinaya aldıysa, istisna eklemek yerine *Windows Güvenlik → Virüs ve tehdit koruması →
> Koruma geçmişi* bölümünden ilgili kaydı seçip **Eylemler → Cihazda izin ver** de diyebilirsiniz.
> İstisnaları kaldırmak için: `Remove-MpPreference -ExclusionPath "<aynı yol>"`.

## Derleme

```powershell
cargo build --release
```

Çıktı: `target\release\kapikulu.exe` (komut satırı) ve `target\release\kapikulu-tray.exe` (tepsi uygulaması).
Tepsi uygulaması olmadan derlemek için: `cargo build --release --no-default-features`. WinDivert dosyaları `vendor/windivert/x64/` altındaysa yanına kopyalanır.
Release derlemesinde bu dosyalar eksikse uyarı gösterilir.

Visual C++ çalışma zamanı exe'nin içine gömülür (`.cargo/config.toml`), hedef bilgisayara ayrıca kurmak gerekmez.
`RUSTFLAGS` ortam değişkeni bu ayarı ezer; kullanıyorsanız içine `-C target-feature=+crt-static` ekleyin.

Dağıtılacak zip'i hazırlamak için derledikten sonra:

```powershell
powershell -ExecutionPolicy Bypass -File dist\zip-yap.ps1
```

Betik dosyaları kontrol edip `target\Kapikulu.zip` dosyasını oluşturur. CI da aynı betikle her derlemede bir zip hazırlar.

## Tepsi uygulaması (en kolayı)

### Kurulum

1. Zip'i bir klasöre çıkarın ve `kapikulu-tray.exe` dosyasına çift tıklayın. Yönetici izni sorusuna **Evet** deyin.
2. Kurulum sihirbazı açılır. İsterseniz masaüstü kısayolunu ve "Windows açılınca başlat" seçeneğini
   değiştirip **Kur**'a basın.
3. Kurulum şunları yapar:
   - dosyaları `C:\Program Files\Kapikulu` klasörüne kopyalar
   - Başlat menüsüne (isterseniz masaüstüne de) "Kapıkulu" kısayolu ekler
   - programı Windows Ayarları → **Uygulamalar** listesine kaydeder
4. Son sayfada **Bitir**'e basın. "Kapıkulu'yu şimdi başlat" işaretliyse kurulu kopya başlar.

   Zip'i ve çıkardığınız klasörü artık silebilirsiniz.

Kurmadan denemek için sihirbazın ilk sayfasında **Kurmadan çalıştır**'a basın; program o seferlik kurulmadan
çalışır. Komut satırı argümanıyla açılan exe (ör. `kapikulu-tray.exe -9`) sihirbazı açmaz.

**Güncelleme:** Yeni sürümün `kapikulu-tray.exe` dosyasına çift tıklayın, sihirbazda **Güncelle**'ye basın.
Çalışan eski sürüm kapatılır, dosyalar değiştirilir. Windows servisi çalışıyorsa bu sırada durdurulup sonra yeniden
başlatılır. Dosyalardan biri kullanımdaysa hiçbiri değiştirilmez. Masaüstü kısayolu ve otomatik başlatma ayarı mevcut
durumuyla gelir.

**Kaldırma:** Windows Ayarları → Uygulamalar → Kapıkulu → **Kaldır**. Program,
kısayollar, otomatik başlatma görevi, varsa servis, WinDivert sürücüsü ve kurulum klasörü silinir.

> **Neden Program Files?** Kapıkulu yönetici yetkisiyle çalışır. Otomatik başlatılan exe herkesin yazabildiği bir
> klasörde (ör. İndirilenler) dursaydı, yönetici olmayan bir zararlı program onu değiştirip bir sonraki açılışta
> yönetici yetkisi kazanabilirdi. Bu yüzden "Windows ile başlat" ve servis kurulumu yalnızca kurulu kopyada çalışır.

### Kullanım

Siyah pencere açılmaz. Saatin yanında yeşil bir kapı simgesi belirir. Simge gizli simgeler okunun (`^`) altında
olabilir; sürükleyip görev çubuğuna bırakabilirsiniz.

- **Yeşil simge:** Kapıkulu etkin. **Gri simge:** Kapıkulu durduruldu.
- Simgeye tıklayınca Kapıkulu penceresi açılır: açma/kapama, profil, hotspot modu, Windows ile başlatma, bağlantı testi
  ve günlük. Pencereyi kapatmak Kapıkulu'yu durdurmaz, simge saatin yanında kalır. Kısayoldan açınca pencere de gelir,
  bilgisayar açılınca sadece simge gelir. Pencere Windows'un açık/koyu temasına uyar.
- Aynı seçenekler simgeye sağ tıklayınca açılan menüde de var:
  - **Etkin:** Kapıkulu'yu açar veya kapatır.
  - **Ayar:** Türkiye (önerilen), Hafif veya Güçlü profilini seçer (bkz. [Profiller](#profiller)).
    Seçim `HKLM\SOFTWARE\Kapikulu` altına kaydedilir, sonraki açılışta da kullanılır.
  - **Hotspot modu:** Telefonun hotspot'una bağlıyken paketlerin TTL'ini telefonunkilerle aynı yapar
    (bkz. [Hotspot modu](#hotspot-modu)). Seçim hatırlanır.
  - **Bağlantımı test et:** Önce Kapıkulu kapalıyken, sonra her profille birkaç saniye çalışarak google, youtube,
    github, wikipedia ve discord'a bağlanmayı dener. En çok siteyi açan profili seçip kaydeder. Test yarım dakika
    kadar sürer; bu sırada bağlantı birkaç kez kısa süre kesilebilir.
  - **Yeni sürümü indir:** Yeni sürüm çıktıysa görünür, GitHub'daki sürüm sayfasını açar.
  - **Windows ile başlat:** Oturum açınca otomatik başlatır. Görev Zamanlayıcı'ya `Kapikulu` adlı bir görev
    ekler; görev her seferinde yönetici izni sormaz. Kurulmamış kopyada bunun yerine **Bilgisayara kur...** görünür.
  - **Günlüğü aç:** `kapikulu-tray.log` dosyasını açar.
  - **Çıkış:** Kapıkulu'yu kapatır.
- Argüman verilmezse menüden seçilen profille (ilk açılışta `--preset turkey`) çalışır. Başka ayar için
  `kapikulu.exe` ile aynı seçenekleri verebilirsiniz. Bir kısayolun "Hedef" alanına yazabilirsiniz, örneğin:
  `kapikulu-tray.exe -9 -v`. Bu durumda menüdeki **Ayar**, **Hotspot modu** ve **Bağlantımı test et** kapalı olur.
  "Windows ile başlat" açılırken o anki seçenekler kaydedilir (kara liste yolu tam yola çevrilir).
- Açılıştan 15 saniye sonra `api.github.com`'a bir istek atıp yeni sürüm olup olmadığına bakar (ağ yoksa
  5 dakikada bir tekrar dener). Yeni sürüm varsa bildirim gösterir; kendiliğinden bir şey indirmez veya kurmaz.
- Wi-Fi'ye bağlanınca, ethernet takılıp çıkarılınca DNS önbelleğini ve DoH bağlantılarını kendiliğinden yeniler.
  Kapıkulu ağdan önce başladığında (bilgisayar yeni açılmışken) internetin gelmemesi sorununu bu çözer.
- Günlük her açılışta yeniden başlar; bir önceki oturumunki `kapikulu-tray.old.log` olarak saklanır.
- Başlarken Windows DNS önbelleğini temizler (`ipconfig /flushdns`). Önbellekte kalan ISS'nin sahte DNS cevapları
  yüzünden uygulamalar engel sayfasına gitmez.
- Aynı anda yalnızca bir Kapıkulu çalışır: tepsi uygulaması, servis ya da `kapikulu.exe`. İkincisi "zaten çalışıyor"
  deyip başlamaz, yoksa paketler iki kez işlenirdi.

## Kullanım

Komut istemini veya PowerShell'i **Yönetici olarak çalıştır** ile açın:

```powershell
# Varsayılan (--preset turkey ile aynı)
kapikulu.exe

# Türkiye profili + ayrıntılı günlük
kapikulu.exe --preset turkey -v

# Yalnızca listedeki sitelere uygula
kapikulu.exe --preset turkey --blacklist engelli.txt

# Kendi kombinasyonunuz: ClientHello'yu SNI ortasından böl, ters sırada gönder,
# TTL 5 ile sahte paket gönder
kapikulu.exe --https-frag 2 --split-at-sni --reverse-frag --set-ttl 5

# DNS'i başka bir sunucuya ve porta yönlendir
kapikulu.exe -9 --dns-addr 77.88.8.8 --dns-port 1253 --dnsv6-addr 2a02:6b8::feed:0ff --dnsv6-port 1253

# Oluşturulan WinDivert filtresini görüp çık
kapikulu.exe --preset turkey --print-filter
```

Durdurmak için **Ctrl+C**. Kapatırken yeni paket yakalama durur, kuyrukta bekleyen paketler geri gönderilir,
ardından WinDivert tutamacı kapatılır. Takılı paket kalmaz.

### Profil ve bayrak birleştirme

- Hiçbir teknik bayrağı verilmezse **`--preset turkey`** kullanılır.
- Bir profil verildiğinde, ayrıca verdiğiniz bayraklar profile **eklenir**. Sayısal değerlerde
  (`--https-frag`, `--set-ttl`, DNS adresi gibi) sizin verdiğiniz değer profilinkinin yerine geçer.
- Profil vermeden tek bir teknik bayrağı verirseniz (ör. `--https-frag 2`), yalnızca verdiğiniz teknikler
  çalışır.
- Profiller birbirini dışlar: `-1 -2` veya `-9 --preset turkey` hata verir.

### Kara liste dosyası

Her satıra bir alan adı yazılır. Alt alan adları otomatik olarak kapsanır
(`ornek.com` satırı `www.ornek.com` ve `a.b.ornek.com` adreslerini de kapsar).

```text
# yorum satırı
ornek.com
*.baska-ornek.org        # "*." ve baştaki "." yok sayılır
https://site.net/yol     # şema ve yol kısmı atılır
```

`--blacklist` birden çok kez verilebilir. Kara liste kullanıldığında Host veya SNI bulunamayan paketlere
teknik uygulanmaz. Tek istisna: tarayıcının ilk TLS mesajı iki pakete bölünmüş ve site adı ikinciye kalmışsa hangi site
olduğu bilinemez, teknik yine de uygulanır. DNS yönlendirme ve QUIC engelleme kara listeden bağımsız çalışır.

## Profiller

| Profil | Ayarlar |
|---|---|
| `-1` | `-p -r -s --http-frag 2 --https-frag 2` |
| `-2` | `-p -r -s --http-frag 2 --https-frag 40` |
| `-3` | `-p -r -s --https-frag 40` |
| `-4` | `-p -r -s` (yalnızca HTTP) |
| `-5` | `-p --http-frag 2 --https-frag 2 --auto-ttl --reverse-frag` |
| `-6` | `-p --http-frag 2 --https-frag 2 --wrong-seq --reverse-frag` |
| `-7` | `-p --http-frag 2 --https-frag 2 --wrong-chksum --reverse-frag` |
| `-8` | `-p --http-frag 2 --https-frag 2 --wrong-seq --wrong-chksum --reverse-frag` |
| `-9` | `-8` ile aynı + `--block-quic` |
| `--preset turkey` | aşağıya bakın (**varsayılan**) |
| `--preset hafif` | `turkey` ile aynı, ama sahte paket yok (`--auto-ttl` ve `--set-ttl` kapalı) |
| `--preset guclu` | `turkey` + `--wrong-seq` |

`--wrong-chksum` kullanan profiller (`-7`, `-8`, `-9`) bazı ağlarda, mesela telefon hotspot'unda, bütün HTTPS
bağlantılarını bozabilir. Yoldaki NAT checksum'ı yeniden hesaplayınca sahte paket sunucuya varıyor ve sunucu
bağlantıyı kesiyor.

### `--preset turkey`

| Ayar | Değer | Neden |
|---|---|---|
| `-p` | açık | Enjekte edilen sahte 302/RST'leri düşürür |
| `--http-frag` | 2 | HTTP isteğini Host başlığından önce böler |
| `--https-frag` + `--split-at-sni` | 2 / SNI ortası | DPI hiçbir parçada alan adının tamamını göremez. SNI bulunamazsa 2. bayttan bölünür |
| `--reverse-frag` | açık | Önce ikinci parça gönderilir. Bazı DPI'lar sırasız gelen parçaları birleştirmez |
| `-r -s` | açık | `Host:` → `hoSt:`, `Host:` sonrasındaki boşluk kaldırılır |
| `--auto-ttl` | delta 2, min 3, max 10 | Sahte paketin DPI'a ulaşması, sunucuya ulaşmaması için |
| `--set-ttl` | 5 | Auto-TTL tahmini yapılamazsa (SYN-ACK görülmediyse) kullanılır |
| `--block-quic` | açık | Tarayıcı HTTP/3 yerine TCP kullanır, teknikler uygulanabilir |
| `--doh` | açık | Windows'un DNS sorguları HTTPS üzerinden Cloudflare'e (`1.1.1.1`), o olmazsa Google'a (`8.8.8.8`) sorulur. Cevap, asıl DNS sunucusundan geliyormuş gibi geri verilir. ISS sorguyu ne görebilir ne değiştirebilir. Yerel IPv6 DNS'e (`fe80::`, ör. telefon hotspot'u) giden sorgular da böyle cevaplanır |
| `--dns-addr` / `--dns-port` | `77.88.8.8:1253` | DoH'a ulaşılamazsa yedek: Yandex DNS'in standart dışı portu. ISS'nin 53. porttaki DNS'e müdahalesini atlatır |
| `--dnsv6-addr` / `--dnsv6-port` | `[2a02:6b8::feed:0ff]:1253` | Aynısının IPv6 karşılığı |

Bu değerler, Türkiye'de DPI atlatma araçlarıyla yaygın olarak kullanılan ayarlardan esinlenmiştir.
**Çalışacağı garanti edilmez.** ISS'ler yöntemlerini değiştirir, Yandex de 1253 portunu kapatabilir.
DoH sunucusuna 30 saniyede bir yeniden denenir; arada sorgular yedek DNS'e gider. Yedek DNS de cevap
vermiyorsa (bazı ağlar dış DNS'i tamamen engeller) sorgular 60 saniye boyunca ağın kendi DNS'ine
bırakılır. Böyle bir ağda engelli sitelerin adı yanlış çözülebilir, ama internet gitmez. DoH'u tamamen kapatmak
için `--no-doh`.
DNS sunucusunu başka bir sunucuyla değiştirmek için `--preset turkey --dns-addr <IP> --dns-port <port>` kullanın.

## Tüm seçenekler

`kapikulu.exe --help` çıktısının özeti:

| Seçenek | Açıklama |
|---|---|
| `-p`, `--passive` | DPI'ın enjekte ettiği sahte 302 yönlendirme ve RST paketlerini düşür |
| `--http-frag N` | HTTP isteğinin ilk paketini N. bayttan böl |
| `--https-frag N` | TLS ClientHello'yu N. bayttan böl |
| `--split-at-sni` | ClientHello'yu SNI'nin ortasından böl |
| `--reverse-frag` | Parçaları ters sırada gönder |
| `-r`, `--host-replace` | `Host:` → `hoSt:` |
| `-m`, `--host-mixcase` | Host değerinin harflerini karıştır (`eNgElLi.cOm`) |
| `-s`, `--host-remove-space` | `Host: x` → `Host:x ` (boşluk değerin sonuna taşınır) |
| `-a`, `--additional-space` | `GET /` → `GET  /` (boşluk `Host:` sonrasından alınır) |
| `--set-ttl N` | TTL=N olan sahte paket gönder |
| `--auto-ttl` | Sahte paket TTL'ini otomatik tahmin et |
| `--auto-ttl-delta N`, `--min-ttl N`, `--max-ttl N` | Auto-TTL ayarları (varsayılan 2 / 3 / 10) |
| `--wrong-chksum` | Bozuk TCP checksum'lı sahte paket gönder |
| `--wrong-seq` | Yanlış sequence numaralı sahte paket gönder |
| `-q`, `--block-quic` | Giden UDP 443 (QUIC) trafiğini engelle |
| `--doh` | DNS sorgularını HTTPS üzerinden (DoH) sor |
| `--no-doh` | Profildeki DoH'u kapat (DoH sunucularını engelleyen ağlar için) |
| `--dns-addr IP`, `--dns-port P` | IPv4 DNS yönlendirme (`--doh` ile birlikte verilirse DoH'un yedeği) |
| `--dnsv6-addr IP`, `--dnsv6-port P` | IPv6 DNS yönlendirme |
| `--hotspot` | Çıkan paketlerin TTL'ini 65 yap (bkz. [Hotspot modu](#hotspot-modu)) |
| `--preset turkey\|hafif\|guclu` | Hazır ayar (bkz. [Profiller](#profiller)) |
| `--blacklist DOSYA` | Yalnızca listedeki alan adlarına uygula |
| `-v`, `--verbose` | Hangi pakete hangi tekniğin uygulandığını yazdır |
| `--print-filter` | WinDivert filtresini yazdır ve çık |

Not: Yardım metni Türkçedir, ancak clap'in bazı ayrıştırma hata mesajları İngilizce kalabilir.

## Hotspot modu

Telefonun kendi paketleri 64 TTL ile çıkar. Hotspot'a bağlı bilgisayarın paketleri telefondan geçerken TTL'i bir azalır:
Windows'ta 127, Linux'ta 63 olur ve hotspot kullanıldığı buradan anlaşılabilir. Hotspot modu TTL'i 65 yapar, paketler
telefondan 64 olarak çıkar. Varsayılan olarak kapalıdır; tepsi menüsünden, Linux arayüzünden ya da `--hotspot` ile açılır.

- Kullandığınız internet yine paketinizden düşer.
- **İşe yarayacağı garanti edilmez.** Hotspot başka yollarla da anlaşılabilir. Hattınızın hotspot koşullarına bakın.
- Windows'ta sistemin varsayılan TTL'i değiştirilir, Kapıkulu kapanınca eski değer geri konur. Paketler tek tek
  işlenmediği için hızı etkilemez. Açtıktan sonra hotspot'a yeniden bağlanın; eski bağlantılar eski değerle sürebilir.
- Linux'ta Kapıkulu'nun nftables tablosuna kural eklenir, tabloyla birlikte silinir.
- Sahte paketlerin TTL'i değişmez.
- Windows'ta telefon IPv6 için kendi TTL değerini bildirirse o değer geçerli olur; mod o zaman sadece IPv4'te çalışır.

## Teknikler nasıl çalışır

- **TCP parçalama:** İlk veri paketi iki TCP segmentine bölünür. İkinci segmentin sequence numarası buna göre
  ayarlanır. Sunucu segmentleri TCP katmanında birleştirir. Segmentleri birleştirmeyen DPI ise alan adını tek
  parça hâlinde göremez.
- **Host oynamaları:** HTTP sunucuları başlık adlarında büyük/küçük harf ayrımı yapmaz ve boşlukları tolere eder.
  Basit DPI'lar ise tam olarak `Host: ` dizesini arar. Tüm değişiklikler paket uzunluğunu korur, çünkü uzunluk
  değişirse sonraki segmentlerin sequence numaraları kayar.
- **Sahte paket:** Gerçek istekten hemen önce, aynı bağlantı üzerinden `www.w3.org` adresine yapılmış gibi
  görünen bir istek gönderilir. Düşük TTL, bozuk checksum veya yanlış sequence nedeniyle sunucu bu paketi
  almaz ya da yok sayar. DPI ise paketi görür ve bağlantıyı "zararsız" olarak işaretleyebilir.
- **Auto-TTL:** Sunucunun SYN-ACK paketindeki TTL'den sunucuya olan hop sayısı tahmin edilir.
  Başlangıç TTL'i 64, 128 veya 255 olarak varsayılır. Sahte paket `hop - delta` TTL ile gönderilir ve
  sonuç `--max-ttl` değeriyle kırpılır. Hesaplanan TTL `--min-ttl` değerinden küçükse (sunucu çok yakınsa)
  TTL'li sahte paket gönderilmez.
- **Pasif DPI engelleme:** Port 80/443'ten gelen RST veya `HTTP/1.x 302` paketleri şu durumlarda düşürülür:
  1. TTL'i, aynı bağlantının SYN-ACK'indeki TTL'den 2'den fazla farklıysa (paket yoldaki bir cihazdan geliyordur).
  2. Yalnızca 302 için: IPv4 ID değeri `0x0000–0x000F` aralığındaysa (DPI cihazları sahte yönlendirme sayfasını
     sık sık küçük ID ile basar). TTL'i SYN-ACK'inkiyle birebir aynı olan 302 gerçek sayılır, düşürülmez. RST'lerde bu kural kullanılmaz, çünkü Linux sunucular gerçek RST'leri de ID 0 ile gönderir.

  Yanlış pozitif olursa gerçek bir RST düşer ve bağlantı zaman aşımıyla kapanır.
- **DNS yönlendirme:** Giden UDP/53 sorgularının hedefi verdiğiniz sunucuya/porta çevrilir. Gelen yanıtın kaynağı
  özgün adrese geri yazılır. Eşleme (istemci adresi, port, DNS işlem kimliği) anahtarıyla, 30 saniye zaman
  aşımlı, thread-safe bir tabloda tutulur. TCP/53 bağlantıları da aynı sunucuya yönlendirilir (DoH açık olsa bile),
  ama önce sunucu yoklanır; TCP ile cevap vermiyorsa bağlantılar ağın kendi DNS'inde kalır. Loopback adresleri (127.0.0.1, ::1) desteklenmez.
- **DoH:** Giden UDP/53 sorgusu düşürülür ve 4 işçi thread'inden birine verilir. İşçi sorguyu Windows'un WinHTTP'si
  ile `https://1.1.1.1/dns-query` adresine (RFC 8484) gönderir; sertifikayı Windows doğrular. Gelen cevap, asıl DNS
  sunucusundan gelmiş gibi bir UDP paketine sarılıp uygulamaya geri enjekte edilir. Sunucuya IP adresiyle
  bağlanıldığı için DoH'un kendisi için DNS sorgusu gerekmez. Paket döngüsü cevabı hiç beklemez.
- **WinDivert filtresi** yalnızca etkin özelliklerin ihtiyaç duyduğu trafiği yakalar. Örneğin TLS için yalnızca
  ilk baytı `0x16` (TLS handshake) olan segmentler kullanıcı alanına gelir. Bilmek için: `--print-filter`.
- Bozuk veya tanınmayan her paket olduğu gibi geçirilir. Ayrıştırıcılar her uzunluk/sınır kontrolünü yapar.
  Yine de beklenmedik bir hata olursa paket değiştirilmeden gönderilir.

## Windows servisi

Servis yalnızca **kurulu** `kapikulu.exe` ile kurulabilir (bkz. [Tepsi uygulaması](#tepsi-uygulaması-en-kolayı)).
Yönetici komut isteminde:

```powershell
cd "C:\Program Files\Kapikulu"

# Kur ve başlat (açılışta otomatik başlar; çökerse ya da hata verirse 5 sn, 30 sn, sonra 5 dk arayla yeniden dener)
kapikulu.exe service install --preset turkey

# Kara listeyle (yol otomatik olarak mutlak yola çevrilir)
kapikulu.exe service install --preset turkey --blacklist C:\kapikulu\engelli.txt

kapikulu.exe service stop
kapikulu.exe service start

# Durdur ve kaldır
kapikulu.exe service uninstall
```

- Servis adı `Kapikulu`, görünen ad "Kapıkulu DPI Atlatma". `services.msc` içinden de yönetilebilir.
- Günlük dosyası exe'nin yanındaki `kapikulu.log`. Her başlangıçta sıfırlanır. Ayrıntılı günlük için kurulumda `-v` ekleyin.
- Ayarları değiştirmek için: `service uninstall`, ardından yeni seçeneklerle `service install`.

### Tamamen kaldırma

1. Windows Ayarları → Uygulamalar → Kapıkulu → **Kaldır** (servisi de kaldırır). Sadece servisi kaldırmak için:
   `kapikulu.exe service uninstall`
2. Kaldırırken WinDivert sürücüsü de durdurulur. Kurmadan çalıştırdıysanız sürücü bilgisayar yeniden başlayınca
   kendiliğinden gider; beklemek istemezseniz: `sc stop WinDivert`.

## Linux (Ubuntu)

> **Deneme aşamasında:** Linux sürümü yeni. Sorun olursa `sudo kapikulu -v` çıktısıyla bildirin.

Teknikler (bölme, sahte paket, auto-TTL, pasif engelleme) Windows'takiyle aynı koddan çalışır. Farklı olan,
paketlerin sistemden nasıl alındığı:

| | Windows | Linux |
|---|---|---|
| Paket yakalama | WinDivert sürücüsü | nftables kuralları (`inet kapikulu` tablosu) paketleri NFQUEUE 200 ile Kapıkulu'ya yollar |
| Değiştirilen paketleri gönderme | WinDivert | Asıl paket düşürülür, parçalar raw socket ile gönderilir. Bu paketler işaretlidir (`mark 0x20000000`), tekrar yakalanmaz |
| QUIC engeli | Paket döngüsünde | Doğrudan nftables: `udp dport 443 drop` |
| DNS yönlendirme (Yandex 1253) | Paket döngüsünde | nftables `dnat` kuralı (127.0.0.53'teki yerel resolved'a dokunmaz) |
| Şifreli DNS (`--doh`) | DNS over HTTPS (enjeksiyon) | systemd-resolved'a DNS over TLS ayarı (`/run/systemd/resolved.conf.d/kapikulu.conf`) |
| Arayüz | Pencere ve tepsi simgesi | GTK 4 penceresi (uygulama menüsünde "Kapıkulu") |
| Açılışta başlatma | Görev Zamanlayıcı / Windows servisi | systemd servisi |

Kapıkulu kapanınca nftables tablosu ve resolved ayarı silinir. Beklenmedik şekilde ölse bile kurallarda
`bypass` olduğu için paketler takılmaz; resolved ayarı `/run` altında olduğu için yeniden başlatınca kendiliğinden gider.

**DNS engelliyse:** Bazı ağlar dış DNS sunucularını tamamen engeller. Kapıkulu bu yüzden ağın kendi DNS'iyle başlar,
şifreli DNS'i ve yönlendirmeyi yoklar, sadece cevap verenleri açar. Çalışan yol sonradan bozulursa ya da başka bir ağa
geçilirse yeniden yoklar. Hiçbiri çalışmıyorsa ağın kendi DNS'i kullanılır: engelli sitelerin adı yanlış çözülebilir, ama
internet gitmez.

### Kurulum

Gereken: Ubuntu 22.04 veya üstü (ya da nftables ve systemd olan başka bir dağıtım).

```bash
# Rust yoksa
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

git clone https://github.com/yavuzhan-kilic/kapikulu
cd kapikulu

# .deb paketi oluştur ve kur (exe /usr/bin/kapikulu olur)
cargo install cargo-deb
cargo deb
sudo apt install ./target/debian/kapikulu_*.deb
```

### Arayüz

Uygulama menüsünden **Kapıkulu**'yu açın (ya da `kapikulu-gui`). Açma/kapama, profil, şifreli DNS, hotspot modu, açılışta başlatma ve
günlük tek pencerede. Pencere yönetici olarak çalışmaz; değişiklik yaparken sistem şifrenizi sorar. Pencereyi kapatmak
Kapıkulu'yu durdurmaz, arka planda servis olarak çalışmaya devam eder.

**Kablolu ağa otomatik bağlan:** Bazı ağlarda ve kurulumlarda kablo "bağlı" görünür ama bilgisayar ağdan adres
istemediği için internet olmaz. Bu anahtar, adresi ağdan (DHCP) alan ve açılışta kendiliğinden seçilen bir NetworkManager
profili ("Kapıkulu kablolu") ekler. Kapıkulu'nun açık olması gerekmez. Kapatınca profil silinir, eski profile dönülür.
Paket kaldırılınca internet kesilmesin diye profil yerinde kalır; silmek için: `nmcli connection delete "Kapıkulu kablolu"`.

Arayüz gerekmiyorsa (ör. sunucu) `sudo apt install --no-install-recommends ./kapikulu_*.deb` ile kurun.

### Komut satırı

```bash
# Önce kuralları görmek isterseniz (sudo ile nft'ye doğrulatır)
sudo kapikulu --print-filter

# Çalıştır (Ctrl+C ile durur)
sudo kapikulu
sudo kapikulu --preset hafif -v

# Açılışta otomatik başlasın
sudo kapikulu service install --preset turkey
journalctl -u kapikulu -f      # günlük
sudo kapikulu service stop
sudo kapikulu service start
sudo kapikulu service autostart off   # açılışta başlamasın (on: başlasın)
sudo kapikulu service uninstall
```

- Servis yalnızca root'a ait ve başkalarının yazamadığı bir konumdaki exe ile kurulabilir (`.deb` ile kurulan
  `/usr/bin/kapikulu` uygundur). Servis root olarak çalıştığı için bu bir güvenlik önlemidir.
- `.deb` kaldırılırken servis de kaldırılır: `sudo apt remove kapikulu`.
- Elle temizlik gerekirse: `sudo nft delete table inet kapikulu`,
  `sudo rm /run/systemd/resolved.conf.d/kapikulu.conf && sudo systemctl restart systemd-resolved`.
- UFW gibi güvenlik duvarları ayrı tablolarda çalıştığı için Kapıkulu'nun tablosuyla çakışmaz.

## Sorun giderme

**"yönetici yetkisi gerekli" / "Erişim reddedildi"**
Komut istemini sağ tık → *Yönetici olarak çalıştır* ile açın.

**"WinDivert.dll yüklenemedi" / "WinDivert64.sys bulunamadı"**
İki dosya da `kapikulu.exe` ile aynı klasörde olmalı. Bkz. [WinDivert dosyaları](#windivert-dosyaları).

**"Uyumsuz bir WinDivert sürücüsü zaten yüklü"**
WinDivert kullanan başka bir program farklı bir WinDivert sürümüyle çalışıyor.
O programı kapatın ve `sc stop WinDivert` çalıştırın.

**"Kapıkulu zaten çalışıyor"**
Tepsi uygulaması, servis ve komut satırından yalnızca biri çalışabilir. Tepsi simgesinden **Çıkış** deyin ya da servisi
durdurun: `kapikulu.exe service stop`.

**Bir uygulama (oyun vb.) açılmıyor ama tarayıcıda site açılıyor**
Tarayıcılar çoğu zaman kendi şifreli DNS'ini kullanır, uygulamalar ise Windows'unkini. Windows'un DNS önbelleğinde
ISS'nin sahte cevabı kalmış olabilir. Kapıkulu açılırken önbelleği temizler. Yine de `-v` günlüğünde IP adresi
olarak ISS'nin engel sayfası adresini görüyorsanız `ipconfig /flushdns` çalıştırıp uygulamayı yeniden açın.
`Resolve-DnsName alanadi.com` ile gerçek IP'nin döndüğünü kontrol edebilirsiniz.

**Siteler hâlâ açılmıyor.** Sırayla şunları deneyin. Her denemeden önce tarayıcıyı tamamen kapatın;
açık bağlantılar eski davranışla devam eder.

1. Önce DNS'i eleyin: `nslookup engelli-site.com 77.88.8.8` doğru IP'yi veriyor mu? Vermiyorsa DNS yönlendirme
   (`--dns-addr`) olmadan teknikler yetersiz kalır.
2. `--preset turkey -v` ile çalıştırıp günlükte ilgili alan adına teknik uygulanıyor mu bakın.
   `tls ornek.com (...): parçalandı ...` satırları görünmeli.
3. Farklı profilleri deneyin: `-9`, `-5`, `-6`, `-7`, `-8`, `-2`.
4. Sahte paket yöntemlerini tek tek deneyin: `--wrong-seq`, `--wrong-chksum`, `--set-ttl 3`…`--set-ttl 8`,
   `--auto-ttl --auto-ttl-delta 1` veya `3`.
5. Bölme noktasını değiştirin: `--https-frag 1`, `--https-frag 40`, `--split-at-sni` açık veya kapalı,
   `--reverse-frag` açık veya kapalı.
6. Tarayıcıda "Güvenli DNS" (DoH) açıksa DNS yönlendirme etkisizdir. Bu iyi bir şey de olabilir: DoH zaten
   ISS DNS'ini atlatır.
7. Tarayıcıda **Encrypted Client Hello (ECH)** destekleyen siteler zaten SNI göstermez. Sorun büyük ihtimalle
   IP engellemesidir. IP engellemesini bu araç atlatamaz.

**Bazı siteler bozuldu veya yavaşladı**
- `-p` (pasif) nadiren gerçek bir RST'yi düşürebilir. `-p` olmadan deneyin.
- `--additional-space` ve `--host-mixcase` bazı eski HTTP sunucularını bozabilir.
- `--set-ttl` çok yüksekse sahte paket sunucuya ulaşıp bağlantıyı bozabilir. Değeri düşürün veya `--auto-ttl` kullanın.
- Kara liste ile teknikleri yalnızca gereken sitelere uygulayın.

**Oyun veya uygulama UDP 443 kullanıyor ve bozuldu**
`--block-quic` tüm giden UDP 443 trafiğini düşürür. Profili kullanıp bu bayrağı açmamak için profil yerine
bayrakları tek tek verin.

## Geliştirme

```powershell
cargo test                  # sürücü gerektirmez
cargo clippy --all-targets
cargo build --release
```

Modüller:

| Modül | İçerik |
|---|---|
| `parse` | IPv4/IPv6, TCP, UDP, HTTP, TLS ayrıştırıcıları ve checksum (panic etmez) |
| `techniques` | `fragment`, `host_mangle`, `fake`, `autottl`, `passive` ve hepsini birleştiren `Pipeline` |
| `dns` | DNS yönlendirme ve bağlantı takibi |
| `blacklist` | HashSet tabanlı alan adı + alt alan adı eşleme |
| `config` | clap CLI (Türkçe), profiller |
| `capture` | Paket döngüsü. Windows: WinDivert FFI, filtre, DoH işçileri. Linux: nftables, NFQUEUE, DNS bekçisi |
| `service` | Windows servisi ve systemd birimi |
| `doh`, `winhttp` | DNS over HTTPS istemcisi (Windows) |
| `netwatch` | Ağ değişikliği bildirimi (Windows) |
| `hoplimit` | Hotspot modunun TTL ayarı (Windows) |
| `install`, `settings`, `systool` | Kurulum, kayıt defteri ayarları, sistem araçları (Windows) |
| `tray` | Tepsi simgesi, pencere, kurulum sihirbazı, bağlantı testi, güncelleme kontrolü (Windows) |

Linux arayüzü `linux/` klasöründe (Python, GTK 4).

Paket işleme, WinDivert ya da root olmadan birim testleriyle test edilir. `Pipeline::process`
bayt dizisi alıp karar döndürdüğü için uçtan uca davranış da sürücüsüz test edilir.

Exe'ye `requireAdministrator` manifesti gömüldüğü için bin hedefinde test yoktur (`test = false`).
Tüm testler kütüphanededir.

Tepsi uygulaması `tray` Cargo feature'ının arkasındadır (varsayılan olarak açık). Modülü: `src/tray/`.

## Sorumluluk reddi

Kapıkulu; ağ protokolleri ve DPI (derin paket incelemesi) üzerine eğitim ve araştırma amacıyla geliştirilmiş,
açık kaynaklı bir yazılımdır. Kullanarak aşağıdakileri kabul etmiş olursunuz:

1. **Sorumluluk kullanıcıya aittir.** Yazılımı nasıl ve ne amaçla kullandığınızdan, bulunduğunuz ülkenin
   mevzuatına ve internet servis sağlayıcınızın sözleşmesine uymaktan yalnızca siz sorumlusunuz.
2. **Hukuka aykırı kullanım amaçlanmamıştır.** Yazılım; yasa dışı içeriğe (ör. yasa dışı bahis, telif hakkı
   ihlali, müstehcenlik) erişmek, suç işlemek veya başkalarına zarar vermek için tasarlanmamıştır ve bu amaçlarla
   kullanılması desteklenmez. Geliştirici, yazılımın kötüye kullanımını onaylamaz ve teşvik etmez.
3. **Garanti yoktur.** Yazılım "OLDUĞU GİBİ" sunulur. Çalışacağı, belirli bir amaca uygun olduğu veya hatasız
   olduğu garanti edilmez. Kullanımından doğabilecek doğrudan veya dolaylı zararlardan (veri kaybı, bağlantı
   sorunları, sistem arızası, hukuki sonuçlar dahil) geliştirici sorumlu tutulamaz. Ayrıntılar için bkz.
   [LICENSE](LICENSE).
4. **Gizlilik veya anonimlik sağlamaz.** Kapıkulu bir VPN değildir. Trafiğinizi şifrelemez, IP adresinizi
   gizlemez; ziyaret ettiğiniz adresler internet servis sağlayıcınız tarafından görülebilir.
5. **Bağlantısızlık.** Kapıkulu; WinDivert veya adı geçen herhangi bir şirket ya da projeyle
   bağlantılı değildir; onlar tarafından onaylanmamıştır. Adı geçen markalar sahiplerine aittir.
6. **Mevzuat değişebilir.** Bu tür araçlarla ilgili yasal düzenlemeler zaman içinde değişebilir. Güncel durumu
   takip etmek kullanıcının sorumluluğundadır. Bu belge hukuki tavsiye değildir.

Bu koşulları kabul etmiyorsanız yazılımı kullanmayın ve dağıtmayın.

## Lisans notları

- **Kapıkulu** MIT lisansıyla dağıtılır, bkz. [LICENSE](LICENSE).
- **WinDivert**, Basil00 tarafından geliştirilmiştir ve **LGPL v3** veya **GPL v2** (tercihinize göre) ile
  lisanslıdır. Kapıkulu, WinDivert'i dinamik olarak (çalışma anında `WinDivert.dll`) kullanır ve WinDivert
  kaynak kodunu içermez. Lisans metni [vendor/windivert/LICENSE](vendor/windivert/LICENSE) dosyasındadır; WinDivert
  ikili dosyalarını dağıtıyorsanız onu da yanlarında dağıtın (`dist/zip-yap.ps1` zip'e ekler).
- Kapıkulu başka bir DPI atlatma aracından kod içermez. Teknikler bağımsız olarak uygulanmıştır.
