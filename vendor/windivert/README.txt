WinDivert 2.2.2 dosyalarını buraya koyun:

  vendor/windivert/x64/WinDivert.dll
  vendor/windivert/x64/WinDivert64.sys

İndirme: https://github.com/basil00/WinDivert/releases  (WinDivert-2.2.2-A.zip, "x64" klasörü)

`cargo build` bu dosyaları otomatik olarak exe'nin yanına (target/debug veya target/release) kopyalar.
Başka bir klasör kullanmak için WINDIVERT_PATH ortam değişkenini ayarlayın.
WinDivert, LGPL v3 / GPL v2 lisanslıdır. Lisans metni bu klasördeki LICENSE dosyasında;
dist/zip-yap.ps1 onu zip'e WinDivert-LISANS.txt adıyla koyar.
