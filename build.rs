//! Derleme betiği. Üç iş yapıyor:
//! 1. Yönetici izni isteyen `kapikulu.manifest` dosyasını exe'ye gömüyor.
//! 2. Simgeyi ve sürüm bilgisini exe'lere ekliyor.
//! 3. WinDivert dosyalarını `vendor/windivert/<mimari>/` klasöründen (ya da¦   `WINDIVERT_PATH`'ten) alıp exe'nin yanına kopyalıyor.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=kapikulu.manifest");
    println!("cargo:rerun-if-env-changed=WINDIVERT_PATH");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    embed_manifest(&root);
    embed_resources();
    copy_windivert(&root);
}

#[allow(dead_code)]
#[path = "src/icon_art.rs"]
mod icon_art;

/// Exe'lere simge ve sürüm bilgisi ekler. Görev Yöneticisi ve Dosya Gezgini
/// "Kapıkulu" adını ve simgeyi buradan okuyor.
fn embed_resources() {
    println!("cargo:rerun-if-changed=src/icon_art.rs");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ico = out.join("kapikulu.ico");
    let sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256];
    if let Err(e) = fs::write(&ico, icon_art::ico_file(&sizes, icon_art::GREEN)) {
        println!("cargo:warning=simge yazılamadı: {e}");
        return;
    }
    let tray_enabled = env::var_os("CARGO_FEATURE_TRAY").is_some();
    let bins: &[(&str, &str)] = if tray_enabled {
        &[
            ("kapikulu", "Kapıkulu (komut satırı)"),
            ("kapikulu-tray", "Kapıkulu"),
        ]
    } else {
        &[("kapikulu", "Kapıkulu (komut satırı)")]
    };
    for (bin, description) in bins {
        let rc = out.join(format!("{bin}.rc"));
        if let Err(e) = fs::write(&rc, rc_source(&ico, bin, description)) {
            println!("cargo:warning={bin}.rc yazılamadı: {e}");
            continue;
        }
        if let Err(e) =
            embed_resource::compile_for(&rc, [*bin], embed_resource::NONE).manifest_optional()
        {
            // rc.exe bulunamazsa sorun değil, exe yine çalışır. Sadece simgesi ve adı görünmez.
            println!("cargo:warning={bin}: simge ve sürüm bilgisi gömülemedi ({e})");
        }
    }
}

fn rc_source(ico: &Path, bin: &str, description: &str) -> String {
    let ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    let nums: Vec<u16> = ver
        .split(['.', '-', '+'])
        .take(3)
        .map(|p| p.parse().unwrap_or(0))
        .collect();
    let v = |i: usize| nums.get(i).copied().unwrap_or(0);
    let ico = ico.display().to_string().replace('\\', "\\\\");
    format!(
        r#"#pragma code_page(65001)
1 ICON "{ico}"
1 VERSIONINFO
FILEVERSION {a},{b},{c},0
PRODUCTVERSION {a},{b},{c},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "041f04b0"
        BEGIN
            VALUE "FileDescription", "{description}"
            VALUE "FileVersion", "{ver}"
            VALUE "InternalName", "{bin}"
            VALUE "OriginalFilename", "{bin}.exe"
            VALUE "ProductName", "Kapıkulu"
            VALUE "ProductVersion", "{ver}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x41f, 1200
    END
END
"#,
        a = v(0),
        b = v(1),
        c = v(2),
    )
}

fn embed_manifest(root: &Path) {
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        println!(
            "cargo:warning=MSVC dışı hedef: yönetici manifesti gömülmedi (program yine de yetkiyi çalışma anında denetler)"
        );
        return;
    }
    let manifest = root.join("kapikulu.manifest");
    // Sadece exe'lere ekliyoruz, yoksa test çalıştırıcısı da yönetici izni ister.
    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
        manifest.display()
    );
    println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:NO");
}

fn copy_windivert(root: &Path) {
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "x64",
        Ok("x86") => "x86",
        _ => {
            println!("cargo:warning=WinDivert yalnızca x86/x64 için mevcut; DLL kopyalanmadı");
            return;
        }
    };
    let base = env::var_os("WINDIVERT_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("vendor").join("windivert"));
    // Dosyaları sonradan klasöre koyarsan betik yeniden çalışsın diye klasörü
    // izliyoruz. Cargo klasörün içini de tarıyor.
    println!("cargo:rerun-if-changed={}", base.display());
    let src_dir = [base.join(arch), base.clone()]
        .into_iter()
        .find(|d| d.join("WinDivert.dll").exists());

    // OUT_DIR eski Cargo'da target/<profil>/build/kapikulu-<hash>/out,
    // yenisinde target/<profil>/build/kapikulu/<hash>/out. İkisinde de
    // "build" klasörünün bir üstü exe'nin durduğu yer.
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let Some(dest) = out_dir
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .and_then(Path::parent)
    else {
        println!("cargo:warning=hedef klasör bulunamadı; WinDivert dosyaları kopyalanmadı");
        return;
    };

    let files: &[&str] = if arch == "x64" {
        &["WinDivert.dll", "WinDivert64.sys"]
    } else {
        &["WinDivert.dll", "WinDivert32.sys", "WinDivert64.sys"]
    };

    let Some(src_dir) = src_dir else {
        // Uyarıyı sadece release derlemede gösteriyoruz, geliştirirken sürekli çıkmasın.
        if env::var("PROFILE").as_deref() != Ok("release") {
            return;
        }
        println!(
            "cargo:warning=WinDivert dosyaları bulunamadı ({}). README'deki 'WinDivert dosyaları' bölümüne bakın; \
             exe çalışmak için WinDivert.dll ve WinDivert64.sys dosyalarına ihtiyaç duyar.",
            base.join(arch).display()
        );
        return;
    };
    for f in files {
        let s = src_dir.join(f);
        if !s.exists() {
            println!("cargo:warning={} bulunamadı", s.display());
            continue;
        }
        if let Err(e) = fs::copy(&s, dest.join(f)) {
            println!("cargo:warning={f} kopyalanamadı: {e}");
        }
    }
}
