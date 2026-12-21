//! systemd birim dosyası (Linux servisi). Sadece metin üretiyor; her
//! platformda test edilebiliyor. Kuran kod `linux.rs`'de.

use std::ffi::OsString;
use std::path::Path;

pub const UNIT_NAME: &str = "kapikulu.service";
pub const UNIT_PATH: &str = "/etc/systemd/system/kapikulu.service";

/// systemd'nin `ExecStart=` satırı için tırnaklama. Boşluk, tırnak ya da ters
/// bölü içeren argümanları çift tırnağa alıyoruz. `%` systemd'de özel
/// (belirteç), `$` de değişken; ikisini de kaçırıyoruz.
pub fn quote(arg: &str) -> String {
    let escaped = arg
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_=./:,+@".contains(c));
    if plain {
        escaped
    } else {
        format!("\"{escaped}\"")
    }
}

/// Birim dosyasının içeriği. `nft` bulunduysa, Kapıkulu beklenmedik şekilde
/// ölse bile durunca kuralların silinmesi için bir de `ExecStopPost` ekleniyor.
pub fn unit(exe: &Path, args: &[OsString], nft: Option<&Path>) -> String {
    let mut exec = quote(&exe.to_string_lossy());
    for a in args {
        exec.push(' ');
        exec.push_str(&quote(&a.to_string_lossy()));
    }
    let stop_post = nft.map_or(String::new(), |n| {
        format!(
            "ExecStopPost=-{} delete table inet {}\n",
            quote(&n.to_string_lossy()),
            crate::capture::netfilter::TABLE
        )
    });
    format!(
        "# Kapıkulu tarafından oluşturuldu ('kapikulu service uninstall' ile kaldırılır).\n\
         [Unit]\n\
         Description=Kapıkulu DPI atlatma\n\
         Documentation=https://github.com/yavuzhan-kilic/kapikulu\n\
         Wants=network-online.target\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec}\n\
         {stop_post}\
         Restart=on-failure\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn quoting() {
        assert_eq!(quote("--preset"), "--preset");
        assert_eq!(quote("/usr/bin/kapikulu"), "/usr/bin/kapikulu");
        assert_eq!(quote("a b"), "\"a b\"");
        assert_eq!(quote("x\"y"), "\"x\\\"y\"");
        assert_eq!(quote("100%"), "\"100%%\"");
        assert_eq!(quote("$HOME"), "\"$$HOME\"");
        assert_eq!(quote(""), "\"\"");
    }

    #[test]
    fn unit_file() {
        let u = unit(
            &PathBuf::from("/usr/bin/kapikulu"),
            &[
                "--preset".into(),
                "turkey".into(),
                "--blacklist".into(),
                "/etc/kapikulu/liste 1.txt".into(),
            ],
            Some(&PathBuf::from("/usr/sbin/nft")),
        );
        assert!(
            u.contains(
                "ExecStart=/usr/bin/kapikulu --preset turkey --blacklist \"/etc/kapikulu/liste 1.txt\"\n"
            ),
            "{u}"
        );
        assert!(
            u.contains("ExecStopPost=-/usr/sbin/nft delete table inet kapikulu\n"),
            "{u}"
        );
        assert!(u.contains("WantedBy=multi-user.target"));
        assert!(!unit(&PathBuf::from("/usr/bin/kapikulu"), &[], None).contains("ExecStopPost"));
    }
}
