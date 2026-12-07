//! Windows servisi olarak kurma ve çalıştırma.
//!
//! `kapikulu service install <seçenekler>` servisi kurarken aynı seçenekleri
//! `kapikulu.exe service run <seçenekler>` komut satırına yazıyor. Servis
//! LocalSystem olarak açılışta kendiliğinden başlıyor, çökerse yeniden
//! başlatılıyor. Günlük exe'nin yanındaki `kapikulu.log` dosyasında.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Parser;
use tracing::{error, info};
use windows_service::service::{
    ServiceAccess, ServiceAction as ScAction, ServiceActionType, ServiceControl,
    ServiceControlAccept, ServiceDependency, ServiceErrorControl, ServiceExitCode,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::capture::{self, Engine, ShutdownHandle};
use crate::config::{Cli, Command, Config, RunOpts, ServiceAction};
use crate::logging;

pub const SERVICE_NAME: &str = "Kapikulu";
const DISPLAY_NAME: &str = "Kapıkulu DPI Atlatma";
const DESCRIPTION: &str =
    "WinDivert ile yerel DPI atlatma (paket parçalama, sahte paket, DNS yönlendirme).";
const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;

pub fn handle(action: ServiceAction) -> Result<()> {
    if let ServiceAction::Run { .. } = action {
        return run_dispatcher();
    }
    if !capture::is_elevated() {
        bail!("servis işlemleri için yönetici yetkisi gerekli");
    }
    match action {
        ServiceAction::Install { opts } => install(&opts),
        ServiceAction::Uninstall => uninstall(),
        ServiceAction::Start => start(),
        ServiceAction::Stop => stop(),
        ServiceAction::Run { .. } => unreachable!(),
    }
}

/// `service install`'dan sonra gelen ham argümanlar. Servis System32'de
/// çalıştığı için `--blacklist` yollarını mutlak yola çeviriyoruz.
fn install_args(raw: &[OsString]) -> Result<Vec<OsString>> {
    let pos = raw
        .iter()
        .position(|a| a == "install")
        .context("argümanlarda 'install' bulunamadı")?;
    let mut out = Vec::new();
    let mut it = raw[pos + 1..].iter();
    while let Some(a) = it.next() {
        let s = a.to_string_lossy();
        if s == "--blacklist" {
            out.push(a.clone());
            if let Some(p) = it.next() {
                out.push(absolute(Path::new(p))?.into_os_string());
            }
        } else if let Some(p) = s.strip_prefix("--blacklist=") {
            let mut v = OsString::from("--blacklist=");
            v.push(absolute(Path::new(p))?);
            out.push(v);
        } else {
            out.push(a.clone());
        }
    }
    Ok(out)
}

fn absolute(p: &Path) -> Result<PathBuf> {
    std::fs::canonicalize(p)
        .with_context(|| format!("kara liste dosyası bulunamadı: {}", p.display()))
        .map(|p| {
            // canonicalize "\\?\C:\..." gibi bir yol döndürüyor, servis için o öneki atıyoruz.
            let s = p.to_string_lossy();
            PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned())
        })
}

fn install(opts: &RunOpts) -> Result<()> {
    // Seçenekleri şimdiden kontrol et, hatalı ayarla servis kurulmasın.
    let cfg = Config::from_opts(opts).map_err(anyhow::Error::msg)?;
    let raw: Vec<OsString> = std::env::args_os().collect();
    let mut launch = vec![OsString::from("service"), OsString::from("run")];
    launch.extend(install_args(&raw)?);

    let exe = std::env::current_exe().context("exe yolu alınamadı")?;
    // Servis SYSTEM yetkisiyle çalışıyor. Exe herkesin yazabildiği bir yerde
    // dursaydı, değiştirilip SYSTEM yetkisi kazanmak için kullanılabilirdi.
    if !crate::install::is_protected(&exe) {
        bail!(
            "güvenlik için servis sadece Program Files içinden kurulabilir.\n\
             Önce kapikulu-tray.exe ile Kapıkulu'yu kurun, sonra şu klasördeki kapikulu.exe'yi kullanın:\n  {}",
            crate::install::install_dir()
                .map(|d| d.display().to_string())
                .unwrap_or_else(|| r"C:\Program Files\Kapikulu".into())
        );
    }
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: launch,
        // WinDivert, Base Filtering Engine servisi olmadan çalışmıyor.
        dependencies: vec![ServiceDependency::Service("BFE".into())],
        account_name: None,
        account_password: None,
    };
    let svc = manager
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .context(
            "servis oluşturulamadı (zaten kurulu olabilir: önce 'kapikulu service uninstall')",
        )?;
    svc.set_description(DESCRIPTION)?;
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ScAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            };
            3
        ]),
    })?;
    println!("servis kuruldu: {SERVICE_NAME} ({})", cfg.summary());
    println!("exe: {}", exe.display());
    println!("Not: exe'yi ve WinDivert dosyalarını bu konumdan taşımayın.");
    svc.start(&[] as &[&OsStr])
        .context("servis kuruldu ama başlatılamadı")?;
    println!("servis başlatıldı.");
    Ok(())
}

fn open(access: ServiceAccess) -> Result<windows_service::service::Service> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    manager
        .open_service(SERVICE_NAME, access)
        .context("servis bulunamadı (kurulu değil mi?)")
}

fn wait_for(svc: &windows_service::service::Service, state: ServiceState) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while svc.query_status()?.current_state != state {
        if Instant::now() > deadline {
            bail!("servis beklenen duruma geçmedi ({state:?})");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

fn start() -> Result<()> {
    let svc = open(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    if svc.query_status()?.current_state == ServiceState::Running {
        println!("servis zaten çalışıyor.");
        return Ok(());
    }
    svc.start(&[] as &[&OsStr])?;
    wait_for(&svc, ServiceState::Running)?;
    println!("servis başlatıldı.");
    Ok(())
}

fn stop_svc(svc: &windows_service::service::Service) -> Result<()> {
    if svc.query_status()?.current_state != ServiceState::Stopped {
        svc.stop()?;
        wait_for(svc, ServiceState::Stopped)?;
    }
    Ok(())
}

fn stop() -> Result<()> {
    let svc = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    stop_svc(&svc)?;
    println!("servis durduruldu.");
    Ok(())
}

fn uninstall() -> Result<()> {
    let svc = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE)?;
    stop_svc(&svc)?;
    svc.delete()?;
    println!("servis kaldırıldı.");
    Ok(())
}

/// Kurulu servisin çalıştırdığı exe. Servis yoksa `None`.
pub fn installed_exe() -> Option<PathBuf> {
    let cfg = open(ServiceAccess::QUERY_CONFIG)
        .ok()?
        .query_config()
        .ok()?;
    // executable_path aslında tam komut satırı (tırnaklı yol + argümanlar).
    Some(crate::install::command_exe(
        &cfg.executable_path.to_string_lossy(),
    ))
}

/// Kapıkulu kaldırılırken servis de kuruluysa durdurup siler. Servis yoksa
/// hiçbir şey yapmaz; hataları yutar (kaldırma yarıda kalmasın).
pub fn remove_if_installed() {
    let Ok(svc) = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE)
    else {
        return;
    };
    if let Err(e) = stop_svc(&svc).and_then(|()| svc.delete().map_err(Into::into)) {
        tracing::warn!("servis kaldırılamadı: {e:#}");
    } else {
        info!("servis kaldırıldı");
    }
}

// ---------------------------------------------------------------------------
// Servis modunda çalışma
// ---------------------------------------------------------------------------

define_windows_service!(ffi_service_main, service_main);

fn run_dispatcher() -> Result<()> {
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => Ok(()),
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) =>
        {
            bail!(
                "'service run' yalnızca Windows servis yöneticisi tarafından çağrılır; elle çalıştırmak için seçenekleri doğrudan verin"
            )
        }
        Err(e) => Err(e.into()),
    }
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        error!("servis hatası: {e:#}");
    }
}

fn status(state: ServiceState, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: if code == 0 {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(code)
        },
        checkpoint: 0,
        wait_hint: Duration::from_secs(if state == ServiceState::Running {
            0
        } else {
            10
        }),
        process_id: None,
    }
}

fn run_service() -> Result<()> {
    // Kontrol işleyicisini motoru açmadan önce kaydediyoruz, motor sonra bağlanıyor.
    let shutdown: Arc<Mutex<Option<ShutdownHandle>>> = Arc::new(Mutex::new(None));
    let sh = Arc::clone(&shutdown);
    let handle = service_control_handler::register(SERVICE_NAME, move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(h) = sh.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                h.shutdown();
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(ServiceState::StartPending, 0))?;

    let result = (|| -> Result<()> {
        let cli = Cli::try_parse_from(std::env::args_os()).map_err(|e| anyhow::anyhow!("{e}"))?;
        let Some(Command::Service {
            action: ServiceAction::Run { opts },
        }) = cli.command
        else {
            bail!("beklenmeyen servis komut satırı");
        };
        let cfg = Config::from_opts(&opts).map_err(anyhow::Error::msg)?;
        if let Some(dir) = std::env::current_exe()?.parent() {
            let _ = logging::init_file(&dir.join("kapikulu.log"), cfg.verbose);
        }
        info!("servis başlıyor");
        let engine = Engine::new(cfg)?;
        *shutdown.lock().unwrap_or_else(|e| e.into_inner()) = Some(engine.shutdown_handle());
        handle.set_service_status(status(ServiceState::Running, 0))?;
        engine.run()
    })();

    let code = u32::from(result.is_err());
    if let Err(e) = &result {
        error!("{e:#}");
    }
    handle.set_service_status(status(ServiceState::Stopped, code))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_args_pass_through() {
        let raw: Vec<OsString> = [
            "kapikulu.exe",
            "service",
            "install",
            "--preset",
            "turkey",
            "-v",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert_eq!(
            install_args(&raw).unwrap(),
            ["--preset", "turkey", "-v"].map(OsString::from)
        );
    }

    #[test]
    fn blacklist_made_absolute() {
        let raw: Vec<OsString> = ["k", "service", "install", "--blacklist", "Cargo.toml"]
            .iter()
            .map(OsString::from)
            .collect();
        let a = install_args(&raw).unwrap();
        let p = PathBuf::from(&a[1]);
        assert!(p.is_absolute() && p.ends_with("Cargo.toml"), "{p:?}");
        let raw: Vec<OsString> = ["k", "service", "install", "--blacklist=yok.txt"]
            .iter()
            .map(OsString::from)
            .collect();
        assert!(install_args(&raw).is_err());
    }
}
