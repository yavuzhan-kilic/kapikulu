//! Windows servisi olarak kurma ve çalıştırma.
//!
//! `kapikulu service install <seçenekler>` servisi kurarken aynı seçenekleri
//! `kapikulu.exe service run <seçenekler>` komut satırına yazıyor. Servis
//! LocalSystem olarak açılışta kendiliğinden başlıyor, çökerse ya da hata verip
//! kapanırsa yeniden başlatılıyor. Günlük exe'nin yanındaki `kapikulu.log` dosyasında.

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

use super::install_args;
use crate::capture::{self, Engine, ShutdownHandle};
use crate::config::{Cli, Command, Config, RunOpts, ServiceAction};
use crate::logging;

pub const SERVICE_NAME: &str = "Kapikulu";
/// WinDivert.dll'in sürücüyü yüklerken kullandığı ad.
const DRIVER_NAME: &str = "WinDivert";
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
    set_recovery(&svc)?;
    println!("servis kuruldu: {SERVICE_NAME} ({})", cfg.summary());
    println!("exe: {}", exe.display());
    println!("Not: exe'yi ve WinDivert dosyalarını bu konumdan taşımayın.");
    svc.start(&[] as &[&OsStr])
        .context("servis kuruldu ama başlatılamadı")?;
    println!("servis başlatıldı.");
    Ok(())
}

/// Servis çökerse ya da hata verip kapanırsa yeniden başlasın. Windows son
/// beklemeyi sonraki hatalarda da kullanıyor; kalıcı bir hatada (ör. WinDivert
/// silinmişse) 5 saniyede bir denemesin diye süreler uzuyor.
fn set_recovery(svc: &windows_service::service::Service) -> Result<()> {
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(
            [5, 30, 300]
                .map(|s| ScAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(s),
                })
                .to_vec(),
        ),
    })?;
    // Bu olmadan Windows sadece çökmede yeniden başlatıyor; hata koduyla
    // kapanınca (bizim normal hata yolumuz) servis kapalı kalıyordu.
    svc.set_failure_actions_on_non_crash_failures(true)?;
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

/// Dosyalar değişirken durdurulan servis. Bırakılınca (kopyalama hata verse
/// bile) yeniden başlıyor.
pub struct PausedService(windows_service::service::Service);

impl Drop for PausedService {
    fn drop(&mut self) {
        match self.0.start(&[] as &[&OsStr]) {
            Ok(()) => info!("servis yeniden başlatıldı"),
            Err(e) => tracing::warn!("servis yeniden başlatılamadı: {e}"),
        }
    }
}

/// Güncelleme için servisi durdurur: çalışırken `kapikulu.exe` kilitli oluyor.
/// Servis kurulu değilse ya da çalışmıyorsa `None`.
pub fn pause_for_update() -> Result<Option<PausedService>> {
    let access = ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::QUERY_STATUS
        | ServiceAccess::CHANGE_CONFIG;
    let Ok(svc) = open(access) else {
        return Ok(None);
    };
    // Servisi eski bir sürüm kurmuş olabilir, yeni ayarı ona da verelim.
    if let Err(e) = set_recovery(&svc) {
        tracing::warn!("servisin yeniden başlama ayarı değiştirilemedi: {e:#}");
    }
    if svc.query_status()?.current_state == ServiceState::Stopped {
        return Ok(None);
    }
    info!("güncelleme için servis durduruluyor");
    stop_svc(&svc).context("Kapıkulu servisi durdurulamadı")?;
    Ok(Some(PausedService(svc)))
}

/// WinDivert sürücüsünün dosyası. Sürücü yüklü değilse `None`.
fn driver_file(svc: &windows_service::service::Service) -> Option<PathBuf> {
    let p = svc.query_config().ok()?.executable_path;
    // Çekirdek yolu: \??\C:\...\WinDivert64.sys
    let s = p.to_string_lossy();
    Some(PathBuf::from(s.strip_prefix(r"\??\").unwrap_or(&s)))
}

/// Kaldırırken WinDivert sürücüsünü de durdurur; yoksa bilgisayar yeniden
/// başlayana kadar yüklü kalıyor ve dosyası silinemeyebiliyor. Sürücü `dir`
/// dışından yüklendiyse başka bir programındır, dokunmuyoruz.
pub fn unload_driver(dir: &Path) {
    let access = ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::STOP;
    let svc = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(DRIVER_NAME, access));
    let Ok(svc) = svc else { return };
    let ours = driver_file(&svc)
        .and_then(|f| f.parent().map(crate::install::norm))
        .is_some_and(|d| d == crate::install::norm(dir));
    if !ours {
        return;
    }
    match stop_svc(&svc) {
        Ok(()) => info!("WinDivert sürücüsü durduruldu"),
        Err(e) => tracing::warn!("WinDivert sürücüsü durdurulamadı: {e:#}"),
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

    /// Sadece okuyor. Kapıkulu (kurulu kopya) çalışırken:
    /// `cargo test driver_path -- --ignored`
    #[test]
    #[ignore = "WinDivert sürücüsü yüklü olmalı"]
    fn driver_path_is_readable() {
        let svc = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .and_then(|m| m.open_service(DRIVER_NAME, ServiceAccess::QUERY_CONFIG))
            .unwrap();
        let f = driver_file(&svc).unwrap();
        assert!(f.is_absolute() && f.exists(), "{f:?}");
        assert_eq!(
            crate::install::norm(f.parent().unwrap()),
            crate::install::norm(&crate::install::install_dir().unwrap())
        );
    }
}
