use std::path::Path;
use std::sync::Arc;
use tele2drive_core::Result;
use tele2drive_core::config::MountConfig;
use tele2drive_fs::VirtualFs;

#[cfg(target_os = "linux")]
pub mod linux_fuse;
#[cfg(windows)]
pub mod windows_winfsp;

/// Mount the shared `VirtualFs` using the host OS's native filesystem driver
/// (FUSE 3 on Linux, WinFsp on Windows 10/11). Blocks until unmounted or Ctrl-C.
pub fn mount_blocking(
    fs: Arc<dyn VirtualFs>,
    mount_point: &Path,
    config: &MountConfig,
    rt: tokio::runtime::Handle,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_fuse::mount_fuse(fs, mount_point, config, rt)
    }
    #[cfg(windows)]
    {
        windows_winfsp::mount_winfsp(fs, mount_point, config, rt)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (fs, mount_point, config, rt);
        Err(tele2drive_core::Error::Unsupported(
            "virtual drive mounting is only supported on Linux (FUSE 3) and Windows (WinFsp)"
                .into(),
        ))
    }
}

pub fn platform_backend_name() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "Linux FUSE 3 (fuser 0.23)"
    }
    #[cfg(windows)]
    {
        "Windows WinFsp (winfsp 0.13)"
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        "Unsupported"
    }
}
