//! Windows 10/11 WinFsp virtual drive adapter.
//!
//! Translates WinFsp NT filesystem callbacks (`get_security_by_name`, `open`, `read`, `write`,
//! `read_directory`, `create`, `rename`, `cleanup`, `flush`, `close`, `get_file_info`, etc.)
//! onto the shared `tele2drive_fs::VirtualFs` abstraction.
//!
//! Note: requires WinFsp 2.1+ Runtime (and Developer SDK when building from source) on Windows.

use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tele2drive_core::config::MountConfig;
use tele2drive_core::{EntryKind, Error, Result, VirtualPath};
use tele2drive_fs::VirtualFs;
use tracing::{error, info};
use winfsp::U16CStr;
use winfsp::filesystem::{
    DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo, VolumeInfo,
};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::{FspError, Result as FspResult};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_ATTRIBUTE_READONLY: u32 = 0x01;

pub struct Tele2DriveWinFs {
    fs: Arc<dyn VirtualFs>,
    rt: tokio::runtime::Handle,
    volume_name: String,
}

pub struct WinFileContext {
    path: VirtualPath,
    is_dir: bool,
    fh: Option<u64>,
    delete_on_close: AtomicBool,
}

impl Tele2DriveWinFs {
    fn nt_to_virtual_path(file_name: &U16CStr) -> FspResult<VirtualPath> {
        let s = file_name.to_string_lossy();
        let posix = s.replace('\\', "/");
        let normalized = if posix.is_empty() {
            "/".to_string()
        } else if posix.starts_with('/') {
            posix
        } else {
            format!("/{posix}")
        };
        VirtualPath::parse(&normalized).map_err(|_| FspError::NTSTATUS(0xC0000033u32 as i32))
    }

    fn fill_file_info(&self, attr: &tele2drive_fs::FileAttrInfo, out: &mut FileInfo) {
        let mut flags = if attr.kind == EntryKind::Directory {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
        if self.fs.read_only() {
            flags |= FILE_ATTRIBUTE_READONLY;
        }
        out.file_attributes = flags;
        out.file_size = attr.size;
        out.allocation_size = (attr.size + 4095) & !4095;
        let to_filetime = |dt: chrono::DateTime<chrono::Utc>| -> u64 {
            const EPOCH_DIFF: i64 = 116_444_736_000_000_000;
            let ticks = dt.timestamp() * 10_000_000 + (dt.timestamp_subsec_nanos() as i64 / 100);
            (ticks + EPOCH_DIFF).max(0) as u64
        };
        out.creation_time = to_filetime(attr.created_at);
        out.last_access_time = to_filetime(attr.accessed_at);
        out.last_write_time = to_filetime(attr.modified_at);
        out.change_time = out.last_write_time;
        out.index_number = attr.inode;
    }

    fn map_err(e: Error) -> FspError {
        let status = match e {
            Error::NotFound(_) => 0xC0000034u32 as i32, // STATUS_OBJECT_NAME_NOT_FOUND
            Error::AlreadyExists(_) => 0xC0000035u32 as i32, // STATUS_OBJECT_NAME_COLLISION
            Error::PermissionDenied(_) => 0xC0000022u32 as i32, // STATUS_ACCESS_DENIED
            Error::DirectoryNotEmpty(_) => 0xC0000101u32 as i32, // STATUS_DIRECTORY_NOT_EMPTY
            Error::InvalidPath { .. } => 0xC0000033u32 as i32, // STATUS_OBJECT_NAME_INVALID
            _ => 0xC0000001u32 as i32,                  // STATUS_UNSUCCESSFUL
        };
        FspError::NTSTATUS(status)
    }
}

impl FileSystemContext for Tele2DriveWinFs {
    type FileContext = WinFileContext;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [core::ffi::c_void]>,
        _resolve_reparse_points: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let vp = Self::nt_to_virtual_path(file_name)?;
        let attr = self
            .rt
            .block_on(self.fs.getattr(&vp))
            .map_err(Self::map_err)?;
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
            attributes: if attr.kind == EntryKind::Directory {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_NORMAL
            },
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        _create_options: u32,
        granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let vp = Self::nt_to_virtual_path(file_name)?;
        let attr = self
            .rt
            .block_on(self.fs.getattr(&vp))
            .map_err(Self::map_err)?;
        self.fill_file_info(&attr, file_info.as_mut());

        let is_dir = attr.kind == EntryKind::Directory;
        let fh = if is_dir {
            None
        } else {
            let wants_write = (granted_access & 0x4000_0000) != 0 || (granted_access & 0x2) != 0;
            let h = if wants_write && !self.fs.read_only() {
                self.rt.block_on(self.fs.open_write(&vp, false))
            } else {
                self.rt.block_on(self.fs.open_read(&vp))
            }
            .map_err(Self::map_err)?;
            Some(h)
        };

        Ok(WinFileContext {
            path: vp,
            is_dir,
            fh,
            delete_on_close: AtomicBool::new(false),
        })
    }

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[core::ffi::c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let vp = Self::nt_to_virtual_path(file_name)?;
        let is_dir = (create_options & 0x0000_0001) != 0; // FILE_DIRECTORY_FILE
        let attr = if is_dir {
            self.rt.block_on(self.fs.mkdir(&vp))
        } else {
            self.rt.block_on(self.fs.create_file(&vp))
        }
        .map_err(Self::map_err)?;
        self.fill_file_info(&attr, file_info.as_mut());

        let fh = if is_dir {
            None
        } else {
            Some(
                self.rt
                    .block_on(self.fs.open_write(&vp, true))
                    .map_err(Self::map_err)?,
            )
        };
        Ok(WinFileContext {
            path: vp,
            is_dir,
            fh,
            delete_on_close: AtomicBool::new(false),
        })
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        let fh = context
            .fh
            .ok_or_else(|| FspError::NTSTATUS(0xC0000008u32 as i32))?;
        let data = self
            .rt
            .block_on(self.fs.read(fh, offset, buffer.len()))
            .map_err(Self::map_err)?;
        let n = data.len().min(buffer.len());
        buffer[..n].copy_from_slice(&data[..n]);
        Ok(n as u32)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        _write_to_end_of_file: bool,
        _constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        let fh = context
            .fh
            .ok_or_else(|| FspError::NTSTATUS(0xC0000008u32 as i32))?;
        let written = self
            .rt
            .block_on(self.fs.write(fh, offset, buffer))
            .map_err(Self::map_err)?;
        if let Ok(attr) = self.rt.block_on(self.fs.getattr(&context.path)) {
            self.fill_file_info(&attr, file_info);
        }
        Ok(written as u32)
    }

    fn flush(
        &self,
        context: Option<&Self::FileContext>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if let Some(ctx) = context
            && let Some(fh) = ctx.fh
        {
            self.rt.block_on(self.fs.flush(fh)).map_err(Self::map_err)?;
            if let Ok(attr) = self.rt.block_on(self.fs.getattr(&ctx.path)) {
                self.fill_file_info(&attr, file_info);
            }
        }
        Ok(())
    }

    fn cleanup(&self, context: &Self::FileContext, _file_name: Option<&U16CStr>, _flags: u32) {
        if context.delete_on_close.load(Ordering::Acquire) {
            let res = if context.is_dir {
                self.rt.block_on(self.fs.rmdir(&context.path))
            } else {
                self.rt.block_on(self.fs.unlink(&context.path, false))
            };
            if let Err(e) = res {
                error!(path = %context.path, error = %e, "WinFsp delete_on_close failed");
            }
        } else if let Some(fh) = context.fh {
            let _ = self.rt.block_on(self.fs.flush(fh));
        }
    }

    fn close(&self, context: Self::FileContext) {
        if let Some(fh) = context.fh {
            let _ = self.rt.block_on(self.fs.release(fh));
        }
    }

    fn rename(
        &self,
        _context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        _replace_if_exists: bool,
    ) -> FspResult<()> {
        let from = Self::nt_to_virtual_path(file_name)?;
        let to = Self::nt_to_virtual_path(new_file_name)?;
        self.rt
            .block_on(self.fs.rename(&from, &to))
            .map_err(Self::map_err)
    }

    fn get_file_info(
        &self,
        context: &Self::FileContext,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        let attr = self
            .rt
            .block_on(self.fs.getattr(&context.path))
            .map_err(Self::map_err)?;
        self.fill_file_info(&attr, file_info);
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker<'_>,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        let entries = self
            .rt
            .block_on(self.fs.readdir(&context.path))
            .map_err(Self::map_err)?;
        let mut cursor = 0u32;
        let start_after = marker.inner_as_cstr().map(|s| s.to_string_lossy());
        let mut passed = start_after.is_none();

        for entry in entries {
            if !passed {
                if start_after.as_deref() == Some(entry.name.as_str()) {
                    passed = true;
                }
                continue;
            }
            let mut dir_info: DirInfo = DirInfo::new();
            let _ = dir_info.set_name(OsStr::new(&entry.name));
            let info = dir_info.file_info_mut();
            info.file_attributes = if entry.kind == EntryKind::Directory {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_NORMAL
            };
            info.file_size = entry.size;
            info.allocation_size = (entry.size + 4095) & !4095;
            if dir_info.append_to_buffer(buffer, &mut cursor).is_err() {
                break;
            }
        }
        Ok(cursor)
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        out_volume_info.total_size = 1024 * 1024 * 1024 * 1024; // 1 TiB virtual reported
        out_volume_info.free_size = 1024 * 1024 * 1024 * 1024;
        out_volume_info.set_volume_label(&self.volume_name);
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> FspResult<()> {
        context
            .delete_on_close
            .store(delete_file, Ordering::Release);
        Ok(())
    }
}

pub fn mount_winfsp(
    fs: Arc<dyn VirtualFs>,
    mount_point: &Path,
    config: &MountConfig,
    rt: tokio::runtime::Handle,
) -> Result<()> {
    let init = winfsp::winfsp_init();
    if init.is_err() {
        return Err(Error::Filesystem(
            "WinFsp runtime (winfsp-x64.dll) not found. Install WinFsp 2.1+ via `winget install WinFsp.WinFsp`".into(),
        ));
    }

    let mut params = VolumeParams::new();
    params
        .sector_size(512)
        .sectors_per_allocation_unit(8)
        .max_component_length(255)
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(false)
        .post_cleanup_when_modified_only(true);

    let ctx = Tele2DriveWinFs {
        fs,
        rt,
        volume_name: config.volume_name.clone(),
    };
    let mut host = FileSystemHost::new(params, ctx)
        .map_err(|e| Error::Filesystem(format!("WinFsp host creation failed: {e}")))?;

    let mp_str = mount_point.to_string_lossy();
    info!(mount_point = %mp_str, "mounting Tele2Drive-RS via WinFsp");
    host.mount(mp_str.as_ref())
        .map_err(|e| Error::Filesystem(format!("WinFsp mount failed at '{mp_str}': {e}")))?;
    host.start()
        .map_err(|e| Error::Filesystem(format!("WinFsp start failed: {e}")))?;

    // Wait for Ctrl-C to unmount cleanly
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = tokio::runtime::Handle::try_current().map(|h| {
        h.spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(());
        });
    });
    let _ = rx.recv();
    host.stop();
    host.unmount();
    info!("unmounted WinFsp drive cleanly");
    Ok(())
}
