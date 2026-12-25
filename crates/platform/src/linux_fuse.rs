//! Linux FUSE 3 adapter using pure-Rust `fuser` 0.23.x.
//!
//! Bridges kernel VFS operations (`/dev/fuse` + `fusermount3`) to the shared
//! `tele2drive_fs::VirtualFs` trait.

use fuser::{
    AccessFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, Mode, MountOption, OpenFlags, Owner, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyStatx, ReplyWrite,
    ReplyXattr, Request, SecurityContext, SessionACL, SetAttr, StatxMask,
};
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tele2drive_core::config::MountConfig;
use tele2drive_core::{EntryKind, Error, Result, VirtualPath};
use tele2drive_fs::{FileAttrInfo, VirtualFs};
use tracing::info;

const TTL: Duration = Duration::from_secs(1);

struct FuseAdapter {
    fs: Arc<dyn VirtualFs>,
    rt: tokio::runtime::Handle,
    uid: u32,
    gid: u32,
}

impl FuseAdapter {
    fn to_sys_time(dt: chrono::DateTime<chrono::Utc>) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(dt.timestamp().max(0) as u64)
    }

    fn to_fuse_attr(&self, info: &FileAttrInfo) -> FileAttr {
        let kind = match info.kind {
            EntryKind::Directory => FileType::Directory,
            EntryKind::File => FileType::RegularFile,
        };
        let perm = match (info.kind, self.fs.read_only()) {
            (EntryKind::Directory, true) => 0o555,
            (EntryKind::Directory, false) => 0o755,
            (EntryKind::File, true) => 0o444,
            (EntryKind::File, false) => 0o644,
        };
        FileAttr {
            ino: INodeNo(info.inode),
            size: info.size,
            blocks: info.size.div_ceil(512),
            atime: Self::to_sys_time(info.accessed_at),
            mtime: Self::to_sys_time(info.modified_at),
            ctime: Self::to_sys_time(info.modified_at),
            crtime: Self::to_sys_time(info.created_at),
            kind,
            perm,
            nlink: if info.kind == EntryKind::Directory {
                2
            } else {
                1
            },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn map_err(e: Error) -> Errno {
        match e {
            Error::NotFound(_) => Errno::ENOENT,
            Error::AlreadyExists(_) => Errno::EEXIST,
            Error::NotADirectory(_) => Errno::ENOTDIR,
            Error::IsADirectory(_) => Errno::EISDIR,
            Error::DirectoryNotEmpty(_) => Errno::ENOTEMPTY,
            Error::PermissionDenied(_) => Errno::EACCES,
            Error::InvalidPath { .. } => Errno::EINVAL,
            Error::Unsupported(_) => Errno::ENOSYS,
            _ => Errno::EIO,
        }
    }

    fn child_path(&self, parent: INodeNo, name: &OsStr) -> std::result::Result<VirtualPath, Errno> {
        let parent_vp = self.fs.path_for_inode(parent.0).ok_or(Errno::ENOENT)?;
        let name_str = name.to_str().ok_or(Errno::EINVAL)?;
        parent_vp.join(name_str).map_err(Self::map_err)
    }
}

impl Filesystem for FuseAdapter {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let vp = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.rt.block_on(self.fs.getattr(&vp)) {
            Ok(info) => reply.entry(&TTL, &self.to_fuse_attr(&info), Generation(0)),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let Some(vp) = self.fs.path_for_inode(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        match self.rt.block_on(self.fs.getattr(&vp)) {
            Ok(info) => reply.attr(&TTL, &self.to_fuse_attr(&info)),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn statx(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: Option<FileHandle>,
        _mask: StatxMask,
        reply: ReplyStatx,
    ) {
        // Returning ENOSYS permanently disables FUSE_STATX on this connection; kernel uses getattr.
        reply.error(Errno::ENOSYS);
    }

    fn getxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _size: u32,
        reply: ReplyXattr,
    ) {
        // Extended attributes are unsupported on Telegram-backed storage.
        reply.error(Errno::ENOSYS);
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        let Some(vp) = self.fs.path_for_inode(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        if let Err(e) = self.rt.block_on(self.fs.getattr(&vp)) {
            return reply.error(Self::map_err(e));
        }
        if self.fs.read_only() && mask.contains(AccessFlags::W_OK) {
            return reply.error(Errno::EROFS);
        }
        reply.ok();
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        _fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let Some(vp) = self.fs.path_for_inode(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        if let Some(new_size) = changes.size
            && let Err(e) = self.rt.block_on(self.fs.truncate(&vp, new_size))
        {
            return reply.error(Self::map_err(e));
        }
        match self.rt.block_on(self.fs.getattr(&vp)) {
            Ok(info) => reply.attr(&TTL, &self.to_fuse_attr(&info)),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(vp) = self.fs.path_for_inode(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        let entries = match self.rt.block_on(self.fs.readdir(&vp)) {
            Ok(e) => e,
            Err(e) => return reply.error(Self::map_err(e)),
        };

        let mut all: Vec<(u64, FileType, String)> = vec![
            (ino.0, FileType::Directory, ".".to_string()),
            (ino.0, FileType::Directory, "..".to_string()),
        ];
        for e in entries {
            if let Ok(cp) = VirtualPath::parse(&e.virtual_path) {
                let c_ino = self.fs.inode_for_path(&cp);
                let ft = match e.kind {
                    EntryKind::Directory => FileType::Directory,
                    EntryKind::File => FileType::RegularFile,
                };
                all.push((c_ino, ft, e.name));
            }
        }

        for (i, (c_ino, ft, name)) in all.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(c_ino), (i + 1) as u64, ft, name) {
                break;
            }
        }
        reply.ok();
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: Mode,
        _umask: Mode,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let vp = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.rt.block_on(self.fs.mkdir(&vp)) {
            Ok(info) => reply.entry(&TTL, &self.to_fuse_attr(&info), Generation(0)),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let vp = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.rt.block_on(self.fs.rmdir(&vp)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: Mode,
        _umask: Mode,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let vp = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let attr = match self.rt.block_on(self.fs.create_file(&vp)) {
            Ok(a) => a,
            Err(e) => return reply.error(Self::map_err(e)),
        };
        let fh = match self.rt.block_on(self.fs.open_write(&vp, true)) {
            Ok(h) => h,
            Err(e) => return reply.error(Self::map_err(e)),
        };
        reply.created(
            &TTL,
            &self.to_fuse_attr(&attr),
            Generation(0),
            FileHandle(fh),
            FopenFlags::empty(),
        );
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let vp = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        match self.rt.block_on(self.fs.unlink(&vp, false)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: fuser::RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        if flags.contains(fuser::RenameFlags::RENAME_EXCHANGE) {
            return reply.error(Errno::ENOSYS);
        }
        let from = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let to = match self.child_path(newparent, newname) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        if flags.contains(fuser::RenameFlags::RENAME_NOREPLACE)
            && self.rt.block_on(self.fs.getattr(&to)).is_ok()
        {
            return reply.error(Errno::EEXIST);
        }
        match self.rt.block_on(self.fs.rename(&from, &to)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let Some(vp) = self.fs.path_for_inode(ino.0) else {
            return reply.error(Errno::ENOENT);
        };
        let raw_flags = flags.0;
        let acc = raw_flags & libc::O_ACCMODE;
        let wants_write = acc == libc::O_WRONLY || acc == libc::O_RDWR;
        let truncate = (raw_flags & libc::O_TRUNC) != 0;
        let res = if wants_write {
            self.rt.block_on(self.fs.open_write(&vp, truncate))
        } else {
            self.rt.block_on(self.fs.open_read(&vp))
        };
        match res {
            Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        match self.rt.block_on(self.fs.read(fh.0, offset, size as usize)) {
            Ok(data) => reply.data(&data),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: fuser::WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        match self.rt.block_on(self.fs.write(fh.0, offset, data)) {
            Ok(n) => reply.written(n as u32),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        match self.rt.block_on(self.fs.flush(fh.0)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        match self.rt.block_on(self.fs.release(fh.0)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(Self::map_err(e)),
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        // Report 1 TiB virtual capacity with 4 KiB blocks
        let bsize = 4096u32;
        let blocks = (1024u64 * 1024 * 1024 * 1024) / bsize as u64;
        reply.statfs(
            blocks, blocks, blocks, 1_000_000, 1_000_000, bsize, 255, bsize,
        );
    }
}

pub fn mount_fuse(
    fs: Arc<dyn VirtualFs>,
    mount_point: &Path,
    config: &MountConfig,
    rt: tokio::runtime::Handle,
) -> Result<()> {
    std::fs::create_dir_all(mount_point)?;
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };

    let mut cfg = Config::default();
    cfg.mount_options = vec![
        MountOption::FSName(config.volume_name.clone()),
        MountOption::AutoUnmount,
    ];
    if config.read_only {
        cfg.mount_options.push(MountOption::RO);
    }
    if config.allow_other {
        cfg.acl = SessionACL::All;
    }

    let adapter = FuseAdapter { fs, rt, uid, gid };
    info!(mount_point = %mount_point.display(), "mounting Tele2Drive-RS via FUSE 3");
    fuser::mount(adapter, mount_point, &cfg).map_err(|e| {
        Error::Filesystem(format!(
            "FUSE mount failed at {}: {e}",
            mount_point.display()
        ))
    })?;
    Ok(())
}
