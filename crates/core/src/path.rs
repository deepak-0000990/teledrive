use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// A validated, normalized POSIX-style virtual path beginning with `/` (no trailing `/` except root).
/// Rejects path traversal (`..`), null bytes, control chars, and Windows-illegal names so paths
/// remain portable across Windows 10/11 and Linux.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VirtualPath(String);

impl VirtualPath {
    pub fn root() -> Self {
        Self("/".to_string())
    }

    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() {
            return Err(Error::InvalidPath {
                path: raw.to_string(),
                reason: "path cannot be empty".to_string(),
            });
        }
        if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(Error::InvalidPath {
                path: raw.to_string(),
                reason: "contains null byte or control character".to_string(),
            });
        }
        // Reject raw backslashes used to bypass traversal checks on cross-platform clients
        if raw.contains('\\') {
            return Err(Error::InvalidPath {
                path: raw.to_string(),
                reason: "backslashes are not permitted in virtual paths; use '/'".to_string(),
            });
        }
        if !raw.starts_with('/') {
            return Err(Error::InvalidPath {
                path: raw.to_string(),
                reason: "virtual path must start with '/'".to_string(),
            });
        }

        let mut segments = Vec::new();
        for seg in raw.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return Err(Error::InvalidPath {
                    path: raw.to_string(),
                    reason: "path traversal ('..') is forbidden".to_string(),
                });
            }
            validate_segment(raw, seg)?;
            segments.push(seg);
        }

        if segments.is_empty() {
            Ok(Self::root())
        } else {
            Ok(Self(format!("/{}", segments.join("/"))))
        }
    }

    pub fn join(&self, name: &str) -> Result<Self> {
        if name.contains('/') || name.contains('\\') {
            return Err(Error::InvalidPath {
                path: name.to_string(),
                reason: "entry name cannot contain path separators".to_string(),
            });
        }
        validate_segment(name, name)?;
        if self.is_root() {
            Self::parse(&format!("/{name}"))
        } else {
            Self::parse(&format!("{}/{name}", self.0))
        }
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            None
        } else {
            self.0.rsplit('/').next()
        }
    }

    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        match self.0.rfind('/') {
            Some(0) => Some(Self::root()),
            Some(idx) => Some(Self(self.0[..idx].to_string())),
            None => None,
        }
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }
}

pub fn validate_segment(full_path: &str, seg: &str) -> Result<()> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(Error::InvalidPath {
            path: full_path.to_string(),
            reason: format!("invalid segment '{seg}'"),
        });
    }
    if seg.len() > 255 {
        return Err(Error::InvalidPath {
            path: full_path.to_string(),
            reason: "segment exceeds 255 bytes".to_string(),
        });
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return Err(Error::InvalidPath {
            path: full_path.to_string(),
            reason: "segment cannot end with '.' or space (Windows compatibility)".to_string(),
        });
    }
    for ch in ['<', '>', ':', '"', '|', '?', '*'] {
        if seg.contains(ch) {
            return Err(Error::InvalidPath {
                path: full_path.to_string(),
                reason: format!("segment contains illegal character '{ch}'"),
            });
        }
    }
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(Error::InvalidPath {
            path: full_path.to_string(),
            reason: format!("reserved Windows device name '{seg}'"),
        });
    }
    Ok(())
}

impl fmt::Display for VirtualPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for VirtualPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VirtualPath({:?})", self.0)
    }
}

impl TryFrom<String> for VirtualPath {
    type Error = Error;
    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl From<VirtualPath> for String {
    fn from(value: VirtualPath) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_paths() {
        assert_eq!(VirtualPath::parse("/").unwrap().as_str(), "/");
        assert_eq!(
            VirtualPath::parse("/docs//work/./report.pdf")
                .unwrap()
                .as_str(),
            "/docs/work/report.pdf"
        );
        assert_eq!(
            VirtualPath::parse("/docs/work/").unwrap().as_str(),
            "/docs/work"
        );
    }

    #[test]
    fn rejects_traversal_and_invalid_names() {
        assert!(VirtualPath::parse("/docs/../secret").is_err());
        assert!(VirtualPath::parse("relative/path").is_err());
        assert!(VirtualPath::parse("/foo\\bar").is_err());
        assert!(VirtualPath::parse("/foo\0bar").is_err());
        assert!(VirtualPath::parse("/CON.txt").is_err());
        assert!(VirtualPath::parse("/trailing.").is_err());
        assert!(VirtualPath::parse("/bad:name").is_err());
    }

    #[test]
    fn parent_and_file_name_work() {
        let p = VirtualPath::parse("/a/b/c.txt").unwrap();
        assert_eq!(p.file_name(), Some("c.txt"));
        assert_eq!(p.parent().unwrap().as_str(), "/a/b");
        assert_eq!(p.parent().unwrap().parent().unwrap().as_str(), "/a");
        assert_eq!(
            p.parent()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .as_str(),
            "/"
        );
        assert!(VirtualPath::root().parent().is_none());
    }
}
