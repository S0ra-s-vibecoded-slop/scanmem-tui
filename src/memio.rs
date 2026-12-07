//! Direct access to a process's memory through `/proc/<pid>/mem`.
//!
//! Reads and writes here do NOT attach with ptrace (unlike scanmem's own
//! `write` command), so they don't stop the target. That is what makes
//! repeated "freeze" writes cheap enough to run many times per second.

use crate::datatype::DataType;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;

pub struct MemIo {
    file: File,
    writable: bool,
}

/// A PID paired with the start time of the instance it named, so a fresh
/// handle can be bound to that instance rather than to a recycled PID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessRef {
    pub pid: u32,
    pub start_time: Option<u64>,
}

impl ProcessRef {
    /// Opens a read-only handle for consumers that only inspect memory.
    pub fn open_read_only(self) -> io::Result<MemIo> {
        MemIo::open_checked_read_only(self.pid, self.start_time)
    }
}

impl MemIo {
    pub fn open(pid: u32) -> io::Result<MemIo> {
        let path = format!("/proc/{pid}/mem");
        if let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) {
            return Ok(MemIo {
                file,
                writable: true,
            });
        }
        // Read-only still lets us display values.
        let file = File::open(&path)?;
        Ok(MemIo {
            file,
            writable: false,
        })
    }

    /// Opens `pid`'s memory read-only. Consumers that only inspect memory use
    /// this so their handle cannot write even when permissions would allow it.
    pub fn open_read_only(pid: u32) -> io::Result<MemIo> {
        let file = File::open(format!("/proc/{pid}/mem"))?;
        Ok(MemIo {
            file,
            writable: false,
        })
    }

    /// Opens `pid`'s memory only if it is still the process instance that
    /// had `start_time`. A recycled PID has a different start time, so a
    /// worker cannot read the replacement's bytes with the old maps.
    pub fn open_checked(pid: u32, start_time: Option<u64>) -> io::Result<MemIo> {
        open_checked_with(pid, start_time, MemIo::open)
    }

    /// The read-only equivalent of [`MemIo::open_checked`].
    pub fn open_checked_read_only(pid: u32, start_time: Option<u64>) -> io::Result<MemIo> {
        open_checked_with(pid, start_time, MemIo::open_read_only)
    }

    pub fn read_into(&self, addr: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(buf, addr)
    }

    /// The value at `addr` rendered as `ty`, or `None` when unreadable.
    pub fn read_as(&self, addr: u64, ty: DataType) -> Option<String> {
        let mut buf = [0u8; 8];
        let bytes = &mut buf[..ty.size()];
        self.read_into(addr, bytes).ok()?;
        Some(ty.format_bytes(bytes))
    }

    pub fn write(&self, addr: u64, data: &[u8]) -> io::Result<()> {
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "/proc/<pid>/mem is not writable for this user",
            ));
        }
        self.file.write_all_at(data, addr)
    }
}

/// Runs the instance checks around `open`, so writable and read-only handles
/// share exactly the same PID-reuse protection.
fn open_checked_with(
    pid: u32,
    start_time: Option<u64>,
    open: impl FnOnce(u32) -> io::Result<MemIo>,
) -> io::Result<MemIo> {
    let expected = start_time.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the process identity is unknown; refusing to open its memory",
        )
    })?;
    // Check before opening so a recycled PID is never opened at all, and
    // again afterwards so a swap between the check and the open is caught.
    if process_start_time(pid)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the process was replaced by another with the same PID",
        ));
    }
    let memory = open(pid)?;
    if process_start_time(pid)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the process was replaced by another with the same PID",
        ));
    }
    Ok(memory)
}

/// The kernel start time of `pid` in clock ticks since boot. Together with
/// the PID it identifies one process instance across PID reuse.
pub fn process_start_time(pid: u32) -> io::Result<u64> {
    // Read bytes: `comm` is arbitrary bytes, not necessarily UTF-8.
    let stat = fs::read(format!("/proc/{pid}/stat"))?;
    parse_start_time(&stat)
}

fn parse_start_time(stat: &[u8]) -> io::Result<u64> {
    // Field 2 (`comm`) may contain spaces and parentheses, so everything
    // after it starts at the last ')'. `starttime` is field 22, i.e. the
    // 20th whitespace-separated token after `comm`.
    let close = stat
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed process stat"))?;
    let rest = &stat[close + 1..];
    let field = rest
        .split(u8::is_ascii_whitespace)
        .filter(|token| !token.is_empty())
        .nth(19)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "no start time in process stat")
        })?;
    std::str::from_utf8(field)
        .ok()
        .and_then(|token| token.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no start time in process stat"))
}

#[cfg(test)]
mod tests {
    use super::{MemIo, parse_start_time, process_start_time};

    #[test]
    fn start_time_survives_spaces_and_parens_in_comm() {
        let mut fields: Vec<String> = (3..=21).map(|field| field.to_string()).collect();
        fields.push("424242".to_string());
        let stat = format!("123 (a )( b) {}", fields.join(" "));
        assert_eq!(parse_start_time(stat.as_bytes()).unwrap(), 424_242);
    }

    #[test]
    fn start_time_survives_a_non_utf8_comm() {
        let mut fields: Vec<String> = (3..=21).map(|field| field.to_string()).collect();
        fields.push("777".to_string());
        let mut stat = b"123 (a \xff b) ".to_vec();
        stat.extend_from_slice(fields.join(" ").as_bytes());
        assert_eq!(parse_start_time(&stat).unwrap(), 777);
    }

    #[test]
    fn a_mismatched_start_time_is_not_opened() {
        let pid = std::process::id();
        let Ok(start_time) = process_start_time(pid) else {
            return; // no /proc in this environment; nothing to prove
        };
        if MemIo::open(pid).is_err() {
            return; // /proc/<pid>/mem is not readable here
        }
        assert!(MemIo::open_checked(pid, None).is_err());
        assert!(MemIo::open_checked(pid, Some(start_time + 1)).is_err());
        assert!(MemIo::open_checked(pid, Some(start_time)).is_ok());
        assert!(MemIo::open_checked_read_only(pid, None).is_err());
        assert!(MemIo::open_checked_read_only(pid, Some(start_time + 1)).is_err());
        let Ok(read_only) = MemIo::open_checked_read_only(pid, Some(start_time)) else {
            return; // /proc/<pid>/mem is not readable here
        };
        assert!(
            read_only.write(0, &[0]).is_err(),
            "a read-only Code handle must not be able to write"
        );
    }
}
