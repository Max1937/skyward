//! The credential service, asked for the key a locked user's blob was
//! unwrapped with: that key lives in the secure world, so only the service
//! beside it can unwrap the blob, and a program of its own never can.
//!
//! The service is started only when the key is wanted. Started on the way up
//! instead, one that cannot start keeps the phone from coming up at all.

use anyhow::{bail, Result};

use crate::driver::Binder;
use crate::parcel::Parcel;
use crate::service;

/// The service that keeps the keys.
pub const SERVICE: &str = "android.security.keystore";

/// The interface it answers on, in the name the old methods are filed under.
pub const DESCRIPTOR: &str = "android.security.keystore.IKeystoreService";

/// Where it keeps what it knows, made fresh each time it is started: what it
/// needs for this is the key in the secure world, not a table of its own.
const STORE: &str = "/tmp/misc/keystore";

/// Where its libraries are kept, before the ones the recovery itself uses.
const LIBRARIES: &str = "/system/lib64/ks:/system/lib64:/vendor/lib64";

/// The numbers a method of this interface can have: the first is one past
/// the numbers the interface machinery keeps for itself.
const CODES: std::ops::RangeInclusive<u32> = 1..=48;

/// A key longer than this is not one entry, whatever the reply says.
const LONGEST: usize = 4096;

/// Ask the service for `name`, which is the key a locked user's blob was
/// unwrapped with, on behalf of `uid`. The reply is the key itself.
pub fn get(binder: &Binder, name: &str, uid: i32) -> Result<Vec<u8>> {
    let mut handle = service::find(binder, SERVICE)?;
    if handle.is_none() {
        start()?;
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            handle = service::find(binder, SERVICE)?;
            if handle.is_some() {
                break;
            }
        }
    }
    let handle = match handle {
        Some(h) => h,
        None => bail!("the credential service did not come up"),
    };
    let mut tried = Vec::new();
    for code in CODES {
        let mut call = Parcel::call(DESCRIPTOR);
        call.string(name);
        call.i32(uid);
        let reply = match handle.transact(code, &call) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if let Some(key) = as_key(reply.bytes()) {
            return Ok(key);
        }
        tried.push(code);
    }
    bail!(
        "the credential service answered none of {} numbers with a key for {name} (tried {tried:?})",
        CODES.count()
    )
}

/// Start the service, and let it go on its own: it is not waited on, and
/// nothing depends on it staying up.
fn start() -> Result<()> {
    let _ = std::fs::create_dir_all(STORE);
    let mut command = std::process::Command::new("/system/bin/keystore2");
    command.arg(STORE).env("LD_LIBRARY_PATH", LIBRARIES);
    match command.spawn() {
        Ok(_) => Ok(()),
        Err(e) => bail!("start the credential service: {e}"),
    }
}

/// The key in a reply, if that is what the reply holds: the status the
/// interface writes first, then the length of what came back, then the
/// bytes themselves.
fn as_key(reply: &[u8]) -> Option<Vec<u8>> {
    let word = |at: usize| -> Option<u32> {
        let bytes = reply.get(at..at + 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    // A reply that failed says so in the first word, and holds nothing else.
    let status = word(0)? as i32;
    if status != 0 {
        return None;
    }
    let length = word(4)? as usize;
    if length == 0 || length > LONGEST {
        return None;
    }
    let start = 8;
    reply.get(start..start + length).map(|b| b.to_vec())
}

#[cfg(test)]
mod tests {
    use super::as_key;

    /// A reply holding a key is read as that key.
    #[test]
    fn a_key_is_read_out_of_a_reply() {
        let mut reply = Vec::new();
        reply.extend_from_slice(&0i32.to_le_bytes());
        reply.extend_from_slice(&3i32.to_le_bytes());
        reply.extend_from_slice(&[7, 8, 9]);
        assert_eq!(as_key(&reply), Some(vec![7, 8, 9]));
    }

    /// A reply that failed is not a key, however it is shaped.
    #[test]
    fn a_failure_is_not_a_key() {
        let mut reply = Vec::new();
        reply.extend_from_slice(&(-1i32).to_le_bytes());
        reply.extend_from_slice(&3i32.to_le_bytes());
        reply.extend_from_slice(&[7, 8, 9]);
        assert_eq!(as_key(&reply), None);
    }

    /// A reply too short to hold a length is not a key.
    #[test]
    fn a_short_reply_is_not_a_key() {
        assert_eq!(as_key(&[0, 0, 0, 0]), None);
    }
}
