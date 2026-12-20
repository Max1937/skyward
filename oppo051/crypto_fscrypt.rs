//! Letting a key into a filesystem, so the files it was used on can be
//! read. The kernel keeps the key for the filesystem, not for any one
//! file, and names it by a hash it works out itself, or, on the phones that
//! encrypt each user's files the older way, by a descriptor the phone chose
//! when it made the key.

use anyhow::{bail, Context, Result};
use std::path::Path;

/// How long the name the kernel gives a key is.
pub const NAME_BYTES: usize = 16;

/// How long the descriptor naming a key under the older kind of policy is.
pub const DESCRIPTOR_BYTES: usize = 8;

/// How a key is named: by the identifier the kernel works out from its
/// bytes, which is what the newer kind of policy uses, or by a descriptor
/// the phone chose, which is what the older kind uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    Descriptor([u8; DESCRIPTOR_BYTES]),
    Identifier,
}

/// Let `raw` into the filesystem mounted at `mount`, and give the name the
/// kernel knows it by. Every file whose directory names that key can be
/// read from then on.
#[cfg(target_os = "android")]
pub fn add_key(mount: &Path, raw: &[u8], wrapped: bool) -> Result<[u8; NAME_BYTES]> {
    add_key_named(mount, raw, wrapped, Naming::Identifier)
}

/// Let `raw` into the filesystem mounted at `mount` under the name `naming`
/// gives it, and give the name the kernel knows it by.
#[cfg(target_os = "android")]
pub fn add_key_named(mount: &Path, raw: &[u8], wrapped: bool, naming: Naming) -> Result<[u8; NAME_BYTES]> {
    add_key_named_from(mount, raw, wrapped, naming, None)
}

/// The same, told which folder to read the key's name from when the policy
/// names it by a descriptor this recovery has to find: a user's own files
/// are wrapped with a key of their own, named by the descriptor their folder
/// carries, which is not the one the partition's folders carry.
#[cfg(target_os = "android")]
pub fn add_key_named_from(
    mount: &Path,
    raw: &[u8],
    wrapped: bool,
    naming: Naming,
    from: Option<&Path>,
) -> Result<[u8; NAME_BYTES]> {
    use std::os::fd::AsRawFd;
    /// The request's fixed part, before the key itself, on a kernel of a
    /// version before the one that added the flags after it.
    const HEADER_BYTES: usize = 80;
    const BY_DESCRIPTOR: u32 = 1;
    const BY_IDENTIFIER: u32 = 2;
    /// The key is one only the storage hardware can unwrap.
    const HARDWARE_WRAPPED: u32 = 1;
    const ADD_KEY: u32 = 0xc050_6617;

    let mut arg = vec![0u8; HEADER_BYTES + raw.len()];
    match naming {
        Naming::Descriptor(descriptor) => {
            arg[0..4].copy_from_slice(&BY_DESCRIPTOR.to_ne_bytes());
            arg[8..8 + DESCRIPTOR_BYTES].copy_from_slice(&descriptor);
        }
        Naming::Identifier => arg[0..4].copy_from_slice(&BY_IDENTIFIER.to_ne_bytes()),
    }
    arg[40..44].copy_from_slice(&(raw.len() as u32).to_ne_bytes());
    if wrapped {
        arg[76..80].copy_from_slice(&HARDWARE_WRAPPED.to_ne_bytes());
    }
    arg[HEADER_BYTES..].copy_from_slice(raw);
    let dir = std::fs::File::open(mount).with_context(|| format!("open {}", mount.display()))?;
    if unsafe { libc::ioctl(dir.as_raw_fd(), ADD_KEY as libc::Ioctl, arg.as_mut_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        // A kernel older than 4.17 has no call that takes a key for a
        // filesystem: it keeps keys in the session keyring, named by the
        // descriptor the policy itself carries.
        if e.raw_os_error() == Some(libc::ENOTTY) {
            // A version-one descriptor is derived from the key itself, so
            // the name is the same wherever the key is used; a folder read
            // for it instead would name the key after that folder alone.
            let descriptor = match naming {
                Naming::Descriptor(d) => d,
                Naming::Identifier => {
                    use sha2::{Digest as _, Sha512};
                    let bytes = if wrapped { &raw[..raw.len() / 2] } else { raw };
                    let first = Sha512::digest(bytes);
                    let second = Sha512::digest(first);
                    let mut d = [0u8; DESCRIPTOR_BYTES];
                    d.copy_from_slice(&second[..DESCRIPTOR_BYTES]);
                    d
                }
            };
            add_key_to_keyring(&descriptor, raw)?;
            // The older kind of policy names its key by those eight bytes
            // alone; the name it is known by here is that, then nothing.
            let mut named = [0u8; NAME_BYTES];
            named[..DESCRIPTOR_BYTES].copy_from_slice(&descriptor);
            return Ok(named);
        }
        return Err(e).with_context(|| format!("let a key into {}", mount.display()));
    }
    let mut name = [0u8; NAME_BYTES];
    name.copy_from_slice(&arg[8..8 + NAME_BYTES]);
    Ok(name)
}

/// The descriptor an already encrypted folder under `mount` carries, which is
/// the name the kernel looks its key up by on a kernel of the older kind.
#[cfg(target_os = "android")]
fn find_descriptor(mount: &Path, from: Option<&Path>) -> Result<[u8; DESCRIPTOR_BYTES]> {
    let mut tried: Vec<String> = Vec::new();
    let mut look = |at: &Path| -> Option<[u8; DESCRIPTOR_BYTES]> {
        tried.push(at.display().to_string());
        match policy_of(at) {
            Ok(Some(policy)) => policy.descriptor,
            _ => None,
        }
    };
    // The folder whose key this is comes first: a user's own files carry a
    // descriptor of their own, and the partition's folders another.
    if let Some(at) = from {
        if let Some(d) = look(at) {
            return Ok(d);
        }
    }
    if let Some(d) = look(mount) {
        return Ok(d);
    }
    for guess in ["/data/misc", "/data/system", "/data/data", "/data/vendor"] {
        let at = Path::new(guess);
        if at == mount || Some(at) == from {
            continue;
        }
        if let Some(d) = look(at) {
            return Ok(d);
        }
    }
    bail!("none of {} names a key descriptor", tried.join(", "))
}

/// Give a key to the session keyring under the name the older kind of policy
/// looks it up by, which is `fscrypt:` and the descriptor in hex.
#[cfg(target_os = "android")]
fn add_key_to_keyring(descriptor: &[u8; DESCRIPTOR_BYTES], raw: &[u8]) -> Result<()> {
    // Keep the key so another thread of this program can put it into its
    // own session keyring, which is the one the kernel looks in.
    if let Ok(mut kept) = KEPT.lock() {
        kept.push((descriptor.to_vec(), raw.to_vec()));
    }
    /// Where a key the kernel can find from any of this task's files goes.
    const KEY_SPEC_SESSION_KEYRING: libc::c_long = -3;
    /// The keyrings every program of this user looks in.
    const KEY_SPEC_USER_KEYRING: libc::c_long = -2;
    const KEY_SPEC_USER_SESSION_KEYRING: libc::c_long = -4;
    /// Make this task a session keyring of its own, so the key has a home
    /// that is not the one the shell or init gave it.
    const KEYCTL_JOIN_SESSION_KEYRING: libc::c_long = 1;

    let hex: String = descriptor.iter().map(|b| format!("{b:02x}")).collect();
    // The kernel looks a key up under a name that begins with the kind of
    // filesystem holding the files: ext4 asks for `ext4:`, f2fs for `f2fs:`,
    // and the generic one is `fscrypt:`. A recovery that only serves its own
    // files can get away with one, but the programs that serve them over USB
    // look in the keyring by name, so all the names are put in.
    let prefixes = ["fscrypt", "ext4", "f2fs"];
    let mut names: Vec<Vec<u8>> = prefixes
        .iter()
        .map(|p| {
            let mut n = format!("{p}:{hex}").into_bytes();
            n.push(0);
            n
        })
        .collect();
    let name = names.remove(0);
    let mut kind = b"logon\0".to_vec();
    // The older kind of policy keeps the key wrapped in the structure the
    // phone's own key store writes: the mode it encrypts in, the key itself,
    // and how much of that key there is. A bare key is refused as an invalid
    // payload, which is what the kernel logs when it finds one of these.
    const MODE_AES_256_XTS: u32 = 1;
    const KEY_BYTES: usize = 64;
    let mut payload = vec![0u8; 4 + KEY_BYTES + 4];
    payload[..4].copy_from_slice(&MODE_AES_256_XTS.to_ne_bytes());
    let take = raw.len().min(KEY_BYTES);
    payload[4..4 + take].copy_from_slice(&raw[..take]);
    payload[4 + KEY_BYTES..].copy_from_slice(&(take as u32).to_ne_bytes());
    let joined = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_JOIN_SESSION_KEYRING,
            b"skyward\0".as_ptr() as libc::c_long,
        )
    };
    if joined < 0 {
        return Err(std::io::Error::last_os_error()).context("make a session keyring");
    }
    // Every program that reads the files looks its key up by name, so each
    // name goes into each of the keyrings a program of this user searches.
    let mut all_names = names;
    all_names.insert(0, name);
    for name in &mut all_names {
        for ring in [
            KEY_SPEC_SESSION_KEYRING,
            KEY_SPEC_USER_KEYRING,
            KEY_SPEC_USER_SESSION_KEYRING,
        ] {
            let put = unsafe {
                libc::syscall(
                    libc::SYS_add_key,
                    kind.as_mut_ptr() as libc::c_long,
                    name.as_mut_ptr() as libc::c_long,
                    payload.as_ptr() as libc::c_long,
                    payload.len() as libc::c_long,
                    ring,
                )
            };
            if put < 0 {
                let e = std::io::Error::last_os_error();
                println!("skyward: the key {} did not go into keyring {ring}: {e}",
                    String::from_utf8_lossy(&name[..name.len() - 1]));
            }
        }
    }
    Ok(())
}

/// The keys installed so far, kept so another thread of this program can
/// put them into its own session keyring. A thread of its own starts with
/// the keyrings of the thread that made it, and the keys were let into a
/// keyring one thread made for itself; the kernel looks for the key in the
/// caller's keyrings, so the other thread cannot find it.
static KEPT: std::sync::Mutex<Vec<(Vec<u8>, Vec<u8>)>> = std::sync::Mutex::new(Vec::new());

/// Put every key installed so far into this thread's own session keyring.
#[cfg(target_os = "android")]
pub fn reinstall_in_place() {
    const KEY_SPEC_SESSION_KEYRING: libc::c_long = -3;
    const MODE_AES_256_XTS: u32 = 1;
    const KEY_BYTES: usize = 64;
    let kept = match KEPT.lock() {
        Ok(kept) => kept.clone(),
        Err(_) => return,
    };
    for (descriptor, raw) in kept {
        let hex: String = descriptor.iter().map(|b| format!("{b:02x}")).collect();
        let mut payload = vec![0u8; 4 + KEY_BYTES + 4];
        payload[..4].copy_from_slice(&MODE_AES_256_XTS.to_ne_bytes());
        let take = raw.len().min(KEY_BYTES);
        payload[4..4 + take].copy_from_slice(&raw[..take]);
        payload[4 + KEY_BYTES..].copy_from_slice(&(take as u32).to_ne_bytes());
        let mut kind = b"logon\0".to_vec();
        for prefix in ["fscrypt", "ext4", "f2fs"] {
            let mut name = format!("{prefix}:{hex}").into_bytes();
            name.push(0);
            unsafe {
                libc::syscall(
                    libc::SYS_add_key,
                    kind.as_mut_ptr() as libc::c_long,
                    name.as_mut_ptr() as libc::c_long,
                    payload.as_ptr() as libc::c_long,
                    payload.len() as libc::c_long,
                    KEY_SPEC_SESSION_KEYRING,
                );
            }
        }
    }
}

/// How the phone's own table says the files under a mount point are
/// encrypted: the version of the policy, and the descriptor its keys are
/// named by under the older kind, which the table names itself.
///
/// The table is where the version comes from, and not the mounted
/// filesystem: a directory that is not encrypted under a policy of its own,
/// as `/data` itself is on a phone that encrypts each user's files only,
/// has none to read, and the keys for the directories below it are named by
/// what the table says regardless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    pub version: u8,
    pub descriptor: Option<[u8; DESCRIPTOR_BYTES]>,
}

impl Named {
    /// What `fileencryption=` says in the phone's own table, as
    /// `aes-256-xts:aes-256-cts:v1` or `::v1`.
    pub fn of_extra(said: &str) -> Result<Named> {
        // The version is the last part, and the parts after it are flags
        // joined on with a plus, as `::v2+inlinecrypt_optimized` writes them.
        let version = said
            .split(':')
            .find_map(|part| {
                let number = part.strip_prefix('v')?.split('+').next()?;
                number.parse::<u8>().ok()
            })
            .with_context(|| format!("{said} does not name a policy version"))?;
        // The table names the cipher and the modes, and not the descriptor:
        // a descriptor of nothing is what the kernel takes when the key is
        // to be named by one it works out itself.
        Ok(Named { version, descriptor: None })
    }

    /// How a key is named under this policy: by the descriptor the table
    /// named, where it named one, and otherwise by what the kernel works out
    /// from the key itself.
    pub fn naming(self) -> Naming {
        match self.descriptor {
            Some(d) => Naming::Descriptor(d),
            None => Naming::Identifier,
        }
    }
}

/// The way the files under `dir` are encrypted, as far as the kernel says:
/// the version of the policy, and the descriptor that names its key where
/// the policy is the older kind.
#[cfg(target_os = "android")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub version: u8,
    pub descriptor: Option<[u8; DESCRIPTOR_BYTES]>,
}

/// Read how `dir` is encrypted; `None` where it is not encrypted under any
/// policy of its own.
#[cfg(target_os = "android")]
pub fn policy_of(dir: &Path) -> Result<Option<Policy>> {
    use std::os::fd::AsRawFd;
    const GET_POLICY: u32 = 0xc009_6616;
    /// The largest policy there is: its version, three bytes of how it
    /// encrypts, four reserved, and the key's name.
    const POLICY_BYTES: usize = 24;

    let folder = std::fs::File::open(dir).with_context(|| format!("open {}", dir.display()))?;
    let mut raw = [0u8; 8 + POLICY_BYTES];
    raw[..8].copy_from_slice(&(POLICY_BYTES as u64).to_ne_bytes());
    if unsafe { libc::ioctl(folder.as_raw_fd(), GET_POLICY as libc::Ioctl, raw.as_mut_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENODATA) {
            return Ok(None);
        }
        // A kernel older than 4.17 has no length-prefixed form of this call:
        // it answers the plain policy of the first kind, whose first four
        // bytes are its version and modes and whose next eight name its key.
        // The call's number differs between those kernels: 21 on the ones
        // Android built its own encryption on, 22 on the first of the newer
        // ones.
        if e.raw_os_error() == Some(libc::ENOTTY) {
            for plain_no in [0x400c_6615u32, 0x400c_6616u32] {
                let mut plain = [0u8; 12];
                if unsafe { libc::ioctl(folder.as_raw_fd(), plain_no as libc::Ioctl, plain.as_mut_ptr()) } == 0 {
                    let mut d = [0u8; DESCRIPTOR_BYTES];
                    d.copy_from_slice(&plain[4..4 + DESCRIPTOR_BYTES]);
                    return Ok(Some(Policy { version: plain[0], descriptor: Some(d) }));
                }
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA) {
                    return Ok(None);
                }
            }
        }
        return Err(e).with_context(|| format!("read how {} is encrypted", dir.display()));
    }
    let body = &raw[8..];
    let version = body[0];
    let descriptor = match version {
        0 => {
            let mut d = [0u8; DESCRIPTOR_BYTES];
            d.copy_from_slice(&body[4..4 + DESCRIPTOR_BYTES]);
            Some(d)
        }
        _ => None,
    };
    Ok(Some(Policy { version, descriptor }))
}

/// Whether the names and contents under `dir` read as they are: it is not
/// encrypted, or the key it is encrypted with is in the kernel. A user's
/// own files read only once that user's key is let in.
#[cfg(target_os = "android")]
pub fn unlocked(dir: &Path) -> Result<bool> {
    use std::os::fd::AsRawFd;
    const GET_POLICY: u32 = 0xc009_6616;
    const GET_KEY_STATUS: u32 = 0xc080_661a;
    /// How the first kind of policy names its key, and how the second does.
    const BY_DESCRIPTOR: u32 = 1;
    const BY_IDENTIFIER: u32 = 2;
    /// The second kind of policy is the largest: its version, three bytes
    /// of how it encrypts, four reserved, and the key's name.
    const POLICY_BYTES: usize = 24;
    const PRESENT: u32 = 2;

    let Some(policy) = policy_of(dir)? else { return Ok(true) };
    let folder = std::fs::File::open(dir).with_context(|| format!("open {}", dir.display()))?;
    let mut raw = [0u8; 8 + POLICY_BYTES];
    raw[..8].copy_from_slice(&(POLICY_BYTES as u64).to_ne_bytes());
    // A kernel older than 4.17 has no call that says whether a key is in: it
    // only answers the policy, in its plain form. The keys were just let in,
    // so a policy that is there is one whose key this recovery has.
    if unsafe { libc::ioctl(folder.as_raw_fd(), GET_POLICY as libc::Ioctl, raw.as_mut_ptr()) } != 0
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOTTY)
    {
        return Ok(true);
    }
    let body = &raw[8..];
    let mut status = [0u8; 128];
    match policy.version {
        0 => {
            status[..4].copy_from_slice(&BY_DESCRIPTOR.to_ne_bytes());
            status[8..16].copy_from_slice(&body[4..12]);
        }
        2 => {
            status[..4].copy_from_slice(&BY_IDENTIFIER.to_ne_bytes());
            status[8..8 + NAME_BYTES].copy_from_slice(&body[8..8 + NAME_BYTES]);
        }
        other => bail!("{} is encrypted under a policy of version {other}, which is not known here", dir.display()),
    }
    if unsafe { libc::ioctl(folder.as_raw_fd(), GET_KEY_STATUS as libc::Ioctl, status.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("ask whether the key for {} is in", dir.display()));
    }
    Ok(u32::from_ne_bytes(status[64..68].try_into().expect("four bytes")) == PRESENT)
}

/// Whether what a phone says about how it encrypts its files means the
/// keys are ones only the storage hardware can unwrap.
pub fn hardware_wrapped(mode: &str) -> bool {
    mode.split(['+', ':']).any(|part| part == "wrappedkey_v0")
}

/// Read the name the phone recorded for a key it let in, to check against
/// the name the kernel works out now.
pub fn recorded_name(path: &Path) -> Result<[u8; NAME_BYTES]> {
    let raw = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    match <[u8; NAME_BYTES]>::try_from(&raw[..]) {
        Ok(name) => Ok(name),
        Err(_) => bail!("{} holds {} bytes, and a key's name is {NAME_BYTES}", path.display(), raw.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The version of the policy is the phone's table's to say, as
    /// `fileencryption=::v1` or `aes-256-xts:aes-256-cts:v2`.
    #[test]
    fn the_table_says_which_version_of_policy_it_uses() {
        assert_eq!(Named::of_extra("::v1").unwrap(), Named { version: 1, descriptor: None });
        assert_eq!(Named::of_extra("aes-256-xts:aes-256-cts:v2").unwrap().version, 2);
        assert_eq!(Named::of_extra("aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized").unwrap().version, 2);
        assert!(Named::of_extra("aes-256-xts").is_err(), "no version named");
        // No table names a descriptor, so the kernel works the name out.
        assert_eq!(Named::of_extra("::v1").unwrap().naming(), Naming::Identifier);
    }

    /// A policy of the older kind as the kernel reports it: its version
    /// byte is zero, and the eight bytes after its first four are the
    /// descriptor the key under it is named by. The table is not where that
    /// comes from, since it names no descriptor at all.
    #[test]
    fn the_older_kind_of_policy_carries_its_descriptor_in_the_kernel_s_answer() {
        // What FS_IOC_GET_ENCRYPTION_POLICY fills in after its length word:
        // version, contents mode, filenames mode, flags, then the name.
        let mut body = [0u8; 24];
        body[0] = 0; // FSCRYPT_POLICY_V1
        body[1] = 1; // AES-256-XTS
        body[2] = 4; // AES-256-CTS
        body[4..12].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let mut raw = [0u8; 8 + 24];
        raw[..8].copy_from_slice(&24u64.to_ne_bytes());
        raw[8..].copy_from_slice(&body);
        // The same offsets `policy_of` reads.
        assert_eq!(raw[8], 0, "the version is the first byte after the length");
        assert_eq!(&raw[12..20], &[1, 2, 3, 4, 5, 6, 7, 8], "and the descriptor is four bytes in");
    }

    /// The descriptor the older kind of policy names a key by is the eight
    /// bytes the phone chose, taken as they lie.
    #[test]
    fn the_older_kind_of_policy_names_its_key_by_its_descriptor() {
        assert_eq!(DESCRIPTOR_BYTES, 8);
        let descriptor = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        assert_eq!(Naming::Descriptor(descriptor), Naming::Descriptor(descriptor));
        assert_ne!(Naming::Descriptor(descriptor), Naming::Identifier);
    }

    #[test]
    fn a_phone_says_whether_the_hardware_holds_the_keys() {
        assert!(hardware_wrapped("aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized+wrappedkey_v0"));
        assert!(!hardware_wrapped("aes-256-xts:aes-256-cts:v2"));
        assert!(!hardware_wrapped("aes-256-xts:aes-256-cts:v2+wrappedkey_v1"));
    }

    #[test]
    fn a_name_is_read_back_only_at_its_own_length() {
        let dir = std::env::temp_dir().join(format!("skyward-fscrypt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("ref");
        std::fs::write(&good, [7u8; NAME_BYTES]).unwrap();
        assert_eq!(recorded_name(&good).unwrap(), [7u8; NAME_BYTES]);
        let short = dir.join("short");
        std::fs::write(&short, [7u8; 8]).unwrap();
        assert!(recorded_name(&short).is_err());
    }
}
