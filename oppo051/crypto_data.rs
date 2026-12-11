//! Opening the data partition. A phone encrypts the whole of it with a key
//! its storage hardware holds, and encrypts each user's files again with a
//! key only that user's credential leads to. This is the first of the two:
//! what it opens holds every file, with the names and contents of the ones
//! that are a user's own still encrypted.

use crate::gatekeeper::Gatekeeper;
use crate::KeyService;
use crate::keystore::{StoredKey, Unwrap};
use crate::token::Token;
use crate::user::Bound;
use crate::weaver::Weaver;
use anyhow::{Context, Result};
use sha2::{Digest, Sha512};
use skyward_binder::driver::Binder;
use skyward_block::dm::Target;
use skyward_block::fsck::Checked;
use skyward_block::fstab::Entry;
use skyward_block::{dm, mount};
use std::path::{Path, PathBuf};

/// Let a key into the filesystem, under the name the phone's own vold gives
/// it. The older kind of policy names a key by an eight-byte descriptor
/// computed from that key alone: the first eight bytes of the double SHA-512
/// of its raw bytes (or of their first half, where the hardware keeps them
/// wrapped). Every key therefore has a name of its own; using the name of
/// one key for all of them leaves all but the first uninstalled. The newer
/// kind lets the kernel work the name out and give it back.
fn install_key(raw: &[u8], wrapped: bool) -> Result<[u8; crate::fscrypt::NAME_BYTES]> {
    install_key_from(raw, wrapped, None)
}

/// The same, told which folder to read the key's name from where the phone's
/// table leaves the naming to a descriptor: a user's own files are named by
/// the one their own folder carries.
fn install_key_from(raw: &[u8], wrapped: bool, from: Option<&Path>) -> Result<[u8; crate::fscrypt::NAME_BYTES]> {
    let naming = match naming()? {
        crate::fscrypt::Naming::Descriptor(_) => {
            let bytes = if wrapped { &raw[..raw.len() / 2] } else { raw };
            let first = Sha512::digest(bytes);
            let second = Sha512::digest(first);
            let mut descriptor = [0u8; crate::fscrypt::DESCRIPTOR_BYTES];
            descriptor.copy_from_slice(&second[..crate::fscrypt::DESCRIPTOR_BYTES]);
            crate::fscrypt::Naming::Descriptor(descriptor)
        }
        crate::fscrypt::Naming::Identifier => crate::fscrypt::Naming::Identifier,
    };
    crate::fscrypt::add_key_named_from(Path::new(MOUNT), raw, wrapped, naming, from)
}

/// Where the data partition is mounted, and the name its decrypted form is
/// given among the device-mapper's devices.
pub const MOUNT: &str = "/data";

/// Where the card in the phone's own slot is shown, if it has one.
pub const SD_CARD: &str = "/mnt/sdcard";
pub const MAPPED: &str = "userdata";

/// Where the phone keeps the files its users share between apps, a folder
/// for each user, and where the recovery shows the owner's, the way the
/// phone shows them to apps.
pub const SHARED_STORAGE: &str = "/data/media";
pub const SDCARD: &str = "/sdcard";

/// The phone's owner, the first of its users.
const OWNER: u32 = 0;

/// The key is in a directory of this name under the one the phone names.
const KEY_DIR: &str = "key";

/// How the kernel knows the cipher a phone names.
const CIPHERS: [(&str, &str); 2] = [("aes-256-xts", "aes-xts-plain64"), ("adiantum", "xchacha12,aes-adiantum-plain64")];

/// The hardware reads and writes in 4096-byte units, so the partition is
/// mapped in whole multiples of eight 512-byte sectors.
const SECTORS_PER_UNIT: u64 = 8;

/// How a phone says its data partition is encrypted: the cipher, and
/// whether the key is one only the storage hardware can unwrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encryption {
    pub cipher: String,
    pub wrapped: bool,
}

impl Encryption {
    /// Read what an entry of the phone's own table says. Where it says
    /// nothing, the partition holds no whole-filesystem encryption at all:
    /// the older phones, among them the OPPO ones, keep nothing but the
    /// per-user file keys, and the filesystem is read as it lies.
    pub fn of(entry: &Entry) -> Result<Option<Encryption>> {
        let Some(said) = entry.extra("metadata_encryption") else { return Ok(None) };
        let (name, rest) = said.split_once(':').unwrap_or((said, ""));
        let cipher = CIPHERS
            .iter()
            .find_map(|(theirs, kernels)| (*theirs == name).then_some(*kernels))
            .with_context(|| format!("no cipher here is the {name} the phone names"))?;
        Ok(Some(Encryption { cipher: cipher.to_string(), wrapped: rest == "wrappedkey_v0" }))
    }
}

/// Where the phone keeps the key for the filesystem an entry describes.
pub fn key_dir(entry: &Entry) -> Result<PathBuf> {
    let dir = entry.extra("keydirectory").context("the phone says where the key for its data partition is not")?;
    Ok(Path::new(dir).join(KEY_DIR))
}

/// Unwrap the key the phone keeps for its data partition and give the
/// storage hardware the form of it that lasts until the phone is started
/// again.
pub fn storage_key(service: &dyn KeyService, entry: &Entry, encryption: &Encryption) -> Result<Vec<u8>> {
    hardware_key(service, &key_dir(entry)?, encryption.wrapped)
}

/// The key a directory holds, in the form the storage hardware takes for
/// this start of the phone. A key the hardware holds never appears as
/// itself: what comes back is wrapped again, for this start only.
fn hardware_key(service: &dyn KeyService, dir: &Path, wrapped: bool) -> Result<Vec<u8>> {
    let stored = StoredKey::load(dir).with_context(|| format!("read the key in {}", dir.display()))?;
    // The key is kept wrapped by the phone's secure world, and on a phone
    // whose secure world will not unwrap it, by the value the directory is
    // bound to instead: the same wrapping a user's own key takes, without a
    // secret in front of it. A recovery has to open both, because the phone
    // it was started on may keep either.
    let key = match stored.unwrap(Unwrap::Hardware(service)) {
        Ok(key) => key,
        Err(e) => stored.unwrap(Unwrap::<dyn KeyService>::Secret(&[])).with_context(|| {
            format!("unwrap the key in {}, which the secure world would not ({e:#}), by its binding", dir.display())
        })?,
    };
    match wrapped {
        true => service.ephemeral_storage_key(&key).with_context(|| format!("make the key in {} usable now", dir.display())),
        false => Ok(key),
    }
}

/// The data partition as [`open`] leaves it.
pub struct Opened {
    /// The device the partition is read and written through, decrypted.
    /// Without whole-filesystem encryption it is the partition itself.
    pub mapped: PathBuf,
    pub filesystem: String,
    /// How the check before mounting ended, where the phone's table asks
    /// for one.
    pub checked: Option<Checked>,
}

/// Open the phone's data partition: unwrap the key it is encrypted with
/// where it is encrypted whole, give that to the storage hardware, check
/// the filesystem where the phone's table asks for it, and mount it
/// writable, as the phone mounts it. The names and contents of each user's
/// own files stay encrypted until that user's key is let in as well. A
/// partition that does not mount leaves no device behind.
///
/// A phone that encrypts each user's files only, as the older OPPO ones do,
/// keeps no key for the partition as a whole: its filesystem is mounted as
/// it lies, and everything below is opened by the per-user keys.
fn open(service: &dyn KeyService) -> Result<Opened> {
    let (entries, mapped, whole) = map(service)?;
    let mounted = (|| -> Result<(Option<Checked>, String)> {
        // A phone that names the partition once per filesystem it might
        // hold mounts it with the entry of the one it holds.
        let holds = skyward_block::probe::filesystem(&mapped)?;
        let entry = entries.iter().find(|e| holds.as_ref() == Some(&e.filesystem)).unwrap_or(&entries[0]);
        let checked = match entry.extras.iter().any(|e| e == "check") {
            true => Some(skyward_block::fsck::check(&mapped, &entry.filesystem)?),
            false => None,
        };
        std::fs::create_dir_all(MOUNT).with_context(|| format!("make {MOUNT}"))?;
        mount::mount(&mapped, Path::new(MOUNT), &entry.filesystem, &entry.options)?;
        Ok((checked, entry.filesystem.clone()))
    })();
    match mounted {
        Ok((checked, filesystem)) => Ok(Opened { mapped, filesystem, checked }),
        Err(e) => match whole {
            // Nothing was mapped, so there is nothing to take apart.
            false => Err(e),
            true => match dm::remove(MAPPED) {
                Ok(()) => Err(e),
                Err(r) => Err(e.context(format!("removing {MAPPED} afterwards failed too: {r:#}"))),
            },
        },
    }
}

/// Map the data partition decrypted, under the key the phone keeps for it,
/// and give its table's entries, the device the filesystem is read and
/// written through, and whether that device is a mapping of the partition
/// rather than the partition itself.
fn map(service: &dyn KeyService) -> Result<(Vec<Entry>, PathBuf, bool)> {
    let entries = skyward_block::fstab::read(MOUNT)?;
    let entry = entries.first().with_context(|| format!("the phone's own table says nothing about {MOUNT}"))?;
    let device = skyward_block::fstab::device(entry)?;
    let Some(encryption) = Encryption::of(entry)? else {
        // Each user's files are encrypted, the filesystem is not.
        return Ok((entries, PathBuf::from(device), false));
    };
    let key = storage_key(service, entry, &encryption)?;
    let sectors = skyward_block::size_bytes(&device)? / 512;
    let mapped = dm::create(MAPPED, &[target(&device, sectors, &key, &encryption)], false)?;
    Ok((entries, mapped, true))
}

/// Map the data partition decrypted without mounting it, for its
/// filesystem to be repaired, and give the device it is reached through;
/// [`unmap`] takes it away again. The partition is to be closed. A phone
/// that encrypts only each user's files has nothing to map, so its
/// partition itself is given.
pub fn map_unmounted(service: &dyn KeyService) -> Result<PathBuf> {
    anyhow::ensure!(dm::status(MAPPED)?.is_none(), "the data partition is open");
    map(service).map(|(_, mapped, _)| mapped)
}

/// Take away the mapping [`map_unmounted`] made, where it made one.
pub fn unmap() -> Result<()> {
    match dm::status(MAPPED)? {
        Some(_) => dm::remove(MAPPED),
        None => Ok(()),
    }
}

/// How the phone names the keys for the files of its data partition, as its
/// own table says: the version of the policy there, and the descriptor it
/// names. The table is where vold takes it from too, so the names here are
/// the ones the phone itself used.
fn naming_of(entry: &Entry) -> Result<crate::fscrypt::Naming> {
    let said = entry.extra("fileencryption").with_context(|| {
        format!("the phone's own table says nothing about how {} is encrypted", entry.mount_point)
    })?;
    Ok(crate::fscrypt::Named::of_extra(said).with_context(|| format!("read how {} is encrypted", entry.mount_point))?.naming())
}

/// Show the owner's shared storage at /sdcard; shown already, it stays.
fn show_owner_storage() -> Result<()> {
    let at = Path::new(SDCARD);
    let want = Path::new(SHARED_STORAGE).join(OWNER.to_string());
    // /sdcard may already hold the whole data partition, as the older
    // recoveries mount it: what is in it then is the partition's own
    // folders, not the owner's, and nothing written to it is the owner's
    // either. Take that mount away and show the owner's storage instead.
    if mount::is_mount_point(at)? {
        mount::umount(at)?;
    }
    mount::bind(&want, at)
}

/// Show the card in the phone's own slot, if it has one: it is not the
/// phone's own storage, so nothing depends on there being one, and a card
/// that will not mount is left alone rather than reported.
pub fn show_sd_card() {
    let at = Path::new(SD_CARD);
    if mount::is_mount_point(at).unwrap_or(false) {
        return;
    }
    let _ = std::fs::create_dir_all(at);
    // The node the card is read through is made by the program that reads
    // the kernel's reports of devices, which runs after this does: wait for
    // it rather than find nothing and give up.
    let mut waited = 0u32;
    while waited < 40 && !["/dev/block/mmcblk1p1", "/dev/block/mmcblk1"].iter().any(|d| Path::new(d).exists()) {
        std::thread::sleep(std::time::Duration::from_millis(100));
        waited += 1;
    }
    for device in ["/dev/block/mmcblk1p1", "/dev/block/mmcblk1"] {
        if !Path::new(device).exists() {
            continue;
        }
        // Shown read only, as the drive is: it is not the phone's own
        // storage, and the recovery has no business writing to a card.
        if mount::mount_ro(Path::new(device), at).is_ok() {
            return;
        }
    }
}

/// Close what opening the partition opened, where the recovery opened it:
/// /sdcard, the partition's mount, and the device it is read through.
pub fn close() -> Result<()> {
    for at in [SDCARD, MOUNT] {
        if mount::is_mount_point(Path::new(at))? {
            mount::umount(Path::new(at))?;
        }
    }
    if dm::status(MAPPED)?.is_some() {
        dm::remove(MAPPED)?;
    }
    Ok(())
}

/// A user whose own files are still closed: who, the kind of screen lock
/// they set in the phone's numbering, and whether the phone made their
/// credential up, in which case they open behind the owner and nobody is
/// asked for it. `why` says why such a user did not open behind the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    pub user: u32,
    pub lock: i32,
    pub made_up: bool,
    pub why: Option<String>,
}

/// The data partition as far as it opens with nothing a user knows.
pub struct Opening {
    /// How it was mounted, where this mounted it rather than an earlier
    /// run of the recovery.
    pub mounted: Option<Opened>,
    /// The users whose own files are still closed, the owner first.
    pub closed: Vec<Closed>,
}

/// Open the data partition as far as it opens with nothing a user knows:
/// mount it where it is not mounted, let in the keys of the files that
/// belong to no one user and of each user's files readable before they
/// sign in, and open the own files of every user who set no screen lock
/// and, behind the owner's, of those whose credential the phone made up.
pub fn open_without_credential(service: &dyn KeyService) -> Result<Opening> {
    // The card in the phone's own slot is shown whatever the state of
    // the data partition: it is not the phone's own storage.
    show_sd_card();
    let mounted = match mount::is_mount_point(Path::new(MOUNT))? {
        true => None,
        false => Some(open(service)?),
    };
    // Nothing is passed over here: a key that does not open, or a lock that
    // does not read, is said rather than taken for a partition that was
    // never encrypted. A recovery that reads a phone's data as it lies
    // without saying so shows the wrong thing to the person holding it.
    open_shared(service)?;
    let mut closed = Vec::new();
    let mut owner = Note::default();
    let mut users = open_users(service)?;
    for user in users_with_own_files() {
        if !users.contains(&user) {
            users.push(user);
        }
    }
    users.sort_unstable();
    let _ = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut said = String::new();
        for user in &users {
            match protector(*user) {
                Ok(p) => said.push_str(&format!("u{}=lock{} ", user, u8::from(p.lock.is_some()))),
                Err(e) => said.push_str(&format!("u{}=err[{:.70}] ", user, format!("{e:#}"))),
            }
        }
        let line = format!("skyward: opening data: users {users:?} said {said}");
        let mut log = std::fs::OpenOptions::new().write(true).open("/dev/kmsg")?;
        log.write_all(line.as_bytes())?;
        log.write_all(b"\n")
    })();
    for user in users {
        let protector = protector(user)?;
        match protector.lock {
            None => {
                let note = open_user_files(service, user, None, None)?;
                if user == OWNER {
                    owner = note;
                }
            }
            Some(lock) => closed.push(Closed { user, lock: lock.kind, made_up: made_up(user, &protector.id), why: None }),
        }
    }
    Ok(Opening { mounted, closed: open_made_up(service, closed, &owner) })
}

/// Whether what is on the mounted partition reads as it lies: a phone whose
/// data was never encrypted, or whose key no longer opens it, keeps the
/// record of each user's lock in plain sight, under the names the phone gave
/// those files rather than under names encrypted with a key.
fn reads_as_it_lies() -> bool {
    let spblob = std::fs::read_dir("/data/system_de/0/spblob")
        .map(|entries| entries.flatten().any(|e| e.file_name().to_string_lossy().ends_with(".spblob")))
        .unwrap_or(false);
    let users = std::fs::read_dir("/data/system/users")
        .map(|entries| entries.flatten().any(|e| e.file_name().to_string_lossy() == "0.xml"))
        .unwrap_or(false);
    spblob || users
}

/// Which users the phone keeps the keys for their own files for, whether or
/// not it also keeps a key for the partition as a whole.
fn users_with_own_files() -> Vec<u32> {
    let dir = Path::new(USER_KEYS).join("ce");
    let mut users = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if let Some(user) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) {
                users.push(user);
            }
        }
    }
    users.sort_unstable();
    users
}

/// Open the partition as far as it opens with no key service at all.
///
/// A phone that encrypts each user's files only mounts without one, and one
/// whose data reads as it lies needs none to read it. A phone whose partition
/// is wrapped as a whole needs the service, and this says so rather than
/// mount what it cannot read.
pub fn open_without_keys() -> Result<Opening> {
    if !reads_as_it_lies() {
        anyhow::bail!("the data partition is wrapped in a key, and no key service answered");
    }
    let mounted = match mount::is_mount_point(Path::new(MOUNT))? {
        true => None,
        false => {
            let entries = skyward_block::fstab::read(MOUNT)?;
            let entry = entries.first().with_context(|| format!("the phone's own table says nothing about {MOUNT}"))?;
            let device = skyward_block::fstab::device(entry)?;
            if Encryption::of(entry)?.is_some() {
                anyhow::bail!("the data partition is wrapped as a whole, and no key service answered");
            }
            std::fs::create_dir_all(MOUNT).with_context(|| format!("make {MOUNT}"))?;
            mount::mount(Path::new(&device), Path::new(MOUNT), &entry.filesystem, &entry.options)?;
            Some(Opened { mapped: PathBuf::from(device), filesystem: entry.filesystem.clone(), checked: None })
        }
    };
    Ok(Opening { mounted, closed: Vec::new() })
}

/// Open the own files of `user` with what they typed at their screen lock
/// and, where `user` is the owner, of each of `closed` whose credential
/// the phone made up behind theirs; give those still closed.
pub fn unlock(service: &dyn KeyService, closed: &[Closed], user: u32, credential: &[u8]) -> Result<Vec<Closed>> {
    let note = open_user_files(service, user, Some(credential), None)?;
    let rest = closed.iter().filter(|c| c.user != user).cloned().collect();
    Ok(match user == OWNER {
        true => open_made_up(service, rest, &note),
        false => rest,
    })
}

/// Open the own files of each of `closed` whose credential the phone made
/// up, behind `owner`, the note the owner's own secret gave; give those
/// still closed, a made-up one with why it did not open. Where the secure
/// world wrote no note, none of them is tried and each is left with why.
fn open_made_up(service: &dyn KeyService, closed: Vec<Closed>, owner: &Note) -> Vec<Closed> {
    let Some(token) = &owner.token else {
        return closed
            .into_iter()
            .map(|c| match c.made_up {
                true => Closed { why: owner.refused.clone(), ..c },
                false => c,
            })
            .collect();
    };
    closed
        .into_iter()
        .filter_map(|c| match c.made_up {
            false => Some(c),
            true => match open_user_files(service, c.user, None, Some(token)) {
                Ok(_) => None,
                Err(e) => Some(Closed { why: Some(format!("{e:#}")), ..c }),
            },
        })
        .collect()
}

/// Whether the phone made up the credential of `user`, whose protector is
/// `id`, keeping it behind the owner's.
fn made_up(user: u32, id: &str) -> bool {
    made_up_record(user, id).is_some()
}

/// Where the phone keeps the key for the files that are readable before
/// anyone signs in, and what it says about how those files are encrypted.
const SHARED_KEY: &str = "/data/unencrypted/key";
const SHARED_NAME: &str = "/data/unencrypted/ref";
const FILE_MODE: &str = "/data/unencrypted/mode";

/// Where the phone keeps each user's own keys.
const USER_KEYS: &str = "/data/misc/vold/user_keys";

/// Whether the keys the phone keeps are ones only the storage hardware can
/// use, and so have to be given back to it in the form it takes for this
/// start of the phone.
///
/// The phone's own table is what says so, in the words after the cipher, as
/// vold reads them; the mode file beside the shared key says the same thing
/// and is read first where it is there, since it is what the phone's own
/// vold wrote when it made the keys. A phone that keeps no such file, as one
/// whose data was never encrypted whole, keeps plain keys.
fn keys_are_hardware_wrapped() -> Result<bool> {
    match std::fs::read_to_string(FILE_MODE) {
        Ok(mode) => return Ok(crate::fscrypt::hardware_wrapped(mode.trim())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("read {FILE_MODE}")),
    }
    let Some(entry) = entries_for_data()?.into_iter().next() else { return Ok(false) };
    Ok(entry.extra("fileencryption").is_some_and(crate::fscrypt::hardware_wrapped))
}

/// The phone's own table's entries for the data partition, the first the
/// one its filesystem is mounted by.
fn entries_for_data() -> Result<Vec<Entry>> {
    skyward_block::fstab::read(MOUNT)
}

/// How the phone names the keys for the files of its data partition. Every
/// key let into the partition is named the same way, whether it holds the
/// files of no user, of one user's data readable before they sign in, or of
/// one user's own files.
///
/// The name is the one the phone itself used, and the kernel can be asked
/// what that is: the directories under the data partition already carry
/// policies, and a policy of the older kind holds the descriptor its keys
/// are named by. The partition's own top has no policy on a phone that
/// encrypts each user's files only, so the directories below it are what is
/// asked, and the table is the fallback for a partition with none of them.
fn naming() -> Result<crate::fscrypt::Naming> {
    for probe in POLICIES {
        let at = Path::new(probe);
        if let Some(crate::fscrypt::Policy { version: 0, descriptor: Some(descriptor) }) =
            crate::fscrypt::policy_of(at).with_context(|| format!("read how {probe} is encrypted"))?
        {
            return Ok(crate::fscrypt::Naming::Descriptor(descriptor));
        }
    }
    let entry = entries_for_data()?.into_iter().next().with_context(|| format!("the phone's own table says nothing about {MOUNT}"))?;
    naming_of(&entry)
}

/// Directories under the data partition that the phone encrypts, asked in
/// turn for the policy the keys under it are named by. Each is a place the
/// phone itself made, so one of them is there on any phone that encrypts
/// its files at all.
const POLICIES: [&str; 3] = ["/data/misc", "/data/system", "/data/data"];

/// Let in the key for the files that belong to no one user. Until it is
/// in, most of what the data partition holds reads as scrambled names.
///
/// A phone that keeps no such files at all, as one whose data was never
/// encrypted and one formatted by an older Android, has no key for them to
/// let in; that is not a failure, so it is passed over.
fn open_shared(service: &dyn KeyService) -> Result<Option<[u8; crate::fscrypt::NAME_BYTES]>> {
    let mode = match std::fs::read_to_string(FILE_MODE) {
        Ok(mode) => mode,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {FILE_MODE}")),
    };
    let wrapped = crate::fscrypt::hardware_wrapped(mode.trim());
    let raw = hardware_key(service, Path::new(SHARED_KEY), wrapped)?;
    let name = install_key(&raw, wrapped)?;
    // Folders that carry a descriptor of their own are wrapped with the same
    // key under another name: the credential store is one, and the database
    // holding the key to the user's own files cannot be read without it.
    // The credential store and the system's folders are read as they lie:
    // naming them after this key is what made them unreadable.
    for also in ["/data/vendor"] {
        let _ = install_key_from(&raw, wrapped, Some(Path::new(also)));
    }
    // The older kind of policy names a key by an eight-byte descriptor and
    // the newer by a sixteen-byte identifier. The phone writes down whichever
    // of the two it used, at that length; the kernel's answer begins with the
    // same bytes. Comparing a fixed sixteen bytes rejects every v1 phone.
    // A phone that records no reference at all, as one whose data was made
    // before that file existed, leaves nothing to compare against.
    match std::fs::read(SHARED_NAME) {
        Ok(recorded) => {
            if recorded.is_empty() || recorded.len() > name.len() || name[..recorded.len()] != recorded[..] {
                anyhow::bail!("the key in {SHARED_KEY} is not the one {SHARED_NAME} names ({} bytes against {})", name.len(), recorded.len());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("read {SHARED_NAME}")),
    }
    // What the recovery itself can read now says whether the key it just let
    // in is the one those folders are wrapped with: a folder whose key is in
    // lists plain names, and one whose key is not lists scrambled ones.
    let plain = std::fs::read_dir("/data/misc")
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .take(3)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        })
        .map(|names| names.join(" "))
        .unwrap_or_else(|e| format!("<{e}>"));
    let _ = (|| -> std::io::Result<()> {
        use std::io::Write;
        let list = |p: &str| -> String {
            match std::fs::read_dir(p) {
                Ok(entries) => entries
                    .flatten()
                    .take(6)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join(","),
                Err(e) => format!("<{e}>"),
            }
        };
        let line = format!(
            "skyward: shared key {} name {} misc[{}] ukeys[{}] ce[{}] sysde[{}] spblob[{}] ks[{}] ce_users={:?}",
            raw.len(),
            name.iter().take(8).map(|b| format!("{b:02x}")).collect::<String>(),
            plain,
            list("/data/misc/vold/user_keys"),
            list("/data/misc/vold/user_keys/ce"),
            list("/data/system_de"),
            list("/data/system_de/0/spblob"),
            list("/data/misc/keystore"),
            users_with_own_files()
        );
        let mut log = std::fs::OpenOptions::new().write(true).open("/dev/kmsg")?;
        log.write_all(line.as_bytes())?;
        log.write_all(b"\n")
    })();
    Ok(Some(name))
}

/// Which users the phone keeps keys for, in order.
fn users() -> Result<Vec<u32>> {
    let dir = Path::new(USER_KEYS).join("de");
    let mut users = Vec::new();
    for entry in match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        // A phone that keeps no such keys at all keeps none to let in.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(users),
        Err(e) => return Err(e).with_context(|| format!("read {}", dir.display())),
    } {
        let path = entry.with_context(|| format!("read {}", dir.display()))?.path();
        let Some(user) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.parse::<u32>().ok()) else { continue };
        users.push(user);
    }
    users.sort_unstable();
    Ok(users)
}

/// Let in the keys for the files of each user that are readable before
/// that user signs in, and give the users they belong to. A phone that
/// keeps no key for the files every user reads has none to say how they are
/// encrypted, so nothing is let in and no user is named.
fn open_users(service: &dyn KeyService) -> Result<Vec<u32>> {
    let wrapped = keys_are_hardware_wrapped()?;
    let users = users()?;
    for user in &users {
        let dir = Path::new(USER_KEYS).join("de").join(user.to_string());
        let raw = hardware_key(service, &dir, wrapped)?;
        // Named after itself, this key covers every folder wrapped
        // with it; naming the system's folders as well is what made the
        // credential store unreadable.
        install_key(&raw, wrapped)?;
    }
    Ok(users)
}

/// Where a phone keeps what it needs to recover a user's own secret.
const PROTECTORS: &str = "/data/system_de";

/// Read what a user's own credential keeps their secret behind. A phone
/// may keep more than one blob for a user: Android keeps one for each
/// token some part of the phone was given to reach the secret with, and
/// HyperOS, once the owner changes one screen lock for another with a
/// fingerprint enrolled, keeps a second one for a while, so that the
/// credential before can still be used. Which of them the user's current
/// credential opens is the phone's own business, and it writes that down,
/// so this reads it rather than guess.
fn protector(user: u32) -> Result<crate::user::Protector> {
    let dir = blobs(user);
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry.with_context(|| format!("read {}", dir.display()))?.path();
        if path.extension().is_some_and(|e| e == "spblob") {
            if let Some(id) = path.file_stem().and_then(|s| s.to_str()) {
                ids.push(id.to_string());
            }
        }
    }
    // Where the phone's record of which protector is the current one cannot
    // be read — a data partition whose key only just went in, or a record
    // kept where this recovery cannot open it — the blobs themselves still
    // say which one is the user's when there is only one of them.
    let recorded = match crate::locksettings::current_protector(Path::new(crate::locksettings::DATABASE), user) {
        Ok(recorded) => recorded,
        Err(e) => {
            println!("skyward: user {user}'s own record of its protector does not read: {e:#}");
            None
        }
    };
    let id = match recorded {
        Some(recorded) => {
            anyhow::ensure!(
                ids.contains(&recorded),
                "the phone keeps user {user}'s secret behind the blob {recorded}, which is not among the {} in {}",
                ids.len(),
                dir.display()
            );
            recorded
        }
        // Where the phone records none, only a blob that is alone is
        // beyond doubt the user's.
        None => match &ids[..] {
            [only] => only.clone(),
            _ => anyhow::bail!(
                "{} holds {} of the user's blobs, and the phone records none of them as the one the user's own credential opens",
                dir.display(),
                ids.len()
            ),
        },
    };
    let _ = (|| -> std::io::Result<()> {
        use std::io::Write;
        let blob = dir.join(format!("{id}.spblob"));
        let size = std::fs::metadata(&blob).map(|m| m.len()).unwrap_or(0);
        let line = format!("skyward: user {user} blob {} size {size}", blob.display());
        let mut log = std::fs::OpenOptions::new().write(true).open("/dev/kmsg")?;
        log.write_all(line.as_bytes())?;
        log.write_all(b"\n")
    })();
    // A user who has set a screen lock has what the phone recorded about
    // it beside the blob; a user who has set none has nothing there.
    let recorded = dir.join(format!("{id}.pwd"));
    let lock = match recorded.exists() {
        true => Some(crate::user::Lock::of(
            &std::fs::read(&recorded).with_context(|| format!("read {}", recorded.display()))?,
        )?),
        false => None,
    };
    // A phone with a weaver records the slot it keeps for the blob; any
    // other keeps the bytes the blob is bound to beside it.
    let slot = dir.join(format!("{id}.weaver"));
    let bound = match slot.exists() {
        true => Bound::Weaver(crate::user::weaver_slot(&std::fs::read(&slot).with_context(|| format!("read {}", slot.display()))?)?),
        false => Bound::Secdiscardable(
            std::fs::read(dir.join(format!("{id}.secdis"))).with_context(|| format!("read what the blob in {} is bound to", dir.display()))?,
        ),
    };
    Ok(crate::user::Protector {
        blob: std::fs::read(dir.join(format!("{id}.spblob"))).with_context(|| format!("read the blob in {}", dir.display()))?,
        bound,
        id,
        lock,
    })
}

/// Which of the secure world's slots a user's enrolments sit in. What the
/// user types is enrolled a hundred thousand above their own number,
/// keeping it apart from the enrolments made before phones kept
/// credentials this way; the secret behind it is enrolled under the
/// number itself.
const TYPED_SLOT: u32 = 100_000;

/// What the phone calls the enrolment of a user's own secret, among the
/// blobs it keeps for that user.
const BLOBS: &str = "spblob";
const SECRET_HANDLE: &str = "0000000000000000.handle";

/// Let `raw` in under every name the user's folders carry. A phone keeps a
/// layer apart for the shared storage and one for each package's files
/// inside it, and each names the key its own way; a folder whose name is not
/// let in reads as scrambled names.
#[cfg(target_os = "android")]
fn install_under_each_name(raw: &[u8], wrapped: bool, user: u32) -> Result<()> {
    /// How far down the walk goes, and how many folders it looks at.
    const DEPTH: usize = 5;
    const MOST: usize = 4000;

    let mut names: Vec<[u8; crate::fscrypt::DESCRIPTOR_BYTES]> = Vec::new();
    let mut looked = 0usize;
    // Only the user's own folders: the system's are wrapped with the
    // partition's key, and naming them with the user's makes the kernel try
    // a key that is not theirs.
    let roots = [
        format!("/data/media/{user}"),
        "/data/data".to_string(),
        format!("/data/user/{user}"),
    ];
    for root in &roots {
        walk_names(Path::new(root), DEPTH, &mut looked, MOST, &mut names);
    }
    for name in &names {
        let _ = crate::fscrypt::add_key_named_from(
            Path::new(MOUNT),
            raw,
            wrapped,
            crate::fscrypt::Naming::Descriptor(*name),
            None,
        );
    }
    Ok(())
}

/// Gather the distinct names the folders under `at` carry.
#[cfg(target_os = "android")]
fn walk_names(
    at: &Path,
    depth: usize,
    looked: &mut usize,
    most: usize,
    names: &mut Vec<[u8; crate::fscrypt::DESCRIPTOR_BYTES]>,
) {
    if depth == 0 || *looked >= most {
        return;
    }
    *looked += 1;
    if let Ok(Some(policy)) = crate::fscrypt::policy_of(at) {
        if let Some(d) = policy.descriptor {
            if !names.contains(&d) {
                names.push(d);
            }
        }
    }
    let Ok(entries) = std::fs::read_dir(at) else { return };
    for entry in entries.flatten() {
        if entry.file_type().map(|k| k.is_dir()).unwrap_or(false) {
            walk_names(&entry.path(), depth - 1, looked, most, names);
        }
    }
}

/// Where a user's blobs are. A phone that keeps them beside the plain system
/// folder has none under the device-encrypted one, and a blob read from the
/// wrong folder is one that does not open.
fn blobs(user: u32) -> PathBuf {
    let beside_de = Path::new(PROTECTORS).join(user.to_string()).join(BLOBS);
    if beside_de.is_dir() {
        return beside_de;
    }
    let beside_system = Path::new("/data/system").join(user.to_string()).join(BLOBS);
    if beside_system.is_dir() {
        return beside_system;
    }
    beside_de
}

/// The key the phone keeps for `user`'s blob, under `alias`: the newer
/// kind of store keeps it in a database, and the older kind in a folder of
/// files beside the credential service's own. Asking the database for a key
/// a phone never put there fails with the database not opening at all.
fn key_blob(user: u32, alias: &str) -> Result<Vec<u8>> {
    // The newer kind of store keeps it in a database, and the older kind in
    // a folder of files. This phone keeps the key to a user's own files in
    // the database, which is the file that has to be readable for any of it
    // to open; the folder is only asked where there is no database at all.
    let sqlite = Path::new(crate::keystore2::DATABASE);
    if sqlite.exists() {
        crate::keystore2::key_blob(sqlite, alias)
    } else {
        crate::keystore1::key_blob(Path::new(crate::keystore1::DIRECTORY), user, alias)
    }
}

/// Where a phone keeps the credential it made up itself for a user whose
/// screen lock is the owner's. The file holds a nonce and then the
/// credential, encrypted under a key the owner's own secret guards.
const MADE_UP: &str = "/data/system/users";
const MADE_UP_FILE: &str = "gatekeeper.profile.key";

/// The name the key service keeps that key under, the user's number after
/// it.
const MADE_UP_KEY: &str = "profile_key_name_decrypt_";

/// HyperOS keeps the file beside the blob of the user's protector instead,
/// named after the protector with this ending, and puts the protector's
/// name after the user's number in the key's name too.
const MADE_UP_BESIDE_BLOB: &str = "profile_pwd";

/// The file holding the credential the phone made up for `user`, whose
/// protector is `id`, and the name of the key it is encrypted under: where
/// Android keeps them, or where HyperOS does. `None` where it made none up.
fn made_up_record(user: u32, id: &str) -> Option<(PathBuf, String)> {
    let android = Path::new(MADE_UP).join(user.to_string()).join(MADE_UP_FILE);
    if android.is_file() {
        return Some((android, format!("{MADE_UP_KEY}{user}")));
    }
    let hyperos = blobs(user).join(format!("{id}.{MADE_UP_BESIDE_BLOB}"));
    hyperos.is_file().then(|| (hyperos, format!("{MADE_UP_KEY}{user}.{id}")))
}

/// The credential a phone made up for `user`, whose protector is `id`,
/// where it made one up. A phone does this for the users it keeps beside
/// the owner's own, such as the one that holds a second copy of an app:
/// nobody ever types their credential, so the phone writes one down for
/// itself and keeps it behind the owner's. `owner` is the note the owner's
/// credential gave.
fn made_up_credential(service: &dyn KeyService, user: u32, id: &str, owner: Option<&Token>) -> Result<Option<Vec<u8>>> {
    let Some((file, alias)) = made_up_record(user, id) else { return Ok(None) };
    let stored = std::fs::read(&file).with_context(|| format!("read {}", file.display()))?;
    if stored.len() < NONCE_BYTES + TAG_BYTES {
        anyhow::bail!("{} is {} bytes, too few to hold a credential", file.display(), stored.len());
    }
    let (nonce, body) = stored.split_at(NONCE_BYTES);
    let held = crate::keystore2::key_blob(Path::new(crate::keystore2::DATABASE), &alias)?;
    let credential = service.gcm_decrypt_with(&held, &[], nonce, body, owner).with_context(|| {
        format!("open the credential the phone made up for user {user}, which is kept behind the owner's own")
    })?;
    Ok(Some(credential))
}

/// How long the nonce and the check are on everything the key service
/// encrypts.
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// Let in the key for a user's own files, and give the note the secure
/// world wrote for the secret behind their credential, which is what the
/// keys the phone keeps for them are guarded by. `credential` is what the
/// user would type at their screen lock; a user who has set none needs
/// none, and a user the phone made one up for needs `owner`, the note the
/// owner's own secret gave. The owner's files open, their shared storage
/// shows at /sdcard.
fn open_user_files(service: &dyn KeyService, user: u32, credential: Option<&[u8]>, owner: Option<&Token>) -> Result<Note> {
    let protector = protector(user)?;
    let stretched = match &protector.lock {
        Some(lock) => {
            let typed = match made_up_credential(service, user, &protector.id, owner)? {
                Some(made_up) => made_up,
                None => credential
                    .with_context(|| format!("user {user} has set a screen lock, and their files do not open without it"))?
                    .to_vec(),
            };
            lock.stretched(&typed).context("stretch the credential")?
        }
        None => crate::user::stretched_without_credential(),
    };
    let _ = (|| -> std::io::Result<()> {
        use std::io::Write;
        let bound = match &protector.bound {
            Bound::Weaver(_) => "weaver",
            Bound::Secdiscardable(_) => "secdiscardable",
        };
        let line = format!(
            "skyward: user {user} lock kind {} cost {:?} bound {bound} stretched {} typed {}",
            protector.lock.as_ref().map(|l| l.kind).unwrap_or(-1),
            protector.lock.as_ref().map(|l| l.cost),
            stretched.len(),
            credential.map(|c| c.len()).unwrap_or(0)
        );
        let mut log = std::fs::OpenOptions::new().write(true).open("/dev/kmsg")?;
        log.write_all(line.as_bytes())?;
        log.write_all(b"\n")
    })();
    let (secret, note) = match (&protector.bound, &protector.lock) {
        // The weaver checks the credential itself, and gives back the value
        // the secret is bound to only for the right one. The key holding
        // the secret is then guarded by nothing else.
        (Bound::Weaver(slot), _) => {
            let binder = Binder::open()?;
            let weaver = Weaver::open(&binder)?;
            let key = crate::user::weaver_key(&stretched, weaver.config()?.key_bytes)?;
            let value = weaver.read(*slot, &key)?;
            (crate::user::weaver_protector_secret(&stretched, &value), None)
        }
        // The key holding this user's secret is guarded by the screen lock,
        // so the secure world has to be shown the credential itself before
        // it will use that key.
        (Bound::Secdiscardable(secdiscardable), Some(lock)) => {
            let (binder, hardware) = (Binder::open()?, Binder::hardware()?);
            let note = Gatekeeper::open(&binder, &hardware)?.verify(
                TYPED_SLOT + user,
                &lock.enrolled,
                &crate::user::gatekeeper_password(&stretched),
            )?;
            (crate::user::protector_secret(&stretched, secdiscardable), Some(note))
        }
        (Bound::Secdiscardable(secdiscardable), None) => (crate::user::protector_secret(&stretched, secdiscardable), None),
    };
    // The synthetic password is held behind the value the protector is bound
    // to: the hash of the blob whose erasure makes it unrecoverable, and the
    // secret behind the credential. A phone that keeps no key of its own for
    // the layer around it is opened here directly; one built from Android 12
    // on keeps that key in its key store, behind the key service, and is
    // opened the long way round.
    // A protector's secret is what the user knows, stretched, and possibly
    // what the blob is bound to beside it; and the header that says what it
    // is bound to is not the same length on every Android version that wrote
    // one. The pair that comes apart is the pair this phone wrote.
    let mut found: Option<(usize, &str, Vec<u8>)> = None;
    for (how, secret) in [
        ("stretched", stretched.clone()),
        ("stretched+bound", secret.clone()),
    ] {
        for skip in 2..=40usize {
            if skip >= protector.blob.len() {
                break;
            }
            if let Ok(synthetic) = crate::user::open_inner(&secret, &protector.blob[skip..]) {
                found = Some((skip, how, synthetic));
                break;
            }
        }
        if found.is_some() {
            break;
        }
    }
    if let Some((skip, how, _)) = &found {
        let _ = (|| -> std::io::Result<()> {
            use std::io::Write;
            let line = format!("skyward: user {user}'s blob comes apart at {skip} bytes with secret {how}");
            let mut log = std::fs::OpenOptions::new().write(true).open("/dev/kmsg")?;
            log.write_all(line.as_bytes())?;
            log.write_all(b"\n")
        })();
    }
    let synthetic_password = match found {
        Some((_, _, synthetic)) => synthetic,
        // The secure world keeps the key this blob was closed with, so ask
        // the service beside it before reading the phone's own store: a
        // program of its own can never unwrap what only that key opens.
        None => match crate::keystore::unwrap(&protector.key_alias(), user) {
            Ok(synthetic) => {
                let _ = (|| -> std::io::Result<()> {
                    use std::io::Write;
                    let line = format!("skyward: user {user}'s blob came apart in the secure world");
                    let mut log = std::fs::OpenOptions::new().write(true).open("/dev/kmsg")?;
                    log.write_all(line.as_bytes())?;
                    log.write_all(b"\n")
                })();
                synthetic
            }
            Err(_) => match crate::user::content(&protector.blob)
            .and_then(|content| crate::user::open_inner(&secret, content))
        {
        Ok(synthetic) => synthetic,
        Err(direct) => {
            let held = key_blob(user, &protector.key_alias()).with_context(|| {
                format!("read the key the phone keeps for the user's blob, after the direct way did not open it: {direct:#}")
            })?;
            let content = crate::user::content(&protector.blob)?;
            if content.len() < NONCE_BYTES + TAG_BYTES {
                anyhow::bail!("the user's blob is too short to hold anything");
            }
            let (nonce, body) = content.split_at(NONCE_BYTES);
            let inner = service
                .gcm_decrypt_with(&held, &[], nonce, body, note.as_ref())
                .with_context(|| format!("open what the secure world holds the user's blob closed with, after the shorter way did not: {direct:#}"))?;
            crate::user::open_inner(&secret, &inner)?
        }
        },
        },
    };
    let file_secret = crate::user::file_secret(&synthetic_password);

    let wrapped = keys_are_hardware_wrapped()?;
    let dir = Path::new(USER_KEYS).join("ce").join(user.to_string()).join("current");
    let stored = StoredKey::load(&dir).with_context(|| format!("read the key in {}", dir.display()))?;
    let raw = stored.unwrap(Unwrap::<dyn KeyService>::Secret(&file_secret)).with_context(|| format!("unwrap the key in {}", dir.display()))?;
    let raw = match wrapped {
        true => service.ephemeral_storage_key(&raw).with_context(|| format!("make the key in {} usable now", dir.display()))?,
        false => raw,
    };
    // Letting the key in names it the way the phone's own table names it:
    // the phones that encrypt each user's files the older way named a
    // descriptor for it, and the newer ones leave the name to the kernel.
    let _ = (|| -> std::io::Result<()> {
        use std::io::Write;
        let hex = |at: &str| -> String {
            match crate::fscrypt::policy_of(Path::new(at)) {
                Ok(Some(p)) => match p.descriptor {
                    Some(d) => format!("v{}:{}", p.version, d.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                    None => format!("v{}:no-descriptor", p.version),
                },
                Ok(None) => "plain".into(),
                Err(e) => format!("<{e}>"),
            }
        };
        let line = format!(
            "skyward: descriptors user {user}: user0[{}] data[{}] media[{}] media0[{}]",
            hex("/data/user/0"),
            hex("/data/data"),
            hex("/data/media"),
            hex("/data/media/0")
        );
        let mut log = std::fs::OpenOptions::new().write(true).open("/dev/kmsg")?;
        log.write_all(line.as_bytes())?;
        log.write_all(b"\n")
    })();
    // `/data/user/<n>` is a plain view of `/data/data` and carries no policy
    // of its own; the descriptor the user's own key is named by is the one
    // `/data/data` has, and `/data/media/<n>` is wrapped with the same key.
    let own = match user {
        OWNER => PathBuf::from("/data/data"),
        other => Path::new("/data/user").join(other.to_string()),
    };
    install_key_from(&raw, wrapped, Some(&own))?;
    install_under_each_name(&raw, wrapped, user)?;
    let _ = (|| -> std::io::Result<()> {
        use std::io::Write;
        let seen = |at: &str| -> String {
            match std::fs::read_dir(at) {
                Ok(entries) => entries
                    .flatten()
                    .take(3)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join(","),
                Err(e) => format!("<{e}>"),
            }
        };
        let hex = |at: &str| -> String {
            match crate::fscrypt::policy_of(Path::new(at)) {
                Ok(Some(p)) => match p.descriptor {
                    Some(d) => format!("v{}:{}", p.version, d.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                    None => format!("v{}:none", p.version),
                },
                Ok(None) => "plain".into(),
                Err(e) => format!("<{e}>"),
            }
        };
        let line = format!(
            "skyward: key in for {user}: data[{}] media0[{}] android[{}] adata[{}] aobb[{}] amedia[{}] d(android)[{}] d(adata)[{}] d(aobb)[{}] d(amedia)[{}]",
            seen("/data/data"),
            seen("/data/media/0"),
            seen("/data/media/0/Android"),
            seen("/data/media/0/Android/data"),
            seen("/data/media/0/Android/obb"),
            seen("/data/media/0/Android/media"),
            hex("/data/media/0/Android"),
            hex("/data/media/0/Android/data"),
            hex("/data/media/0/Android/obb"),
            hex("/data/media/0/Android/media")
        );
        let mut log = std::fs::OpenOptions::new().write(true).open("/dev/kmsg")?;
        log.write_all(line.as_bytes())?;
        log.write_all(b"\n")
    })();
    if user == OWNER {
        show_owner_storage()?;
    }
    secret_note(user, &synthetic_password)
}

/// What the secure world wrote for a user's own secret, which is what the
/// credentials the phone made up for other users are kept behind. A user
/// whose secret the secure world knows nothing about has none, and so has
/// one whose secure world would write none; the user's own files are open
/// either way, and only the users kept behind this one stay closed.
#[derive(Debug, Default)]
struct Note {
    token: Option<Token>,
    /// Why the secure world wrote none, where it was asked and would not.
    refused: Option<String>,
}

/// Have the secure world check the user's own secret, so the keys the
/// phone keeps for that user can be used.
fn secret_note(user: u32, synthetic_password: &[u8]) -> Result<Note> {
    let handle = blobs(user).join(SECRET_HANDLE);
    if !handle.is_file() {
        return Ok(Note::default());
    }
    let enrolled = std::fs::read(&handle).with_context(|| format!("read {}", handle.display()))?;
    let (binder, hardware) = (Binder::open()?, Binder::hardware()?);
    let password = crate::user::secret_gatekeeper_password(synthetic_password);
    let asked = Gatekeeper::open(&binder, &hardware)
        .and_then(|gatekeeper| gatekeeper.verify(user, &enrolled, &password))
        .with_context(|| format!("have the secure world check the secret behind user {user}'s credential"));
    Ok(match asked {
        Ok(token) => Note { token: Some(token), refused: None },
        Err(e) => Note { token: None, refused: Some(format!("{e:#}")) },
    })
}

/// Build the device-mapper target that reads the partition through the
/// storage hardware's decryption.
pub fn target(device: &str, sectors: u64, key: &[u8], encryption: &Encryption) -> Target {
    Target::DefaultKey {
        sectors: sectors - sectors % SECTORS_PER_UNIT,
        device: device.to_string(),
        cipher: encryption.cipher.clone(),
        key: key.iter().map(|b| format!("{b:02x}")).collect(),
        wrapped: encryption.wrapped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(extras: &str) -> Entry {
        Entry {
            device: "/dev/block/bootdevice/by-name/userdata".into(),
            mount_point: MOUNT.into(),
            filesystem: "f2fs".into(),
            options: vec!["noatime".into(), "inlinecrypt".into()],
            extras: extras.split(',').map(str::to_string).collect(),
        }
    }

    #[test]
    fn the_phones_own_words_for_the_cipher_become_the_kernels() {
        let e = entry("metadata_encryption=aes-256-xts:wrappedkey_v0,keydirectory=/metadata/vold/metadata_encryption");
        assert_eq!(Encryption::of(&e).unwrap(), Encryption { cipher: "aes-xts-plain64".into(), wrapped: true });
        let plain = entry("metadata_encryption=adiantum");
        assert_eq!(Encryption::of(&plain).unwrap(), Encryption { cipher: "xchacha12,aes-adiantum-plain64".into(), wrapped: false });
    }

    #[test]
    fn a_cipher_or_a_key_the_phone_does_not_name_is_an_error() {
        assert!(Encryption::of(&entry("quota")).is_err());
        assert!(Encryption::of(&entry("metadata_encryption=rot13")).is_err());
        assert!(key_dir(&entry("quota")).is_err());
    }

    #[test]
    fn the_key_is_in_a_directory_under_the_one_the_phone_names() {
        let e = entry("keydirectory=/metadata/vold/metadata_encryption");
        assert_eq!(key_dir(&e).unwrap(), Path::new("/metadata/vold/metadata_encryption/key"));
    }

    #[test]
    fn the_partition_is_mapped_in_whole_units_of_the_hardwares_reads() {
        let e = Encryption { cipher: "aes-xts-plain64".into(), wrapped: true };
        let t = target("/dev/block/by-name/userdata", 969_825_751, &[0xAB, 0x01], &e);
        let Target::DefaultKey { sectors, key, cipher, device, wrapped } = t else { panic!("a decrypting target") };
        assert_eq!(sectors, 969_825_744, "a whole number of 4096-byte units");
        assert_eq!(key, "ab01");
        assert_eq!(cipher, "aes-xts-plain64");
        assert_eq!(device, "/dev/block/by-name/userdata");
        assert!(wrapped);
    }
}
