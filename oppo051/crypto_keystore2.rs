//! Reading what the phone's key service was asked to keep. The service
//! holds each key under a name, and what it holds is the handle the secure
//! world knows the key by.

use anyhow::{Context, Result};
use std::path::Path;

/// Where the key service keeps what it was asked to keep.
pub const DATABASE: &str = "/data/misc/keystore/persistent.sqlite";

/// The kind of thing a row holds: the key itself rather than a certificate.
const KEY_BLOB: i64 = 0;

/// Android 12 and later wrap each blob the key service keeps in this
/// eight-byte header. The keymaster HAL was given the blob before it was
/// wrapped, and refuses the wrapper as an invalid key blob; a recovery has
/// to take the header back off before asking it to begin an operation.
const PKM_BLOB_PREFIX: &[u8] = b"pKMblob\0";

/// The handle the secure world knows the key named `alias` by. The
/// database is opened read only, and not as an immutable file: a phone that
/// was powered off without warning leaves a log beside its database, and an
/// immutable open refuses one rather than reading past it.
pub fn key_blob(database: &Path, alias: &str) -> Result<Vec<u8>> {
    let at = format!("file:{}?mode=ro", database.display());
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let db = rusqlite::Connection::open_with_flags(&at, flags).with_context(|| format!("open {}", database.display()))?;
    let mut query = db
        .prepare(
            "SELECT b.blob FROM blobentry b JOIN keyentry k ON b.keyentryid = k.id
             WHERE k.alias = ?1 AND b.subcomponent_type = ?2 ORDER BY b.id DESC LIMIT 1",
        )
        .context("ask the key service's store for a key")?;
    let mut rows = query.query((alias, KEY_BLOB)).context("ask the key service's store for a key")?;
    let row = rows
        .next()
        .with_context(|| format!("read what {} says about {alias}", database.display()))?
        .with_context(|| format!("{} holds no key named {alias}", database.display()))?;
    let blob: Vec<u8> = row.get(0).with_context(|| format!("read the key named {alias}"))?;
    Ok(match blob.strip_prefix(PKM_BLOB_PREFIX) {
        Some(unwrapped) => unwrapped.to_vec(),
        None => blob,
    })
}
