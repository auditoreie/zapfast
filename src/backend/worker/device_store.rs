//! Compatibility for returning to ZapFast 0.14 after the library's migration.
//!
//! The protocol library owns the device schema and all message-secret access.
//! Its new migration drops an unused column that 0.14 still writes. Retain that
//! column after migration, without reading or rewriting any stored secrets.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use whatsapp_rust::store::SqliteStore;

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn restrict_session_sidecars(path: &Path) -> std::io::Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        crate::archive::restrict_private_file(&sidecar_path(path, suffix))?;
    }
    Ok(())
}

fn harden_session_files(path: &Path) -> std::io::Result<()> {
    crate::archive::ensure_private_file(path)?;
    restrict_session_sidecars(path)
}

pub(super) async fn open(locale: crate::i18n::Locale, path: &Path) -> Result<SqliteStore> {
    let pre_path = path.to_owned();
    tokio::task::spawn_blocking(move || harden_session_files(&pre_path))
        .await
        .context(crate::i18n::gettext(
            locale,
            "Device store compatibility task failed",
        ))??;
    let store = SqliteStore::open(&path.to_string_lossy()).await;
    let path = path.to_owned();
    // Also repair after a later migration fails, before returning its error.
    tokio::task::spawn_blocking(move || {
        let result = preserve_legacy_column(&path);
        restrict_session_sidecars(&path)?;
        result
    })
    .await
    .context(crate::i18n::gettext(
        locale,
        "Device store compatibility task failed",
    ))??;
    store.context(crate::i18n::gettext(
        locale,
        "Could not open the device store",
    ))
}

fn preserve_legacy_column(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        return Ok(());
    }
    let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let columns = transaction
        .prepare("PRAGMA table_info(msg_secrets)")?
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !columns.is_empty() && !columns.iter().any(|column| column == "created_at") {
        transaction.execute_batch(
            "ALTER TABLE msg_secrets ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    transaction.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn library_migration_keeps_legacy_writes_working() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session.db");
        let store = open(crate::i18n::Locale::default(), &path).await.unwrap();
        let connection = Connection::open(&path).unwrap();
        // This is the column set used by the old library. All values are fixtures.
        connection.execute(
            "INSERT INTO msg_secrets (chat, sender, msg_id, secret, device_id, created_at, message_ts, expires_at)
             VALUES ('fixture', 'fixture', 'fixture', x'00', 1, 1, 1, 9223372036854775807)", [],
        ).unwrap();
        drop(connection);
        drop(store);
        let _store = open(crate::i18n::Locale::default(), &path).await.unwrap();
        let connection = Connection::open(&path).unwrap();
        assert_eq!(
            connection
                .query_row("SELECT COUNT(*) FROM msg_secrets", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn harden_session_files_restricts_database_and_sidecars_to_owner() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session.db");
        let wal = sidecar_path(&path, "-wal");
        let shm = sidecar_path(&path, "-shm");
        let journal = sidecar_path(&path, "-journal");
        std::fs::write(&wal, b"wal").unwrap();
        std::fs::write(&shm, b"shm").unwrap();
        std::fs::write(&journal, b"journal").unwrap();
        for sidecar in [&wal, &shm, &journal] {
            std::fs::set_permissions(sidecar, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        harden_session_files(&path).unwrap();
        for file in [&path, &wal, &shm, &journal] {
            assert_eq!(
                std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
