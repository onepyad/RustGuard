//! Verified online SQLite copies live beside the DB in its persistent volume.
//! The web restore is deliberately scoped to configuration. Credentials, active
//! agent bans, events, receipts and the audit log stay on the live timeline.
use crate::{
    crypto,
    db::{ServerDb, ServerSettings},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS verified_backups(
        id TEXT PRIMARY KEY, created INTEGER NOT NULL, kind TEXT NOT NULL, bytes INTEGER NOT NULL,
        digest TEXT NOT NULL) STRICT;
        INSERT OR IGNORE INTO meta(key,value) VALUES ('installation', lower(hex(randomblob(16))));",
    )?;
    Ok(())
}
fn path(db: &ServerDb, key: &str) -> Result<PathBuf> {
    ensure!(
        key.len() == 32 && key.bytes().all(|c| c.is_ascii_hexdigit()),
        "Неверный номер копии"
    );
    let file = db
        .conn
        .path()
        .filter(|s| !s.is_empty())
        .context("Нужна файловая база данных")?;
    let dir = Path::new(file)
        .parent()
        .context("Нет каталога базы")?
        .join("backups");
    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(&dir)?;
    }
    ensure!(
        fs::symlink_metadata(&dir)?.is_dir(),
        "Ожидается локальный каталог копий"
    );
    Ok(dir.join(format!("rustguard-{key}.sqlite3")))
}
fn verify(db: &ServerDb, path: &Path) -> Result<String> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "Файл копии недоступен"
    );
    let copy = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    ensure!(
        copy.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))? == "ok",
        "Ошибка проверки целостности"
    );
    ensure!(
        !copy.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "Нарушена целостность ссылок"
    );
    let identity = |c: &Connection| {
        c.query_row("SELECT value FROM meta WHERE key='installation'", [], |r| {
            r.get::<_, String>(0)
        })
    };
    ensure!(
        identity(&copy)? == identity(&db.conn)?,
        "Копия другого центра"
    );
    drop(copy);
    Ok(crypto::file_sha256(path)?)
}
pub fn list(db: &ServerDb) -> Result<Value> {
    let mut s=db.conn.prepare("SELECT id,created,kind,bytes,digest FROM verified_backups ORDER BY created DESC,rowid DESC LIMIT 50")?;
    let rows=s.query_map([],|r|Ok(json!({
        "id":r.get::<_,String>(0)?,"created":r.get::<_,u64>(1)?,"kind":r.get::<_,String>(2)?,
        "bytes":r.get::<_,u64>(3)?,"sha256":r.get::<_,String>(4)?
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({"items":rows}))
}
pub fn create(db: &ServerDb, kind: &str, now: u64) -> Result<String> {
    ensure!(
        matches!(kind, "manual" | "daily" | "before_restore"),
        "Invalid backup type"
    );
    let key = crypto::random_hex(16);
    let dst = path(db, &key)?;
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.create_new(true).write(true).open(&dst)?;
    let saved = (|| -> Result<()> {
        db.conn.backup(rusqlite::MAIN_DB, &dst, None)?;
        file.sync_all()?;
        let checksum = verify(db, &dst)?;
        db.conn.execute(
            "INSERT INTO verified_backups VALUES(?1,?2,?3,?4,?5)",
            params![key, now, kind, file.metadata()?.len(), checksum],
        )?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = saved {
        let _ = fs::remove_file(&dst);
        return Err(e);
    }
    if kind == "daily" {
        let mut st=db.conn.prepare("SELECT id,digest FROM verified_backups WHERE kind='daily' ORDER BY created DESC,rowid DESC LIMIT -1 OFFSET 7")?;
        let old = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(st);
        for (old_key, digest) in old {
            let old_path = path(db, &old_key)?;
            // Rotate verified, managed daily files only. Manual and pre-restore copies stay intact.
            if verify(db, &old_path).is_ok_and(|hash| hash == digest)
                && fs::remove_file(&old_path).is_ok()
            {
                db.conn
                    .execute("DELETE FROM verified_backups WHERE id=?1", [old_key])?;
            }
        }
    }
    Ok(key)
}
pub fn due(db: &ServerDb, now: u64) -> Result<bool> {
    let last: Option<u64> = db.conn.query_row(
        "SELECT MAX(created) FROM verified_backups WHERE kind='daily'",
        [],
        |r| r.get(0),
    )?;
    Ok(db.conn.path().is_some_and(|p| !p.is_empty())
        && last.is_none_or(|t| now.saturating_sub(t) >= 86400))
}
pub fn restore(db: &ServerDb, key: &str, confirm: &str, now: u64) -> Result<Value> {
    ensure!(
        confirm == "ВОССТАНОВИТЬ",
        "Нужно подтверждение восстановления"
    );
    ensure!(
        !crate::rollout::active(db)?
            && !db.conn.prepare("SELECT 1 FROM profile_trial")?.exists([])?,
        "Сначала завершите поэтапное обновление и проверку профилей"
    );
    let src = path(db, key)?;
    let expected: String = db
        .conn
        .query_row(
            "SELECT digest FROM verified_backups WHERE id=?1",
            [key],
            |r| r.get(0),
        )
        .optional()?
        .context("Копия не найдена")?;
    ensure!(
        verify(db, &src)? == expected,
        "Контрольная сумма не совпала"
    );
    let before = create(db, "before_restore", now)?;
    db.conn.execute(
        "ATTACH DATABASE ?1 AS saved",
        [src.to_str().context("Неверный путь")?],
    )?;
    let action = (|| -> Result<Value> {
        let tx = db.conn.unchecked_transaction()?;
        ensure!(
            tx.query_row(
                "SELECT value FROM saved.meta WHERE key='installation'",
                [],
                |r| r.get::<_, String>(0)
            )? == tx.query_row(
                "SELECT value FROM main.meta WHERE key='installation'",
                [],
                |r| r.get::<_, String>(0)
            )?,
            "Копия другого центра"
        );
        let current = db.get_settings()?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT value FROM saved.server_settings WHERE key='settings'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let mut settings: ServerSettings = raw
            .map(|s| serde_json::from_str(&s))
            .transpose()?
            .unwrap_or_default();
        settings.telegram_bot_token = current.telegram_bot_token;
        settings.telegram_chat_id = current.telegram_chat_id;
        settings.webhook_url = current.webhook_url;
        db.save_settings(&settings)?;
        // Restore a saved profile as a new revision. Never reuse an earlier delivery ticket.
        for p in db.list_profiles()? {
            tx.execute(
                "INSERT OR IGNORE INTO main.profile_history VALUES(?1,?2,?3,?4)",
                params![p.id, p.revision, serde_json::to_string(&p)?, now],
            )?;
        }
        tx.execute_batch("UPDATE main.policy_profiles SET name='restore-'||lower(hex(randomblob(16))) WHERE id IN (SELECT id FROM saved.policy_profiles);")?;
        tx.execute("DELETE FROM main.policy_delivery WHERE agent_id IN
            (SELECT id FROM main.agents WHERE profile_id IN (SELECT id FROM saved.policy_profiles))",[])?;
        tx.execute("INSERT INTO main.policy_profiles(id,name,mode,poll_secs,retention_secs,share_bans,protocols_json,revision,updated_at,protection_json)
             SELECT id,name,mode,poll_secs,retention_secs,share_bans,protocols_json,revision+1,?1,protection_json FROM saved.policy_profiles WHERE true
             ON CONFLICT(id) DO UPDATE SET name=excluded.name,mode=excluded.mode,poll_secs=excluded.poll_secs,retention_secs=excluded.retention_secs,share_bans=excluded.share_bans,protocols_json=excluded.protocols_json,
                revision=max(policy_profiles.revision+1,excluded.revision),updated_at=?1,protection_json=excluded.protection_json",[now])?;
        tx.execute_batch("UPDATE main.agents AS a SET (name,group_name,profile_id)=(SELECT name,group_name,profile_id FROM saved.agents b WHERE b.id=a.id)
            WHERE EXISTS(SELECT 1 FROM saved.agents b WHERE b.id=a.id AND b.created_at=a.created_at AND b.token_hash=a.token_hash);
            DELETE FROM main.feed_review;
            DELETE FROM main.threat_feeds;
            INSERT INTO main.threat_feeds SELECT * FROM saved.threat_feeds;
            DELETE FROM main.global_lists WHERE reason IN ('manual','pause') OR reason GLOB 'feed:*';")?;
        tx.execute("INSERT INTO main.global_lists(allow,address,scope,expires,source,comment,created_at,reason)
            SELECT allow,address,scope,expires,source,comment,created_at,reason FROM saved.global_lists
            WHERE (reason IN ('manual','pause') OR reason GLOB 'feed:*') AND (expires IS NULL OR expires>?1)",[now])?;
        tx.execute("UPDATE main.meta SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='lists_revision'",[])?;
        ensure!(
            !tx.prepare("PRAGMA main.foreign_key_check")?.exists([])?,
            "Ошибка связей при восстановлении"
        );
        tx.commit()?;
        Ok(json!({"ok":true,"before":before,"revision":db.lists_revision()?}))
    })();
    db.conn.execute_batch("DETACH DATABASE saved;")?;
    action
}

#[test]
fn restores_verified_config_without_resurrecting_tokens_or_old_expiry() -> Result<()> {
    let root = std::env::temp_dir().join(format!("rg-backup-test-{}", crypto::random_hex(16)));
    fs::create_dir(&root)?;
    {
        let db = ServerDb::open(&root.join("data.db"))?;
        let (a, t) = db.create_agent("original", "one", Some(1), 10)?;
        db.add_global_list(false, "203.0.113.7", None, "global", "manual", "test", 12)?;
        db.add_global_list(true, "203.0.113.9", Some(1), "global", "manual", "old", 12)?;
        let key = create(&db, "manual", 12)?;
        db.update_agent(a.id, "new", "two", Some(1), 13)?;
        let (_, fresh) = db.rotate_agent_token(a.id, 13)?.unwrap();
        let mut profile = db.get_profile(1)?.unwrap();
        profile.poll_secs = 17;
        db.update_profile(1, &serde_json::from_value(json!(profile))?, 14)?;
        db.add_global_list(false, "203.0.113.8", None, "global", "manual", "test", 14)?;
        assert!(restore(&db, &key, "", 15).is_err());
        assert!(restore(&db, "../../x", "ВОССТАНОВИТЬ", 15).is_err());
        let revived = restore(&db, &key, "ВОССТАНОВИТЬ", 15)?;
        assert!(revived["before"].is_string());
        assert!(db.find_agent_by_token(&t)?.is_none() && db.find_agent_by_token(&fresh)?.is_some());
        assert_eq!(db.get_profile(1)?.unwrap().poll_secs, 2);
        assert!(db.get_profile(1)?.unwrap().revision > 2);
        assert_eq!(db.list_sources("203.0.113.7", 15)?.len(), 1);
        assert!(db.list_sources("203.0.113.8", 15)?.is_empty());
        assert_eq!(db.list_page(15, true, "", 1, 100)?.total, 0);
        let unrelated = root.join("backups").join("local-notes");
        fs::write(&unrelated, b"x")?;
        for i in 0..9 {
            create(&db, "daily", 20 + i)?;
        }
        assert_eq!(list(&db)?["items"].as_array().unwrap().len(), 9);
        assert!(unrelated.is_file());
        fs::write(path(&db, &key)?, b"bad copy")?;
        assert!(restore(&db, &key, "ВОССТАНОВИТЬ", 42).is_err());
        assert_eq!(db.get_profile(1)?.unwrap().poll_secs, 2);
    }
    fs::remove_dir_all(&root)?;
    Ok(())
}
