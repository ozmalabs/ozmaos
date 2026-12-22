/* Guest-side SQLite recovery point for a single cooperating writer.
 * Reserve Documents/backup-stage and Documents/backup.db for this helper.
 * No other connection may open either path. */
#ifndef OZMA_APPIMAGE_SQLITE_BACKUP_H
#define OZMA_APPIMAGE_SQLITE_BACKUP_H
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int ozma_sqlite_backup(sqlite3 *source) {
    const char *stage = "backup-stage";
    sqlite3 *dest = NULL;
    sqlite3_stmt *check = NULL;
    if (!sqlite3_get_autocommit(source) || access(stage, F_OK) == 0 ||
        access("backup-stage-journal", F_OK) == 0 || access("backup-stage-wal", F_OK) == 0 ||
        access("backup-stage-shm", F_OK) == 0) return SQLITE_BUSY;
    int rc = sqlite3_open(stage, &dest);
    if (rc == SQLITE_OK)
        rc = sqlite3_exec(dest, "PRAGMA locking_mode=EXCLUSIVE", NULL, NULL, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_backup *copy = sqlite3_backup_init(dest, "main", source, "main");
        if (copy) {
            int step = sqlite3_backup_step(copy, -1);
            rc = sqlite3_backup_finish(copy);
            if (rc == SQLITE_OK && step != SQLITE_DONE) rc = step;
        } else rc = sqlite3_errcode(dest);
    }
    if (rc == SQLITE_OK)
        rc = sqlite3_exec(dest, "PRAGMA journal_mode=DELETE", NULL, NULL, NULL);
    if (rc == SQLITE_OK)
        rc = sqlite3_prepare_v2(dest, "PRAGMA integrity_check", -1, &check, NULL);
    if (rc == SQLITE_OK && (sqlite3_step(check) != SQLITE_ROW ||
        !sqlite3_column_text(check, 0) || strcmp((const char *)sqlite3_column_text(check, 0), "ok") ||
        sqlite3_step(check) != SQLITE_DONE)) rc = SQLITE_CORRUPT;
    sqlite3_finalize(check);
    if (sqlite3_close(dest) != SQLITE_OK && rc == SQLITE_OK) rc = SQLITE_BUSY;
    if (rc != SQLITE_OK) return rc;
    if (access("backup-stage-journal", F_OK) == 0 || access("backup-stage-wal", F_OK) == 0 ||
        access("backup-stage-shm", F_OK) == 0 || access("backup.db-journal", F_OK) == 0 ||
        access("backup.db-wal", F_OK) == 0 || access("backup.db-shm", F_OK) == 0) return SQLITE_BUSY;
    return rename(stage, "backup.db") == 0 ? SQLITE_OK : SQLITE_IOERR;
}
#endif
