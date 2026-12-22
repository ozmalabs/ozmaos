// Trusted static CLI fixture. Exit codes identify the failed assertion in QEMU.
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef TEST_WAL
#include "../sdk/appimage-sqlite-backup.h"
#endif

#define REQUIRE(condition) do { if (!(condition)) _exit(__LINE__); } while (0)

static void expect(sqlite3 *db, const char *sql, const char *value) {
    sqlite3_stmt *stmt;
    REQUIRE(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
    REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
    REQUIRE(strcmp((const char *)sqlite3_column_text(stmt, 0), value) == 0);
    REQUIRE(sqlite3_step(stmt) == SQLITE_DONE);
    REQUIRE(sqlite3_finalize(stmt) == SQLITE_OK);
}

int main(int argc, char **argv) {
    sqlite3 *db;
    REQUIRE(chdir(getenv("HOME")) == 0 && chdir("Documents") == 0);
    int existing = access("test.db", F_OK) == 0;
    REQUIRE(sqlite3_open("test.db", &db) == SQLITE_OK);
#ifdef TEST_WAL
    (void)argc;
    (void)argv;
    expect(db, "PRAGMA locking_mode=EXCLUSIVE", "exclusive");
    REQUIRE(sqlite3_exec(db, "PRAGMA page_size=512; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0", NULL, NULL, NULL) == SQLITE_OK);
    expect(db, "PRAGMA journal_mode=WAL", "wal");
    if (!existing) {
        REQUIRE(sqlite3_exec(db, "BEGIN; CREATE TABLE state(value); INSERT INTO state VALUES('point'); COMMIT", NULL, NULL, NULL) == SQLITE_OK);
        int rc = ozma_sqlite_backup(db);
        if (rc != SQLITE_OK) _exit(100 + rc);
        REQUIRE(sqlite3_exec(db, "UPDATE state SET value='later'; BEGIN IMMEDIATE; UPDATE state SET value='discard'", NULL, NULL, NULL) == SQLITE_OK);
        REQUIRE(ozma_sqlite_backup(db) == SQLITE_BUSY);
        REQUIRE(sqlite3_db_cacheflush(db) == SQLITE_OK);
        _exit(91);
    }
    expect(db, "PRAGMA integrity_check", "ok");
    expect(db, "SELECT value FROM state", "later");
    // A leftover staging file must block replacement until explicitly resolved.
    FILE *stage = fopen("backup-stage", "wx");
    REQUIRE(stage && fclose(stage) == 0);
    REQUIRE(ozma_sqlite_backup(db) == SQLITE_BUSY);
    REQUIRE(unlink("backup-stage") == 0);
    REQUIRE(ozma_sqlite_backup(db) == SQLITE_OK);
    REQUIRE(sqlite3_close(db) == SQLITE_OK);
    return 0;
#else
    if (argc == 2) {
        REQUIRE(sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_BUSY);
        REQUIRE(sqlite3_close(db) == SQLITE_OK);
        return 0;
    }
    if (existing) {
        REQUIRE(access("test.db-journal", F_OK) == 0);
        expect(db, "PRAGMA integrity_check", "ok");
        expect(db, "SELECT value FROM state", "committed");
        REQUIRE(access("test.db-journal", F_OK) != 0);
        REQUIRE(sqlite3_exec(db, "UPDATE state SET value='recovered'", NULL, NULL, NULL) == SQLITE_OK);
        REQUIRE(sqlite3_close(db) == SQLITE_OK);
        return 0;
    }
    REQUIRE(sqlite3_exec(db, "PRAGMA page_size=512; PRAGMA synchronous=FULL;", NULL, NULL, NULL) == SQLITE_OK);
    expect(db, "PRAGMA journal_mode=DELETE", "delete");
    REQUIRE(sqlite3_exec(db, "BEGIN; CREATE TABLE state(value); INSERT INTO state VALUES('committed'); COMMIT; BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK);
    pid_t child = fork();
    REQUIRE(child >= 0);
    if (!child) {
        execl(argv[0], argv[0], "contender", (char *)NULL);
        _exit(99);
    }
    int status;
    REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    REQUIRE(sqlite3_exec(db, "UPDATE state SET value='uncommitted'", NULL, NULL, NULL) == SQLITE_OK);
    REQUIRE(sqlite3_db_cacheflush(db) == SQLITE_OK);
    // Leave dirty database pages and a hot journal for the next guest.
    _exit(91);
#endif
}
