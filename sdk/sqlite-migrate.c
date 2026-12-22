/* Guest-only, bounded SQLite column-rename migration runner. */
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int ident(const char *s) {
  if (!s ||
      !((*s >= 'A' && *s <= 'Z') || (*s >= 'a' && *s <= 'z') || *s == '_'))
    return 0;
  for (++s; *s; ++s)
    if (!((*s >= 'A' && *s <= 'Z') || (*s >= 'a' && *s <= 'z') ||
          (*s >= '0' && *s <= '9') || *s == '_'))
      return 0;
  return 1;
}
static int version(sqlite3 *db, int *v) {
  sqlite3_stmt *s = NULL;
  int rc = sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &s, NULL);
  if (rc == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW)
    *v = sqlite3_column_int(s, 0);
  else
    rc = SQLITE_ERROR;
  sqlite3_finalize(s);
  return rc;
}
static int run(const char *path, const char *table, const char *before,
               const char *after, int base, const char *arg) {
  if (strlen(path) > 4096 || strlen(table) > 64 || strlen(before) > 64 ||
      strlen(after) > 64 || !ident(table) || !ident(before) || !ident(after) ||
      !sqlite3_stricmp(before, after))
    return 2;
  int up = !strcmp(arg, "up");
  if (!up && strcmp(arg, "down"))
    return 2;
  sqlite3_hard_heap_limit64(16777216);
  sqlite3 *db = NULL;
  int rc = sqlite3_open_v2(path, &db,
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX |
                               SQLITE_OPEN_NOFOLLOW,
                           NULL);
  if (rc != SQLITE_OK)
    goto done;
  sqlite3_busy_timeout(db, 1000);
  if (sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL) !=
          SQLITE_OK ||
      sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL) != SQLITE_OK) {
    rc = SQLITE_ERROR;
    goto done;
  }
  rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
  if (rc != SQLITE_OK)
    goto done;
  int v = -1;
  rc = version(db, &v);
  if (rc != SQLITE_OK)
    goto done;
  if (v != (up ? base : base + 1)) {
    rc = SQLITE_MISMATCH;
    goto done;
  }
  char sql[512];
  snprintf(sql, sizeof(sql),
           "ALTER TABLE \"%s\" RENAME COLUMN \"%s\" TO \"%s\"; PRAGMA "
           "user_version=%d",
           table, up ? before : after, up ? after : before,
           up ? base + 1 : base);
  rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
  if (rc == SQLITE_OK && getenv("OZMA_SQLITE_MIGRATE_TEST_FAIL_AFTER_RENAME"))
    rc = SQLITE_ERROR;
  if (rc == SQLITE_OK) {
    sqlite3_stmt *s = NULL;
    rc = sqlite3_prepare_v2(db, "PRAGMA quick_check", -1, &s, NULL);
    if (rc == SQLITE_OK &&
        (sqlite3_step(s) != SQLITE_ROW || !sqlite3_column_text(s, 0) ||
         strcmp((const char *)sqlite3_column_text(s, 0), "ok") ||
         sqlite3_step(s) != SQLITE_DONE))
      rc = SQLITE_CORRUPT;
    sqlite3_finalize(s);
  }
  if (rc == SQLITE_OK)
    rc = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
  else
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
done:
  if (db) {
    int c = sqlite3_close(db);
    if (rc == SQLITE_OK)
      rc = c;
  }
  return rc == SQLITE_OK ? 0 : 1;
}
int main(int argc, char **argv) {
  if (argc != 7) {
    fprintf(
        stderr,
        "usage: sqlite-migrate DB TABLE BEFORE AFTER BASE_VERSION up|down\n");
    return 2;
  }
  char *end;
  long base = strtol(argv[5], &end, 10);
  if (!*argv[5] || *end || base < 0 || base > 2147483646)
    return 2;
  return run(argv[1], argv[2], argv[3], argv[4], (int)base, argv[6]);
}
