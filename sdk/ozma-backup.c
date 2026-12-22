// Run only inside the disposable guest after the application exits successfully.
#include "appimage-sqlite-backup.h"
#include <sys/stat.h>

int main(void) {
    char name[66] = {0};
    FILE *config = fopen("/backup-source", "r");
    if (!config) return 1;
    size_t n = fread(name, 1, sizeof(name) - 1, config);
    if (ferror(config) || !n || n > 64 || name[0] == '.' ||
        strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != n ||
        !strncmp(name, "backup.db", 9) || !strncmp(name, "backup-stage", 12)) return 1;
    fclose(config);
    struct stat st;
    if (lstat(name, &st) || !S_ISREG(st.st_mode) || st.st_size < 512) return 1;
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(name, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, NULL);
    if (rc == SQLITE_OK)
        rc = sqlite3_exec(db, "PRAGMA trusted_schema=OFF; PRAGMA locking_mode=EXCLUSIVE", NULL, NULL, NULL);
    if (rc == SQLITE_OK) rc = ozma_sqlite_backup(db);
    return sqlite3_close(db) != SQLITE_OK || rc != SQLITE_OK;
}
