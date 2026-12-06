/* The same lookups with placeholders, a number, and values quoted by the library. */
#include <stdio.h>
#include <stdlib.h>
#include <sqlite3.h>
#include <libpq-fe.h>

int main(void) {
    sqlite3 *db;
    sqlite3_open("/var/lib/shop.db", &db);
    const char *q = getenv("QUERY_STRING");
    sqlite3_stmt *st;
    sqlite3_prepare_v2(db, "SELECT * FROM orders WHERE id = ?", -1, &st, NULL);
    sqlite3_bind_text(st, 1, q, -1, SQLITE_TRANSIENT);
    char sql[128];
    snprintf(sql, sizeof sql, "SELECT * FROM orders WHERE id = %d", atoi(q));
    sqlite3_exec(db, sql, NULL, NULL, NULL);
    char *quoted = sqlite3_mprintf("SELECT * FROM carts WHERE token = %Q", getenv("HTTP_X_CART"));
    sqlite3_exec(db, quoted, NULL, NULL, NULL);
    PGconn *pg = PQconnectdb("dbname=shop");
    const char *values[1] = {q};
    PQexecParams(pg, "SELECT * FROM users WHERE name = $1", 1, NULL, values, NULL, NULL, 0);
    char *lit = PQescapeLiteral(pg, q, 64);
    char find[256];
    snprintf(find, sizeof find, "SELECT * FROM users WHERE name = %s", lit);
    PQexec(pg, find);
    return 0;
}
