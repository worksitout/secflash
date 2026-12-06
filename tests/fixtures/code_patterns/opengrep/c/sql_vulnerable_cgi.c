/* Order lookup, a CGI program on SQLite, PostgreSQL and MySQL. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <libpq-fe.h>
#include <mysql/mysql.h>

int main(void) {
    sqlite3 *db;
    sqlite3_open("/var/lib/shop.db", &db);
    const char *q = getenv("QUERY_STRING");
    char sql[512];
    snprintf(sql, sizeof sql, "SELECT * FROM orders WHERE id = '%s'", q);
    sqlite3_exec(db, sql, NULL, NULL, NULL);  /* expect: sf-c-sql */
    char del[256] = "DELETE FROM carts WHERE token = '";
    strncat(del, getenv("HTTP_X_CART"), 64);
    PGconn *pg = PQconnectdb("dbname=shop");
    PQexec(pg, del);  /* expect: sf-c-sql */
    MYSQL *my = mysql_init(NULL);
    char upd[256];
    sprintf(upd, "UPDATE users SET seen = now() WHERE name = '%s'", getenv("REQUEST_URI"));
    mysql_query(my, upd);  /* expect: sf-c-sql */
    return 0;
}
