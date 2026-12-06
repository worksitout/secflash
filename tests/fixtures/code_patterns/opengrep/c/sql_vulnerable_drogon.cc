// Search handlers on Drogon and on cpp-httplib with SQLite.
#include <drogon/drogon.h>
#include <sqlite3.h>
#include "httplib.h"
using namespace drogon;

void search(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&cb) {
    auto client = app().getDbClient();
    std::string name = req->getParameter("name");
    std::string sql = "SELECT * FROM items WHERE name = '" + name + "'";
    auto rows = client->execSqlSync(sql);  // expect: sf-c-sql
    cb(HttpResponse::newHttpResponse());
}

void orders(sqlite3 *db, const httplib::Request &req) {
    std::string sql = "SELECT * FROM orders WHERE user = '" + req.get_param_value("user") + "'";
    sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);  // expect: sf-c-sql
}
