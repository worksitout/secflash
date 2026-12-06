// Network tools served with cpp-httplib, Drogon and mongoose.
#include <cstdlib>
#include <string>
#include "httplib.h"

void ping(const httplib::Request &req, httplib::Response &res) {
    std::string host = req.get_param_value("host");
    std::string cmd = "ping " + host;
    std::system(cmd.c_str());  // expect: sf-c-shell
    system(("nslookup " + req.get_param_value("h")).c_str());  // expect: sf-c-shell
    res.set_content("ok", "text/plain");
}

void drogon_lookup(const HttpRequestPtr &req) {
    auto name = req->getParameter("name");
    system(name.c_str());  // expect: sf-c-shell
}

static void mongoose_dig(struct mg_connection *c, struct mg_http_message *hm) {
    char buf[100];
    mg_http_get_var(&hm->query, "x", buf, sizeof(buf));
    system(buf);  // expect: sf-c-shell
}
