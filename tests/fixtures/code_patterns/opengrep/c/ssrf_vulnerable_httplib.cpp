// Link preview served with cpp-httplib, fetching with cpr and an httplib client.
#include <string>
#include <cpr/cpr.h>
#include "httplib.h"

void preview(const httplib::Request &req, httplib::Response &res) {
    std::string target = req.get_param_value("url");
    auto r = cpr::Get(cpr::Url{target});  // expect: sf-c-ssrf
    httplib::Client cli(req.get_param_value("host"));  // expect: sf-c-ssrf
    res.set_content(r.text, "text/plain");
}
