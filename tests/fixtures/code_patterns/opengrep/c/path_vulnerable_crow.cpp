// File download served with Crow.
#include <fstream>
#include <string>
#include "crow.h"

std::string download(const crow::request &req) {
    std::string name = req.url_params.get("file");
    std::ifstream in("/var/shop/files/" + name);  // expect: sf-c-path
    std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return body;
}
