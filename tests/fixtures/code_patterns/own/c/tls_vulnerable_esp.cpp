// ESP32 sketch posting readings over HTTPS, and a cpr client.
#include <WiFiClientSecure.h>
#include <cpr/cpr.h>
#include "httplib.h"

void send_reading() {
    WiFiClientSecure client;
    client.setInsecure();  // expect: own-c-tls
    auto r = cpr::Get(cpr::Url{"https://api.example.com/ping"}, cpr::VerifySsl{false});  // expect: own-c-tls
    httplib::Client cli("https://api.example.com");
    cli.enable_server_certificate_verification(false);  // expect: own-c-tls
}
