/* Link preview, a CGI program on libcurl. */
#include <stdio.h>
#include <stdlib.h>
#include <curl/curl.h>

int main(void) {
    CURL *h = curl_easy_init();
    curl_easy_setopt(h, CURLOPT_URL, getenv("QUERY_STRING"));  /* expect: sf-c-ssrf */
    char url[256];
    snprintf(url, sizeof url, "https://%s/status", getenv("HTTP_X_HOST"));
    curl_easy_setopt(h, CURLOPT_URL, url);  /* expect: sf-c-ssrf */
    curl_easy_perform(h);
    return 0;
}
