/* Link preview that only fetches the shop's own API, with a number from the request. */
#include <stdio.h>
#include <stdlib.h>
#include <curl/curl.h>

int main(void) {
    CURL *h = curl_easy_init();
    curl_easy_setopt(h, CURLOPT_URL, "https://status.example.com/api");
    char url[128];
    snprintf(url, sizeof url, "https://api.example.com/items/%ld", strtol(getenv("QUERY_STRING"), NULL, 10));
    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_perform(h);
    return 0;
}
