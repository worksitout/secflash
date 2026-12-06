/* Payment client that accepts any certificate. */
#include <curl/curl.h>
#include <openssl/ssl.h>

void pay(const char *url) {
    CURL *h = curl_easy_init();
    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L);  /* expect: own-c-tls */
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 0);  /* expect: own-c-tls */
    curl_easy_perform(h);
}

SSL *open_tls(int fd) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);  /* expect: own-c-tls */
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_connect(ssl);
    return ssl;
}
