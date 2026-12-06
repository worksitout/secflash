/* Copies a packet's payload into a fixed buffer. */
#include <string.h>
#include <stdint.h>

struct packet { uint16_t len; const uint8_t *data; };

void handle(const struct packet *p) {
    uint8_t payload[256];
    memcpy(payload, p->data, p->len);  /* expect: own-c-memcpy */
    size_t n = strlen((const char *)p->data);
    char name[32];
    memmove(name, p->data, n);  /* expect: own-c-memcpy */
}
