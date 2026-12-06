/* Copies a packet's payload after checking its length. */
#include <string.h>
#include <stdint.h>

#define HEADER_SIZE 8

struct packet { uint16_t len; const uint8_t *data; };

void handle(const struct packet *p) {
    uint8_t payload[256];
    if (p->len > sizeof payload) return;
    memcpy(payload, p->data, p->len);
    uint8_t header[HEADER_SIZE];
    memcpy(header, p->data, HEADER_SIZE);
    memcpy(header, p->data, sizeof(header));
    char name[32];
    size_t n = strlen((const char *)p->data);
    memcpy(name, p->data, n < sizeof name ? n : sizeof name - 1);
    uint8_t *heap = (uint8_t *)p->data;
    memcpy(heap, p->data, p->len);
}

static void clear_name(void)
{
    char buf[16];
    buf[0] = '\0';
}

/* buf here is a block of the right size, not the array of the function above */
char *with_slash(const char *path)
{
    size_t n = strlen(path);
    char *buf = malloc(n + 2);
    memcpy(buf, path, n);
    buf[n] = '/';
    buf[n + 1] = '\0';
    return buf;
}
