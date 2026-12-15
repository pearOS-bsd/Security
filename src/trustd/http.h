#ifndef PEAR_TRUSTD_HTTP_H
#define PEAR_TRUSTD_HTTP_H
#include <stddef.h>
#include <stdint.h>
/* GET (body NULL) or POST (application/ocsp-request) of an http:// URL within `timeout` seconds in all.  0: *out (malloc) holds the body of a 200 answer,
 * *maxage the Cache-Control max-age or -1.  Negative: no connection / no answer; positive: the HTTP status that was not 200. */
int pear_http_fetch(const char *url, const void *body, size_t bodylen, double timeout, uint8_t **out, size_t *outlen, double *maxage);
#endif
