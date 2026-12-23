/*
 * A small HTTP/1.1 client for trustd's OCSP and CA-issuer fetches.  Apple's trustd uses NSURLSession here; this one is plain C on BSD sockets: http only
 * (OCSP and AIA are http by design, RFC 6960 / 5280), no redirects (trustd refuses them too), no proxy.  The https downloads (Valid database, supplementals asset) are
 * not here: validupdate.m and asset.m use the system's NSURLSession, as Apple's trustd does.
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "http.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_RESPONSE (1024 * 1024)

static double now(void) { struct timeval tv; gettimeofday(&tv, NULL); return tv.tv_sec + tv.tv_usec / 1e6; }

static int wait_fd(int fd, short ev, double end) {
	double left = end - now();
	if (left <= 0) return 0;
	struct pollfd p = { fd, ev, 0 };
	int r = poll(&p, 1, (int)(left * 1000) + 1);
	return r > 0 ? 1 : 0;
}

/* A name that getaddrinfo cannot resolve (the Mac's libinfo asks mDNSResponder, which a pearOS image may not run yet): the first A record from the name
 * servers of /etc/resolv.conf over UDP (RFC 1035), after /etc/hosts.  Returns an IPv4 address in network order, 0 on failure. */
static uint32_t resolve_a(const char *name, double end) {
	char line[256];
	FILE *f = fopen("/etc/hosts", "r");
	while (f && fgets(line, sizeof line, f)) {
		char addr[64], n1[128], n2[128];
		if (line[0] == '#') continue;
		int k = sscanf(line, "%63s %127s %127s", addr, n1, n2);
		struct in_addr a;
		if (k >= 2 && inet_pton(AF_INET, addr, &a) == 1 && (strcasecmp(n1, name) == 0 || (k == 3 && strcasecmp(n2, name) == 0))) { fclose(f); return a.s_addr; }
	}
	if (f) fclose(f);
	f = fopen("/etc/resolv.conf", "r");
	if (!f) return 0;
	uint8_t q[300];
	size_t ql = 12;
	memset(q, 0, 12);
	q[0] = (uint8_t)(getpid() >> 8); q[1] = (uint8_t)getpid(); q[2] = 1; q[5] = 1;	/* id, recursion desired, one question */
	for (const char *p = name; *p; ) {
		size_t l = strcspn(p, ".");
		if (l == 0 || l > 63 || ql + l + 6 > sizeof q) { fclose(f); return 0; }
		q[ql++] = (uint8_t)l; memcpy(q + ql, p, l); ql += l;
		p += l; if (*p == '.') p++;
	}
	q[ql++] = 0; q[ql++] = 0; q[ql++] = 1; q[ql++] = 0; q[ql++] = 1;	/* type A, class IN */
	uint32_t result = 0;
	while (!result && fgets(line, sizeof line, f)) {
		char ns[64];
		struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(53) };
		if (sscanf(line, "nameserver %63s", ns) != 1 || inet_pton(AF_INET, ns, &sa.sin_addr) != 1) continue;
		int s = socket(AF_INET, SOCK_DGRAM, 0);
		if (s < 0) continue;
		uint8_t r[512];
		if (sendto(s, q, ql, 0, (struct sockaddr *)&sa, sizeof sa) == (ssize_t)ql && wait_fd(s, POLLIN, end)) {
			ssize_t n = recv(s, r, sizeof r, 0);
			if (n > 12 && r[0] == q[0] && r[1] == q[1] && (r[3] & 15) == 0) {
				size_t i = 12;
				for (int an = (r[6] << 8) | r[7], qd = (r[4] << 8) | r[5]; qd > 0 && i < (size_t)n; qd--) { while (i < (size_t)n && r[i]) i += (r[i] & 0xc0) == 0xc0 ? 2 : r[i] + 1; i += (r[i] & 0xc0) == 0xc0 ? 2 : 1; i += 4; (void)an; }
				for (int an = (r[6] << 8) | r[7]; an > 0 && i + 12 <= (size_t)n; an--) {
					while (i < (size_t)n && r[i] && (r[i] & 0xc0) != 0xc0) i += r[i] + 1;
					i += (i < (size_t)n && (r[i] & 0xc0) == 0xc0) ? 2 : 1;
					unsigned type = (r[i] << 8) | r[i + 1], rdlen = (r[i + 8] << 8) | r[i + 9];
					if (type == 1 && rdlen == 4 && i + 14 <= (size_t)n) { memcpy(&result, r + i + 10, 4); break; }
					i += 10 + rdlen;
				}
			}
		}
		close(s);
	}
	fclose(f);
	return result;
}

static int connect_to(const char *host, const char *port, double end) {
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM, .ai_family = AF_UNSPEC }, *res = NULL, *a;
	if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
		uint32_t a = resolve_a(host, end);
		if (!a) return -1;
		struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(port)) };
		sa.sin_addr.s_addr = a;
		int s = socket(AF_INET, SOCK_STREAM, 0);
		if (s < 0) return -1;
		fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
		int r = connect(s, (struct sockaddr *)&sa, sizeof sa);
		if (r == 0 || (errno == EINPROGRESS && wait_fd(s, POLLOUT, end))) {
			int err = 0; socklen_t l = sizeof err;
			if (r == 0 || (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l) == 0 && err == 0)) return s;
		}
		close(s);
		return -1;
	}
	int fd = -1;
	for (a = res; a && fd < 0; a = a->ai_next) {
		int s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
		if (s < 0) continue;
		fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
		int r = connect(s, a->ai_addr, a->ai_addrlen);
		if (r == 0 || (errno == EINPROGRESS && wait_fd(s, POLLOUT, end))) {
			int err = 0; socklen_t l = sizeof err;
			if (r == 0 || (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l) == 0 && err == 0)) { fd = s; break; }
		}
		close(s);
	}
	freeaddrinfo(res);
	return fd;
}

static int send_all(int fd, const void *buf, size_t len, double end) {
	const char *p = buf;
	while (len) {
		ssize_t n = send(fd, p, len, 0);
		if (n > 0) { p += n; len -= (size_t)n; continue; }
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && wait_fd(fd, POLLOUT, end)) continue;
		return -1;
	}
	return 0;
}

/* the value of a header (case-insensitive name, ends with ':') in the header block, or NULL */
static const char *header(const char *h, const char *name) {
	size_t n = strlen(name);
	for (const char *l = strstr(h, "\r\n"); l; l = strstr(l + 2, "\r\n")) {
		if (strncasecmp(l + 2, name, n) == 0) {
			const char *v = l + 2 + n;
			while (*v == ' ' || *v == '\t') v++;
			return v;
		}
	}
	return NULL;
}

/* "max-age=N" in a Cache-Control value (copyParseMaxAge of Apple); -1 if there is none */
static double parse_max_age(const char *cc) {
	for (const char *p = cc; p && *p && *p != '\r'; p++) {
		if (strncasecmp(p, "max-age", 7) == 0) {
			p += 7;
			while (*p == ' ') p++;
			if (*p == '=') { p++; while (*p == ' ') p++; if (*p >= '0' && *p <= '9') return atof(p); }
			return -1;
		}
	}
	return -1;
}

int pear_http_fetch(const char *url, const void *body, size_t bodylen, double timeout, uint8_t **out, size_t *outlen, double *maxage) {
	char host[256], port[8] = "80", path[2048];
	const char *p = url;
	*out = NULL; *outlen = 0; if (maxage) *maxage = -1;
	if (strncasecmp(p, "http://", 7) != 0) return -1;
	p += 7;
	size_t hl = strcspn(p, ":/?#");
	if (hl == 0 || hl >= sizeof host) return -1;
	if (*p == '[') return -1;
	memcpy(host, p, hl); host[hl] = 0; p += hl;
	if (*p == ':') { p++; size_t pl = strcspn(p, "/?#"); if (pl == 0 || pl >= sizeof port) return -1; memcpy(port, p, pl); port[pl] = 0; p += pl; }
	if (*p == 0 || *p == '#') strcpy(path, "/");
	else if (*p == '?') snprintf(path, sizeof path, "/%s", p);
	else snprintf(path, sizeof path, "%s", p);
	char *hash = strchr(path, '#'); if (hash) *hash = 0;

	unsigned buckets = pear_ssrf_buckets(host, port);
	if (pear_ssrf_denied(buckets)) return -6;
	double end = now() + timeout;
	int fd = connect_to(host, port, end);
	if (fd < 0) return -2;
	char req[4096];
	int n = snprintf(req, sizeof req, "%s %s HTTP/1.1\r\nHost: %s%s%s\r\nUser-Agent: com.apple.trustd/3.0\r\nAccept: */*\r\nConnection: close\r\n",
	    body ? "POST" : "GET", path, host, strcmp(port, "80") ? ":" : "", strcmp(port, "80") ? port : "");
	if (body) n += snprintf(req + n, sizeof req - (size_t)n, "Content-Type: application/ocsp-request\r\nContent-Length: %zu\r\n", bodylen);
	n += snprintf(req + n, sizeof req - (size_t)n, "\r\n");
	int rc = -3;
	if (send_all(fd, req, (size_t)n, end) != 0 || (body && send_all(fd, body, bodylen, end) != 0)) goto out;

	size_t cap = 8192, len = 0;
	uint8_t *buf = malloc(cap);
	if (!buf) goto out;
	for (;;) {
		if (len + 4096 > cap) { if (cap >= MAX_RESPONSE + 8192) break; cap *= 2; uint8_t *nb = realloc(buf, cap); if (!nb) { free(buf); goto out; } buf = nb; }
		ssize_t r = recv(fd, buf + len, cap - len - 1, 0);
		if (r > 0) { len += (size_t)r; continue; }
		if (r == 0) break;
		if ((errno == EAGAIN || errno == EWOULDBLOCK) && wait_fd(fd, POLLIN, end)) continue;
		free(buf); rc = -4; goto out;
	}
	buf[len] = 0;
	char *eoh = strstr((char *)buf, "\r\n\r\n");
	if (!eoh || strncmp((char *)buf, "HTTP/1.", 7) != 0) { free(buf); rc = -5; goto out; }
	int status = atoi((char *)buf + 9);
	*eoh = 0;
	const char *hdr = (char *)buf;
	uint8_t *data = (uint8_t *)eoh + 4;
	size_t dlen = len - (size_t)(data - buf);
	if (status != 200) { free(buf); rc = status; goto out; }
	if (maxage) { const char *cc = header(hdr, "cache-control:"); if (cc) *maxage = parse_max_age(cc); }
	const char *te = header(hdr, "transfer-encoding:");
	uint8_t *res = malloc(dlen ? dlen : 1);
	if (!res) { free(buf); goto out; }
	size_t rl = 0;
	if (te && strncasecmp(te, "chunked", 7) == 0) {
		size_t i = 0;
		while (i < dlen) {
			char *e; unsigned long cl = strtoul((char *)data + i, &e, 16);
			char *nl = strstr(e, "\r\n");
			if (!nl) break;
			i = (size_t)((uint8_t *)nl - data) + 2;
			if (cl == 0) break;
			if (i + cl > dlen) cl = dlen - i;
			memcpy(res + rl, data + i, cl); rl += cl; i += cl + 2;
		}
	} else {
		const char *cl = header(hdr, "content-length:");
		if (cl) { size_t want = (size_t)strtoul(cl, NULL, 10); if (want < dlen) dlen = want; }
		memcpy(res, data, dlen); rl = dlen;
	}
	free(buf);
	*out = res; *outlen = rl; rc = 0;
out:
	close(fd);
	return rc;
}
