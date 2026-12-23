/*
 * Which destinations trustd refuses to fetch from (SSRF protection).  macOS 26.7.2's trustd (TrustURLSessionDelegate fetchNext:context:, found by decompiling
 * /usr/libexec/trustd and confirmed on the Mac VM with six AIA cases, docs/development/TRUSTD-SECD.md) sorts every URL of a CA issuers or OCSP fetch into
 * "buckets" and skips it when a bucket is enforced.  Both enforcement switches (UseSSRFLiteralEnforcement, UseSSRFPortEnforcement) were on.
 *   address buckets, for an IP literal only (a host NAME is not looked at):  1 loopback, 2 link-local, 4 RFC 1918, 8 other reserved (0/8, multicast, ::, fc00::/7, ff00::/8)
 *   port buckets:  80 and 8080 none;  81 591 8000 8001 8008 8081 8443 8888 -> 0x30;  every other port -> 0x50;   bit 0x10 is what the port switch enforces
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "http.h"
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define ENFORCED (0xfu | 0x10u)

static unsigned v4_bucket(uint32_t a) {	/* a in host order */
	if ((a & 0xff000000u) == 0x7f000000u) return 1;
	if ((a & 0xffff0000u) == 0xa9fe0000u) return 2;
	if ((a & 0xffff0000u) == 0xc0a80000u || (a & 0xff000000u) == 0x0a000000u || (a & 0xfff00000u) == 0xac100000u) return 4;
	return ((a & 0xf0000000u) == 0xe0000000u || (a & 0xff000000u) == 0) ? 8 : 0;
}

static unsigned v6_bucket(const uint8_t *a) {
	static const uint8_t z12[12];
	uint32_t last = ((uint32_t)a[12] << 24) | ((uint32_t)a[13] << 16) | ((uint32_t)a[14] << 8) | a[15];
	if (a[0] | a[1] | a[2] | a[3]) {
		if (a[0] == 0xfc || a[0] == 0xfd || a[0] == 0xff) return 8;
		return (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) ? 2 : 0;
	}
	if (a[4] | a[5] | a[6] | a[7]) return 0;
	if (!memcmp(a + 8, z12 + 4, 4)) {	/* ::, ::1, ::a.b.c.d */
		if (last == 0) return 8;
		if (last == 1) return 1;
		unsigned b = v4_bucket(last);
		return b ? b : 8;
	}
	if (a[8] == 0 && a[9] == 0 && a[10] == 0xff && a[11] == 0xff) return v4_bucket(last);	/* ::ffff:a.b.c.d */
	return 0;
}

unsigned pear_ssrf_buckets(const char *host, const char *port) {
	unsigned b = 0;
	if (port && *port) {
		int p = atoi(port);
		if (p != 80 && p != 8080) {
			b = 0x50;
			if (p == 81 || p == 591 || p == 8000 || p == 8001 || p == 8008 || p == 8081 || p == 8888 || p == 8443) b = 0x30;
		}
	}
	if (host && *host) {
		struct addrinfo hints, *res = NULL;
		memset(&hints, 0, sizeof hints);
		hints.ai_flags = AI_NUMERICHOST; hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host, NULL, &hints, &res) == 0) {
			for (struct addrinfo *r = res; r; r = r->ai_next) {
				if (r->ai_family == AF_INET6 && r->ai_addrlen >= sizeof(struct sockaddr_in6))
					b |= v6_bucket(((struct sockaddr_in6 *)r->ai_addr)->sin6_addr.s6_addr);
				else if (r->ai_family == AF_INET && r->ai_addrlen >= sizeof(struct sockaddr_in))
					b |= v4_bucket(ntohl(((struct sockaddr_in *)r->ai_addr)->sin_addr.s_addr));
			}
			freeaddrinfo(res);
		}
	}
	return b;
}

/* Apple switches the two kinds with feature flags (UseSSRFLiteralEnforcement, UseSSRFPortEnforcement, both on); PEAROS_SSRF_ENFORCE=0 in the job's environment turns both off:
 * the loopback tests of tests/revocation and tests/caissuer.sh need it. */
bool pear_ssrf_denied(unsigned buckets) {
	const char *e = getenv("PEAROS_SSRF_ENFORCE");
	if (e && e[0] == '0') return false;
	return (buckets & ENFORCED) != 0;
}
