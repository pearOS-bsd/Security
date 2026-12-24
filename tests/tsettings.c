/* tsettings add|remove|show root.der: the user's trust settings through the system's Security.framework (SecTrustSettings* -> com.apple.trustd.agent):
 * add: root.der gets default trust settings (trustRoot) in the user domain; show: the settings (or none); remove: the settings are removed.
 * A third argument "admin": the admin domain (Admin.plist; root does not need a dialog).
 * Prints "status N" lines so that macOS and pearOS can be compared.   SPDX-License-Identifier: BSD-2-Clause */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
	if (argc < 3) return 2;
	FILE *f = fopen(argv[2], "rb");
	if (!f) { perror(argv[2]); return 2; }
	static UInt8 buf[65536];
	size_t n = fread(buf, 1, sizeof buf, f);
	fclose(f);
	CFDataRef d = CFDataCreate(NULL, buf, (CFIndex)n);
	SecCertificateRef c = SecCertificateCreateWithData(NULL, d);
	if (!c) { fprintf(stderr, "not a certificate\n"); return 2; }
	OSStatus st = 0;
	SecTrustSettingsDomain domain = argc > 3 && !strcmp(argv[3], "admin") ? kSecTrustSettingsDomainAdmin : kSecTrustSettingsDomainUser;
	if (!strcmp(argv[1], "add")) {
		st = SecTrustSettingsSetTrustSettings(c, domain, NULL);
		printf("set: status %d\n", (int)st);
	} else if (!strcmp(argv[1], "remove")) {
		st = SecTrustSettingsRemoveTrustSettings(c, domain);
		printf("remove: status %d\n", (int)st);
	}
	CFArrayRef settings = NULL;
	st = SecTrustSettingsCopyTrustSettings(c, domain, &settings);
	printf("copy: status %d, settings %s (%ld entries)\n", (int)st, settings ? "present" : "none", settings ? (long)CFArrayGetCount(settings) : 0L);
	return 0;
}
