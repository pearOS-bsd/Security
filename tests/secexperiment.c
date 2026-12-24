/* secexperiment: the SecExperiment asset as a client sees it (SecTrustOTASecExperimentCopyAsset of Security.framework, answered by trustd); "-u" asks trustd to fetch first. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>

extern uint64_t SecTrustOTASecExperimentGetUpdatedAsset(CFErrorRef *error);
extern CFDictionaryRef SecTrustOTASecExperimentCopyAsset(CFErrorRef *error);

int main(int argc, char **argv) {
	CFErrorRef e = NULL;
	if (argc > 1 && !strcmp(argv[1], "-u")) printf("secexperiment version: %llu\n", (unsigned long long)SecTrustOTASecExperimentGetUpdatedAsset(&e));
	CFDictionaryRef a = SecTrustOTASecExperimentCopyAsset(NULL);
	if (!a) { printf("secexperiment asset: none\n"); return 1; }
	CFDictionaryRef x = CFDictionaryGetValue(a, CFSTR("TLSProbeExperiment"));
	CFDataRef d = CFPropertyListCreateData(NULL, a, kCFPropertyListXMLFormat_v1_0, 0, NULL);
	printf("secexperiment asset: %ld keys, TLSProbeExperiment %s, %ld bytes of XML\n", (long)CFDictionaryGetCount(a), x ? "yes" : "no", d ? (long)CFDataGetLength(d) : 0);
	return 0;
}
