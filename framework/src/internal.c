// SPDX-License-Identifier: BSD-2-Clause
// Names of Security.framework's own that no published source file defines.  macOS 26.7.2 has them inside Security.
#include <stdbool.h>

// os_log switch of SecDb's "verbose database logging": a feature flag, off on a release system (the same as src/secd and src/trustd).
bool _SecDebVerboseDatabaseLoggingIsEnabled(void) { return false; }

// libDER's newer call, which SecCertificate uses and the published libDER (57740) lacks (the daemons have it in src/trustd/der.c).
#include <libDER/libDER.h>
#include <libDER/DER_Decode.h>
#include <libDER/asn1Types.h>
DERReturn DERDecodeSequenceWithBlock(const DERItem *der, DERReturn (^block)(DERDecodedInfo *content, bool *stop)) {
	DERDecodedInfo top, info;
	DERSequence seq;
	DERReturn r = DERDecodeItem(der, &top);
	if (r != DR_Success) return r;
	if (top.tag != ASN1_CONSTR_SEQUENCE) return DR_UnexpectedTag;
	seq.nextItem = top.content.data;
	seq.end = top.content.data + top.content.length;
	while ((r = DERDecodeSeqNext(&seq, &info)) == DR_Success) {
		bool stop = false;
		r = block(&info, &stop);
		if (r != DR_Success || stop) return r;
	}
	return r == DR_EndOfSequence ? DR_Success : r;
}
