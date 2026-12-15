/* The calls of today's libDER that the published one (Security-57740) lacks.  SPDX-License-Identifier: BSD-2-Clause */
#include <libDER/libDER.h>
#include <libDER/DER_Decode.h>
#include <libDER/DER_Encode.h>
#include <libDER/asn1Types.h>
#include <stdbool.h>
#include <string.h>

DERReturn DERDecodeSequenceContentWithBlock(const DERItem *content, DERDecodeBlock block) {
	DERSequence seq = { content->data, content->data + content->length };
	for (;;) {
		DERDecodedInfo info;
		DERReturn r = DERDecodeSeqNext(&seq, &info);
		if (r == DR_EndOfSequence) return DR_Success;
		if (r != DR_Success) return r;
		bool stop = false;
		r = block(&info, &stop);
		if (r != DR_Success || stop) return r;
	}
}

DERReturn DERDecodeSequenceWithBlock(const DERItem *der, DERDecodeBlock block) {
	DERDecodedInfo info;
	DERReturn r = DERDecodeItem(der, &info);
	if (r != DR_Success) return r;
	if (info.tag != ASN1_CONSTR_SEQUENCE) return DR_UnexpectedTag;
	return DERDecodeSequenceContentWithBlock(&info.content, block);
}

DERReturn DERParseSequenceContentToObject(const DERItem *content, DERShort numItems, const DERItemSpec *itemSpecs, void *dest, DERSize sizeToZero, DERSize destSize) {
	(void)destSize;
	return DERParseSequenceContent(content, numItems, itemSpecs, dest, sizeToZero);
}

DERReturn DERLengthOfEncodedSequenceFromObject(DERTag tag, const void *src, DERSize srcSize, DERShort numItems, const DERItemSpec *specs, DERSize *length) {
	(void)srcSize;
	*length = DERLengthOfEncodedSequence(tag, src, numItems, specs);
	return DR_Success;
}

DERReturn DEREncodeSequenceFromObject(DERTag tag, const void *src, DERSize srcSize, DERShort numItems, const DERItemSpec *specs, DERByte *out, DERSize outSize, DERSize *length) {
	(void)srcSize;
	DERSize n = outSize;
	DERReturn r = DEREncodeSequence(tag, src, numItems, specs, out, &n);
	*length = n;
	return r;
}
