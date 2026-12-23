/* today's libDER: the encoded length of a sequence as a DERReturn call, on top of the published DERLengthOfEncodedSequence. */
#include <libDER/DER_Encode.h>
DERReturn DERLengthOfEncodedSequenceFromObject(DERTag topTag, const void *src, DERSize srcLen, DERShort numItems, const DERItemSpec *itemSpecs, DERSize *lengthOut);
DERReturn DERLengthOfEncodedSequenceFromObject(DERTag topTag, const void *src, DERSize srcLen, DERShort numItems, const DERItemSpec *itemSpecs, DERSize *lengthOut) {
	(void)srcLen;
	*lengthOut = DERLengthOfEncodedSequence(topTag, src, numItems, itemSpecs);
	return DR_Success;
}
DERReturn DEREncodeSequenceFromObject(DERTag topTag, const void *src, DERSize srcLen, DERShort numItems, const DERItemSpec *itemSpecs, DERByte *out, DERSize outSize, DERSize *outLen);
DERReturn DEREncodeSequenceFromObject(DERTag topTag, const void *src, DERSize srcLen, DERShort numItems, const DERItemSpec *itemSpecs, DERByte *out, DERSize outSize, DERSize *outLen) {
	(void)srcLen;
	*outLen = outSize;
	return DEREncodeSequence(topTag, src, numItems, itemSpecs, out, outLen);
}
