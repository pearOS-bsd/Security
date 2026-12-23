#pragma once
#include <libDER/DER_Encode.h>
#ifdef __cplusplus
extern "C"
#endif
DERReturn DERLengthOfEncodedSequenceFromObject(DERTag topTag, const void *src, DERSize srcLen, DERShort numItems, const DERItemSpec *itemSpecs, DERSize *lengthOut);
#ifdef __cplusplus
extern "C"
#endif
DERReturn DEREncodeSequenceFromObject(DERTag topTag, const void *src, DERSize srcLen, DERShort numItems, const DERItemSpec *itemSpecs, DERByte *out, DERSize outSize, DERSize *outLen);
