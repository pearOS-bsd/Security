/* Object identifiers of today's libDER that the published libDER (upstream/apple-libDER, 57740) does not have.  The values are the DER contents that the
 * Security.framework of macOS 26.7.2 holds under the same names (read with lldb on the Mac, docs development/SECURITY-FRAMEWORK.md). */
#include <libDER/DERItem.h>

static DERByte _oidEd25519[] = { 0x2b, 0x65, 0x70 };
const DERItem oidEd25519 = { _oidEd25519, sizeof(_oidEd25519) };
static DERByte _oidEd448[] = { 0x2b, 0x65, 0x71 };
const DERItem oidEd448 = { _oidEd448, sizeof(_oidEd448) };
static DERByte _oidOCSPNoCheck[] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05 };
const DERItem oidOCSPNoCheck = { _oidOCSPNoCheck, sizeof(_oidOCSPNoCheck) };
static DERByte _oidQCCompliance[] = { 0x04, 0x00, 0x8e, 0x46, 0x01, 0x01 };
const DERItem oidQCCompliance = { _oidQCCompliance, sizeof(_oidQCCompliance) };
static DERByte _oidQCStatements[] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x03 };
const DERItem oidQCStatements = { _oidQCStatements, sizeof(_oidQCStatements) };
static DERByte _oidQCType[] = { 0x04, 0x00, 0x8e, 0x46, 0x01, 0x06 };
const DERItem oidQCType = { _oidQCType, sizeof(_oidQCType) };
static DERByte _oidQCTypeEseal[] = { 0x04, 0x00, 0x8e, 0x46, 0x01, 0x06, 0x02 };
const DERItem oidQCTypeEseal = { _oidQCTypeEseal, sizeof(_oidQCTypeEseal) };
static DERByte _oidQCTypeEsign[] = { 0x04, 0x00, 0x8e, 0x46, 0x01, 0x06, 0x01 };
const DERItem oidQCTypeEsign = { _oidQCTypeEsign, sizeof(_oidQCTypeEsign) };
static DERByte _oidQCTypeWeb[] = { 0x04, 0x00, 0x8e, 0x46, 0x01, 0x06, 0x03 };
const DERItem oidQCTypeWeb = { _oidQCTypeWeb, sizeof(_oidQCTypeWeb) };
static DERByte _oidSHAKE256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c };
const DERItem oidSHAKE256 = { _oidSHAKE256, sizeof(_oidSHAKE256) };
