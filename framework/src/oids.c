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
static DERByte _oidStreetAddress[] = { 0x55, 0x04, 0x09 };	/* X.520 */
const DERItem oidStreetAddress = { _oidStreetAddress, sizeof(_oidStreetAddress) };
static DERByte _oidCollectiveStreetAddress[] = { 0x55, 0x04, 0x09, 0x01 };	/* X.520 */
const DERItem oidCollectiveStreetAddress = { _oidCollectiveStreetAddress, sizeof(_oidCollectiveStreetAddress) };
static DERByte _oidCollectiveStateOrProvinceName[] = { 0x55, 0x04, 0x08, 0x01 };	/* X.520 */
const DERItem oidCollectiveStateOrProvinceName = { _oidCollectiveStateOrProvinceName, sizeof(_oidCollectiveStateOrProvinceName) };
static DERByte _oidCollectiveOrganizationName[] = { 0x55, 0x04, 0x0a, 0x01 };	/* X.520 */
const DERItem oidCollectiveOrganizationName = { _oidCollectiveOrganizationName, sizeof(_oidCollectiveOrganizationName) };
static DERByte _oidCollectiveOrganizationalUnitName[] = { 0x55, 0x04, 0x0b, 0x01 };	/* X.520 */
const DERItem oidCollectiveOrganizationalUnitName = { _oidCollectiveOrganizationalUnitName, sizeof(_oidCollectiveOrganizationalUnitName) };
static DERByte _oidUserId[] = { 0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01 };	/* RFC 4519 uid */
const DERItem oidUserId = { _oidUserId, sizeof(_oidUserId) };
