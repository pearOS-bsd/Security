/* SecKnownFilePaths.m calls CFCopyHomeDirectoryURL, which the SDK's header marks unavailable on macOS.  The Mac's CoreFoundation exports it:
   the calls go to the same symbol through a declaration without the mark (the header is already included when this file is read). */
#include <CoreFoundation/CoreFoundation.h>
extern CFURLRef pear_CFCopyHomeDirectoryURL(void) __asm__("_CFCopyHomeDirectoryURL");
#define CFCopyHomeDirectoryURL pear_CFCopyHomeDirectoryURL
