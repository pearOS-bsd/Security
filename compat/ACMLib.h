/* SPDX-License-Identifier: BSD-2-Clause
 * The access control module (ACMLib) calls that secd's SecKeybagSupport.c makes when an item with an access control context is deleted.  Not there on pearOS
 * (no biometrics, no Secure Enclave): the symbols stay unresolved and are only reached by an item that carries an ACM context. */
#pragma once
#include <CoreFoundation/CoreFoundation.h>
typedef void *ACMContextRef;
enum { kACMPassphrasePurposeGeneral = 0 };
enum { kACMScopeContext = 0 };
ACMContextRef ACMContextCreateWithExternalForm(const void *bytes, size_t length);
int ACMContextRemovePassphraseCredentialsByPurposeAndScope(ACMContextRef ctx, int purpose, int scope);
int ACMContextDelete(ACMContextRef ctx, bool keep);
