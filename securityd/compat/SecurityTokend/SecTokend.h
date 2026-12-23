/* The few constants of Apple's <SecurityTokend/SecTokend.h> (the tokend plug-in interface, not part of the open source) that securityd uses.
 * SPDX-License-Identifier: BSD-2-Clause */
#pragma once
enum {
	kSecTokendEstablishNewCache = 1,	/* the token cache is new: the tokend builds it */
	kSecTokendEstablishMakeMDS = 2		/* the tokend writes its MDS record */
};
