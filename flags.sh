#!/bin/sh
# the compiler flags of Apple's Security sources on FreeBSD (sourced by build.sh and build-secd.sh; needs H O W I S RES)
T="--target=x86_64-apple-macosx14.0 -D__DARWIN_ONLY_UNIX_CONFORMANCE=1 -DXNU_PLATFORM_MacOSX -nostdinc -isystem $RES -isystem $I"
DEFS="-DSEC_IOS_ON_OSX=1 ${LIBTRUSTD_DEF--DLIBTRUSTD=1} $EXTRA_DEFS"
INC="-I$H/compat -I$O/hdr -I$S/header_symlinks/iOS -I$S/header_symlinks/macOS -I$S/header_symlinks -I$S -I$S/OSX -I$S/OSX/utilities -I$S/OSX/sec -I$S/keychain/headers -I$S/trust -I$S/trust/headers -I$S/OSX/sec/Security -I$S/OSX/sec/ipc -I$S/base -I$S/OSX/libsecurity_asn1 -I$S/keychain/securityd -I$S/OSX/sec/SharedWebCredential -isystem $W/sdk/stubs"
CF="$T $DEFS -include $H/compat/prelude.h -include $H/compat/security_undeclared.h -std=gnu11 -fblocks -O1 -g0 -Wno-everything -Werror=implicit-function-declaration -Werror=int-conversion $INC"
