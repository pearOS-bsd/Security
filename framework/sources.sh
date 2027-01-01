#!/bin/sh
# the sources of Security.framework: Apple's open source has no Xcode project, so the list is by folder
S="$1"; O="$2"; X="$S/OSX"; H="$(cd "$(dirname "$0")/.." && pwd)"
{
for d in apple_csp apple_cspdl apple_file_dl apple_x509_cl apple_x509_tp asn1 authorization cdsa_client cdsa_plugin cdsa_utilities cdsa_utils cms codesigning comcryption cryptkit cssm filedb keychain manifest mds pkcs12 sd_cspdl smime ssl transform  utilities; do
	find "$X/libsecurity_$d" -name '*.c' -o -name '*.cpp' -o -name '*.m' -o -name '*.mm'
done
find "$X/libsecurity_ocspd/client" "$X/libsecurity_ocspd/common" "$X/libsecurityd/lib" "$X/utilities" "$X/sec/Security" "$S/sectask" -name '*.c' -o -name '*.cpp' -o -name '*.m' -o -name '*.mm'
ls "$S"/base/*.c 2>/dev/null
ls "$X"/sec/ipc/client.c
# sec_protocol (Network's and boringssl's view of TLS), NTLM, SecExperiment: open in Apple's tree
ls "$S"/protocol/SecProtocol.c "$S"/protocol/SecProtocol*.m "$S"/ntlm/*.c "$S"/experiment/SecExperiment.m
# the client half of iCloud Keychain that the framework exports (SOS, Octagon, CKKS, sign posts)
for n in CloudCircle PeerInfo PeerInfoDER PeerInfoV2 PeerInfoCollections Views Internal KVSKeys GenCount ControlHelper FullPeerInfo RecoveryKeyBag; do ls "$S"/keychain/SecureObjectSync/SOS$n.[cm] 2>/dev/null; done
for n in OTClique OTConstants OTControl OTControlProtocol OTJoiningConfiguration ErrorUtils Affordance_OTConstants OTDefines; do ls "$S"/keychain/ot/$n.m; done
for n in CKKSControl CKKSControlProtocol CKKSExternalTLKClient CKKSExternalTLKClient+Categories; do ls "$S"/keychain/ckks/$n.m; done
ls "$S"/keychain/SigninMetrics/OctagonSignPosts.m
# SFAnalytics, which the framework exports
ls "$S"/Analytics/*.m "$S"/Analytics/SQLite/*.m
# names that the daemons of this repository import from the framework (keychain analytics, checkpw)
ls "$S"/Analytics/Clients/LocalKeychainAnalytics.m "$X"/libsecurity_checkpw/lib/checkpw.c
ls "$X"/sec/ipc/client_endpoint.m "$X"/authd/authutilities.c "$S"/keychain/SecureObjectSync/SOSCircle.c "$S"/keychain/SecureObjectSync/SOSCircleDer.c
ls "$H"/src/trustd/log.c
# calls that the Mac's framework keeps to itself: the login keychain feature flag, the keybag lock assertion
ls "$H"/src/securityd/features.cpp "$X"/utilities/SecAKSWrappers.c
ls "$H"/upstream/apple-libDER/libDER/*.c | grep -v /DER_CertCrl.c
ls "$O"/gen/*.c "$O"/gen/*.cpp
ls "$X"/libsecurity_keychain/lib/CCallbackMgr.cp
ls "$O"/mig/*User.cpp "$O"/mig/mach_notifyServer.c
ls "$H"/framework/src/*.c "$H"/framework/src/*.cpp "$H"/framework/src/*.m 2>/dev/null
} | grep -v -i -E '[Tt]ests?/|_tests?\.|Tests?\.(c|cpp|m|mm)$|regressions|/open_ssl/.*(test|_app|speed)|/antlr2/(contrib|src/dll)|CurveParamDocs|/xpc(-tsa)?/|CodeSigningHelper|kc-46-|/(Apple[A-Za-z0-9]*Plugin|AppleDLPlugin)\.cpp|iOSforOSX-|/open_ssl/bn/exp\.c|muscle\+\+\.cpp|pcsc\+\+\.cpp|sec/Security/SecIdentity\.c|apple_x509_tp/lib/cuEnc64|libsecurity_asn1/.*pkcs(7|12)Templates' | while read -r f; do
	# Apple keeps the same file under lib/, Security/, security_*/ of one library: build it once
	echo "$(cksum < "$f" | tr ' ' -) $(basename "$f") $f"
done | awk '!seen[$1 $2]++ { print $3 }'
