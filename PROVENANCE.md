# Provenance — what was taken from other projects

Everything under `upstream/` is unmodified source of other open projects, copied for study and as the starting point of our implementation.  Each folder keeps the licence files it came with.  Our own changes are made outside `upstream/` (or marked in the file).  Sources only: binary files and files over 1 MB were left out.

| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/ravynos-Security` | ravynsoft/ravynos Frameworks/Security | `60aa4ff4` | as the files say (Apple Security sources, APSL 2.0; sources only, files over 1 MB left out) | 6226 (57514 KB) |

## Apple's open source (2026-12-15)
| folder | origin | commit | licence | what |
|---|---|---|---|---|
| `upstream/apple-Security` | apple-oss-distributions/Security, tag `Security-61901.120.67` | `97c3a429` | APSL 2.0 (file headers, `OSX/APPLE_LICENSE`) | unmodified subset: `trust`, `base`, `header_symlinks`, `OSX/{utilities,libsecurity_asn1,sec/{Security,ipc,os_log}}`, `keychain/{headers,securityd,SecureObjectSync/*.h}`, `sectask/SystemEntitlements.h`; test folders and files over 1 MB left out; added 2026-12-15 round 3: `Analytics`, `OSX/sec/SharedWebCredential`, `tests/secdmockaks` (Apple's mock key store, the reference for the AKS calls); added 2026-12-23 for the legacy securityd (`com.apple.SecurityServer`): `securityd` (src, mig, etc, without tests), `cssm`, `OSX/libsecurityd` and every `OSX/libsecurity_*` not there yet (utilities, cdsa_*, cssm, filedb, apple_csp/cspdl/file_dl/x509_*, mds, keychain, codesigning, ... without regression-test folders; the `OSX/include` header-symlink folders left out, the build makes them), `OSX/config`; added 2026-12-23 for authd (`com.apple.authd`): `OSX/authd` (all sources, plists, sandbox profile, QA folder) |
| `upstream/apple-Security` (2026-12-29) | same repository and tag | `97c3a429` | APSL 2.0 | for Security.framework: `protocol` (sec_protocol), `ntlm`, `experiment`, `cms_shim`, `lib`, the rest of `keychain` and `KeychainCircle`, `OSX/libsecurity_smime`, `OSX/libsecurity_cms`; unmodified, test folders and files over 1 MB left out |
| `upstream/apple-libDER` | apple-oss-distributions/Security, tag `Security-57740.60.18`, `OSX/libsecurity_keychain/libDER` | `db455f62` | APSL 2.0 | the last published libDER (current releases ship without it) |
| `upstream/apple-CommonCrypto` | apple-oss-distributions/CommonCrypto, tag `CommonCrypto-600035` | `a0ac082c` | APSL 2.0 (file headers) | `include/` only: the public and private headers that Security.framework compiles against |
| `upstream/apple-coreTLS` | apple-oss-distributions/coreTLS, tag `coreTLS-167` | `0e31699d` | APSL 2.0 (file headers) | headers only (`lib`, `coretls_cfhelpers`, `kext`, `tls_client`), for SecureTransport |
| `upstream/apple-xar` | apple-oss-distributions/xar, tag `xar-503` | see tag | BSD-3-Clause (`LICENSE`) | `xar.h.in`, for code signing of flat packages |
| `upstream/security_certificates` | apple-oss-distributions/security_certificates, tag `security_certificates-55349.120.10` | `b313971b` | certificates of their CAs; the README is Apple's | `certificates/` (roots, custom, platform, test-*, `EVRoots.json`, `constraints.json`), `certificate_transparency/log_list.json`, `Pinning/CertificatePinning.plist`, `TrustSupplementalsAsset/*.plist`, `config/{AssetVersion,Info-Certificates}.plist`; `tools/certbundle.py` makes `Certificates.bundle` from them |
| `upstream/apple-security_systemkeychain` | apple-oss-distributions/security_systemkeychain, tag `security_systemkeychain-55214.100.2` (the version of the Mac's binary) | `332c221f` | APSL 2.0 | `src/` without `cs_utils` (not used by systemkeychain) |
| `upstream/openbsm` | apple-oss-distributions/OpenBSM, `openbsm/bsm/{libbsm,audit_uevents}.h` | `bb068142` | BSD-3-Clause (Apple, file headers) | 2 headers, 1445 lines: the audit API that the legacy securityd compiles against (`au_get_state`, `au_open`, `AUE_ssauth*`); added 2026-12-23 |

## The anchors are all open (corrected 2026-12-24)
The note of 2026-12-23 compared only `certificates/roots` with the Mac and counted 132 anchors as Mac-only.  That was wrong: Apple's repository also publishes `certificates/{custom,platform,test-*}`, `constraints.json` and `EVRoots.json`.
`tools/certbundle.py` gives the same 290 files and the same 314 records of `Anchors.plist` as macOS 26.7.2 (`tests/certbundle-compare.py`).  The open tag (2026040100) is older than the Mac's store (2026062400): 2 EV pairs and 2 pinning entries differ.

## Files of ours that follow Apple's open Objective-C (2026-12-23)
`src/trustd/{otapki.c,pinning.m,validupdate.m,asset.m}` (this round) and `src/trustd/{anchors.c,ocspfetch.c,caissuer.c}` (earlier rounds) re-implement the behaviour of Apple's `trust/trustd` files named in their headers
(`OTATrustUtilities.m`, `SecPinningDb.m`, `SecRevocationNetworking.m`, `SecAnchorCache.m`, `SecCAIssuerRequest.m`, `TrustURLSessionDelegate.m`) in C or against the system's `NSURLSession`; they follow the originals closely, so the
derived parts are under the APSL 2.0 (marked `APSL-2.0 AND BSD-2-Clause` in the four new files; the three older ones still say BSD-2-Clause: the owner decides whether to mark them the same or to rewrite them; `iso/licenses/audit.sh`).
Files compiled as they are from `upstream/apple-Security/trust/trustd` (CertificateTransparency.m, SecTrustStoreServer.m, SecTrustExceptionResetCount.m, trustdFileLocations.m, trustdFileHelper/*.m) stay in `upstream/` unmodified;
`compat/foundation_additions.h`, `compat/nsurlsession_decl.h`, `compat/Foundation/NSXPCConnection*.h`, `compat/tls_types.h` are our own declarations of public Foundation / CoreTLS API (BSD-2-Clause).

## csparser.bundle (2026-12-24)
Built by `csparser/build.sh` from `upstream/apple-Security`, all unmodified: `OSX/lib/plugins/csparser.cpp`, `OSX/libsecurity_codesigning` (`antlrplugin`, the generated `RequirementLexer`/`RequirementParser`, `requirement`, `reqmaker`, `cserror`, `csutilities`; APSL 2.0), `OSX/libsecurity_utilities`, `OSX/libsecurity_cdsa_utilities`, `OSX/utilities` (APSL 2.0).
The ANTLR 2.7.7 C++ runtime and generator are in `OSX/libsecurity_codesigning/antlr2` (Terence Parr, public domain, `LICENSE.txt`: credit asked, headers kept).  `antlr.jar` there is the generator as Apple publishes it; the build does not run it (the generated sources are Apple's), `tests/csparser/grammar.sh` does, to check them against `requirements.grammar`.
Ours (BSD-2-Clause): `csparser/{build.sh,Info.plist,version.plist,compat}`, `tests/csparser`.
