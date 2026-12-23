# Provenance — what was taken from other projects

Everything under `upstream/` is unmodified source of other open projects, copied for study and as the starting point of our implementation.  Each folder keeps the licence files it came with.  Our own changes are made outside `upstream/` (or marked in the file).  Sources only: binary files and files over 1 MB were left out.

| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/ravynos-Security` | ravynsoft/ravynos Frameworks/Security | `60aa4ff4` | as the files say (Apple Security sources, APSL 2.0; sources only, files over 1 MB left out) | 6226 (57514 KB) |

## Apple's open source (2026-12-15)
| folder | origin | commit | licence | what |
|---|---|---|---|---|
| `upstream/apple-Security` | apple-oss-distributions/Security, tag `Security-61901.120.67` | `97c3a429` | APSL 2.0 (file headers, `OSX/APPLE_LICENSE`) | unmodified subset: `trust`, `base`, `header_symlinks`, `OSX/{utilities,libsecurity_asn1,sec/{Security,ipc,os_log}}`, `keychain/{headers,securityd,SecureObjectSync/*.h}`, `sectask/SystemEntitlements.h`; test folders and files over 1 MB left out; added 2026-12-15 round 3: `Analytics`, `OSX/sec/SharedWebCredential`, `tests/secdmockaks` (Apple's mock key store, the reference for the AKS calls); added 2026-12-23 for the legacy securityd (`com.apple.SecurityServer`): `securityd` (src, mig, etc, without tests), `cssm`, `OSX/libsecurityd` and every `OSX/libsecurity_*` not there yet (utilities, cdsa_*, cssm, filedb, apple_csp/cspdl/file_dl/x509_*, mds, keychain, codesigning, ... without regression-test folders; the `OSX/include` header-symlink folders left out, the build makes them), `OSX/config`; added 2026-12-23 for authd (`com.apple.authd`): `OSX/authd` (all sources, plists, sandbox profile, QA folder) |
| `upstream/apple-libDER` | apple-oss-distributions/Security, tag `Security-57740.60.18`, `OSX/libsecurity_keychain/libDER` | `db455f62` | APSL 2.0 | the last published libDER (current releases ship without it) |
| `upstream/apple-CommonCrypto` | apple-oss-distributions/CommonCrypto, tag `CommonCrypto-600035` | `a0ac082c` | APSL 2.0 (file headers) | `include/` only: the public and private headers that Security.framework compiles against |
| `upstream/apple-coreTLS` | apple-oss-distributions/coreTLS, tag `coreTLS-167` | `0e31699d` | APSL 2.0 (file headers) | headers only (`lib`, `coretls_cfhelpers`, `kext`, `tls_client`), for SecureTransport |
| `upstream/apple-xar` | apple-oss-distributions/xar, tag `xar-503` | see tag | BSD-3-Clause (`LICENSE`) | `xar.h.in`, for code signing of flat packages |
| `upstream/security_certificates` | apple-oss-distributions/security_certificates, tag `security_certificates-55349.120.10` | `b313971b` | certificates of their CAs; the README is Apple's | `certificates/roots` |
| `upstream/openbsm` | apple-oss-distributions/OpenBSM, `openbsm/bsm/{libbsm,audit_uevents}.h` | `bb068142` | BSD-3-Clause (Apple, file headers) | 2 headers, 1445 lines: the audit API that the legacy securityd compiles against (`au_get_state`, `au_open`, `AUE_ssauth*`); added 2026-12-23 |

## Public sources of the anchors, checked 2026-12-23 (nothing imported)
The Mac's 290 anchors were compared by SHA-256 with public lists (`tests/e2e/evidence/anchors-mac-26.7.2.txt`): Mozilla's included roots and public intermediates as the CCADB publishes them
(PEM reports, Mozilla data MPL-2.0), the NSS bundle of curl.se (MPL-2.0 data), and crt.sh by fingerprint (public CT data).  All 158 of Apple's open `security_certificates` are in the Mac's set (no root
is only ours).  Of the 132 anchors that are only on the Mac, 51 can be had publicly (22 from the CCADB intermediate report, 34 from crt.sh, 5 in both), 28 are listed in the CCADB without a
certificate we fetched, 53 are not public (Apple's own: the 11 `Test Apple Platform ...` and 2 test roots, Apple RCS / Sensor Provenance / Bootstrap roots, others).  They are NOT imported: their role (type
`custom`, limited to Apple policy OIDs, or `test-*`) comes only from Apple's `Anchors.plist`; a plain copy would be trusted for TLS, which is wider than Apple.  They come from the owner's Mac (macdeps).

## Files of ours that follow Apple's open Objective-C (2026-12-23)
`src/trustd/{otapki.c,pinning.m,validupdate.m,asset.m}` (this round) and `src/trustd/{anchors.c,ocspfetch.c,caissuer.c}` (earlier rounds) re-implement the behaviour of Apple's `trust/trustd` files named in their headers
(`OTATrustUtilities.m`, `SecPinningDb.m`, `SecRevocationNetworking.m`, `SecAnchorCache.m`, `SecCAIssuerRequest.m`, `TrustURLSessionDelegate.m`) in C or against the system's `NSURLSession`; they follow the originals closely, so the
derived parts are under the APSL 2.0 (marked `APSL-2.0 AND BSD-2-Clause` in the four new files; the three older ones still say BSD-2-Clause: the owner decides whether to mark them the same or to rewrite them; `iso/licenses/audit.sh`).
Files compiled as they are from `upstream/apple-Security/trust/trustd` (CertificateTransparency.m, SecTrustStoreServer.m, SecTrustExceptionResetCount.m, trustdFileLocations.m, trustdFileHelper/*.m) stay in `upstream/` unmodified;
`compat/foundation_additions.h`, `compat/nsurlsession_decl.h`, `compat/Foundation/NSXPCConnection*.h`, `compat/tls_types.h` are our own declarations of public Foundation / CoreTLS API (BSD-2-Clause).
