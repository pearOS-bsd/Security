# Provenance — what was taken from other projects

Everything under `upstream/` is unmodified source of other open projects, copied for study and as the starting point of our implementation.  Each folder keeps the licence files it came with.  Our own changes are made outside `upstream/` (or marked in the file).  Sources only: binary files and files over 1 MB were left out.

| folder | origin | commit | licence | files |
|---|---|---|---|---|
| `upstream/ravynos-Security` | ravynsoft/ravynos Frameworks/Security | `60aa4ff4` | as the files say (Apple Security sources, APSL 2.0; sources only, files over 1 MB left out) | 6226 (57514 KB) |

## Apple's open source (2026-12-15)
| folder | origin | commit | licence | what |
|---|---|---|---|---|
| `upstream/apple-Security` | apple-oss-distributions/Security, tag `Security-61901.120.67` | `97c3a429` | APSL 2.0 (file headers, `OSX/APPLE_LICENSE`) | unmodified subset: `trust`, `base`, `header_symlinks`, `OSX/{utilities,libsecurity_asn1,sec/{Security,ipc,os_log}}`, `keychain/{headers,securityd,SecureObjectSync/*.h}`, `sectask/SystemEntitlements.h`; test folders and files over 1 MB left out; added 2026-12-15 round 3: `Analytics`, `OSX/sec/SharedWebCredential`, `tests/secdmockaks` (Apple's mock key store, the reference for the AKS calls); added 2026-12-23 for the legacy securityd (`com.apple.SecurityServer`): `securityd` (src, mig, etc, without tests), `cssm`, `OSX/libsecurityd` and every `OSX/libsecurity_*` not there yet (utilities, cdsa_*, cssm, filedb, apple_csp/cspdl/file_dl/x509_*, mds, keychain, codesigning, ... without regression-test folders; the `OSX/include` header-symlink folders left out, the build makes them), `OSX/config` |
| `upstream/apple-libDER` | apple-oss-distributions/Security, tag `Security-57740.60.18`, `OSX/libsecurity_keychain/libDER` | `db455f62` | APSL 2.0 | the last published libDER (current releases ship without it) |
| `upstream/security_certificates` | apple-oss-distributions/security_certificates, tag `security_certificates-55349.120.10` | `b313971b` | certificates of their CAs; the README is Apple's | `certificates/roots` |
| `upstream/openbsm` | apple-oss-distributions/OpenBSM, `openbsm/bsm/{libbsm,audit_uevents}.h` | `bb068142` | BSD-3-Clause (Apple, file headers) | 2 headers, 1445 lines: the audit API that the legacy securityd compiles against (`au_get_state`, `au_open`, `AUE_ssauth*`); added 2026-12-23 |
