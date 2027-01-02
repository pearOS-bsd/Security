# Security

Keychain, certificates and trust for pearOS, from Apple's open-source Security project (APSL 2.0, in `upstream/`, unmodified; see [PROVENANCE.md](PROVENANCE.md)).

## trustd (works)
Apple's trust daemon, built as a Mach-O program **on FreeBSD without a Mac**, with the Mach service names and the job plists of macOS (`com.apple.trustd`,
`com.apple.trustd.agent`).  The `Security.framework` of the Mac's shared cache talks to it unchanged.

    sh build.sh out          # FreeBSD, llvm21, the header tree of dyld/tools/sdk in /root/oss (try-appkit.sh included)
    sh tests/build.sh out    # trusteval, keychain, symcheck
    sh install.sh out        # /usr/libexec/trustd, Certificates.bundle, the jobs
    sh tests/run.sh /path/to/launchd $PWD/out /dir/with/certs "$PWD/out/tests/trusteval -h www.apple.com web1.der web2.der"

Checked on the pearOS VM (2026-12-15), with `trusteval` calling `SecTrustEvaluateWithError`:

| case | answer |
|---|---|
| own CA given as anchor, right host name | TRUSTED, result 4, chain 2 (same as macOS 26.7.2 with the same source and files) |
| same, wrong host name | -67602 certificate name does not match |
| same CA, not given as anchor | -67843 certificate is not trusted |
| the chain of www.apple.com against the system roots | TRUSTED, chain 3 (macOS: the same) |
| before: no trustd | -26276 |

### How it is put together
* `upstream/apple-Security/trust/trustd/*.c` and `policygraph.m`, compiled unchanged: path building, policies, the trust store, the XPC protocol.
* `compat/`: declarations that the open header tree lacks (all ours).
* `src/trustd/`: in plain C, what Apple has in Objective-C or in closed libraries: the system anchors (a folder of DER files from `security_certificates`),
  the calls of today's libDER, and "not available" answers.
* `tests/symcheck.c`: every undefined symbol of the binary exists on the system (`llvm-nm -u out/trustd | out/tests/symcheck` on pearOS: 0 missing).

### Revocation (round 2026-12-15)
OCSP works: `src/trustd/ocspfetch.c` + `http.c` (C replacement of `SecRevocationNetworking.m`; DNS without mDNSResponder), the real OCSP and CA-issuer
caches, the system trustd owns the Valid database.  Same program, same PKI: a good leaf is TRUSTED (1 request, then the cache), a revoked leaf is refused
with -67820 (`tests/revocation`, `sh tests/revocation/vm.sh`).  A real chain (www.apple.com) gets Apple's OCSP answer and is checked.
The "busy" sqlite files were a darwinator gap (`fcntl F_OFD_SETLKWTIMEOUT`), fixed in darwinator `fix/fcntl-ofd-timeout`; `src/trustd/sqlite_compat.c` covers
a kernel without it.  Details, numbers and open points: `docs/development/TRUSTD-SECD.md` in the docs repository.

### Not there
* CRLite (newer than the open sources; its feature flag is off on macOS 26.7.2, so a Mac does not use it either) and the PKITrustStore AutoAsset (the Mac's copy is older than the bundle and is never used).
* Early anchor expiry is not "missing": trustd of macOS 26.7.2 applies it only on an Apple-internal system (`SecIsInternalRelease()`), so no customer Mac does (`tests/e2e/early-expiry-pki.sh`).
* The signature of the asset catalogs is verified as MobileAsset does it, and the SecExperiment asset is fetched and served as on a Mac (`src/trustd/asset.m`, `tests/secexperiment.c`).

## Complete trustd (round 2026-12-23, `feat/trustd-full`)
Apple's own Objective-C files of `trust/trustd` are compiled as they are where the open Foundation headers plus `compat/foundation_additions.h` / `compat/nsurlsession_decl.h` / `compat/Foundation/NSXPCConnection*.h`
are enough: `CertificateTransparency.m`, `SecTrustStoreServer.m`, `SecTrustExceptionResetCount.m`, `trustdFileLocations.m`, `trustdFileHelper/{main,trustdFileHelper}.m` (the helper is a second program, `out/trustdFileHelper`).
Ports in `src/trustd/`: `otapki.c` (OTATrustUtilities.m: EV roots, CT logs, lists, versions, kill switches, check-in; re-reads `OTAPKIContext.plist` when it changes), `pinning.m` (SecPinningDb.m), `validupdate.m`
(the Valid database over https from valid.apple.com through the system's `NSURLSession`), `asset.m` (the PKITrustSupplementals asset: catalog, zip, install, periodic check), `anchors.c` (+ the hard-coded Apple roots).
Test: `tests/e2e/vm-job.sh` (cases as jobs of our own launchd, mDNSResponder job for names), `tests/objc-survey.sh` (which Apple `.m` file still stops at what), `tests/httpsfetch.m`, `tests/tsettings.c`.
Result: 103 case lines identical on macOS 26.7.2 and pearOS (`tests/e2e/evidence/mac-full-26.7.2.txt` = `pearos-full.txt`): valid / expired / hostname / untrusted / AIA / OCSP / pinning (-67612, -67835, -67635) /
EV + CT + revocation-checked + organization of real chains.  Without the Mac's Resources the image has no EV roots; the Valid database, CT lists and pinning rules arrive over the air on the first start.

## In the image (2026-12-23)
`iso/build.sh` runs `build.sh` and `install.sh`: `/usr/libexec/trustd`, `/System/Library/Security/Certificates.bundle`, Apple's two job plists in `/usr/libexec/pearos/jobs` (the agent gets `UserName @USER@`, the console user), the account `_trustd` (282, as the Mac) and the vault with the Mac's owners and modes: `/private/var/protected/trustd` (_trustd 755; `valid.sqlite3`), `.../private` (777), `.../private/<UUID>` (0700, per user: `ocspcache.sqlite3`, `caissuercache.sqlite3`).  `tests/install-check.sh ROOT` checks it.  The system job runs as `_trustd` and is started when the Mac's `Security.framework` asks for `com.apple.trustd`.

## The trust store (round 2026-12-23, docs TRUSTD-SECD.md section 12)
`src/trustd/anchors.c` reads what the Mac's trustd reads from `Certificates.bundle/Contents/Resources`: `Anchors/<SHA-256>.cer` and, when present, `Anchors.plist` (types and policy limits, filtered as SecAnchorCache.m does); without the plist every file is one unconstrained system anchor (the open 158).  `ValidUpdate.plist` + `valid.sqlite3` are the Valid snapshot SecRevocationDb copies into the vault.  With the Mac's files (macdeps/system-resources.sh puts them on the cache disk, iso's wsbsd_macdeps lays them over the open ones) trustd has the same 290 anchors; without them the 158.  `tests/e2e/anchors-compare.py` lists the Mac's anchors against ours and against public lists; `tests/e2e/vm-bundle.sh` runs the cases with a chosen trust store.  Result: the 158 and the 290 give the same answers in all cases; the one difference to the Mac (revoked.badssl.com) is the Valid database, not the anchors: with the Mac's current `valid.sqlite3` in the vault all 58 lines are identical to macOS 26.7.2 (`tests/e2e/evidence/`).

## End-to-end cases, both ways
`tests/e2e`: `pki.sh` (root, intermediate, good / expired / revoked leaves, untrusted root, AIA + OCSP URLs), `serve.sh` (OCSP + AIA on the Linux host), `cases.sh` (same script on macOS 26.7.2 and on pearOS), `real.sh` (public chains), `ssrf*.sh`.  `evidence/`: Mac output, pearOS output, diff.  Result: valid, expired, hostname mismatch, untrusted root, AIA fetch, OCSP good / revoked, real chains (apple.com, expired / self-signed / untrusted-root / wrong-host badssl) are identical; only revoked.badssl.com differs (anchor set).  Apple's trustd 26.7.2 refuses to fetch from loopback / link-local / RFC 1918 / reserved literals and from ports other than 80 and 8080 ("skipping SSRF-denied destination", found by decompiling trustd, bucket numbers in `src/trustd/ssrf.c`); ours does the same and the 6 ssrf cases agree.  A macOS client running as root gets no network fetches (observed): run clients as a user there.

## secd (keychain): runs
Apple's `secd` (`keychain/securityd`, unmodified in `upstream/`) built by `sh build-secd.sh out` (after `build.sh`), job `launchd/com.apple.secd.plist`.
Apple's `Security.framework` from the Mac's cache does SecItemAdd / CopyMatching / Update / Delete against it, with the same answers as macOS 26.7.2
(`sh tests/secd-e2e.sh`, access groups, persistence; client signed on a Mac, `kern.darwinator.entitlements=1`).  Database `~/Library/Keychains/<host uuid>/keychain-2.db`,
key store `src/secd/aks.c`.  Evidence, the one known difference (copy by an unentitled program) and what is open: `docs/development/SECURITYD.md` in the docs repository.
`securityd` (`com.apple.SecurityServer`, the file keychains) is a separate build (`securityd/build.sh`).

### secd, the complete round (2026-12-23, branch feat/secd-full)
The key store `src/secd/aks.c` writes and reads **Apple's key bag format** (`user.kb` in `~/Library/Keychains/<host uuid>/`: `DATA{VERS 5, TYPE, UUID, HMCK, WRAP, SALT, ITER 100000, ... classes 1 2 3 5..12 ...} SIGN`; the file has the Mac's tag sequence and size), with a device key file (`uid.key`) where a Mac has its hardware UID.  `SYSTEM=1 sh build-secd.sh OUT` builds `securityd_system` (Apple's job `com.apple.securityd.system`, `/Library/Keychains/system-keychain-2.db`).  Apple's `SecdWatchdog.m` is built unchanged.  Tests: `tests/aks-test.sh` (host), `tests/kmatrix.c` + `tests/kmatrix.expected` (the Mac's output: accessibility classes, items, persistent refs, EC key), `tests/exctest.m` (exceptions under darwinator), `tests/keychain-jobs-e2e.sh` (`SECD_ONLY=1`).  Open: items with an access control need coreauthd; the key store is a library per process, not yet a shared service; a keychain of a Mac cannot be decrypted elsewhere (UID).  Details and the status list: `docs/development/SECURITYD.md`.

## The three daemons in the image (2026-12-23, branch feat/keychain-jobs)
`install.sh` puts trustd (`/usr/libexec/trustd`), secd (`/usr/libexec/secd`) and securityd (`/usr/sbin/securityd`, built in `SECURITYD_OUT`) with their job plists in `/usr/libexec/pearos/jobs` (iso's `wsbsd_macstack` loads them into the launchd of d; `@USER@` = the console user) and the folders: `/private/var/db/mds` (1777), `/Library/Keychains`.  `tests/install-check.sh` (`KEYCHAIN=1` requires all three) is run by iso and by CI.  `tests/keychain-jobs-e2e.sh` runs the jobs under a launchd of d and Apple's Security.framework against them (secd cycle cases, kclegacy, trustd); see `docs/development/SECURITYD.md` section "In the image".

Shims of the framework for programs built without the Mac's cache remain in `SDK/src` (`Security.c`, `Keychain.m`).

## securityd, the legacy keychain daemon (works, branch feat/securityd-legacy)
Apple's `securityd` (`com.apple.SecurityServer`, file keychains such as `login.keychain-db`) built from `upstream/apple-Security` on FreeBSD as a Mach-O program; Apple's `Security.framework` of the Mac's cache talks to it.

    sh securityd/build.sh out                      # FreeBSD, llvm21, the header tree of dyld/tools/sdk in /root/oss (SDK_WORK), IOKitUser headers (IOKITUSER)
    sh tests/build-kclegacy.sh out                 # the test program (SecKeychainCreate/Add/Find/Lock/Unlock/Delete)
    sh tests/securityd-run.sh /path/to/launchd out/securityd out/tests/kclegacy WORKDIR

On the pearOS VM the output of `kclegacy` is identical to the same program on macOS 26.7.2, and a keychain file made by one system opens and unlocks on the other.
Needs darwinator with `security.mac.sandbox.sentinel` (darwinator `feat/sandbox-sentinel`), `/private/var/db`, and the resources of Security.framework (`*.mdsinfo`, `mdsDirectory.db`, `mdsObject.db`).
Stand-ins (ours, `src/securityd/`): no tokend, no keybag, no stasher agent, inert power watcher, `_SecProtectLoginKeychainWithDP` false.  Evidence, blockers and what is not verified: `docs/development/SECURITYD-LEGACY.md` in the docs repository.


## Legacy securityd, complete round (2026-12-23, `feat/securityd-full`)
User keybag (`src/securityd/keybag.c` over libaks; host test `tests/keybag-test.sh` links the user space key store), the keychain stasher agent (`src/stasher`, `build-stasher.sh`), `_SecProtectLoginKeychainWithDP` from the feature flag, no daemonising under our launchd, `tests/kcfull.c` (scenarios against the Mac's output in `tests/kcfull.expected`), `tests/sentinel-interpose.c` (test aid).  Status, evidence and what is open (system keychain, SecCode of signed clients, power events): docs `development/SECURITYD-LEGACY.md`, section "Complete securityd".

## csparser.bundle (code requirement parser)
`Security.framework` loads the parser of code requirements from `PlugIns/csparser.bundle`; without it `SecRequirementCreateWithString` answers -50 and securityd aborts on the first new keychain item.  It is built here from Apple's open source (`sh csparser/build.sh OUT`, after `build.sh`'s header tree and `securityd/fetch-sources.sh`), installed at Apple's path by `install.sh`, and compared with Apple's own bundle (`tests/csparser/`): same requirement blobs and same error strings on 1690 strings.  Same export (`_findAntlrPlugin`) and same four libraries as Apple's; x86_64 only.

## SecTask for the no-cache root
`sectask-only/`: `SecTaskCreateFromSelf` and `SecTaskCopyValueForEntitlement` at the path of `Security.framework`, for iso's system root (libarchive, so bsdtar and cpio, call only these two). `framework/` cannot serve there yet: it loads Foundation and other libraries that root does not have. `sh sectask-only/test.sh DIR` on a Mac compares the two calls with Apple's.

## OpenDirectory.framework (`opendirectory/`)
OpenDirectory with CFOpenDirectory inside, for a root without the dyld cache: the C interface and the classes `ODSession`, `ODNode`, `ODRecord`, `ODQuery`, `ODContext` (the C references are those objects), queries with a delegate, a callback, a run loop, a queue or an operation queue, membership and member enumeration, extended authentication, and triggers. Written from the recorded protocol of `com.apple.system.opendirectoryd.api` and from CFOpenDirectory of macOS 26.7.2 (decompiled). `pam_opendirectory` (so `su`) and `pwpolicy` load it. `sh opendirectory/build.sh ROOT` installs it in a root. On a Mac (CI `opendirectory`), `sh opendirectory/tests/test.sh` and `sh opendirectory/tests/calls.sh` compare it with Apple's framework against Apple's `opendirectoryd`: the output is compared, the requests (`tests/odwire.c`) are shown.

Apple's 556 exported symbols: 528 are there. Where it differs from a Mac:
- Missing: the classes `ODConfiguration`, `ODModuleEntry`, `ODMappings`, `ODRecordMap`, `ODAttributeMap`; `ODNodeCopyCredentials`, `ODSessionCopySessionKeySupport`, `ODSessionCreateWithDSRef`, `ODTrustInfoCopy`; the private `__OD*` calls that only Apple's own OpenDirectory uses.
- The classes are in the CFOpenDirectory binary (a Mac has them in OpenDirectory, which re-exports it).
- Refused, never pretended: proxy sessions (1100), Kerberos cache credentials (5100, as a Mac for the local node), secure token recovery keys made by APFS, iCloud or MDM (10000), `DirectoryService` references (0 / none).
- A copy of a query runs it again (on a Mac its results never arrive). Enumeration does not follow Active Directory member attributes; record and group queries are sent one type at a time and in another order.
- A C query with a callback delivers its results (Apple's answers 90000 or crashes in the test program).
- The daemon side is `d/darwin/opendirectoryd`, which serves reads and password checks: every change is answered with error 10000. There is no `DirectoryService.framework` (which `dscl` uses).
