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
* The Valid database as a data source (no update), CRLite, https OCSP, fetching missing intermediates (AIA), certificate transparency, pinning, EV,
  over-the-air updates: stubbed.  Apple's trustd on a macOS 26 runner did not contact a loopback responder (so the revoked-certificate comparison with
  Apple is still open).
* User and admin trust settings are not tested.  The system trustd runs as root (no `_trustd` user), without a sandbox.
* The agent job answers when it runs as root; run as a user it receives no message (open, see the doc).
* The anchor set is Apple's open `security_certificates` (158 roots); macOS 26.7.2 has 290 (for example ISRG Root X2 is missing here: the only e2e difference, revoked.badssl.com).  Pinning rules and the Valid database are Apple data files that are not open: empty, as Apple's trustd without them.

## In the image (2026-12-23)
`iso/build.sh` runs `build.sh` and `install.sh`: `/usr/libexec/trustd`, `/System/Library/Security/Certificates.bundle`, Apple's two job plists in `/usr/libexec/pearos/jobs` (the agent gets `UserName @USER@`, the console user), the account `_trustd` (282, as the Mac) and the vault with the Mac's owners and modes: `/private/var/protected/trustd` (_trustd 755; `valid.sqlite3`), `.../private` (777), `.../private/<UUID>` (0700, per user: `ocspcache.sqlite3`, `caissuercache.sqlite3`).  `tests/install-check.sh ROOT` checks it.  The system job runs as `_trustd` and is started when the Mac's `Security.framework` asks for `com.apple.trustd`.

## End-to-end cases, both ways
`tests/e2e`: `pki.sh` (root, intermediate, good / expired / revoked leaves, untrusted root, AIA + OCSP URLs), `serve.sh` (OCSP + AIA on the Linux host), `cases.sh` (same script on macOS 26.7.2 and on pearOS), `real.sh` (public chains), `ssrf*.sh`.  `evidence/`: Mac output, pearOS output, diff.  Result: valid, expired, hostname mismatch, untrusted root, AIA fetch, OCSP good / revoked, real chains (apple.com, expired / self-signed / untrusted-root / wrong-host badssl) are identical; only revoked.badssl.com differs (anchor set).  Apple's trustd 26.7.2 refuses to fetch from loopback / link-local / RFC 1918 / reserved literals and from ports other than 80 and 8080 ("skipping SSRF-denied destination", found by decompiling trustd, bucket numbers in `src/trustd/ssrf.c`); ours does the same and the 6 ssrf cases agree.  A macOS client running as root gets no network fetches (observed): run clients as a user there.

## secd / securityd (keychain): not started
`SecItemAdd` still answers -25291 (no `com.apple.securityd.xpc`).  What it takes: `keychain/securityd/SecItemServer.c` and friends; the item encryption
(`SecDbKeychainItemV7.m`) is Objective-C over AppleKeyStore and ProtocolBuffer, so a key store of our own has to replace AKS; and the sqlite question above.
On macOS a program needs a keychain access group entitlement for this keychain (an unsigned one gets -34018).
`securityd` (`com.apple.SecurityServer`, the file keychains) is a separate, later piece.

Shims of the framework for programs built without the Mac's cache remain in `SDK/src` (`Security.c`, `Keychain.m`).
