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
* Not in the ISO yet.

## secd / securityd (keychain): not started
`SecItemAdd` still answers -25291 (no `com.apple.securityd.xpc`).  What it takes: `keychain/securityd/SecItemServer.c` and friends; the item encryption
(`SecDbKeychainItemV7.m`) is Objective-C over AppleKeyStore and ProtocolBuffer, so a key store of our own has to replace AKS; and the sqlite question above.
On macOS a program needs a keychain access group entitlement for this keychain (an unsigned one gets -34018).
`securityd` (`com.apple.SecurityServer`, the file keychains) is the next section.

Shims of the framework for programs built without the Mac's cache remain in `SDK/src` (`Security.c`, `Keychain.m`).

## securityd, the legacy keychain daemon (works, branch feat/securityd-legacy)
Apple's `securityd` (`com.apple.SecurityServer`, file keychains such as `login.keychain-db`) built from `upstream/apple-Security` on FreeBSD as a Mach-O program; Apple's `Security.framework` of the Mac's cache talks to it.

    sh securityd/build.sh out                      # FreeBSD, llvm21, the header tree of dyld/tools/sdk in /root/oss (SDK_WORK), IOKitUser headers (IOKITUSER)
    sh tests/build-kclegacy.sh out                 # the test program (SecKeychainCreate/Add/Find/Lock/Unlock/Delete)
    sh tests/securityd-run.sh /path/to/launchd out/securityd out/tests/kclegacy WORKDIR

On the pearOS VM the output of `kclegacy` is identical to the same program on macOS 26.7.2, and a keychain file made by one system opens and unlocks on the other.
Needs darwinator with `security.mac.sandbox.sentinel` (darwinator `feat/sandbox-sentinel`), `/private/var/db`, and the resources of Security.framework (`*.mdsinfo`, `mdsDirectory.db`, `mdsObject.db`).
Stand-ins (ours, `src/securityd/`): no tokend, no keybag, no stasher agent, inert power watcher, `_SecProtectLoginKeychainWithDP` false.  Evidence, blockers and what is not verified: `docs/development/SECURITYD-LEGACY.md` in the docs repository.
