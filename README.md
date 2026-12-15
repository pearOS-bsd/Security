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

### Not there
* **Revocation** (OCSP, CRL, the Valid database), fetching missing intermediates, certificate transparency, pinning rules, EV, over-the-air updates:
  stubbed.  A revoked certificate is accepted; macOS would refuse it.
* The OCSP cache and the Valid database are not built / not owned: their sqlite files stay "busy" for ever here.  A small sqlite WAL program works on the
  same system, so the cause is not known yet; it matters for secd too.
* User and admin trust settings are not tested ("Trust settings not implemented in this environment" appears in the log).
* The system trustd runs as root (no `_trustd` user), without a sandbox.  The agent job is installed; in the tests the framework asked `com.apple.trustd`
  even after `setuid(501)`, so the agent has not answered a request yet.
* Not in the ISO yet.

## secd / securityd (keychain): not started
`SecItemAdd` still answers -25291 (no `com.apple.securityd.xpc`).  What it takes: `keychain/securityd/SecItemServer.c` and friends; the item encryption
(`SecDbKeychainItemV7.m`) is Objective-C over AppleKeyStore and ProtocolBuffer, so a key store of our own has to replace AKS; and the sqlite question above.
On macOS a program needs a keychain access group entitlement for this keychain (an unsigned one gets -34018).
`securityd` (`com.apple.SecurityServer`, the file keychains) is a separate, later piece.

Shims of the framework for programs built without the Mac's cache remain in `SDK/src` (`Security.c`, `Keychain.m`).
