The jobs of trustd, from `upstream/apple-Security/trust/trustd/macOS` (same labels and Mach service names).  `com.apple.trustd.agent.plist` is Apple's file
unchanged; in `com.apple.trustd.plist` the `UserName` `_trustd` is removed (pearOS has no such user yet, so the system trustd runs as root: a gap, see the README).
