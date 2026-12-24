#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""certbundle-compare.py OURS/Certificates.bundle MAC/Certificates.bundle: our files against a copy of a Mac's
(/System/Library/Security/Certificates.bundle).  The Mac's copy is Apple's: keep it outside the repository."""
import os, plistlib, sys

ours, mac = (os.path.join(p, "Contents", "Resources") for p in sys.argv[1:3])


def load(d, f):
    return plistlib.load(open(os.path.join(d, f), "rb"))


def records(t):
    return {(k, r["type"], r["sha2"], r["spki-sha2"], tuple(r["oids"])) for k, v in t.items() for r in v}


def show(name, a, b):
    print("%-28s ours %4d  mac %4d  only ours %3d  only mac %3d" % (name, len(a), len(b), len(a - b), len(b - a)))


show("Anchors/", set(os.listdir(ours + "/Anchors")), set(os.listdir(mac + "/Anchors")))
show("Anchors.plist records", records(load(ours, "Anchors.plist")), records(load(mac, "Anchors.plist")))
ev = [{(k, h) for k, v in load(d, "EVRoots.plist").items() for h in v} for d in (ours, mac)]
show("EVRoots.plist pairs", *ev)
for f in ("TrustedCTLogs.plist", "TrustedCTLogs_nonTLS.plist"):
    show(f, *[{repr(sorted(x.items())) for x in load(d, f)} for d in (ours, mac)])
for f in ("CertificatePinning.plist",):
    show(f, *[{repr(x) for x in load(d, f)} for d in (ours, mac)])
for f in ("AnalyticsSamplingRates.plist", "AppleCertificateAuthorities.plist", "AssetVersion.plist"):
    a, b = load(ours, f), load(mac, f)
    print("%-28s %s" % (f, "same" if a == b else "differs: %s / %s" % (str(a)[:90], str(b)[:90])))
