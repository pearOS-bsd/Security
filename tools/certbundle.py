#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Make Certificates.bundle from Apple's open security_certificates, as Apple's CertificateTool and project do.

    certbundle.py SECURITY_CERTIFICATES OUT/Certificates.bundle

The files and their formats are those of /System/Library/Security/Certificates.bundle/Contents/Resources of macOS
(tests/certbundle-compare.py checks them against a copy of a Mac's).  Not made: certsTable.data, certsIndex.data and
manifest.data (read by old iOS style clients, not by trustd), TrustStore.html, and the Valid database snapshot
(trustd fetches the current one from valid.apple.com).
"""
import base64, datetime, hashlib, json, os, plistlib, re, shutil, sys

# directory of the certificates -> the type of its records in Anchors.plist (CertificateToolApp.m, anchorCertificates)
DIRS = [("roots", "system"), ("custom", "custom"), ("platform", "platform"),
        ("test-roots", "test-system"), ("test-custom", "test-custom"), ("test-platform", "test-platform")]


def tlv(b, i):
    """(tag, content start, end) of the DER item at b[i]."""
    n, j = b[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7F
        n, j = int.from_bytes(b[j:j + k], "big"), j + k
    if j + n > len(b):
        raise ValueError("truncated DER")
    return b[i], j, j + n


def items(b):
    i = 0
    while i < len(b):
        tag, start, end = tlv(b, i)
        yield tag, b[start:end], b[i:end]
        i = end


def der(tag, content):
    n = len(content)
    if n < 128:
        return bytes([tag, n]) + content
    l = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(l)]) + l + content


def subject_and_spki(cert):
    tbs = next(items(next(items(cert))[1]))[1]
    fields = list(items(tbs))
    if fields[0][0] == 0xA0:            # the version
        fields = fields[1:]
    return fields[4][1], fields[5][2]   # serial, signature, issuer, validity, subject, spki


def normalized(name):
    """createNormalizedX501Name of SecCertificate.c: PrintableString values in upper case, spaces folded."""
    out = b""
    for tag, rdn, _ in items(name):
        atvs = b""
        for atag, atv, raw in items(rdn):
            parts = list(items(atv))
            if parts[1][0] == 0x13:
                words = [w for w in re.split(rb"[ \t]+", parts[1][1]) if w]
                raw = der(atag, parts[0][2] + der(0x13, b" ".join(words).upper()))
            atvs += raw
        out += der(tag, atvs)
    return out


def load(path):
    b = open(path, "rb").read()
    if b.startswith(b"-----BEGIN"):
        b = base64.b64decode(b"".join(l for l in b.split(b"\n") if not l.startswith(b"-----")))
    return b


def ct_logs(path, non_tls):
    """BuildTrustedCTLogsPlist.py: every log that is not pending or rejected."""
    def when(s):
        return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
    out = []
    for op in json.load(open(path))["operators"]:
        for log in op["logs"] + op["tiled_logs"]:
            state = log["state"]
            if (non_tls and "tls_only" in log) or "pending" in state or "rejected" in state:
                continue
            e = {"operator": op["name"], "key": base64.b64decode(log["key"]), "log_id": base64.b64decode(log["log_id"])}
            if "readonly" in state:
                e["frozen"] = when(state["readonly"]["timestamp"])
            elif "retired" in state:
                e["expiry"] = when(state["retired"]["timestamp"])
            elif "qualified" not in state and "usable" not in state:
                raise ValueError("unknown state of a CT log of " + op["name"])
            for k in ("start_inclusive", "end_exclusive"):
                if "temporal_interval" in log:
                    e[k] = when(log["temporal_interval"][k])
            out.append(e)
    return out


def main(src, bundle):
    res = os.path.join(bundle, "Contents", "Resources")
    anchors = os.path.join(res, "Anchors")
    shutil.rmtree(bundle, ignore_errors=True)
    os.makedirs(anchors)
    certs = os.path.join(src, "certificates")
    constraints = json.load(open(os.path.join(certs, "constraints.json")))
    table = {}
    for d, kind in DIRS:
        for f in sorted(os.listdir(os.path.join(certs, d))):
            if f.startswith("."):
                continue
            cert = load(os.path.join(certs, d, f))
            sha2 = hashlib.sha256(cert).hexdigest().upper()
            subject, spki = subject_and_spki(cert)
            key = hashlib.sha1(normalized(subject)).hexdigest().upper()
            open(os.path.join(anchors, sha2 + ".cer"), "wb").write(cert)
            table.setdefault(key, []).append({"type": kind, "sha2": sha2, "oids": constraints.get(kind, {}).get(sha2, []),
                                              "spki-sha2": hashlib.sha256(spki).hexdigest().upper()})

    def write(name, value):
        with open(os.path.join(res, name), "wb") as f:
            plistlib.dump(value, f)

    write("Anchors.plist", table)

    # EV: policy OID -> SHA-1 of the roots; every root also stands for the CA/Browser Forum OID (buildEVRootsData)
    ev = json.load(open(os.path.join(certs, "EVRoots.json")))
    roots, every = {}, []
    for sha2, oids in ev["EV_config"].items():
        sha1 = bytes.fromhex(ev["fingerprint_map"][sha2])
        every.append(sha1)
        for oid in oids:
            roots.setdefault(oid, []).append(sha1)
    roots["2.23.140.1.1"] = sorted(set(every))
    write("EVRoots.plist", roots)

    log_list = os.path.join(src, "certificate_transparency", "log_list.json")
    write("TrustedCTLogs.plist", ct_logs(log_list, False))
    write("TrustedCTLogs_nonTLS.plist", ct_logs(log_list, True))
    for d, f in (("config", "AssetVersion.plist"), ("Pinning", "CertificatePinning.plist"),
                 ("TrustSupplementalsAsset", "AnalyticsSamplingRates.plist"), ("TrustSupplementalsAsset", "AppleCertificateAuthorities.plist")):
        shutil.copyfile(os.path.join(src, d, f), os.path.join(res, f))
    version = str(plistlib.load(open(os.path.join(res, "AssetVersion.plist"), "rb"))["VersionNumber"])
    info = plistlib.load(open(os.path.join(src, "config", "Info-Certificates.plist"), "rb"))
    info.update(CFBundleExecutable="Certificates", CFBundleName="Certificates", CFBundleIdentifier="com.apple.Certificates",
                CFBundleShortVersionString=version, CFBundleVersion=version)
    with open(os.path.join(bundle, "Contents", "Info.plist"), "wb") as f:
        plistlib.dump(info, f)
    print("anchors: %d, lookup keys: %d, EV policies: %d" % (len(os.listdir(anchors)), len(table), len(roots)))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
