#!/usr/bin/env python3
# Anchor set of macOS (Certificates.bundle: Anchors/*.cer + Anchors.plist) against ours (upstream/security_certificates/roots, Apple's open source),
# by SHA-256 fingerprint.  Prints one line per Mac anchor:
#   FINGERPRINT  types  oids  notAfter  in-open-set  public-source  subject
# "public-source" says where the same certificate can be had without a Mac (Mozilla/CCADB lists, MPL-2.0 data), when the lists are given.
#   python3 -I anchors-compare.py MAC_RESOURCES_DIR OPEN_ROOTS_DIR [--ccadb-pem-csv FILE]... [--ccadb-all FILE] [--pem-bundle FILE]
# Run on the owner's Mac data only to write evidence (names, fingerprints, counts); the certificates themselves are never copied into a repository.
import csv, hashlib, os, plistlib, re, sys, base64, collections
from cryptography import x509
from cryptography.x509.oid import NameOID
csv.field_size_limit(10**9)

def fp(d): return hashlib.sha256(d).hexdigest().upper()
def pems(s): return [base64.b64decode(m.group(1)) for m in re.finditer(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', s, re.S)]
def name(d):
    c = x509.load_der_x509_certificate(d)
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        a = c.subject.get_attributes_for_oid(oid)
        if a: return a[0].value, c.not_valid_after.strftime('%Y-%m-%d')
    return c.subject.rfc4514_string(), c.not_valid_after.strftime('%Y-%m-%d')

args = sys.argv[1:]
opts = {'--ccadb-pem-csv': [], '--ccadb-all': [], '--pem-bundle': []}
pos = []
while args:
    a = args.pop(0)
    if a in opts: opts[a].append(args.pop(0))
    else: pos.append(a)
mac_res, open_dir = pos
M = {f[:-4]: open(os.path.join(mac_res, 'Anchors', f), 'rb').read() for f in os.listdir(os.path.join(mac_res, 'Anchors')) if f.endswith('.cer')}
O = {fp(open(os.path.join(open_dir, f), 'rb').read()) for f in os.listdir(open_dir)}
types = collections.defaultdict(set); oids = collections.defaultdict(set)
for k, recs in plistlib.load(open(os.path.join(mac_res, 'Anchors.plist'), 'rb')).items():
    for r in recs:
        types[r['sha2']].add(r['type']); oids[r['sha2']].update(r['oids'])
pub = {}
for f in opts['--ccadb-pem-csv']:
    for r in csv.DictReader(open(f, newline='', encoding='utf-8')):
        for k, v in r.items():
            if 'PEM' in k and v and 'BEGIN' in v:
                for d in pems(v): pub.setdefault(fp(d), 'ccadb:' + os.path.basename(f))
for f in opts['--pem-bundle']:
    for d in pems(open(f).read()): pub.setdefault(fp(d), 'pem:' + os.path.basename(f))
ccadb = {}
for f in opts['--ccadb-all']:
    for r in csv.DictReader(open(f, newline='', encoding='utf-8')): ccadb[r['SHA-256 Fingerprint'].upper()] = r

print('# macOS anchors: %d; open security_certificates: %d; both: %d; only Mac: %d; only open: %d' % (len(M), len(O), len(set(M) & O), len(set(M) - O), len(O - set(M))))
cnt = collections.Counter()
for h in sorted(M, key=lambda h: (h in O, ','.join(sorted(types[h])), name(M[h])[0].lower())):
    n, na = name(M[h]); t = '+'.join(sorted(types[h])); o = len(oids[h])
    src = pub.get(h) or ('ccadb-listed(no pem here)' if h in ccadb else '-')
    cnt[(h in O, t, src.split(':')[0])] += 1
    print('%s %-24s oids=%-2d %s %-4s %-26s %s' % (h, t, o, na, 'open' if h in O else 'MAC', src, n))
print('# summary (in-open, types, public source): count')
for k, v in sorted(cnt.items()): print('#', k, v)
