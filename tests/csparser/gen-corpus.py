#!/usr/bin/env python3
# Writes corpus.txt: the requirement strings of the csparser differential test (hand written cases of every rule of requirements.grammar and its errors, then
# strings made at random from the grammar with a fixed seed, some of them damaged).  BSD-2-Clause.
import random, os
H = '0123456789abcdef0123456789ABCDEF01234567'
hand = [
 '', ' ', ';', 'always', 'true', 'never', 'false', 'notarized', 'legacy', 'always;', 'always ; ;', 'always never',
 'identifier com.apple.finder', 'identifier = com.apple.finder', 'identifier == "com.apple.finder"', 'identifier "a b"', 'identifier ""', 'identifier', 'identifier 5', 'identifier a.5.b', 'identifier a.', 'identifier a..b', 'identifier H"00"',
 'identifier "a\\\\"b"', 'identifier "a\\\\b"', 'identifier "unterminated', 'identifier "multi\\nline"', 'identifier "ün\xc3\xaecode \xf0\x9f\x8d\x90"', '\xc3\xa9', '\\xc0', '\\xff', 'a\\x00b', 'identifier "\\x00"',
 'cdhash H"%s"' % H, 'cdhash = H"%s"' % H, 'cdhash H"%s"' % H[:-2], 'cdhash H"%s0"' % H, 'cdhash H""', 'cdhash H"%s00"' % H, 'cdhash "%s"' % H, 'cdhash /a/b',
 'platform 1', 'platform = 14', 'platform 99999999999', 'platform x', 'platform -1',
 'anchor apple', 'anchor apple generic', 'anchor generic apple', 'anchor apple iPhoneDistribution', 'anchor apple "named one"', 'anchor trusted', 'certificate trusted', 'cert trusted',
 'certificate leaf trusted', 'certificate root trusted', 'certificate 1 trusted', 'certificate -1 trusted', 'cert - 2 trusted', 'anchor H"%s"' % H, 'anchor = H"%s"' % H,
 'certificate leaf = H"%s"' % H, 'certificate root H"%s"' % H, 'certificate 2 = H"%s"' % H, 'certificate anchor trusted', 'certificate x trusted', 'certificate leaf', 'certificate', 'anchor',
 'certificate leaf = /nonexistent/cert.der', 'certificate leaf = "/nonexistent/cert.der"', 'certificate leaf = cert.der', 'certificate leaf = /tmp/cspcert', 'anchor "/tmp/cspcert"',
 'certificate leaf[subject.CN] = "Apple"', 'certificate leaf[subject.OU] = ABCDE12345', 'certificate 1[field.1.2.840.113635.100.6.2.6] exists', 'certificate leaf[field.1.2.840.113635.100.6.1.13]',
 'certificate leaf[extension.2.5.29.15] /* */ exists', 'certificate leaf[policy.1.2.3] absent', 'certificate leaf[timestamp.1.2.840.113635.100.6.1.33] >= timestamp "20190101000000Z"',
 'certificate leaf[field.] exists', 'certificate leaf[field.abc] exists', 'certificate leaf[field.1] exists', 'certificate leaf[field.3.1] exists', 'certificate leaf[bogus] exists', 'certificate leaf[] exists', 'certificate leaf["subject.CN"] = x',
 'anchor[subject.CN] = x', 'anchor apple[subject.CN]',
 'info[CFBundleVersion] = "1.0"', 'info [CFBundleVersion] >= 2', 'info["a key"] ~ abc', 'info[x] = *abc', 'info[x] = abc*', 'info[x] = *abc*', 'info[x] = *', 'info[x] = **', 'info[x] < 1', 'info[x] > 1', 'info[x] <= 1', 'info[x] => 1',
 'info[x] = 0x0123', 'info[x] = 0x012', 'info[x] = 0x', 'info[x] exists', 'info[x] absent', 'info[x]', 'info[x] == y', 'info[x] =', 'info exists', 'info[x.y.z] = a.b.c', 'info[5] = 5',
 'entitlement["com.apple.security.app-sandbox"] exists', 'entitlement[com.apple.security] = *a*', 'entitlement["x"] absent', 'entitlement["x"] = timestamp "20200101000000Z"', 'entitlement["x"] < timestamp "20200101000000Z"',
 'info[x] > timestamp "20200101000000Z"', 'info[x] <= timestamp "20200101000000Z"', 'info[x] == timestamp "bad"', 'info[x] = timestamp ""', 'info[x] >= timestamp 20200101', 'info[x] = "timestamp"', 'info[x] = timestamp',
 '(anchor apple)', '((always))', '(always', 'always)', '()', '(com.apple.named)', '("named requirement")', '(identifier)', '!always', '! ! never', '!(a)', 'not always',
 'always and never or true and false', 'always or never and true or false', 'always and (never or true) and false', 'always and', 'or always', 'always or or never', 'AND', 'Always',
 '# comment\\nalways', 'always # comment', 'always // comment', 'always /* comment */', 'always /* comment', 'always /* a * b ** c */ and never', '/**/always', '\\talways\\r\\n', 'always\\nand\\n"',
 'designated => anchor apple', 'host => always', 'guest => never', 'library => true', 'plugin => false', '1 => always', '99 => never', '0 => always', 'designated => always host => never', 'designated => always; designated => never',
 'designated => always; library => never;', 'designated => (always) or never', 'designated =>', '=> always', 'bogus => always', 'designated = always', 'host => always extra',
 '/usr/bin/true', '"always"', '42', '-', '*', '=', '[', '.', '@', '$', '{', 'H"', "'a'", '0xab',
 'identifier a and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = "Q6L2SF6YDW"',
 'identifier "com.apple.Safari" and anchor apple', '(' * 100 + 'always' + ')' * 100, ' and '.join(['always'] * 200), 'identifier "' + 'x' * 5000 + '"',
]

R = random.Random(20261224)
def pick(*a): return R.choice(a)
def word(): return pick('a', 'com.apple.x', '"q s"', 'A1.b2', '""', '"*"', 'x.1')
def key(): return pick('CFBundleVersion', '"k"', 'com.apple.k', 'x')
def stamp(): return 'timestamp "%s"' % pick('20200101000000Z', '19990615123059Z', '20500101000000Z', '200101000000Z', 'x')
def suffix():
	op = pick('=', '==', '<', '>', '<=', '>=', '~')
	return pick('', 'exists', 'absent', '%s %s%s%s' % (op, pick('', '*'), pick(word(), '0x0a0b'), pick('', '*')), '%s %s' % (pick('=', '<', '>', '<=', '>='), stamp()))
def slot(): return pick('leaf', 'root', '0', '1', '-1', '2')
def primary(d):
	if d > 0 and R.random() < 0.25: return pick('(%s)' % expr(d - 1), '!' + primary(d - 1))
	return pick('always', 'never', 'true', 'false', 'notarized', 'legacy', 'identifier %s%s' % (pick('', '= ', '== '), word()), 'cdhash H"%s"' % H, 'platform %d' % R.randrange(30),
		'anchor apple', 'anchor apple generic', 'anchor trusted', 'anchor apple %s' % word(), '(%s)' % word(), 'certificate %s trusted' % slot(), 'certificate %s %sH"%s"' % (slot(), pick('', '= '), H),
		'certificate %s[%s] %s' % (slot(), pick('subject.CN', 'subject.OU', 'field.1.2.3', 'field.2.5.29.32.0', 'extension.1.2.840.113635.100.6.1.13', 'policy.1.3.6.1', 'timestamp.1.2.3', '"subject.O"'), suffix()),
		'info[%s] %s' % (key(), suffix()), 'entitlement[%s] %s' % (key(), suffix()))
def expr(d): return (' %s ' % pick('and', 'or')).join(primary(d) for _ in range(R.choice((1, 1, 1, 2, 3))))
def reqset(): return ' '.join('%s => %s%s' % (pick('host', 'guest', 'designated', 'library', 'plugin', '7'), expr(1), pick('', ';')) for _ in range(R.choice((1, 2, 3))))
def damage(s):
	for _ in range(R.choice((1, 1, 2))):
		i = R.randrange(len(s) + 1)
		s = pick(s[:i] + s[i + 1:], s[:i] + pick('"', '(', ')', '[', ']', '=', '*', ' and ', 'x', '1', '.', '!', ';', '/', '#', '=>', '-', 'H"', '0x') + s[i:], s[:i])
	return s

lines = list(hand)
for n in range(1500):
	s = reqset() if n % 5 == 0 else expr(2)
	if n % 3 == 0: s = damage(s)
	lines.append(s)
lines = [l.replace('\n', '\\n').replace('\t', '\\t') for l in lines]
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'corpus.txt'), 'w', encoding='utf-8') as f: f.write(''.join(l + '\n' for l in lines))
print(len(lines), 'strings')
