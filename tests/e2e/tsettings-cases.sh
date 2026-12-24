#!/bin/sh
# User trust settings in the admin domain (Admin.plist), as root: a private CA is not trusted, is trusted after SecTrustSettingsSetTrustSettings, and is not
# trusted after the settings are removed.  Same script on macOS (sudo) and on pearOS (CASES= of vm-job.sh, with authd's job): the outputs are compared.
#   sh tsettings-cases.sh TSETTINGS TRUSTEVAL PKIDIR      (PKIDIR: root.der (sent as the chain, not an anchor), leaf.der for the host leaf.pearos.example)
S="$1"; T="$2"; cd "$3" || exit 1
run() { c="$1"; shift; "$@" 2>&1 | grep -E '^(set|remove|copy|evaluate|error)' | sed "s/^/$c: /"; }
run before "$T" -h leaf.pearos.example leaf.der root.der
run add    "$S" add root.der admin
run after  "$T" -h leaf.pearos.example leaf.der root.der
run remove "$S" remove root.der admin
run gone   "$T" -h leaf.pearos.example leaf.der root.der
