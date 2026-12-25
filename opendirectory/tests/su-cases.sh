#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# su of Apple's shell_cmds in a root without the dyld cache (FreeBSD as root, darwinator loaded, use_cache=0, devfs on ROOT/dev, the launchd of d
# running in ROOT with opendirectoryd).  ROOT has: /usr/bin/su (mode 4555) and id, the pam modules of build-pam.sh (NOFOUNDATION=1), /etc/pam.d/su
# of macOS, our OpenDirectory.framework, /etc/group "wheel:*:0:root,adm", users odu (uid 1001, gid 20), adm (1002, gid 0) and root, all with the
# password od-Pw-1; every file owned by root (OpenPAM refuses others).      sh su-cases.sh [ROOT]
# Expected: every "right" case prints the id of the target and st 0; the others end with "Sorry" or "unknown login" and st 1.
R=${1:-/root/root}
c() { echo "### $*"; }
# su asks on a terminal (openpam_ttyconv): script gives one; the password is typed after the prompt
t() { u=$1; pw=$2; shift 2; (sleep 4; printf '%s\r' "$pw"; sleep 8) | timeout 60 script -q /dev/null chroot -u $u -g $([ $u = 1001 ] && echo 20 || echo 0) -G $([ $u = 1001 ] && echo 20 || echo 0) $R /usr/bin/su "$@"; echo " st $?"; }
c "root: su odu -c id";          timeout 60 chroot $R /usr/bin/su odu -c /usr/bin/id </dev/null; echo st $?
c "root: su nosuch";             timeout 60 chroot $R /usr/bin/su nosuch -c /usr/bin/id </dev/null; echo st $?
c "adm (wheel) su root, right";  t 1002 od-Pw-1 root -c /usr/bin/id
c "adm su odu, right";           t 1002 od-Pw-1 odu -c /usr/bin/id
c "adm su odu, wrong";           t 1002 nope odu -c /usr/bin/id
c "odu (not wheel) su root";     t 1001 od-Pw-1 root -c /usr/bin/id
c "odu su adm, right";           t 1001 od-Pw-1 adm -c /usr/bin/id
