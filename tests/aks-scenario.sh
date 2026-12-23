#!/bin/sh
#!/bin/sh
# on the VM, as root: the user key bag made and unlocked by securityd's calls (kbtool, keybag.c on libaks) is what secd (running as the user) uses: unlocked = items work, locked = they do not
# (the lock state lives in the kernel service, not in a process).  secd and the clients are the same programs as in the e2e test.
cd /root/secd-full; U=1197; T=/home/secdfull/w; B=/home/secdfull/bin; KB=/root/secd-full/sec-out/tests/kbtool
export JOBS=com.apple.secd SUBST="s|/usr/libexec/secd|/home/secdfull/bin/secd|"
cp /root/secd-full/sec-out/secd-kern $B/secd; chmod 755 $B/secd
sysctl kern.darwinator.aks_entitlements >/dev/null
run() { for i in 1 2 3 4 5 6 7 8; do r=$(sh Security/tests/jobs-run.sh /root/secd-full/launchd/launchd /root/secd-full/isoroot secdfull $T "$B/kcycle-e $1" 2>&1 | sed -n 2,3p | tr '\n' ' '); case "$r" in *25291*) sleep 5;; *) break;; esac; done; echo "   secd: $r"; }
pkill -9 -f "^$B/secd"; rm -rf /home/secdfull/Library/Keychains; mkdir -p /home/secdfull/Library/Keychains; chown secdfull /home/secdfull/Library /home/secdfull/Library/Keychains; chmod 700 /home/secdfull/Library/Keychains
echo "1. securityd: create the bag of the user (login password 'pw1'), it is unlocked by the create"; $KB create $U pw1; $KB status $U
echo "2. secd as the user: add an item (class keys of the user's bag)"; run -a
echo "3. securityd: lock the bag"; $KB lock $U; $KB status $U
echo "4. secd as the user: copy the item (the bag is locked: no key)"; run -c
echo "5. securityd: wrong password, then the right one"; $KB unlock $U wrong; $KB unlock $U pw1; $KB status $U
echo "6. secd as the user: copy the item (unlocked again)"; run -c
echo "7. securityd: change the password, lock, unlock with the new one"; $KB change $U pw1 pw2; $KB lock $U; $KB unlock $U pw1; $KB unlock $U pw2
echo "8. secd as the user: delete the item"; run -d
echo "9. securityd: unload the bag (the file stays)"; $KB unload $U; ls -la /home/secdfull/Library/Keychains/*/user.kb
pkill -9 -f "^$B/secd" 2>/dev/null; true
