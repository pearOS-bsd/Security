# PROVENANCE

apple-oss-distributions/OpenPAM, tag `OpenPAM-35` (commit 4109ed3e83de0ff27e0e5b8a2be9cf911ffda483), unmodified: the public headers `openpam/include/security/*.h` `openpam/modules/pam_permit/pam_permit.c` and `openpam/LICENSE` (BSD).
The headers that Apple's libpam (and ours, thirdparty cache-libs) is built with: `build-pam.sh` compiles pam_opendirectory against them, and pam_permit.so.2 (the Mac has it; the session/password lines of FreeBSD's /etc/pam.d/other need it, or pam_start fails).
