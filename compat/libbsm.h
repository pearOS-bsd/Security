#pragma once
#include <bsm/audit.h>
#include <sys/types.h>
uid_t audit_token_to_euid(audit_token_t atoken);
pid_t audit_token_to_pid(audit_token_t atoken);
uid_t audit_token_to_auid(audit_token_t atoken);
int audit_token_to_pidversion(audit_token_t atoken);
void audit_token_to_au32(audit_token_t atoken, uid_t *auidp, uid_t *euidp, gid_t *egidp, uid_t *ruidp, gid_t *rgidp, pid_t *pidp, au_asid_t *asidp, au_tid_t *tidp);
