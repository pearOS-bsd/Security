/* Apple's <bsm/audit_session.h> as far as the legacy securityd uses it (audit_session_self is declared by audit.h).  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <sys/types.h>
#include <mach/mach.h>
#include <bsm/audit.h>
#ifdef __cplusplus
extern "C" {
#endif
int audit_session_port(au_asid_t asid, mach_port_t *portname);
/* the audit session device: events when a session is created, changes or ends */
typedef struct au_sdev_handle au_sdev_handle_t;
#define AU_SDEVF_ALLSESSIONS 0x0001
au_sdev_handle_t *au_sdev_open(int flags);
int au_sdev_close(au_sdev_handle_t *ash);
int au_sdev_fd(au_sdev_handle_t *ash);
int au_sdev_read_aia(au_sdev_handle_t *ash, int *event, auditinfo_addr_t *aia_p);
#ifdef __cplusplus
}
#endif
