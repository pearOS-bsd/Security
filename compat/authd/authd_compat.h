/* SPDX-License-Identifier: BSD-2-Clause
 * Declarations Apple's authd gets from headers of the Mac's SDK that the open header tree of pearOS does not have (included in front of every authd source). */
#pragma once
#include <sys/types.h>
#include <sys/stat.h>
#include <bsm/audit.h>
#include <bsm/audit_record.h>
#include <Security/Authorization.h>
#include <Security/AuthorizationTags.h>
int au_get_state(void);
#ifndef AU_TO_WRITE
#define AU_TO_WRITE 1
#endif
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <dispatch/dispatch.h>
#ifndef DISPATCH_DATA_DESTRUCTOR_VM_DEALLOCATE
#define DISPATCH_DATA_DESTRUCTOR_VM_DEALLOCATE (_dispatch_data_destructor_vm_deallocate)
extern const dispatch_block_t _dispatch_data_destructor_vm_deallocate;
#endif
#include <sandbox.h>
/* mach calls the open header tree does not declare */
kern_return_t vm_allocate(vm_map_t target_task, vm_address_t *address, vm_size_t size, int flags);
kern_return_t vm_deallocate(vm_map_t target_task, vm_address_t address, vm_size_t size);
kern_return_t mach_port_deallocate(ipc_space_t task, mach_port_name_t name);
kern_return_t mach_port_mod_refs(ipc_space_t task, mach_port_name_t name, mach_port_right_t right, mach_port_delta_t delta);
/* libbsm's audit session device (the monitor of server.m): sessions ending */
#define AUDIT_SDEV_PATH "/dev/auditsessions"
#define AU_SDEVF_ALLSESSIONS 0x0001
typedef struct au_sdev_handle au_sdev_handle_t;
au_sdev_handle_t *au_sdev_open(int flags);
int au_sdev_close(au_sdev_handle_t *);
int au_sdev_read_aia(au_sdev_handle_t *, int *event, auditinfo_addr_t *aia);
#include <Security/SecBase.h>
typedef uint64_t uint64;	/* Apple's server.m uses this name (MacTypes) */
