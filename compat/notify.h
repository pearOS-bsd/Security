#pragma once
#include <stdint.h>
#include <mach/mach.h>
#include <dispatch/dispatch.h>
#define NOTIFY_STATUS_OK 0
uint32_t notify_post(const char *name);
uint32_t notify_register_dispatch(const char *name, int *out_token, dispatch_queue_t queue, void (^handler)(int token));
uint32_t notify_register_check(const char *name, int *out_token);
uint32_t notify_check(int token, int *check);
uint32_t notify_cancel(int token);
uint32_t notify_get_state(int token, uint64_t *state64);
uint32_t notify_set_state(int token, uint64_t state64);
#define NOTIFY_TOKEN_INVALID (-1)
