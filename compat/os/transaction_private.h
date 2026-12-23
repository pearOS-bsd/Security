#pragma once
#include <os/object.h>
typedef struct os_transaction_s *os_transaction_t;
void *os_transaction_create(const char *desc);
#if !__has_feature(objc_arc)
void os_release(void *);
#endif
