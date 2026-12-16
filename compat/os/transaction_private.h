#pragma once
#include <os/object.h>
typedef struct os_transaction_s *os_transaction_t;
void *os_transaction_create(const char *desc);
void os_release(void *);
