/* SPDX-License-Identifier: BSD-2-Clause. Stand-ins for the kernel headers: applekeystore.c of darwinator compiled in a user program (tests/akshost.sh) to test its key bag, crypto and methods. */
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define nitems(x) (sizeof(x) / sizeof((x)[0]))
#define M_WAITOK 0
#define M_ZERO 1
#define MALLOC_DEFINE(a, b, c) static int a
#define M_AKS_T int
struct proc { char p_comm[32]; int p_pid; };
struct ucred { int cr_uid; };
struct thread { struct proc *td_proc; struct ucred *td_ucred; };
extern struct thread *curthread;
#define sx_xlock(x) ((void)0)
#define sx_xunlock(x) ((void)0)
#define SX_SYSINIT(a, b, c) static int a##_sx
struct sx { int x; };
#define SYSCTL_DECL(x)
#define SYSCTL_INT(...)
#define explicit_bzero_k(p, n) memset(p, 0, n)
static inline void *kmalloc(size_t n, int t, int f) { (void)t; void *p = malloc(n ? n : 1); if (p && (f & M_ZERO)) memset(p, 0, n); return p; }
static inline void kfree(void *p, int t) { (void)t; free(p); }
#define malloc(n, t, f) kmalloc(n, 0, f)
#define free(p, t) kfree(p, 0)
void read_random(void *p, size_t n);
int copyin(const void *u, void *k, size_t n);
extern int darwin_debug;
bool darwin_entitled(struct thread *td, const char *key);
bool darwin_has_signature(struct thread *td);
int darwin_aks_call(struct thread *td, uint32_t sel, const uint64_t *sc, uint32_t nsc, const uint8_t *in, uint32_t inlen, uint64_t *osc, uint32_t *nosc, uint8_t *out, uint32_t *outlen);
int rijndaelKeySetupEnc(uint32_t rk[], const uint8_t k[], int bits);
int rijndaelKeySetupDec(uint32_t rk[], const uint8_t k[], int bits);
void rijndaelEncrypt(const uint32_t rk[], int nr, const uint8_t pt[16], uint8_t ct[16]);
void rijndaelDecrypt(const uint32_t rk[], int nr, const uint8_t ct[16], uint8_t pt[16]);
bool curve25519_generate_public(uint8_t *pub, const uint8_t *secret);
