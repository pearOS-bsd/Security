// SPDX-License-Identifier: BSD-2-Clause
#define _XOPEN_SOURCE 600
// Exceptions under darwinator: exctest MODE.  objc-catch: @throw caught by @catch.  nsexc-catch: -[NSException raise] caught.  cxx-catch: C++ throw caught.
// objc-uncaught / cxx-uncaught: no handler (the runtime must terminate the process through the uncaught handler / std::terminate, not SIGBUS).
// Made for the SIGBUS in __cxa_throw seen when secd raised an Objective-C exception (docs SECURITYD.md).
#import <Foundation/Foundation.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <stdint.h>
extern uint8_t *getsectiondata(const struct mach_header_64 *, const char *, const char *, unsigned long *);
#include <ucontext.h>
#include <execinfo.h>
#include <unistd.h>
#include <pthread.h>
#include <dispatch/dispatch.h>
extern const void *_dyld_get_shared_cache_range(size_t *length);
static void bt3(int sig, siginfo_t *si, void *uc) {
	ucontext_t *u = (ucontext_t *)uc; dprintf(2, "exctest: signal %d code %d si_addr %p rip %llx rsp %llx rbp %llx rax %llx rcx %llx rdi %llx rsi %llx\n", sig, si->si_code, si->si_addr, u->uc_mcontext->__ss.__rip, u->uc_mcontext->__ss.__rsp,
		u->uc_mcontext->__ss.__rbp, u->uc_mcontext->__ss.__rax, u->uc_mcontext->__ss.__rcx, u->uc_mcontext->__ss.__rdi, u->uc_mcontext->__ss.__rsi);
	{ Dl_info di; if (dladdr((void *)u->uc_mcontext->__ss.__rip, &di)) dprintf(2, "rip in %s (%s %p)\n", di.dli_fname, di.dli_sname ? di.dli_sname : "?", di.dli_saddr); else dprintf(2, "rip: no image\n"); }
	{ size_t l = 0; const void *b = _dyld_get_shared_cache_range(&l); dprintf(2, "cache range %p + %zx\n", b, l); }
	void *f[40]; int n = backtrace(f, 40); backtrace_symbols_fd(f, n, 2); _exit(128 + sig); }
static void bt(int sig) { void *f[40]; int n = backtrace(f, 40); dprintf(2, "exctest: signal %d\n", sig); backtrace_symbols_fd(f, n, 2); _exit(128 + sig); }
static void handler(NSException *e) { printf("uncaught handler: %s\n", [[e name] UTF8String]); fflush(stdout); _exit(3); }
@interface Boom : NSObject
- (void)boom;
- (void)walk;
@end
@implementation Boom
- (void)boom { [NSException raise:@"pear" format:@"inside makeObjectsPerformSelector"]; }
- (void)walk { extern void pear_walk(void); pear_walk(); }
@end
typedef struct { uint64_t start_ip, end_ip, lsda, handler, gp, flags; uint32_t format, unwind_info_size; uint64_t unwind_info, extra; } pi_t;
extern int unw_getcontext(void *); extern int unw_init_local(void *, void *); extern int unw_step(void *); extern int unw_get_proc_info(void *, pi_t *); extern int unw_get_reg(void *, int, uint64_t *);
static void walk(const char *what) {	/* what libunwind finds for each frame: the handler it would call (personality) */
	static uint64_t ctx[512], cur[512]; unw_getcontext(ctx); unw_init_local(cur, ctx); printf("walk %s\n", what);
	do { uint64_t ip = 0; unw_get_reg(cur, -1 /* UNW_REG_IP */, &ip); pi_t pi; memset(&pi, 0, sizeof pi); int r = unw_get_proc_info(cur, &pi); Dl_info d; int ok = dladdr((void *)ip, &d);
		printf("  ip %llx %s: start %llx lsda %llx handler %llx format %u (r=%d)\n", (unsigned long long)ip, ok && d.dli_sname ? d.dli_sname : "?", (unsigned long long)pi.start_ip, (unsigned long long)pi.lsda, (unsigned long long)pi.handler, pi.format, r);
	} while (unw_step(cur) > 0); fflush(stdout); }
void pear_walk(void) { walk("in CF"); }
static void *thr(void *a) { @try { [NSException raise:@"pear" format:@"in thread"]; } @catch (NSException *e) { printf("caught in thread %s\n", [[e reason] UTF8String]); } return NULL; }
int main(int argc, char **argv) {
	@autoreleasepool {
		struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_sigaction = bt3; sa.sa_flags = SA_SIGINFO; sigaction(SIGBUS, &sa, NULL); sigaction(SIGSEGV, &sa, NULL);
		const char *m = argc > 1 ? argv[1] : "objc-catch";
		if (!strcmp(m, "objc-catch")) { @try { @throw [NSString stringWithUTF8String:"x"]; } @catch (id e) { printf("caught %s\n", [[e description] UTF8String]); return 0; } }
		if (!strcmp(m, "nsexc-catch")) { @try { [NSException raise:@"pear" format:@"boom %d", 1]; } @catch (NSException *e) { printf("caught %s %s\n", [[e name] UTF8String], [[e reason] UTF8String]); return 0; } }
		if (!strcmp(m, "objc-uncaught")) { NSSetUncaughtExceptionHandler(handler); [NSException raise:@"pear" format:@"uncaught"]; }
		if (!strcmp(m, "thread-catch")) { pthread_t t; pthread_create(&t, NULL, thr, NULL); pthread_join(t, NULL); return 0; }
		if (!strcmp(m, "gcd-catch")) { dispatch_queue_t q = dispatch_queue_create("pear.exc", DISPATCH_QUEUE_SERIAL); dispatch_sync(q, ^{ @try { [NSException raise:@"pear" format:@"on queue"]; } @catch (NSException *e) { printf("caught on queue %s\n", [[e reason] UTF8String]); } }); return 0; }
		if (!strcmp(m, "gcd-async-catch")) { dispatch_semaphore_t s = dispatch_semaphore_create(0); dispatch_async(dispatch_get_global_queue(0, 0), ^{ @try { [NSException raise:@"pear" format:@"on global queue"]; } @catch (NSException *e) { printf("caught on global queue %s\n", [[e reason] UTF8String]); } dispatch_semaphore_signal(s); }); dispatch_semaphore_wait(s, DISPATCH_TIME_FOREVER); return 0; }
		/* unwinding through frames of the shared cache (CoreFoundation's enumerate) and through dispatch_sync's frames */
		if (!strcmp(m, "through-cf")) { @try { [@[[Boom new], [Boom new]] makeObjectsPerformSelector:@selector(boom)]; } @catch (NSException *e) { printf("caught through CF %s\n", [[e reason] UTF8String]); return 0; } }
		if (!strcmp(m, "peek") && argc > 2) { unsigned char *p = (unsigned char *)strtoull(argv[2], NULL, 16); Dl_info di; if (dladdr(p, &di)) printf("%p in %s (%s)\n", p, di.dli_fname, di.dli_sname ? di.dli_sname : "?"); printf("%p: ", p); fflush(stdout); for (int i = 0; i < 16; i++) printf("%02x ", p[i]); printf("\n"); return 0; }
		if (!strcmp(m, "unwindinfo") && argc > 2) {	/* the personality slots of the __unwind_info of the image that holds the symbol argv[2] */
			void *sym = dlsym(RTLD_DEFAULT, argv[2]); Dl_info di; if (!sym || !dladdr(sym, &di)) { printf("no symbol\n"); return 1; }
			const struct mach_header_64 *mh = (const struct mach_header_64 *)di.dli_fbase; unsigned long sz = 0; const uint8_t *ui = getsectiondata(mh, "__TEXT", "__unwind_info", &sz);
			printf("image %s header %p unwind_info %p size %lu\n", di.dli_fname, mh, ui, sz); if (!ui) return 1;
			const uint32_t *h = (const uint32_t *)ui; uint32_t po = h[3], pc = h[4]; printf("personalities: %u at +%u\n", pc, po);
			for (uint32_t i = 0; i < pc; i++) { uint32_t off = *(const uint32_t *)(ui + po + 4 * i); const uint64_t *slot = (const uint64_t *)((const uint8_t *)mh + off); Dl_info d2; int ok = dladdr((void *)*slot, &d2);
				printf("  [%u] slot +0x%x = %p value %llx -> %s\n", i, off, slot, (unsigned long long)*slot, ok ? (d2.dli_sname ? d2.dli_sname : d2.dli_fname) : "not an address"); }
			return 0; }
		if (!strcmp(m, "ehframe") && argc > 2) {	/* the CIEs of __eh_frame of the image that holds the symbol: augmentation and the personality slot */
			void *sym = dlsym(RTLD_DEFAULT, argv[2]); Dl_info di; if (!sym || !dladdr(sym, &di)) { printf("no symbol\n"); return 1; }
			unsigned long sz = 0; const uint8_t *eh = getsectiondata((const struct mach_header_64 *)di.dli_fbase, "__TEXT", "__eh_frame", &sz); printf("image %s eh_frame %p size %lu\n", di.dli_fname, eh, sz); if (!eh) return 1;
			const uint8_t *p = eh; int ncie = 0, nfde = 0;
			while (p < eh + sz) { uint32_t len = *(const uint32_t *)p; if (!len) break; const uint8_t *body = p + 4; uint32_t id = *(const uint32_t *)body;
				if (id == 0) { ncie++; const uint8_t *q = body + 4; q++; const char *aug = (const char *)q; q += strlen(aug) + 1; /* code align, data align (uleb/sleb), ra reg */
					while (*q & 0x80) q++; q++; while (*q & 0x80) q++; q++; q++; printf("CIE at +0x%lx aug \"%s\"", (unsigned long)(p - eh), aug);
					if (aug[0] == 'z') { while (*q & 0x80) q++; q++; for (const char *a = aug + 1; *a; a++) { if (*a == 'P') { uint8_t enc = *q++; printf(" P enc 0x%02x", enc); const uint8_t *at = q; int32_t v = *(const int32_t *)q; q += 4; uint64_t addr = (uint64_t)at + v; printf(" v %x at %p slot %llx", v, at, (unsigned long long)addr); for (int b = -8; b < 24; b++) printf(" %02x", p[b + (int)(at - p)]);
						if (enc & 0x80) { uint64_t val = *(const uint64_t *)addr; Dl_info d2; int ok = dladdr((void *)val, &d2); printf(" -> value %llx %s", (unsigned long long)val, ok && d2.dli_sname ? d2.dli_sname : "?"); } } else if (*a == 'L' || *a == 'R') q++; } }
					printf("\n"); } else nfde++; p += 4 + len; }
			printf("%d CIE, %d FDE\n", ncie, nfde); return 0; }
		if (!strcmp(m, "walk-gcd")) { dispatch_queue_t q = dispatch_queue_create("pear.exc3", DISPATCH_QUEUE_SERIAL); @try { dispatch_sync(q, ^{ walk("in dispatch_sync block"); }); } @catch (NSException *e) { } return 0; }
		if (!strcmp(m, "walk-cf")) { @try { [@[[Boom new]] makeObjectsPerformSelector:@selector(walk)]; } @catch (NSException *e) { } return 0; }
		if (!strcmp(m, "touch")) { unsigned char *p = (unsigned char *)dlsym(RTLD_DEFAULT, "_Unwind_RaiseException"); printf("RaiseException %p\n", p); unsigned sum = 0; for (long i = -0x1000; i < 0x3000; i += 0x100) { printf("touch %p\n", p + i); fflush(stdout); sum += p[i]; } printf("ok %u\n", sum); return 0; }
		if (!strcmp(m, "through-gcd")) { dispatch_queue_t q = dispatch_queue_create("pear.exc2", DISPATCH_QUEUE_SERIAL); @try { dispatch_sync(q, ^{ [NSException raise:@"pear" format:@"through dispatch_sync"]; }); } @catch (NSException *e) { printf("caught through gcd %s\n", [[e reason] UTF8String]); return 0; } }
		if (!strcmp(m, "nsexc-bad-index")) { @try { NSArray *a = @[]; (void)[a objectAtIndex:3]; } @catch (NSException *e) { printf("caught %s\n", [[e name] UTF8String]); return 0; } }
	}
	return 1;
}
