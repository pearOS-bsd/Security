/* SPDX-License-Identifier: BSD-2-Clause
 * dylibdump SYMBOL OUTFILE: writes the image (of the dyld shared cache, loaded by darwinator) that holds SYMBOL as a stand-alone Mach-O file, for a disassembler: the segments
 * as they are in memory (pointers are already bound and slid), the linkedit data that the load commands name copied behind them with the offsets moved; sections get file offsets.
 * Also writes OUTFILE.got: for every pointer of __got / __auth_got / __la_symbol_ptr / __const that points into another image, "address target-symbol image".  Research tool; its output
 * is Apple's code and is never put in a repository. */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

static uint8_t *out; static size_t outlen;
int main(int argc, char **argv) {
	if (argc < 3) return 2;
	void *sym = dlsym(RTLD_DEFAULT, argv[1]); Dl_info di;
	if (!sym || !dladdr(sym, &di)) { fprintf(stderr, "no symbol\n"); return 1; }
	const struct mach_header_64 *mh = di.dli_fbase; const uint8_t *base = (const uint8_t *)mh;
	fprintf(stderr, "image %s at %p\n", di.dli_fname, base);
	uint64_t text_vm = 0; const struct load_command *lc = (const void *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize))
		if (lc->cmd == LC_SEGMENT_64) { const struct segment_command_64 *s = (const void *)lc; if (!strcmp(s->segname, "__TEXT")) text_vm = s->vmaddr; }
	int64_t slide = (int64_t)(uintptr_t)base - (int64_t)text_vm;
	/* pass 1: sizes */
	size_t hdrsz = sizeof *mh + mh->sizeofcmds, off = (hdrsz + 0xfff) & ~(size_t)0xfff;
	uint64_t lk_vm = 0, lk_fo = 0, lk_sz = 0;
	lc = (const void *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize))
		if (lc->cmd == LC_SEGMENT_64) { const struct segment_command_64 *s = (const void *)lc;
			if (!strcmp(s->segname, "__LINKEDIT")) { lk_vm = s->vmaddr; lk_fo = s->fileoff; lk_sz = s->filesize; } else off += (s->vmsize + 0xfff) & ~(uint64_t)0xfff; }
	/* the linkedit blob: the cache's shared linkedit is bigger than this image's part; copy only what the commands name (min..max offsets) */
	uint64_t lo = ~0ull, hi = 0;
	lc = (const void *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize)) {
		uint32_t o[4] = {0}, n[4] = {0}; int k = 0;
		switch (lc->cmd) {
				case LC_DYLD_EXPORTS_TRIE: case LC_FUNCTION_STARTS: case LC_DATA_IN_CODE: case LC_DYLD_CHAINED_FIXUPS: case LC_SEGMENT_SPLIT_INFO: { const struct linkedit_data_command *c = (const void *)lc; o[0] = c->dataoff; n[0] = c->datasize; k = 1; break; }
		}
		for (int j = 0; j < k; j++) if (o[j] && n[j]) { if (o[j] < lo) lo = o[j]; if (o[j] + n[j] > hi) hi = o[j] + n[j]; }
	}
	if (lo > hi) lo = hi = 0;
	size_t lkbase = off, total = off + (hi - lo);
	out = calloc(1, total + 0x1000); outlen = total;
	memcpy(out, base, hdrsz);
	/* pass 2: segments and fixed-up commands */
	struct mach_header_64 *omh = (void *)out; size_t cur = (hdrsz + 0xfff) & ~(size_t)0xfff;
	struct load_command *olc = (void *)(omh + 1); lc = (const void *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize), olc = (void *)((uint8_t *)olc + olc->cmdsize)) {
		switch (lc->cmd) {
		case LC_SEGMENT_64: {
			const struct segment_command_64 *s = (const void *)lc; struct segment_command_64 *os = (void *)olc;
			if (!strcmp(s->segname, "__LINKEDIT")) { os->vmaddr = s->vmaddr + slide; os->fileoff = lkbase; os->filesize = hi - lo; os->vmsize = (hi - lo + 0xfff) & ~0xfffull; break; }
			uint64_t sz = (s->vmsize + 0xfff) & ~(uint64_t)0xfff; os->vmaddr = s->vmaddr + slide; os->fileoff = cur; os->filesize = sz;
			memcpy(out + cur, (const void *)(uintptr_t)(s->vmaddr + slide), s->vmsize);
			const struct section_64 *ss = (const void *)(s + 1); struct section_64 *oss = (void *)(os + 1);
			for (uint32_t j = 0; j < s->nsects; j++) { oss[j].offset = (uint32_t)(cur + (ss[j].addr - s->vmaddr)); oss[j].addr = ss[j].addr + slide; oss[j].reloff = 0; oss[j].nreloc = 0; }
			cur += sz; break; }
		case LC_SYMTAB: { struct symtab_command *c = (void *)olc; c->symoff = c->stroff = 0; c->nsyms = c->strsize = 0; break; }	/* the cache keeps its symbols in a separate file; the exports trie names the API */
		case LC_DYSYMTAB: { struct dysymtab_command *c = (void *)olc; c->tocoff = c->modtaboff = c->extrefsymoff = c->indirectsymoff = c->extreloff = c->locreloff = 0; c->ntoc = c->nmodtab = c->nextrefsyms = c->nindirectsyms = c->nextrel = c->nlocrel = 0; break; }
		case LC_DYLD_EXPORTS_TRIE: case LC_FUNCTION_STARTS: case LC_DATA_IN_CODE: case LC_DYLD_CHAINED_FIXUPS: case LC_SEGMENT_SPLIT_INFO: { struct linkedit_data_command *c = (void *)olc; if (c->dataoff) c->dataoff = c->dataoff - lo + lkbase; break; }
		}
	}
	if (hi > lo) memcpy(out + lkbase, (const void *)(uintptr_t)(lk_vm + slide + (lo - lk_fo)), hi - lo);
	(void)lk_sz;
	FILE *f = fopen(argv[2], "wb"); if (!f) return 1; fwrite(out, 1, total, f); fclose(f);
	/* the pointers into other images */
	char gp[1024]; snprintf(gp, sizeof gp, "%s.got", argv[2]); FILE *g = fopen(gp, "w");
	lc = (const void *)(mh + 1);
	for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const uint8_t *)lc + lc->cmdsize))
		if (lc->cmd == LC_SEGMENT_64) { const struct segment_command_64 *s = (const void *)lc; const struct section_64 *ss = (const void *)(s + 1);
			for (uint32_t j = 0; j < s->nsects; j++) {
				if (strcmp(ss[j].sectname, "__got") && strcmp(ss[j].sectname, "__auth_got") && strcmp(ss[j].sectname, "__la_symbol_ptr") && strcmp(ss[j].sectname, "__const") && strcmp(ss[j].sectname, "__auth_ptr")) continue;
				for (uint64_t a = 0; a + 8 <= ss[j].size; a += 8) { uint64_t va = ss[j].addr + a + slide; uintptr_t p = *(const uintptr_t *)(uintptr_t)va; Dl_info d2;
					if (p > 0x7ff000000000ull && dladdr((void *)p, &d2) && d2.dli_fbase != di.dli_fbase && d2.dli_fbase != (void *)0x100000000ull && strncmp(d2.dli_fname, "/root", 5) != 0)
						fprintf(g, "%#llx %s %s\n", (unsigned long long)(va - slide), d2.dli_sname ? d2.dli_sname : "?", d2.dli_fname); } } }
	fclose(g);
	fprintf(stderr, "wrote %zu bytes, original text vmaddr %#llx (segments are moved to the loaded addresses)\n", total, (unsigned long long)text_vm);
	return 0;
}
