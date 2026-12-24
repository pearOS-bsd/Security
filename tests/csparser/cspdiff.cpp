// Differential test of csparser.bundle (the code requirement parser of Security.framework).  BSD-2-Clause.
//   cspdiff plugin CSPARSER CORPUS   load the bundle binary CSPARSER and call every entry of its findAntlrPlugin table on each line of CORPUS
//   cspdiff api CORPUS               SecRequirementCreateWithString / CopyString / CopyData of the system's Security.framework (which loads its own csparser.bundle)
// The outputs of two bundles (or of two systems) must be the same byte for byte.  Built with Apple's clang (the table passes std::string by value).
#include <Security/Security.h>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <string>

// the layout of libsecurity_codesigning/lib/antlrplugin.h: six function pointers
typedef const void *FileFn(std::FILE *, std::string &);
typedef const void *StringFn(std::string, std::string &);
struct AntlrPlugin { FileFn *fileRequirement, *fileRequirements, *fileGeneric; StringFn *stringRequirement, *stringRequirements, *stringGeneric; };

// a corpus line: \n \t \r \\ and \xHH are escapes
static std::string unescape(const std::string &in) {
	std::string out;
	for (size_t i = 0; i < in.size(); i++) {
		if (in[i] != '\\' || i + 1 == in.size()) { out += in[i]; continue; }
		char c = in[++i];
		if (c == 'n') out += '\n'; else if (c == 't') out += '\t'; else if (c == 'r') out += '\r'; else if (c == '\\') out += '\\';
		else if (c == 'x' && i + 2 < in.size()) { out += (char)strtoul(in.substr(i + 1, 2).c_str(), NULL, 16); i += 2; }
		else { out += '\\'; out += c; }
	}
	return out;
}
static void printEscaped(const char *p, size_t n) {
	for (size_t i = 0; i < n; i++) { unsigned char c = p[i]; if (c == '\n') fputs("\\n", stdout); else if (c == '\\') fputs("\\\\", stdout); else if (c < 32 || c >= 127) printf("\\x%02x", c); else putchar(c); }
}
static void printHex(const unsigned char *p, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", p[i]); }
static void printResult(const void *blob, const std::string &errors) {
	if (blob) {	// a BlobCore: magic and length, big endian
		const unsigned char *p = (const unsigned char *)blob;
		printHex(p, (size_t)p[4] << 24 | p[5] << 16 | p[6] << 8 | p[7]);
		free((void *)blob);
	} else printf("NULL");
	if (!errors.empty()) { printf(" errors="); printEscaped(errors.data(), errors.size()); }
	putchar('\n');
}
static void runPlugin(AntlrPlugin *p, const std::string &s) {
	StringFn *sf[] = { p->stringRequirement, p->stringRequirements, p->stringGeneric };
	FileFn *ff[] = { p->fileRequirement, p->fileRequirements, p->fileGeneric };
	static const char *names[] = { "requirement", "requirements", "generic" };
	for (int k = 0; k < 3; k++) for (int file = 0; file < 2; file++) {
		std::string errors; const void *r = NULL;
		printf("  %s.%s ", file ? "file" : "string", names[k]);
		try {
			if (!file) r = sf[k](s, errors);
			else { FILE *f = tmpfile(); fwrite(s.data(), 1, s.size(), f); rewind(f); try { r = ff[k](f, errors); } catch (...) { fclose(f); throw; } fclose(f); }
			printResult(r, errors);
		} catch (const std::exception &e) { printf("throws %s\n", e.what()); } catch (...) { printf("throws\n"); }
	}
}
static void printError(const char *what, OSStatus rc, CFErrorRef err) {
	printf("  %s %d", what, (int)rc);
	if (err) {
		CFDictionaryRef info = CFErrorCopyUserInfo(err);
		CFTypeRef v = info ? CFDictionaryGetValue(info, kSecCFErrorRequirementSyntax) : NULL;
		char buf[4096];
		printf(" code=%ld", (long)CFErrorGetCode(err));
		if (v && CFGetTypeID(v) == CFStringGetTypeID() && CFStringGetCString((CFStringRef)v, buf, sizeof(buf), kCFStringEncodingUTF8)) { printf(" syntax="); printEscaped(buf, strlen(buf)); }
		if (info) CFRelease(info);
		CFRelease(err);
	}
	putchar('\n');
}
static void runAPI(const std::string &s) {
	CFStringRef str = CFStringCreateWithBytes(NULL, (const UInt8 *)s.data(), s.size(), kCFStringEncodingUTF8, false);
	if (!str) { printf("  not UTF-8\n"); return; }
	SecRequirementRef req = NULL; CFErrorRef err = NULL;
	OSStatus rc = SecRequirementCreateWithStringAndErrors(str, kSecCSDefaultFlags, &err, &req);
	printError("create", rc, err);
	CFRelease(str);
	if (!req) return;
	CFDataRef data = NULL; rc = SecRequirementCopyData(req, kSecCSDefaultFlags, &data);
	printf("  data %d ", (int)rc); if (data) printHex(CFDataGetBytePtr(data), CFDataGetLength(data)); putchar('\n');
	CFStringRef text = NULL; rc = SecRequirementCopyString(req, kSecCSDefaultFlags, &text);
	char buf[16384];
	printf("  string %d ", (int)rc); if (text && CFStringGetCString(text, buf, sizeof(buf), kCFStringEncodingUTF8)) printEscaped(buf, strlen(buf)); putchar('\n');
	if (text) CFRelease(text);
	if (data) CFRelease(data);
	CFRelease(req);
}
int main(int argc, char **argv) {
	bool plugin = argc == 4 && std::string(argv[1]) == "plugin";
	if (!plugin && !(argc == 3 && std::string(argv[1]) == "api")) { fprintf(stderr, "usage: cspdiff plugin CSPARSER CORPUS | cspdiff api CORPUS\n"); return 2; }
	AntlrPlugin *p = NULL;
	if (plugin) {
		void *h = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
		if (!h) { fprintf(stderr, "%s\n", dlerror()); return 1; }
		AntlrPlugin *(*find)() = (AntlrPlugin *(*)())dlsym(h, "findAntlrPlugin");
		if (!find) { fprintf(stderr, "no findAntlrPlugin\n"); return 1; }
		p = find();
	}
	FILE *c = fopen(argv[argc - 1], "r");
	if (!c) { perror(argv[argc - 1]); return 1; }
	std::string line; int ch, n = 0;
	while ((ch = fgetc(c)) != EOF) {
		if (ch != '\n') { line += (char)ch; continue; }
		printf("%d %s\n", ++n, line.c_str());
		fflush(stdout);	// a crash names its line
		if (plugin) runPlugin(p, unescape(line)); else runAPI(unescape(line));
		line.clear();
	}
	fclose(c);
	return 0;
}
