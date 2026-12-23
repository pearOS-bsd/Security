/*
 * The over-the-air update of the Valid database (Apple: the Valid Update Networking half of SecRevocationNetworking.m): https://<server>/g<generation>/v<version>
 * (server valid.apple.com, or the ValidUpdateServer default of SecRevocationDb.c), the answer is a file in the Valid format that SecValidUpdateVerifyAndIngest
 * (SecRevocationDb.c, Apple's open code) verifies and ingests.  The transport is the system's own NSURLSession, as Apple's: TLS 1.2 or later, the server's
 * certificate is judged by the system's trust evaluation (this trustd), gzip/deflate/br are decoded by the session.
 *
 * What differs from Apple's file, on purpose: Apple asks nsurlsessiond for a BACKGROUND session (discretionary, only on power, Wi-Fi only) and falls back to
 * an ephemeral session when the ValidUpdateBackground preference (com.apple.security) is false (its own code path, createSessions:).  pearOS has no
 * nsurlsessiond, so the ephemeral session is used for both.  Everything else is the same: the 180 s minimum uptime, the generation fallback after a 403,
 * the file "update-current" in the revocation info directory, the ingest on the update queue, the next update time.
 * Derived from Apple's SecRevocationNetworking.m (Valid Update Networking half) (upstream/apple-Security/trust/trustd, APSL 2.0, Copyright (c) 2017-2019 Apple Inc.): behaviour, names and structure follow it.
 * Modified for pearOS (C or the system's NSURLSession instead of closed frameworks, no MobileAsset daemon): the changes are ours, BSD-2-Clause; the derived parts stay under the
 * Apple Public Source License 2.0 (http://www.opensource.apple.com/apsl/).
 * SPDX-License-Identifier: APSL-2.0 AND BSD-2-Clause
 */
#include "nsurlsession_decl.h"
#include <CoreFoundation/CoreFoundation.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>
#include "utilities/debugging.h"
#include "utilities/SecCFWrappers.h"
#include "trust/trustd/SecRevocationDb.h"
#include "trust/trustd/SecRevocationNetworking.h"
#include "trust/trustd/trustdFileLocations.h"

extern CFAbsoluteTime gUpdateStarted;
extern CFAbsoluteTime gNextUpdate;
extern int readValidFile(const char *fileName, CFDataRef *bytes);
extern void SecRevocationDbComputeAndSetNextUpdateTime(void);
extern void SecRevocationDbSetGeneration(CFIndex generation);
static NSString *const TrustdUserAgent = @"com.apple.trustd/3.0";	/* TrustURLSessionCache.m */

static uint64_t systemUptimeInSeconds(void) {
	struct timeval boottime;
	size_t sz = sizeof boottime;
	int mib[2] = { CTL_KERN, KERN_BOOTTIME };
	time_t now = time(NULL);
	if (sysctl(mib, 2, &boottime, &sz, NULL, 0) != -1 && boottime.tv_sec != 0) return (uint64_t)(now - boottime.tv_sec);
	return 0;
}

@interface ValidDelegate : NSObject <NSURLSessionDataDelegate>
@property (copy) void (^handler)(void);
@property (strong) dispatch_queue_t revDbUpdateQueue;
@property (copy) NSString *currentUpdateServer;
@property (strong) NSFileHandle *currentUpdateFile;
@property (strong) NSString *currentUpdateFilePath;
@property (strong) NSDate *startedDownload;
@property BOOL finishedDownloading;
@property CFIndex version;
@property BOOL forceVersion;
@end

@implementation ValidDelegate
- (void)reschedule {
	secnotice("validupdate", "%s canceled at %f", self.finishedDownloading ? "update" : "download", (double)CFAbsoluteTimeGetCurrent());
	self.handler();
	SecRevocationDbComputeAndSetNextUpdateTime();
}

- (void)updateDb:(NSInteger)version forceVersion:(BOOL)forceVersion {
	__block NSString *path = self.currentUpdateFilePath;
	__block NSString *server = self.currentUpdateServer;
	__block NSFileHandle *file = self.currentUpdateFile;
	if (!path || !file) { [self reschedule]; return; }
	dispatch_async(self.revDbUpdateQueue, ^{
		NSDate *started = [NSDate date];
		secnotice("validupdate", "update started at %@: version=%d", started, (int)version);
		CFDataRef updateData = NULL;
		int rtn;
		if ((rtn = readValidFile(path.fileSystemRepresentation, &updateData)) != 0) {
			secerror("failed to read %@ with error %d", path, rtn);
			[self reschedule];
			return;
		}
		SecValidUpdateVerifyAndIngest(updateData, (__bridge CFStringRef)server, (0 == version) || forceVersion);
		if (CFDataGetLength(updateData) < 0 || (rtn = munmap((void *)CFDataGetBytePtr(updateData), (size_t)CFDataGetLength(updateData))) != 0)
			secerror("unable to unmap current update %ld bytes at %p (error %d)", CFDataGetLength(updateData), CFDataGetBytePtr(updateData), rtn);
		CFReleaseNull(updateData);
		[file closeFile];
		(void)remove(path.fileSystemRepresentation);
		self.currentUpdateFile = nil;
		self.currentUpdateFilePath = nil;
		self.currentUpdateServer = nil;
		secnotice("validupdate", "update finished at %@ (took %f) with version: %d", [NSDate date], [[NSDate date] timeIntervalSinceDate:started], (int)SecRevocationDbGetVersion());
		gUpdateStarted = 0;
		self.handler();
	});
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveResponse:(NSURLResponse *)response
 completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
	long status = [(NSHTTPURLResponse *)response statusCode];
	secinfo("validupdate", "Session data task returned response %ld (%@), expecting %lld bytes", status, [response MIMEType], [response expectedContentLength]);
	/* an error accessing the current generation: fall back to the previous one */
	if (SecRevocationDbGetGeneration() == kValidUpdateCurrentGeneration && status == 403) {
		secnotice("validupdate", "failed to connect to URL. canceling task");
		completionHandler(NSURLSessionResponseCancel);
		SecRevocationDbSetGeneration(kValidUpdateOldGeneration);
		[self reschedule];
		return;
	}
	CFURLRef u = SecCopyURLForFileInRevocationInfoDirectory(CFSTR("update-current"));
	char p[1100] = "";
	if (u) { CFURLGetFileSystemRepresentation(u, false, (UInt8 *)p, sizeof p); CFRelease(u); }
	if (!p[0]) {
		secnotice("validupdate", "failed to find revocation info directory. canceling task");
		completionHandler(NSURLSessionResponseCancel);
		[self reschedule];
		return;
	}
	self.currentUpdateFilePath = [NSString stringWithUTF8String:p];
	(void)remove(p);	/* old files of earlier tasks */
	int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) secnotice("validupdate", "unable to open %s (errno %d)", p, errno);
	else close(fd);
	self.startedDownload = [NSDate date];
	secnotice("validupdate", "download started at %@", self.startedDownload);
	self.currentUpdateFile = [NSFileHandle fileHandleForWritingAtPath:self.currentUpdateFilePath];
	if (!self.currentUpdateFile) {
		secnotice("validupdate", "failed to open %s. canceling task", p);
		completionHandler(NSURLSessionResponseCancel);
		[self reschedule];
		return;
	}
	completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data {
	if (!self.currentUpdateFile) {
		secnotice("validupdate", "received data, but output file is not open");
		[dataTask cancel];
		[self reschedule];
		return;
	}
	@try {
		[self.currentUpdateFile writeData:data];	/* can throw, e.g. when the disk is full */
	} @catch (NSException *exception) {
		secnotice("validupdate", "%s", exception.description.UTF8String);
		[dataTask cancel];
		[self reschedule];
	}
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
	double took = [[NSDate date] timeIntervalSinceDate:self.startedDownload];
	if (error) {
		secnotice("validupdate", "Session task failed with error %@ (after %f s)", error, took);
		[self reschedule];
		[self.currentUpdateFile closeFile];
		self.currentUpdateFile = nil;
		self.currentUpdateServer = nil;
		self.currentUpdateFilePath = nil;
	} else {
		secdebug("validupdate", "download finished (took %f)", took);
		self.finishedDownloading = YES;
		[self updateDb:self.version forceVersion:self.forceVersion];
	}
}
@end

@interface ValidUpdateRequest : NSObject
@property NSTimeInterval updateScheduled;
@property (strong) NSURLSession *ephemeralSession;
@end
static ValidUpdateRequest *request;

@implementation ValidUpdateRequest
- (NSURLSessionConfiguration *)validUpdateConfiguration {
	NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
	config.discretionary = NO;
	config.HTTPAdditionalHeaders = @{ @"User-Agent" : TrustdUserAgent, @"Accept" : @"*/*", @"Accept-Encoding" : @"gzip,deflate,br" };
	config.TLSMinimumSupportedProtocol = 8;	/* kTLSProtocol12 */
	config.HTTPCookieStorage = nil;
	config.URLCache = nil;
	return config;
}

- (void)createSessionOnQueue:(dispatch_queue_t)updateQueue forServer:(NSString *)server {
	ValidDelegate *delegate = [[ValidDelegate alloc] init];
	delegate.handler = ^{ request.updateScheduled = 0.0; secdebug("validupdate", "resetting scheduled time"); };
	delegate.revDbUpdateQueue = updateQueue;
	delegate.finishedDownloading = NO;
	delegate.currentUpdateServer = server;
	/* callbacks on a separate queue; the work is dispatched to updateQueue and the callback returns */
	NSOperationQueue *queue = [[NSOperationQueue alloc] init];
	queue.maxConcurrentOperationCount = 1;
	self.ephemeralSession = [NSURLSession sessionWithConfiguration:[self validUpdateConfiguration] delegate:delegate delegateQueue:queue];
}

- (void)startTaskFor:(NSString *)server version:(NSInteger)version force:(BOOL)force queue:(dispatch_queue_t)updateQueue {
	if (!self.ephemeralSession) [self createSessionOnQueue:updateQueue forServer:server];
	ValidDelegate *delegate = (ValidDelegate *)[self.ephemeralSession delegate];
	delegate.currentUpdateServer = server;
	delegate.version = version;
	delegate.forceVersion = force;
	NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"https://%@/%c%ld/v%ld", server, force ? 'o' : 'g', (long)SecRevocationDbGetGeneration(), (long)version]];
	NSURLSessionDataTask *task = [self.ephemeralSession dataTaskWithURL:url];
	task.taskDescription = [NSString stringWithFormat:@"%ld", (long)version];
	[task resume];
	secnotice("validupdate", "scheduled data task at %f URL:%@", CFAbsoluteTimeGetCurrent(), url);
}

- (BOOL)scheduleUpdateFromServer:(NSString *)server forVersion:(NSInteger)version withQueue:(dispatch_queue_t)updateQueue {
	if (!server) { secnotice("validupdate", "invalid update request"); return NO; }
	if (!updateQueue) { secnotice("validupdate", "missing update queue, skipping update"); return NO; }
	/* a trust evaluation must not wait for this; and no network activity soon after boot (Apple: minUptime 180) */
	dispatch_async(updateQueue, ^{
		CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
		if (self.updateScheduled != 0.0) { secdebug("validupdate", "update in progress (scheduled %f)", (double)self.updateScheduled); return; }
		uint64_t uptime = systemUptimeInSeconds();
		const uint64_t minUptime = 180;
		if (uptime < minUptime) {
			gNextUpdate = now + (minUptime - uptime);
			gUpdateStarted = 0;
			secnotice("validupdate", "postponing update until %f", gNextUpdate);
			return;
		}
		self.updateScheduled = now;
		secnotice("validupdate", "scheduling update at %f", (double)self.updateScheduled);
		@autoreleasepool { [self startTaskFor:server version:version force:NO queue:updateQueue]; }
	});
	return YES;
}

- (BOOL)updateNowFromServer:(NSString *)server version:(NSInteger)version forceVersion:(BOOL)force queue:(dispatch_queue_t)updateQueue {
	if (!server) { secnotice("validupdate", "invalid update request"); return NO; }
	if (!updateQueue) { secnotice("validupdate", "missing update queue, skipping update"); return NO; }
	[self startTaskFor:server version:version force:force queue:updateQueue];
	return YES;
}
@end

static void create(void) {
	static dispatch_once_t once;
	dispatch_once(&once, ^{ @autoreleasepool { request = [[ValidUpdateRequest alloc] init]; } });
}
bool SecValidUpdateRequest(dispatch_queue_t queue, CFStringRef server, CFIndex version) {
	create();
	@autoreleasepool { return [request scheduleUpdateFromServer:(__bridge NSString *)server forVersion:version withQueue:queue]; }
}
bool SecValidUpdateUpdateNow(dispatch_queue_t queue, CFStringRef server, CFIndex version, Boolean forceVersion) {
	create();
	@autoreleasepool { return [request updateNowFromServer:(__bridge NSString *)server version:version forceVersion:forceVersion queue:queue]; }
}

/* Apple: SecValidShouldDowngrade: once per OS build, a database of version 8 is replaced (the file valid-downgrade in the revocation directory holds the build) */
bool SecValidShouldDowngrade(void) {
	__block bool should = false;
	WithPathInRevocationInfoDirectory(CFSTR("valid-downgrade"), ^(const char *path) {
		NSDictionary *version = [NSDictionary dictionaryWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];	/* _CFCopySystemVersionDictionary */
		NSString *build = version[@"ProductBuildVersion"];
		if (![build isKindOfClass:[NSString class]]) return;
		NSString *onDisk = [NSString stringWithContentsOfFile:@(path) encoding:NSUTF8StringEncoding error:NULL];
		if (onDisk == nil || [onDisk isEqual:build] == NO) {
			if (SecRevocationDbGetVersion() == 8) should = true;
		}
		[build writeToFile:@(path) atomically:NO encoding:NSUTF8StringEncoding error:NULL];
	});
	return should;
}
