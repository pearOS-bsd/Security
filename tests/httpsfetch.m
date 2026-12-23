/* Test program: fetch an https URL with the system's NSURLSession (the way Apple's trustd does) and print status, bytes and the Content-Encoding it saw.
 *   httpsfetch URL        SPDX-License-Identifier: BSD-2-Clause */
#include "nsurlsession_decl.h"
#include <stdio.h>
#include <dispatch/dispatch.h>

@interface D : NSObject <NSURLSessionDataDelegate>
@property long status;
@property long long bytes;
@property (strong) dispatch_semaphore_t done;
@property (strong) NSError *error;
@end
@implementation D
- (void)URLSession:(NSURLSession *)s dataTask:(NSURLSessionDataTask *)t didReceiveResponse:(NSURLResponse *)r completionHandler:(void (^)(NSURLSessionResponseDisposition))h {
	_status = [(NSHTTPURLResponse *)r statusCode];
	printf("status %ld expected %lld\n", _status, [r expectedContentLength]);
	h(NSURLSessionResponseAllow);
}
- (void)URLSession:(NSURLSession *)s dataTask:(NSURLSessionDataTask *)t didReceiveData:(NSData *)d { _bytes += [d length]; }
- (void)URLSession:(NSURLSession *)s task:(NSURLSessionTask *)t didCompleteWithError:(NSError *)e { _error = e; dispatch_semaphore_signal(_done); }
@end

int main(int argc, char **argv) {
	@autoreleasepool {
		NSURLSessionConfiguration *c = [NSURLSessionConfiguration ephemeralSessionConfiguration];
		c.HTTPAdditionalHeaders = @{ @"Accept" : @"*/*", @"Accept-Encoding" : @"gzip,deflate,br" };
		c.TLSMinimumSupportedProtocol = 8;
		D *d = [[D alloc] init];
		d.done = dispatch_semaphore_create(0);
		NSOperationQueue *q = [[NSOperationQueue alloc] init];
		q.maxConcurrentOperationCount = 1;
		NSURLSession *s = [NSURLSession sessionWithConfiguration:c delegate:d delegateQueue:q];
		NSURLSessionDataTask *t = [s dataTaskWithURL:[NSURL URLWithString:[NSString stringWithUTF8String:argv[1]]]];
		[t resume];
		dispatch_semaphore_wait(d.done, dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC));
		printf("bytes %lld error %s\n", d.bytes, d.error ? [[d.error description] UTF8String] : "none");
	}
	return 0;
}
