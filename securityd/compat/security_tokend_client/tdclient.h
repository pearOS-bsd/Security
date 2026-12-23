/* Client side of the tokend protocol (securityd to a smart card daemon).  Apple's libsecurity_tokend_client is not in the open source: this is the interface
 * that securityd/src uses, declared here; src/securityd/tdclient.cpp answers "not available" (no tokend bundle is installed on macOS 26 either, so
 * securityd never makes a TokenDaemon there).  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <security_utilities/alloc.h>
#include <security_utilities/mach++.h>
#include <security_cdsa_utilities/cssmdb.h>
#include <security_cdsa_utilities/cssmacl.h>
#include <security_cdsa_utilities/cssmaclpod.h>
#include <string>
#define TDPROTOVERSION 3	/* only handed to a tokend child process, which does not exist here */
namespace Security { namespace Tokend {
/* Every call that needs a tokend answers "function not available" (CSSM_ERRCODE_FUNCTION_NOT_IMPLEMENTED), whatever its arguments and result type. */
[[noreturn]] void notAvailable();
struct NotAvailable { template <class T> operator T() const { notAvailable(); } };
class ClientSession {
public:
	typedef uint32_t Score;
	ClientSession(Allocator &standard, Allocator &returning) : mStandard(standard), mReturning(returning) { }
	virtual ~ClientSession() { }
	Allocator &standard() const { return mStandard; }
	Allocator &returning() const { return mReturning; }
	MachPlusPlus::Port servicePort() const { return mServicePort; }
	void servicePort(MachPlusPlus::Port p) { mServicePort = p; }
	void probe(Score &score, std::string &tokenUid) { notAvailable(); }
	template <class... A> NotAvailable authenticate(A&&...) { notAvailable(); }
	template <class... A> NotAvailable changeAcl(A&&...) { notAvailable(); }
	template <class... A> NotAvailable changeOwner(A&&...) { notAvailable(); }
	template <class... A> NotAvailable decrypt(A&&...) { notAvailable(); }
	template <class... A> NotAvailable deleteRecord(A&&...) { notAvailable(); }
	template <class... A> NotAvailable deriveKey(A&&...) { notAvailable(); }
	template <class... A> NotAvailable encrypt(A&&...) { notAvailable(); }
	template <class... A> NotAvailable establish(A&&...) { notAvailable(); }
	template <class... A> NotAvailable findFirst(A&&...) { notAvailable(); }
	template <class... A> NotAvailable findNext(A&&...) { notAvailable(); }
	template <class... A> NotAvailable findRecordHandle(A&&...) { notAvailable(); }
	template <class... A> NotAvailable generateKey(A&&...) { notAvailable(); }
	template <class... A> NotAvailable generateMac(A&&...) { notAvailable(); }
	template <class... A> NotAvailable generateSignature(A&&...) { notAvailable(); }
	template <class... A> NotAvailable getAcl(A&&...) { notAvailable(); }
	template <class... A> NotAvailable getOutputSize(A&&...) { notAvailable(); }
	template <class... A> NotAvailable getOwner(A&&...) { notAvailable(); }
	template <class... A> NotAvailable insertRecord(A&&...) { notAvailable(); }
	template <class... A> NotAvailable isLocked(A&&...) { notAvailable(); }
	template <class... A> NotAvailable modifyRecord(A&&...) { notAvailable(); }
	template <class... A> NotAvailable queryKeySizeInBits(A&&...) { notAvailable(); }
	template <class... A> NotAvailable releaseKey(A&&...) { notAvailable(); }
	template <class... A> NotAvailable releaseRecord(A&&...) { notAvailable(); }
	template <class... A> NotAvailable releaseSearch(A&&...) { notAvailable(); }
	template <class... A> NotAvailable unwrapKey(A&&...) { notAvailable(); }
	template <class... A> NotAvailable verifyMac(A&&...) { notAvailable(); }
	template <class... A> NotAvailable verifySignature(A&&...) { notAvailable(); }
	template <class... A> NotAvailable wrapKey(A&&...) { notAvailable(); }
protected:
	virtual void fault() = 0;
private:
	Allocator &mStandard, &mReturning;
	MachPlusPlus::Port mServicePort;
};
} }
