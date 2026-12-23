/* The AppleKeyStore types trustd's and secd's headers name (there is no key store on pearOS).  SPDX-License-Identifier: BSD-2-Clause */
#pragma once
#include <stdint.h>
#ifdef AKS_OPENSSL
typedef unsigned char uuid_t[16];
#else
#include <uuid/uuid.h>
#endif
#include <sys/types.h>
#include <sys/stat.h>
#include <stddef.h>
typedef int32_t keybag_handle_t;
typedef int32_t keyclass_t;
typedef uint32_t keybag_state_t;
#define bad_keybag_handle ((keybag_handle_t)-1)
#define session_keybag_handle ((keybag_handle_t)0)
#define device_keybag_handle ((keybag_handle_t)0)
#define keybag_state_unlocked 0
#define keybag_state_locked 1
#define keybag_state_no_pin 2
#define keybag_state_been_unlocked 4
/* sizes of AppleKeyStoreDefs.h (private): our choice; aks.c wraps with key + 8 bytes */
#define APPLE_KEYSTORE_MAX_KEY_LEN 128
#define APPLE_KEYSTORE_MAX_ASYM_WRAPPED_KEY_LEN 128
typedef struct aks_ref_key *aks_ref_key_t;
/* Constants of AppleKeyStore that secd's sources name.  The key class numbers are our own choice (the Mac's are private); they are only compared and stored, never sent to Apple's clients. */
#ifndef AKS_OPENSSL	/* AKS_OPENSSL: host unit test of src/secd/aks.c, no CoreFoundation there */
#include <CoreFoundation/CoreFoundation.h>
#endif
enum { key_class_none = 0, key_class_ak = 6, key_class_ck = 7, key_class_dk = 8, key_class_aku = 9, key_class_cku = 10, key_class_dku = 11, key_class_akpu = 12, key_class_f = 13, key_class_last = 0x1f };
#ifndef AKS_OPENSSL
#define kAKSKeyOpEncrypt CFSTR("encrypt")
#define kAKSKeyOpEncrpyt CFSTR("encrypt")
#define kAKSKeyOpDecrypt CFSTR("decrypt")
#define kAKSKeyOpDelete CFSTR("delete")
#define kAKSKeyOpSign CFSTR("sign")
#define kAKSKeyOpAttest CFSTR("attest")
#define kAKSKeyOpComputeKey CFSTR("computekey")
#define kAKSKeyOpKEMDecapsulate CFSTR("kemdecapsulate")
#define kAKSKeyOpCompute CFSTR("compute")
#define kAKSKeyOpDefaultAcl CFSTR("defaultacl")
#define kAKSKeyDefaultOpAcl CFSTR("defaultacl")
#define kAKSKeyAcl CFSTR("acl")
#define kAKSKeyAclParamRequirePasscode CFSTR("requirepasscode")
#define kAppleKeyStoreLockStatusNotificationID "com.apple.mobile.keybagd.lock_status"
#endif

/* The calls of libaks that secd, SecAKSWrappers and the V7 item code make.  Prototypes follow their uses in Apple's sources; the key store behind them is ours (src/secd/aks.c). */
typedef int aks_return;
enum { kAKSReturnSuccess = 0, kAKSReturnError = (int)0xe00002bc, kAKSReturnBadArgument = (int)0xe00002c2, kAKSReturnNotReady = (int)0xe00002d8, kAKSReturnTimeout = (int)0xe00002d6,
	kAKSReturnNotFound = (int)0xe00002f0, kAKSReturnNoPermission = (int)0xe00002e2, kAKSReturnNotPrivileged = (int)0xe00002c1, kAKSReturnDecodeError = (int)0xe00002c9,
	kAKSReturnBadPassword = (int)0xe00002ee, kAKSReturnPolicyError = (int)0xe00002fa, kAKSReturnPolicyInvalid = (int)0xe00002fb, kAKSReturnInvalidPersona = (int)0xe00002fc,
	kAKSReturnInternalError = (int)0xe00002bd, kAKSReturnBadData = (int)0xe00002ca, kAKSReturnBusy = (int)0xe00002d5 };
typedef enum { key_type_sym = 1, key_type_asym_ec_p = 2, key_type_asym_ec_p256 = 2, key_type_asym_ec_p384 = 3 } aks_key_type_t;
typedef aks_key_type_t key_type_t;
typedef enum { kAppleKeyStoreDeviceBag = 0, kAppleKeyStoreBackupBag = 1, kAppleKeyStoreOTABackupBag = 2, kAppleKeyStoreAsymmetricBackupBag = 3 } keybag_type_t;
typedef enum { generation_noop = 0, generation_current = 1, generation_change_in_progress = 2 } generation_option_t;
typedef generation_option_t generation_t;
#define KEYBAG_DEVICE_ID 0
typedef struct aks_params *aks_params_t;
typedef enum { aks_params_key_acm_handle = 1, aks_params_key_external_data = 2, aks_params_key_access_groups = 3, aks_params_key_persona_uuid = 4 } aks_params_key_t;
struct backup_keypair { uint8_t public_key[97]; uint8_t private_key[48]; };

aks_return aks_get_lock_state(keybag_handle_t handle, keybag_state_t *state);
aks_return aks_lock_bag(keybag_handle_t handle);
aks_return aks_unlock_bag(keybag_handle_t handle, const void *passcode, int length);
aks_return aks_create_bag(const void *passcode, int length, keybag_type_t type, keybag_handle_t *handle);
aks_return aks_save_bag(keybag_handle_t handle, void **data, int *length);
aks_return aks_load_bag(const void *data, int length, keybag_handle_t *handle);
aks_return aks_unload_bag(keybag_handle_t handle);
aks_return aks_invalidate_bag(const void *data, int length);
aks_return aks_change_secret(keybag_handle_t handle, const void *old_passcode, int old_length, const void *new_passcode, int new_length, const void *a, int b, const void *c);
aks_return aks_get_bag_uuid(keybag_handle_t handle, uuid_t uuid);
aks_return aks_generation(keybag_handle_t handle, generation_option_t option, uint32_t *current_generation);
aks_return aks_assert_hold(keybag_handle_t handle, uint32_t type, uint64_t timeout);
aks_return aks_assert_drop(keybag_handle_t handle, uint32_t type);
aks_return aks_wrap_key(const void *key, int key_size, keyclass_t key_class, keybag_handle_t handle, void *wrapped_key, int *wrapped_key_size, keyclass_t *class_out);
aks_return aks_unwrap_key(const void *wrapped_key, int wrapped_key_size, keyclass_t key_class, keybag_handle_t handle, void *key, int *key_size);
aks_return aks_kc_backup_open_keybag(const uint8_t *backup_bag_data, size_t backup_bag_len, const uint8_t *secret, size_t secret_len, keybag_handle_t *backup_keybag, struct backup_keypair *backup_key);
aks_return aks_kc_backup_wrap_key(keybag_handle_t handle, const void *key, size_t key_size, uint8_t *wrapped_key, size_t *wrapped_key_size);
aks_return aks_kc_backup_unwrap_key(const struct backup_keypair *backup_key, const uint8_t *wrapped_key, size_t wrapped_key_size, uint8_t *key, size_t *key_size);
aks_return aks_kc_backup_get_uuid(keybag_handle_t handle, uuid_t uuid);

int aks_ref_key_create(keybag_handle_t keybag, keyclass_t key_class, aks_key_type_t type, const uint8_t *params, size_t params_len, aks_ref_key_t *handle);
int aks_ref_key_create_with_blob(keybag_handle_t keybag, const uint8_t *blob, size_t blob_len, aks_ref_key_t *handle);
int aks_ref_key_free(aks_ref_key_t *handle);
const uint8_t *aks_ref_key_get_blob(aks_ref_key_t handle, size_t *blob_len);
const uint8_t *aks_ref_key_get_external_data(aks_ref_key_t handle, size_t *len);
const uint8_t *aks_ref_key_get_public_key(aks_ref_key_t handle, size_t *len);
int aks_ref_key_encrypt(aks_ref_key_t handle, const uint8_t *params, size_t params_len, const void *in, size_t in_len, void **out, size_t *out_len);
int aks_ref_key_decrypt(aks_ref_key_t handle, const uint8_t *params, size_t params_len, const void *in, size_t in_len, void **out, size_t *out_len);
int aks_ref_key_wrap(aks_ref_key_t handle, const uint8_t *params, size_t params_len, const void *in, size_t in_len, void **out, size_t *out_len);
int aks_ref_key_unwrap(aks_ref_key_t handle, const uint8_t *params, size_t params_len, const void *in, size_t in_len, void **out, size_t *out_len);
int aks_ref_key_delete(aks_ref_key_t handle, const uint8_t *params, size_t params_len);
void aks_dealloc(void *p, size_t len);
aks_params_t aks_params_create(const uint8_t *der, size_t len);
int aks_params_free(aks_params_t *params);
int aks_params_set_data(aks_params_t params, aks_params_key_t key, const void *data, size_t len);
int aks_params_get_der(aks_params_t params, uint8_t **der, size_t *len);
int aks_operation_optional_params(const uint8_t *access_groups, size_t access_groups_len, const uint8_t *external_data, size_t external_data_len, const void *acm_handle, int acm_handle_len, void **params, size_t *params_len);
enum { system_keychain_handle = 1 };
