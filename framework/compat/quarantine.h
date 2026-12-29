/* libquarantine (closed header) as Security uses it; the exports are _qtn_file_* (dyld_info on macOS 26.7.2).  BSD-2-Clause. */
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct _qtn_file *qtn_file_t;
qtn_file_t _qtn_file_alloc(void);
void _qtn_file_free(qtn_file_t);
int _qtn_file_init_with_path(qtn_file_t, const char *);
int _qtn_file_init_with_fd(qtn_file_t, int);
int _qtn_file_init_with_mount_point(qtn_file_t, const char *);
int _qtn_file_apply_to_path(qtn_file_t, const char *);
int _qtn_file_apply_to_fd(qtn_file_t, int);
int _qtn_file_apply_to_mount_point(qtn_file_t, const char *);
uint32_t _qtn_file_get_flags(qtn_file_t);
int _qtn_file_set_flags(qtn_file_t, uint32_t);
const char *_qtn_error(int);
#ifdef __cplusplus
}
#endif
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_free _qtn_file_free
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_init_with_fd _qtn_file_init_with_fd
#define qtn_file_init_with_mount_point _qtn_file_init_with_mount_point
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_apply_to_fd _qtn_file_apply_to_fd
#define qtn_file_apply_to_mount_point _qtn_file_apply_to_mount_point
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_error _qtn_error
enum {
	QTN_NOT_QUARANTINED = -1,
	QTN_FLAG_SOFT = 0x0001, QTN_FLAG_SANDBOX = 0x0002, QTN_FLAG_HARD = 0x0004,
	QTN_FLAG_USER_APPROVED = 0x0040, QTN_FLAG_ASSESSMENT_OK = 0x0040,	/* unverified: the two bits are not checked against libquarantine */
	QTN_FLAG_TRANSLOCATE = 0x0080, QTN_FLAG_DO_NOT_TRANSLOCATE = 0x0100,
};
