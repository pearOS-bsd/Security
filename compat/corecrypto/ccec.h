#pragma once
typedef struct ccec_full_ctx *ccec_full_ctx_t;
typedef struct ccec_pub_ctx *ccec_pub_ctx_t;
typedef const struct ccec_cp *ccec_const_cp_t;
#include <stddef.h>
ccec_const_cp_t ccec_cp_256(void);
size_t ccec_export_pub_size_cp(ccec_const_cp_t cp);
