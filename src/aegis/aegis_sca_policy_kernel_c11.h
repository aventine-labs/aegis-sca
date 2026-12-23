/* ==========================================================================
 * AEGIS STAGE-2 C11 SHARED-MEMORY & SPSC HEADER (bin/aegisc v2.2.0)
 * Source File: aegis_sca_policy_kernel.aeg
 * ABI Schema SHA-256: ba47b5dd63733533a217de9f050c4356b13e6e607d288ac17577887f983d8c72
 * Strict Rule 6: Zero em-dashes and zero en-dashes.
 * ========================================================================== */

#ifndef AEGIS_C11_AEGIS_SCA_POLICY_KERNEL_H_INCLUDED
#define AEGIS_C11_AEGIS_SCA_POLICY_KERNEL_H_INCLUDED

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdlib.h>
#include <limits.h>
#ifndef __cplusplus
#include <stdatomic.h>
#endif

#define AEGIS_ABI_SCHEMA_HASH_AEGIS_SCA_POLICY_KERNEL "ba47b5dd63733533a217de9f050c4356b13e6e607d288ac17577887f983d8c72"

#ifndef AEGIS_C11_CHECKED_RUNTIME_GUARD
#define AEGIS_C11_CHECKED_RUNTIME_GUARD
static inline void aegis_c11_trap(void) { abort(); }
static inline int64_t aegis_c11_add_i64(int64_t a, int64_t b) {
    int64_t r = 0;
    if (__builtin_add_overflow(a, b, &r)) { aegis_c11_trap(); }
    return r;
}
static inline uint64_t aegis_c11_add_u64(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    if (__builtin_add_overflow(a, b, &r)) { aegis_c11_trap(); }
    return r;
}
static inline int64_t aegis_c11_sub_i64(int64_t a, int64_t b) {
    int64_t r = 0;
    if (__builtin_sub_overflow(a, b, &r)) { aegis_c11_trap(); }
    return r;
}
static inline uint64_t aegis_c11_sub_u64(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    if (__builtin_sub_overflow(a, b, &r)) { aegis_c11_trap(); }
    return r;
}
static inline int64_t aegis_c11_mul_i64(int64_t a, int64_t b) {
    int64_t r = 0;
    if (__builtin_mul_overflow(a, b, &r)) { aegis_c11_trap(); }
    return r;
}
static inline uint64_t aegis_c11_mul_u64(uint64_t a, uint64_t b) {
    uint64_t r = 0;
    if (__builtin_mul_overflow(a, b, &r)) { aegis_c11_trap(); }
    return r;
}
static inline int64_t aegis_c11_neg_i64(int64_t a) {
    int64_t r = 0;
    if (__builtin_sub_overflow((int64_t)0, a, &r)) { aegis_c11_trap(); }
    return r;
}
static inline int64_t aegis_c11_div_i64(int64_t a, int64_t b) {
    if (b == 0 || (a == INT64_MIN && b == -1)) { aegis_c11_trap(); }
    return a / b;
}
static inline uint64_t aegis_c11_div_u64(uint64_t a, uint64_t b) {
    if (b == 0ULL) { aegis_c11_trap(); }
    return a / b;
}
static inline int64_t aegis_c11_rem_i64(int64_t a, int64_t b) {
    if (b == 0 || (a == INT64_MIN && b == -1)) { aegis_c11_trap(); }
    return a % b;
}
static inline uint64_t aegis_c11_rem_u64(uint64_t a, uint64_t b) {
    if (b == 0ULL) { aegis_c11_trap(); }
    return a % b;
}
static inline int64_t aegis_c11_shl_i64_w(int64_t a, int64_t b, bool b_signed, uint64_t w) {
    if ((b_signed && b < 0) || (uint64_t)b >= w) { aegis_c11_trap(); }
    uint64_t r = (uint64_t)a << (unsigned int)b;
    if (w < 64ULL) { uint64_t m = (1ULL << (unsigned int)w) - 1ULL; r &= m; if (r & (1ULL << (unsigned int)(w - 1ULL))) { r |= ~m; } }
    return (int64_t)r;
}
static inline uint64_t aegis_c11_shl_u64_w(uint64_t a, uint64_t b, bool b_signed, uint64_t w) {
    if ((b_signed && (int64_t)b < 0) || b >= w) { aegis_c11_trap(); }
    uint64_t r = a << (unsigned int)b;
    return (w < 64ULL) ? (r & ((1ULL << (unsigned int)w) - 1ULL)) : r;
}
static inline int64_t aegis_c11_shr_i64_w(int64_t a, int64_t b, bool b_signed, uint64_t w) {
    if ((b_signed && b < 0) || (uint64_t)b >= w) { aegis_c11_trap(); }
    if (w < 64ULL) { uint64_t m = (1ULL << (unsigned int)w) - 1ULL; uint64_t u = ((uint64_t)a) & m; if (u & (1ULL << (unsigned int)(w - 1ULL))) { u |= ~m; } a = (int64_t)u; }
    return a >> (unsigned int)b;
}
static inline uint64_t aegis_c11_shr_u64_w(uint64_t a, uint64_t b, bool b_signed, uint64_t w) {
    if ((b_signed && (int64_t)b < 0) || b >= w) { aegis_c11_trap(); }
    if (w < 64ULL) { a &= ((1ULL << (unsigned int)w) - 1ULL); }
    return a >> (unsigned int)b;
}
static inline int64_t aegis_c11_shl_i64(int64_t a, int64_t b, bool b_signed) { return aegis_c11_shl_i64_w(a, b, b_signed, 64ULL); }
static inline uint64_t aegis_c11_shl_u64(uint64_t a, uint64_t b, bool b_signed) { return aegis_c11_shl_u64_w(a, b, b_signed, 64ULL); }
static inline int64_t aegis_c11_shr_i64(int64_t a, int64_t b, bool b_signed) { return aegis_c11_shr_i64_w(a, b, b_signed, 64ULL); }
static inline uint64_t aegis_c11_shr_u64(uint64_t a, uint64_t b, bool b_signed) { return aegis_c11_shr_u64_w(a, b, b_signed, 64ULL); }
static inline int64_t aegis_c11_cast_s(int64_t v, bool src_signed, int64_t smin, int64_t smax) {
    if (!src_signed) {
        if ((uint64_t)v > (uint64_t)smax) { aegis_c11_trap(); }
        return v;
    }
    if (v < smin || v > smax) { aegis_c11_trap(); }
    return v;
}
static inline uint64_t aegis_c11_cast_u(uint64_t v, bool src_signed, uint64_t umax) {
    if (src_signed && (int64_t)v < 0) { aegis_c11_trap(); }
    if (v > umax) { aegis_c11_trap(); }
    return v;
}
static inline int64_t aegis_c11_abs_i64(int64_t x) {
    if (x == INT64_MIN) { aegis_c11_trap(); }
    return x < 0 ? -x : x;
}
static inline int64_t aegis_c11_min_i64(int64_t a, int64_t b) { return a < b ? a : b; }
static inline int64_t aegis_c11_max_i64(int64_t a, int64_t b) { return a > b ? a : b; }
static inline int64_t aegis_c11_clamp_i64(int64_t x, int64_t lo, int64_t hi) {
    if (lo > hi) { aegis_c11_trap(); }
    return x < lo ? lo : (x > hi ? hi : x);
}
static inline uint32_t aegis_c11_rotl_u32(uint32_t x, uint32_t r) {
    unsigned int s = r & 31u;
    return s == 0u ? x : ((x << s) | (x >> (32u - s)));
}
static inline uint32_t aegis_c11_rotr_u32(uint32_t x, uint32_t r) {
    unsigned int s = r & 31u;
    return s == 0u ? x : ((x >> s) | (x << (32u - s)));
}
static inline uint64_t aegis_c11_rotl_u64(uint64_t x, uint64_t r) {
    unsigned int s = (unsigned int)(r & 63ULL);
    return s == 0u ? x : ((x << s) | (x >> (64u - s)));
}
static inline uint64_t aegis_c11_rotr_u64(uint64_t x, uint64_t r) {
    unsigned int s = (unsigned int)(r & 63ULL);
    return s == 0u ? x : ((x >> s) | (x << (64u - s)));
}
static inline uint64_t aegis_c11_commit_fnv1a_64(uint64_t u) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < 8; ++i) {
        h = (h ^ ((u >> (i * 8)) & 0xffULL)) * 0x100000001b3ULL;
    }
    return h;
}
static inline uint64_t aegis_c11_isqrt_u64(uint64_t n) {
    if (n < 2ULL) { return n; }
    uint64_t op = n, res = 0ULL, one = 1ULL << 62;
    while (one > op) { one >>= 2; }
    while (one != 0ULL) {
        if (op >= res + one) {
            op -= res + one;
            res = (res >> 1) + one;
        } else {
            res >>= 1;
        }
        one >>= 2;
    }
    return res;
}
#if defined(__SIZEOF_INT128__)
__extension__ typedef __int128 aegis_c11_i128;
static inline int64_t aegis_c11_mul_div_i64(int64_t a, int64_t b, int64_t d) {
    if (d == 0) { aegis_c11_trap(); }
    aegis_c11_i128 q = ((aegis_c11_i128)a * (aegis_c11_i128)b) / (aegis_c11_i128)d;
    if (q < (aegis_c11_i128)INT64_MIN || q > (aegis_c11_i128)INT64_MAX) { aegis_c11_trap(); }
    return (int64_t)q;
}
static inline int64_t aegis_c11_mul_div_round_i64(int64_t a, int64_t b, int64_t d) {
    if (d == 0) { aegis_c11_trap(); }
    aegis_c11_i128 prod = (aegis_c11_i128)a * (aegis_c11_i128)b;
    aegis_c11_i128 q = prod / (aegis_c11_i128)d;
    aegis_c11_i128 rem = prod % (aegis_c11_i128)d;
    aegis_c11_i128 abs_rem2 = (rem < 0 ? -rem : rem) * 2;
    aegis_c11_i128 abs_d = d < 0 ? -(aegis_c11_i128)d : (aegis_c11_i128)d;
    if (abs_rem2 >= abs_d) {
        if ((prod > 0 && d > 0) || (prod < 0 && d < 0)) {
            q += 1;
        } else if (prod != 0) {
            q -= 1;
        }
    }
    if (q < (aegis_c11_i128)INT64_MIN || q > (aegis_c11_i128)INT64_MAX) { aegis_c11_trap(); }
    return (int64_t)q;
}
#else
static inline int64_t aegis_c11_mul_div_i64(int64_t a, int64_t b, int64_t d) {
    return aegis_c11_div_i64(aegis_c11_mul_i64(a, b), d);
}
static inline int64_t aegis_c11_mul_div_round_i64(int64_t a, int64_t b, int64_t d) {
    return aegis_c11_div_i64(aegis_c11_mul_i64(a, b), d);
}
#endif
static inline uint64_t aegis_c11_assert_eq(int64_t a, int64_t b) {
    if (a != b) { aegis_c11_trap(); }
    return 1ULL;
}
static inline uint64_t aegis_c11_assert(bool cond) {
    if (!cond) { aegis_c11_trap(); }
    return 1ULL;
}
#endif /* AEGIS_C11_CHECKED_RUNTIME_GUARD */

#ifndef AEGIS_C11_CONST_SCA_ZERO
#define AEGIS_C11_CONST_SCA_ZERO ((int64_t)(0LL))
#endif
#ifndef AEGIS_C11_CONST_SCA_ONE
#define AEGIS_C11_CONST_SCA_ONE ((int64_t)(1LL))
#endif
#ifndef AEGIS_C11_CONST_SCA_TWO
#define AEGIS_C11_CONST_SCA_TWO ((int64_t)(2LL))
#endif
#ifndef AEGIS_C11_CONST_SCA_THREE
#define AEGIS_C11_CONST_SCA_THREE ((int64_t)(3LL))
#endif
#ifndef AEGIS_C11_CONST_SCA_HIGH_CVSS_TENTHS
#define AEGIS_C11_CONST_SCA_HIGH_CVSS_TENTHS ((int64_t)(70LL))
#endif
#ifndef AEGIS_C11_CONST_SCA_HIGH_EPSS_BPS
#define AEGIS_C11_CONST_SCA_HIGH_EPSS_BPS ((int64_t)(1000LL))
#endif
#ifndef AEGIS_C11_CONST_SCA_VERDICT_BLOCK
#define AEGIS_C11_CONST_SCA_VERDICT_BLOCK ((int64_t)(-9965LL))
#endif

#ifdef __cplusplus
#define AEGIS_C11_ALIGNAS(n) alignas(n)
#else
#define AEGIS_C11_ALIGNAS(n) _Alignas(n)
#endif

static inline int64_t aegis_sca_eval_policy_verdict(int64_t is_mal_or_kev, int64_t reachability_state, int64_t cvss_tenths, int64_t epss_bps) {
    (void)is_mal_or_kev;
    (void)reachability_state;
    (void)cvss_tenths;
    (void)epss_bps;
    if ((((int64_t)(is_mal_or_kev)) == ((int64_t)(AEGIS_C11_CONST_SCA_ONE)))) {
        return ((int64_t)(AEGIS_C11_CONST_SCA_VERDICT_BLOCK));
    }
    if ((((int64_t)(cvss_tenths)) <= ((int64_t)(AEGIS_C11_CONST_SCA_ZERO)))) {
        return ((int64_t)(AEGIS_C11_CONST_SCA_ZERO));
    }
    if ((((int64_t)(reachability_state)) == ((int64_t)(AEGIS_C11_CONST_SCA_THREE)))) {
        if (((((int64_t)(cvss_tenths)) >= ((int64_t)(AEGIS_C11_CONST_SCA_HIGH_CVSS_TENTHS))) || (((int64_t)(epss_bps)) >= ((int64_t)(AEGIS_C11_CONST_SCA_HIGH_EPSS_BPS))))) {
            return ((int64_t)(AEGIS_C11_CONST_SCA_THREE));
        }
        return ((int64_t)(AEGIS_C11_CONST_SCA_TWO));
    }
    if ((((int64_t)(reachability_state)) == ((int64_t)(AEGIS_C11_CONST_SCA_TWO)))) {
        return ((int64_t)(AEGIS_C11_CONST_SCA_TWO));
    }
    if ((((int64_t)(reachability_state)) == ((int64_t)(AEGIS_C11_CONST_SCA_ONE)))) {
        return ((int64_t)(AEGIS_C11_CONST_SCA_ONE));
    }
    return ((int64_t)(AEGIS_C11_CONST_SCA_TWO));
    return (int64_t)0;
}

#endif /* AEGIS_C11_AEGIS_SCA_POLICY_KERNEL_H_INCLUDED */
