#ifndef MREHS_API
#define MREHS_API
#endif

/*
 * teddy.c - minirehs 自带的 SIMD 多字面量预过滤内核 (零外部依赖).
 *
 * 两套互补的字面量扫描器, 由 mrehs_pf_scan 在运行期择优分发, 输出契约一致 (end, litID):
 *
 *  1) Teddy (主力, 见 build_teddy / teddy_scan_*): 真正的 Teddy 指纹算法. 取每条字面量
 *     前 M 个字节 (M=min(最短字面量, 4), 要求 >=2) 作"指纹", 把字面量分到 8 个桶, 用 PSHUFB
 *     (x86 SSSE3) / TBL (arm64 NEON) 对每 16 字节窗口的 lo/hi nibble 做并行成员查表, 一次
 *     得到 16 个起始位置各自"可能命中的桶位图". 仅在位图非零处做 ASCII 无关大小写的精确确认
 *     (confirm) 并产出命中. 跨块用"重叠非对齐读"取 M 个偏移向量按位与 (规避跨 lane 移位的进位易错点),
 *     正确性等价于标量逐位置查表.
 *
 *  2) Aho-Corasick + shufti (回退, 见 mrehs_pf_scan 的 ac 分支): 当 Teddy 不适用 (存在长度 1
 *     的字面量, M<2) 时使用. 复用 Go 侧构建的 AC 转移表, 根状态用 shufti 风格 SIMD 跳过.
 *
 * 跨架构: x86_64 走 SSE2 基线 + 运行期探测 SSSE3 (pshufb); arm64 走 NEON; 其它架构走标量孪生.
 * 各分支用 #if defined 架构宏自我隔离, 任意架构都能编译. 标量孪生 (teddy_scan_scalar /
 * skip_to_active 标量尾) 既是非 SIMD 架构的实现, 也是 SIMD 路径的差分参照.
 *
 * 正确性: 预过滤只产出候选 (允许假阳, 绝无假阴), 真伪由 Go 侧完整正则验证判定. Teddy 的指纹
 * 过滤是保守的 (匹配指纹才确认), 扫描时只折叠 ASCII A-Z 且 confirm 精确比对, 故与先小写
 * 整份输入再扫描的 AC 产出同一命中集合，同时避免为每个并发正文分配等长副本.
 *
 * 关键词: minirehs, prefilter, Teddy, fingerprint, SIMD, shufti, PSHUFB, NEON, Aho-Corasick
 */

#if defined(_MSC_VER)
#include <intrin.h>
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <emmintrin.h> /* SSE2 */
#define MREHS_X86 1
#if defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER)
#include <immintrin.h> /* SSSE3 intrinsics (pshufb) */
#define MREHS_X86_SSSE3 1
#endif
#elif defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define MREHS_ARM64 1
#endif

#define TEDDY_PLANES 2  /* 2 个 8-bit 桶平面 = 16 个桶: 仅占 12 个 NEON/XMM 寄存器, 零栈溢出! */
#define TEDDY_BUCKETS (TEDDY_PLANES * 8)
#define TEDDY_MAXM 4    /* 指纹最大长度 */
#define TEDDY_PREFIX2_WORDS 1024 /* 65536 个双字节前缀的精确位图 (8 KiB) */

typedef struct mrehs_pf {
    int32_t  *next;     /* AC: numStates * 256 转移表 */
    int32_t  *outOff;   /* AC: numStates + 1 输出偏移 */
    int32_t  *outFlat;  /* AC: 压平的命中 litID 列表 */
    int32_t   numStates;
    int32_t   numLit;
    int32_t   numLitWords;

    /* shufti 根跳过表 (AC 回退用). */
    uint8_t   loMask[16];
    uint8_t   hiMask[16];
    uint8_t   active[256];

    /* ---- Teddy ---- */
    int32_t   useTeddy;       /* 1 表示扫描走 Teddy, 否则走 AC */
    int32_t   avx2;         /* Immutable ISA selection, made when building the dictionary. */
    int32_t   teddyM;         /* 指纹长度 1..4 */
    uint8_t   tLo[TEDDY_PLANES][TEDDY_MAXM][16]; /* tLo[pl][m][nibble] = 平面 pl 第 m 指纹字节低半字节桶位图 */
    uint8_t   tHi[TEDDY_PLANES][TEDDY_MAXM][16];
    /*
     * nibble 指纹允许假阳。低熵输入 (如连续 'a') 可能让每个 lane 都进入
     * teddy_confirm，即使没有任何字面量以 "aa" 开头。这个精确双字节前缀位图
     * 在 confirm 前排除该退化路径；Teddy 仅在最短字面量 >=2 时启用，因此真
     * 命中的前两个字节必在位图中，过滤不会产生假阴。
     */
    uint64_t  prefix2[TEDDY_PREFIX2_WORDS];
    uint64_t  prefix3[TEDDY_PREFIX2_WORDS];
    uint8_t  *litBytes;       /* 拼接的字面量字节 (已小写) */
    int32_t  *litOff;         /* numLit+1 偏移; 第 j 条 = litBytes[litOff[j]..litOff[j+1]) */
    int32_t   bkOff[TEDDY_BUCKETS + 1]; /* 桶 -> bkLit 区间 */
    int32_t  *bkLit;          /* 按桶分组的字面量 id (长度 numLit) */
    /* Large rule sets need more selective confirmation than eight buckets.
     * Group literals by a hash of their first min(length,16) folded bytes;
     * collisions still pass through the complete exact comparison below. */
    uint64_t *confirmKeys;
    int32_t  *confirmHeads;   /* 0 = empty, otherwise litID + 1 */
    int32_t  *confirmNext;
    uint32_t  confirmMask;
    uint32_t  confirmLengths;
    uint32_t *triggerLengths; /* four-byte prefix -> possible confirmation lengths >=4 */
    uint32_t *prefixLengths; /* 1024 hashed two-byte prefixes, one length mask each */
} mrehs_pf;

#if defined(_MSC_VER) && !defined(__clang__)
#define TEDDY_TARGET(isa) __declspec(noinline)
static inline int teddy_ctz32(uint32_t v) { unsigned long n; _BitScanForward(&n,v); return (int)n; }
static inline int teddy_ctz64(uint64_t v) { unsigned long n; _BitScanForward64(&n,v); return (int)n; }
#else
#define TEDDY_TARGET(isa) __attribute__((target(isa)))
#define teddy_ctz32(v) __builtin_ctz(v)
#define teddy_ctz64(v) __builtin_ctzll(v)
#endif
static inline uint8_t ascii_lower_byte(uint8_t c) {
    if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') return (uint8_t)(c + ('a' - 'A'));
    return c;
}

static inline int ascii_equal_lower(const uint8_t *data, const uint8_t *lower, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (ascii_lower_byte(data[i]) != lower[i]) return 0;
    }
    return 1;
}

#if defined(MREHS_X86_SSSE3)
TEDDY_TARGET("ssse3")
static inline __m128i ascii_lower_ssse3(__m128i v) {
    __m128i afterA = _mm_cmpgt_epi8(v, _mm_set1_epi8('A' - 1));
    __m128i beforeZ = _mm_cmpgt_epi8(_mm_set1_epi8('Z' + 1), v);
    __m128i upper = _mm_and_si128(afterA, beforeZ);
    return _mm_or_si128(v, _mm_and_si128(upper, _mm_set1_epi8(0x20)));
}
#endif

#if defined(MREHS_ARM64)
static inline uint8x16_t ascii_lower_neon(uint8x16_t v) {
    uint8x16_t upper = vandq_u8(vcgeq_u8(v, vdupq_n_u8('A')),
                                vcleq_u8(v, vdupq_n_u8('Z')));
    return vorrq_u8(v, vandq_u8(upper, vdupq_n_u8(0x20)));
}
#endif

/* ---- AC 回退的 shufti 根跳过表 ---- */
static void build_shufti(mrehs_pf *pf) {
    memset(pf->loMask, 0, sizeof(pf->loMask));
    memset(pf->hiMask, 0, sizeof(pf->hiMask));
    memset(pf->active, 0, sizeof(pf->active));
    int bucket = 0;
    for (int c = 0; c < 256; c++) {
        if (pf->next[c] != 0) {
            pf->active[c] = 1;
            uint8_t bit = (uint8_t)(1u << (bucket & 7));
            pf->loMask[c & 0xf] |= bit;
            pf->hiMask[(c >> 4) & 0xf] |= bit;
            bucket++;
        }
    }
}

static inline uint64_t confirm_hash_byte(uint64_t h, uint8_t c) {
    return (h ^ c) * 1099511628211ull;
}

static inline uint64_t confirm_key(uint64_t h, unsigned length) {
    return h ^ ((uint64_t)length * 0x9e3779b97f4a7c15ull);
}

static inline uint32_t confirm_slot(uint64_t key, uint32_t mask) {
    return (uint32_t)(key ^ (key >> 32)) & mask;
}

static inline unsigned prefix_length_slot(uint8_t a, uint8_t b) {
    return ((unsigned)a * 131u + (unsigned)b) & 1023u;
}

static void build_confirm_index(mrehs_pf *pf, int filterLengths) {
    if (pf->numLit <= 256 || pf->numLit > (1 << 28)) return;
    uint32_t size = 1;
    while (size < (uint32_t)pf->numLit * 2u) size <<= 1;
    pf->confirmKeys = (uint64_t *)calloc(size, sizeof(uint64_t));
    pf->confirmHeads = (int32_t *)calloc(size, sizeof(int32_t));
    pf->confirmNext = (int32_t *)calloc((size_t)pf->numLit, sizeof(int32_t));
    if (!pf->confirmKeys || !pf->confirmHeads || !pf->confirmNext) {
        free(pf->confirmKeys); free(pf->confirmHeads); free(pf->confirmNext);
        pf->confirmKeys = NULL; pf->confirmHeads = NULL; pf->confirmNext = NULL;
        return; /* Keep the exact bucket-based confirmation on allocation failure. */
    }
    pf->confirmMask = size - 1;
    if (filterLengths) pf->prefixLengths = (uint32_t *)calloc(1024, sizeof(uint32_t));
    for (int32_t j = 0; j < pf->numLit; j++) {
        int32_t off = pf->litOff[j], length = pf->litOff[j + 1] - off;
        if (length > 16) length = 16;
        uint64_t hash = 14695981039346656037ull;
        for (int32_t k = 0; k < length; k++) hash = confirm_hash_byte(hash, pf->litBytes[off + k]);
        uint64_t key = confirm_key(hash, (unsigned)length);
        uint32_t slot = confirm_slot(key, pf->confirmMask);
        while (pf->confirmHeads[slot] && pf->confirmKeys[slot] != key)
            slot = (slot + 1) & pf->confirmMask;
        pf->confirmKeys[slot] = key;
        pf->confirmNext[j] = pf->confirmHeads[slot];
        pf->confirmHeads[slot] = j + 1;
        pf->confirmLengths |= 1u << length;
        if (pf->prefixLengths)
            pf->prefixLengths[prefix_length_slot(pf->litBytes[off], pf->litBytes[off + 1])] |= 1u << length;
    }
}

/* Independent of the fingerprint width. In a mixed dictionary a two-byte
 * literal sets M=2 for every rule. The four-byte table avoids rolling up to
 * sixteen FNV steps for unrelated longer literals sharing its first bytes.
 * Hash collisions union lengths; exact confirmation and event order are unchanged. */
#define TEDDY_TRIGGER_SLOTS 16384
static inline uint32_t teddy_trigger_slot(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    uint32_t key=(uint32_t)a | ((uint32_t)b<<8) | ((uint32_t)c<<16) | ((uint32_t)d<<24);
    return ((key ^ (key>>16)) * UINT32_C(2654435761)) >> 18;
}
static void teddy_prepare_triggers(mrehs_pf *pf) {
    if (!pf->confirmHeads || pf->triggerLengths) return;
    pf->triggerLengths=(uint32_t *)calloc(TEDDY_TRIGGER_SLOTS,sizeof(uint32_t));
    if (!pf->triggerLengths) return;
    for (int32_t j=0;j<pf->numLit;j++) {
        int32_t off=pf->litOff[j], n=pf->litOff[j+1]-off;
        if (n<4) continue;
        const uint8_t *s=pf->litBytes+off;
        pf->triggerLengths[teddy_trigger_slot(s[0],s[1],s[2],s[3])] |= 1u<<(n>16?16:n);
    }
}

/* ---- Teddy 构建 ---- */
/* 入参: litFlat 拼接字面量字节, litOff 长度 numLit+1 的偏移表. 成功置 useTeddy=1. */
static int teddy_has_ssse3(void) {
#if defined(MREHS_X86_SSSE3) && defined(_MSC_VER)
    int regs[4]; __cpuidex(regs, 1, 0); return (regs[2] & (1 << 9)) != 0;
#elif defined(MREHS_X86_SSSE3)
    return __builtin_cpu_supports("ssse3") != 0;
#else
    return 0;
#endif
}

static int teddy_has_avx2(void) {
#if defined(MREHS_X86_SSSE3) && defined(_MSC_VER)
    int regs[4];
    __cpuid(regs, 0);
    if (regs[0] < 7) return 0;
    __cpuidex(regs, 1, 0);
    if ((regs[2] & (3 << 27)) != (3 << 27) || (_xgetbv(0) & 6) != 6) return 0;
    __cpuidex(regs, 7, 0);
    return (regs[1] & (1 << 5)) != 0;
#elif defined(MREHS_X86_SSSE3)
    /* GCC and Clang's CPU dispatcher also checks OS XSAVE YMM state. */
    return __builtin_cpu_supports("avx2") != 0;
#else
    return 0;
#endif
}

static void build_teddy(mrehs_pf *pf, const uint8_t *litFlat, const int32_t *litOff,
                        int32_t numLit) {
    pf->useTeddy = 0;
    if (numLit <= 0) return;

    int32_t minLen = 0x7fffffff;
    for (int32_t j = 0; j < numLit; j++) {
        int32_t l = litOff[j + 1] - litOff[j];
        if (l < minLen) minLen = l;
    }
    int M = minLen;
    if (M > TEDDY_MAXM) M = TEDDY_MAXM;
    if (M < 2) return; /* 存在长度 1 字面量: 交 AC 回退 (Teddy 选择性太差) */

    int32_t total = litOff[numLit];
    pf->litBytes = (uint8_t *)malloc(total > 0 ? (size_t)total : 1);
    pf->litOff = (int32_t *)malloc((size_t)(numLit + 1) * sizeof(int32_t));
    pf->bkLit = (int32_t *)malloc((size_t)numLit * sizeof(int32_t));
    if (!pf->litBytes || !pf->litOff || !pf->bkLit) {
        free(pf->litBytes); free(pf->litOff); free(pf->bkLit);
        pf->litBytes = NULL; pf->litOff = NULL; pf->bkLit = NULL;
        return;
    }
    if (total > 0) memcpy(pf->litBytes, litFlat, (size_t)total);
    memcpy(pf->litOff, litOff, (size_t)(numLit + 1) * sizeof(int32_t));

    pf->teddyM = M;
    pf->avx2 = teddy_has_avx2();
    memset(pf->tLo, 0, sizeof(pf->tLo));
    memset(pf->tHi, 0, sizeof(pf->tHi));
    memset(pf->prefix2, 0, sizeof(pf->prefix2));
    memset(pf->prefix3, 0, sizeof(pf->prefix3));

    /* Prefix-affine bucket assignment: co-locates shared 2-byte prefixes in one bucket
     * instead of scattering them across all 8 nibble bitmaps via j % 8. */
    int32_t cnt[TEDDY_BUCKETS] = {0};
    for (int32_t j = 0; j < numLit; j++) {
        const uint8_t *p = pf->litBytes + litOff[j];
        int b = (int)((((uint32_t)p[0] * 31u) ^ ((uint32_t)p[1] * 17u)) & (uint32_t)(TEDDY_BUCKETS - 1));
        cnt[b]++;
    }
    pf->bkOff[0] = 0;
    for (int b = 0; b < TEDDY_BUCKETS; b++) pf->bkOff[b + 1] = pf->bkOff[b] + cnt[b];
    int32_t fill[TEDDY_BUCKETS];
    for (int b = 0; b < TEDDY_BUCKETS; b++) fill[b] = pf->bkOff[b];

    for (int32_t j = 0; j < numLit; j++) {
        const uint8_t *p = pf->litBytes + litOff[j];
        int b = (int)((((uint32_t)p[0] * 31u) ^ ((uint32_t)p[1] * 17u)) & (uint32_t)(TEDDY_BUCKETS - 1));
        pf->bkLit[fill[b]++] = j;
        uint16_t prefix = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
        pf->prefix2[prefix >> 6] |= (uint64_t)1u << (prefix & 63);
        if (M >= 3) {
            uint16_t h3 = (uint16_t)((((uint32_t)p[0] * 131u + (uint32_t)p[1]) * 131u + (uint32_t)p[2]) & 0xffffu);
            pf->prefix3[h3 >> 6] |= (uint64_t)1u << (h3 & 63);
        }
        int pl = b >> 3;
        uint8_t bit = (uint8_t)(1u << (b & 7));
        for (int m = 0; m < M; m++) {
            uint8_t by = p[m];
            pf->tLo[pl][m][by & 0xf] |= bit;
            pf->tHi[pl][m][(by >> 4) & 0xf] |= bit;
        }
    }
    pf->useTeddy = 1;
}

/* Teddy does not consult an AC table, including in its scalar CPU fallback.
 * Build it directly from literals instead of constructing and copying a dense
 * 256-way DFA which will never be scanned. NULL asks Go to use the AC fallback. */
MREHS_API mrehs_pf *mrehs_pf_new_teddy(int32_t numLit, const uint8_t *litFlat,
                            const int32_t *litOff, int32_t indexed) {
    if (numLit <= 0 || !litFlat || !litOff) return NULL;
    mrehs_pf *pf = (mrehs_pf *)calloc(1, sizeof(mrehs_pf));
    if (!pf) return NULL;
    pf->numLit = numLit;
    pf->numLitWords = (numLit + 63) / 64;
    build_teddy(pf, litFlat, litOff, numLit);
    if (!pf->useTeddy) { free(pf); return NULL; }
    if (indexed) build_confirm_index(pf, indexed > 1);
    return pf;
}

MREHS_API mrehs_pf *mrehs_pf_new(const int32_t *next, int32_t numStates,
                       const int32_t *outOff, const int32_t *outFlat,
                       int32_t outFlatLen, int32_t numLit,
                       const uint8_t *litFlat, const int32_t *litOff) {
    mrehs_pf *pf = (mrehs_pf *)calloc(1, sizeof(mrehs_pf));
    if (!pf) return NULL;
    pf->numStates = numStates;
    pf->numLit = numLit;
    pf->numLitWords = (numLit + 63) / 64;

    size_t nextBytes = (size_t)numStates * 256 * sizeof(int32_t);
    size_t offBytes = (size_t)(numStates + 1) * sizeof(int32_t);
    size_t flatBytes = (size_t)outFlatLen * sizeof(int32_t);

    pf->next = (int32_t *)malloc(nextBytes);
    pf->outOff = (int32_t *)malloc(offBytes);
    pf->outFlat = (int32_t *)malloc(flatBytes > 0 ? flatBytes : 1);
    if (!pf->next || !pf->outOff || !pf->outFlat) {
        free(pf->next); free(pf->outOff); free(pf->outFlat);
        free(pf);
        return NULL;
    }
    memcpy(pf->next, next, nextBytes);
    memcpy(pf->outOff, outOff, offBytes);
    if (flatBytes > 0) memcpy(pf->outFlat, outFlat, flatBytes);

    build_shufti(pf);
    if (litFlat != NULL && litOff != NULL) {
        build_teddy(pf, litFlat, litOff, numLit);
        if (pf->useTeddy) build_confirm_index(pf, 0);
    }
    return pf;
}

MREHS_API void mrehs_pf_free(mrehs_pf *pf) {
    if (!pf) return;
    free(pf->next);
    free(pf->outOff);
    free(pf->outFlat);
    free(pf->litBytes);
    free(pf->litOff);
    free(pf->bkLit);
    free(pf->confirmKeys);
    free(pf->confirmHeads);
    free(pf->confirmNext);
    free(pf->prefixLengths);
    free(pf->triggerLengths);
    free(pf);
}

/* confirm: 在位置 pos 对 bucketmap (32-bit, 4 planes) 中每个桶的字面量做 ASCII 无关大小写精确比较.
 * 返回新的 total (可能 > cap, 表示截断). */
static inline int32_t teddy_confirm(const mrehs_pf *pf, const uint8_t *data, size_t len,
                                    size_t pos, uint32_t bucketmap,
                                    int32_t *out, int32_t cap, int32_t total) {
    uint8_t prefix0 = ascii_lower_byte(data[pos]);
    uint8_t prefix1 = ascii_lower_byte(data[pos + 1]);
    uint16_t prefix = (uint16_t)(((uint16_t)prefix0 << 8) | prefix1);
    if ((pf->prefix2[prefix >> 6] & ((uint64_t)1u << (prefix & 63))) == 0) {
        return total;
    }
    if (pf->teddyM >= 3) {
        uint8_t prefix2b = ascii_lower_byte(data[pos + 2]);
        uint16_t h3 = (uint16_t)((((uint32_t)prefix0 * 131u + (uint32_t)prefix1) * 131u + (uint32_t)prefix2b) & 0xffffu);
        if ((pf->prefix3[h3 >> 6] & ((uint64_t)1u << (h3 & 63))) == 0) {
            return total;
        }
    }
    if (pf->confirmHeads) {
        uint64_t hash = 14695981039346656037ull;
        uint32_t lengths = pf->prefixLengths ? pf->prefixLengths[prefix_length_slot(prefix0, prefix1)] : pf->confirmLengths;
        size_t maxPrefix = len - pos;
        if (pf->triggerLengths && maxPrefix >= 4) {
            uint32_t slot=teddy_trigger_slot(prefix0,prefix1,ascii_lower_byte(data[pos+2]),ascii_lower_byte(data[pos+3]));
            lengths &= 15u | pf->triggerLengths[slot];
            if (!lengths) return total;
        }
        if (maxPrefix > 16) maxPrefix = 16;
        for (unsigned k = 1; k <= maxPrefix; k++) {
            hash = confirm_hash_byte(hash, ascii_lower_byte(data[pos + k - 1]));
            if (!(lengths & (1u << k))) continue;

            uint64_t key = confirm_key(hash, k);
            uint32_t slot = confirm_slot(key, pf->confirmMask);
            while (pf->confirmHeads[slot] && pf->confirmKeys[slot] != key)
                slot = (slot + 1) & pf->confirmMask;
            for (int32_t entry = pf->confirmHeads[slot]; entry; entry = pf->confirmNext[entry - 1]) {
                int32_t j = entry - 1, off = pf->litOff[j];
                int32_t length = pf->litOff[j + 1] - off;
                if (pos + (size_t)length <= len && ascii_equal_lower(data + pos, pf->litBytes + off, (size_t)length)) {
                    if (total < cap) { out[(size_t)total * 2] = (int32_t)(pos + (size_t)length); out[(size_t)total * 2 + 1] = j; }
                    total++;
                }
            }
            if (pf->prefixLengths && (lengths >> k) == 1u) break;
        }
        return total;
    }
    while (bucketmap) {
        int b = teddy_ctz32(bucketmap);
        bucketmap &= (bucketmap - 1u);
        int32_t s = pf->bkOff[b], e = pf->bkOff[b + 1];
        for (int32_t jj = s; jj < e; jj++) {
            int32_t j = pf->bkLit[jj];
            int32_t off = pf->litOff[j];
            const uint8_t *lp = pf->litBytes + off;
            if (lp[0] != prefix0 || lp[1] != prefix1) continue;
            int32_t l = pf->litOff[j + 1] - off;
            if (pos + (size_t)l <= len && ascii_equal_lower(data + pos + 2, lp + 2, (size_t)(l - 2))) {
                if (total < cap) {
                    out[(size_t)total * 2] = (int32_t)(pos + (size_t)l); /* end (exclusive) */
                    out[(size_t)total * 2 + 1] = j;                      /* litID == 字面量下标 */
                }
                total++;
            }
        }
    }
    return total;
}

static inline uint32_t teddy_scalar_mask_at(const mrehs_pf *pf, const uint8_t *data, size_t pos, int M) {
    uint8_t b0 = 0xff, b1 = 0xff;
    for (int m = 0; m < M; m++) {
        uint8_t by = ascii_lower_byte(data[pos + (size_t)m]);
        uint8_t lo = by & 0xf, hi = (by >> 4) & 0xf;
        b0 &= (uint8_t)(pf->tLo[0][m][lo] & pf->tHi[0][m][hi]);
        b1 &= (uint8_t)(pf->tLo[1][m][lo] & pf->tHi[1][m][hi]);
        if ((b0 | b1) == 0) return 0;
    }
    return (uint32_t)b0 | ((uint32_t)b1 << 8);
}

/* Teddy 标量孪生: 逐起始位置查表取 16-桶位图, 非零则确认. 全平台正确, 亦作 SIMD 差分参照. */
static int32_t teddy_scan_scalar(const mrehs_pf *pf, const uint8_t *data, size_t len,
                                 int32_t *out, int32_t cap) {
    int M = pf->teddyM;
    int32_t total = 0;
    if (len < (size_t)M) return 0;
    for (size_t pos = 0; pos + (size_t)M <= len; pos++) {
        uint32_t bm = teddy_scalar_mask_at(pf, data, pos, M);
        if (bm) total = teddy_confirm(pf, data, len, pos, bm, out, cap, total);
    }
    return total;
}

#if defined(MREHS_X86_SSSE3)
TEDDY_TARGET("ssse3")
static int32_t teddy_scan_ssse3(const mrehs_pf *pf, const uint8_t *data, size_t len,
                                int32_t *out, int32_t cap) {
    int M = pf->teddyM;
    int32_t total = 0;
    if (len < (size_t)M) return 0;
    __m128i loV[TEDDY_PLANES][TEDDY_MAXM], hiV[TEDDY_PLANES][TEDDY_MAXM];
    for (int pl = 0; pl < TEDDY_PLANES; pl++) {
        for (int m = 0; m < M; m++) {
            loV[pl][m] = _mm_loadu_si128((const __m128i *)pf->tLo[pl][m]);
            hiV[pl][m] = _mm_loadu_si128((const __m128i *)pf->tHi[pl][m]);
        }
    }
    __m128i lowNib = _mm_set1_epi8(0x0f);
    __m128i zero = _mm_setzero_si128();
    __m128i ones = _mm_set1_epi8((char)0xff);

    size_t i = 0;
    while (i + 16 + (size_t)(M - 1) <= len) {
        __m128i c0 = ones, c1 = ones;
        for (int m = 0; m < M; m++) {
            __m128i v = ascii_lower_ssse3(_mm_loadu_si128((const __m128i *)(data + i + (size_t)m)));
            __m128i lo = _mm_and_si128(v, lowNib);
            __m128i hi = _mm_and_si128(_mm_srli_epi16(v, 4), lowNib);
            c0 = _mm_and_si128(c0, _mm_and_si128(_mm_shuffle_epi8(loV[0][m], lo), _mm_shuffle_epi8(hiV[0][m], hi)));
            c1 = _mm_and_si128(c1, _mm_and_si128(_mm_shuffle_epi8(loV[1][m], lo), _mm_shuffle_epi8(hiV[1][m], hi)));
        }
        __m128i any = _mm_or_si128(c0, c1);
        int active = (~_mm_movemask_epi8(_mm_cmpeq_epi8(any, zero))) & 0xffff;
        if (active) {
            uint8_t b0[16], b1[16];
            _mm_storeu_si128((__m128i *)b0, c0);
            _mm_storeu_si128((__m128i *)b1, c1);
            while (active) {
                int k = teddy_ctz32((unsigned)active);
                active &= active - 1;
                uint32_t bm = (uint32_t)b0[k] | ((uint32_t)b1[k] << 8);
                total = teddy_confirm(pf, data, len, i + (size_t)k, bm, out, cap, total);
            }
        }
        i += 16;
    }
    for (; i + (size_t)M <= len; i++) {
        uint32_t bm = teddy_scalar_mask_at(pf, data, i, M);
        if (bm) total = teddy_confirm(pf, data, len, i, bm, out, cap, total);
    }
    return total;
}

TEDDY_TARGET("avx2")
static inline __m256i ascii_lower_avx2(__m256i v) {
    __m256i upper = _mm256_and_si256(_mm256_cmpgt_epi8(v, _mm256_set1_epi8('A' - 1)),
                                      _mm256_cmpgt_epi8(_mm256_set1_epi8('Z' + 1), v));
    return _mm256_or_si256(v, _mm256_and_si256(upper, _mm256_set1_epi8(0x20)));
}

/* Overlapping loads make the two independent PSHUFB lanes see the correct
 * next M-1 bytes even for candidates at positions 15 and 31. */
TEDDY_TARGET("avx2")
static int32_t teddy_scan_avx2(const mrehs_pf *pf, const uint8_t *data, size_t len,
                                int32_t *out, int32_t cap) {
    int M = pf->teddyM;
    int32_t total = 0;
    if (len < (size_t)M) return 0;
    __m256i loV[TEDDY_PLANES][TEDDY_MAXM], hiV[TEDDY_PLANES][TEDDY_MAXM];
    for (int pl = 0; pl < TEDDY_PLANES; pl++) {
        for (int m = 0; m < M; m++) {
            loV[pl][m] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)pf->tLo[pl][m]));
            hiV[pl][m] = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)pf->tHi[pl][m]));
        }
    }
    __m256i lowNib = _mm256_set1_epi8(0x0f);
    __m256i zero = _mm256_setzero_si256();
    __m256i ones = _mm256_set1_epi8((char)0xff);

    size_t i = 0;
    while (i + 32 + (size_t)(M - 1) <= len) {
        __m256i c0 = ones, c1 = ones;
        for (int m = 0; m < M; m++) {
            __m256i v = ascii_lower_avx2(_mm256_loadu_si256((const __m256i *)(data + i + (size_t)m)));
            __m256i lo = _mm256_and_si256(v, lowNib);
            __m256i hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), lowNib);
            c0 = _mm256_and_si256(c0, _mm256_and_si256(_mm256_shuffle_epi8(loV[0][m], lo), _mm256_shuffle_epi8(hiV[0][m], hi)));
            c1 = _mm256_and_si256(c1, _mm256_and_si256(_mm256_shuffle_epi8(loV[1][m], lo), _mm256_shuffle_epi8(hiV[1][m], hi)));
        }
        __m256i any = _mm256_or_si256(c0, c1);
        uint32_t active = ~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(any, zero));
        if (active) {
            uint8_t b0[32], b1[32];
            _mm256_storeu_si256((__m256i *)b0, c0);
            _mm256_storeu_si256((__m256i *)b1, c1);
            while (active) {
                int k = teddy_ctz32((unsigned)active);
                active &= active - 1;
                uint32_t bm = (uint32_t)b0[k] | ((uint32_t)b1[k] << 8);
                total = teddy_confirm(pf, data, len, i + (size_t)k, bm, out, cap, total);
            }
        }
        i += 32;
    }
    for (; i + (size_t)M <= len; i++) {
        uint32_t bm = teddy_scalar_mask_at(pf, data, i, M);
        if (bm) total = teddy_confirm(pf, data, len, i, bm, out, cap, total);
    }
    return total;
}
#endif

#if defined(MREHS_ARM64)
static int32_t teddy_scan_neon(const mrehs_pf *pf, const uint8_t *data, size_t len,
                               int32_t *out, int32_t cap) {
    int M = pf->teddyM;
    int32_t total = 0;
    if (len < (size_t)M) return 0;
    uint8x16_t loV[TEDDY_PLANES][TEDDY_MAXM], hiV[TEDDY_PLANES][TEDDY_MAXM];
    for (int pl = 0; pl < TEDDY_PLANES; pl++) {
        for (int m = 0; m < M; m++) {
            loV[pl][m] = vld1q_u8(pf->tLo[pl][m]);
            hiV[pl][m] = vld1q_u8(pf->tHi[pl][m]);
        }
    }
    uint8x16_t lowNib = vdupq_n_u8(0x0f);

    size_t i = 0;
    if (i + 32 <= len) {
        /* Sliding-window register load: 1 load + 1 lowercase + 1 nibble split per 16 bytes! */
        uint8x16_t curV = ascii_lower_neon(vld1q_u8(data));
        uint8x16_t curLo = vandq_u8(curV, lowNib);
        uint8x16_t curHi = vandq_u8(vshrq_n_u8(curV, 4), lowNib);
        while (i + 32 <= len) {
            uint8x16_t nxtV = ascii_lower_neon(vld1q_u8(data + i + 16));
            uint8x16_t nxtLo = vandq_u8(nxtV, lowNib);
            uint8x16_t nxtHi = vandq_u8(vshrq_n_u8(nxtV, 4), lowNib);

            uint8x16_t c0 = vandq_u8(vqtbl1q_u8(loV[0][0], curLo), vqtbl1q_u8(hiV[0][0], curHi));
            uint8x16_t c1 = vandq_u8(vqtbl1q_u8(loV[1][0], curLo), vqtbl1q_u8(hiV[1][0], curHi));

            uint8x16_t lo1 = vextq_u8(curLo, nxtLo, 1);
            uint8x16_t hi1 = vextq_u8(curHi, nxtHi, 1);
            c0 = vandq_u8(c0, vandq_u8(vqtbl1q_u8(loV[0][1], lo1), vqtbl1q_u8(hiV[0][1], hi1)));
            c1 = vandq_u8(c1, vandq_u8(vqtbl1q_u8(loV[1][1], lo1), vqtbl1q_u8(hiV[1][1], hi1)));

            if (M >= 3) {
                uint8x16_t lo2 = vextq_u8(curLo, nxtLo, 2);
                uint8x16_t hi2 = vextq_u8(curHi, nxtHi, 2);
                c0 = vandq_u8(c0, vandq_u8(vqtbl1q_u8(loV[0][2], lo2), vqtbl1q_u8(hiV[0][2], hi2)));
                c1 = vandq_u8(c1, vandq_u8(vqtbl1q_u8(loV[1][2], lo2), vqtbl1q_u8(hiV[1][2], hi2)));
            }
            if (M >= 4) {
                uint8x16_t lo3 = vextq_u8(curLo, nxtLo, 3);
                uint8x16_t hi3 = vextq_u8(curHi, nxtHi, 3);
                c0 = vandq_u8(c0, vandq_u8(vqtbl1q_u8(loV[0][3], lo3), vqtbl1q_u8(hiV[0][3], hi3)));
                c1 = vandq_u8(c1, vandq_u8(vqtbl1q_u8(loV[1][3], lo3), vqtbl1q_u8(hiV[1][3], hi3)));
            }

            uint8x16_t any = vorrq_u8(c0, c1);
            if (vmaxvq_u8(any) != 0) {
                uint64x2_t a64 = vreinterpretq_u64_u8(any);
                uint64_t loAny = vgetq_lane_u64(a64, 0);
                if (loAny) {
                    uint64_t p0 = vgetq_lane_u64(vreinterpretq_u64_u8(c0), 0);
                    uint64_t p1 = vgetq_lane_u64(vreinterpretq_u64_u8(c1), 0);
                    while (loAny) {
                        int shift = teddy_ctz64(loAny) & ~7;
                        uint32_t bm = (uint32_t)((p0 >> shift) & 0xffu) |
                                      ((uint32_t)((p1 >> shift) & 0xffu) << 8);
                        total = teddy_confirm(pf, data, len, i + (size_t)(shift >> 3), bm, out, cap, total);
                        loAny &= ~((uint64_t)0xffu << shift);
                    }
                }
                uint64_t hiAny = vgetq_lane_u64(a64, 1);
                if (hiAny) {
                    uint64_t p0 = vgetq_lane_u64(vreinterpretq_u64_u8(c0), 1);
                    uint64_t p1 = vgetq_lane_u64(vreinterpretq_u64_u8(c1), 1);
                    while (hiAny) {
                        int shift = teddy_ctz64(hiAny) & ~7;
                        uint32_t bm = (uint32_t)((p0 >> shift) & 0xffu) |
                                      ((uint32_t)((p1 >> shift) & 0xffu) << 8);
                        total = teddy_confirm(pf, data, len, i + 8u + (size_t)(shift >> 3), bm, out, cap, total);
                        hiAny &= ~((uint64_t)0xffu << shift);
                    }
                }
            }
            curLo = nxtLo;
            curHi = nxtHi;
            i += 16;
        }
    }
    for (; i + (size_t)M <= len; i++) {
        uint32_t bm = teddy_scalar_mask_at(pf, data, i, M);
        if (bm) total = teddy_confirm(pf, data, len, i, bm, out, cap, total);
    }
    return total;
}
#endif

/* Teddy 运行期分发: SSSE3 / NEON / 标量孪生. */
static inline int32_t teddy_scan(const mrehs_pf *pf, const uint8_t *data, size_t len,
                                 int32_t *out, int32_t cap) {
#if defined(MREHS_X86_SSSE3)
    if (pf->avx2) return teddy_scan_avx2(pf, data, len, out, cap);
    if (teddy_has_ssse3()) {
        return teddy_scan_ssse3(pf, data, len, out, cap);
    }
    return teddy_scan_scalar(pf, data, len, out, cap);
#elif defined(MREHS_ARM64)
    return teddy_scan_neon(pf, data, len, out, cap);
#else
    return teddy_scan_scalar(pf, data, len, out, cap);
#endif
}

/* ---- AC 回退: 根状态 shufti SIMD 跳过 ---- */
#if defined(MREHS_X86_SSSE3)
TEDDY_TARGET("ssse3")
static size_t skip_to_active_ssse3(const mrehs_pf *pf, const uint8_t *data,
                                   size_t i, size_t len) {
    __m128i loV = _mm_loadu_si128((const __m128i *)pf->loMask);
    __m128i hiV = _mm_loadu_si128((const __m128i *)pf->hiMask);
    __m128i lowNibMask = _mm_set1_epi8(0x0f);
    __m128i zero = _mm_setzero_si128();
    while (i + 16 <= len) {
        __m128i v = ascii_lower_ssse3(_mm_loadu_si128((const __m128i *)(data + i)));
        __m128i lo = _mm_and_si128(v, lowNibMask);
        __m128i hi = _mm_and_si128(_mm_srli_epi16(v, 4), lowNibMask);
        __m128i a = _mm_shuffle_epi8(loV, lo);
        __m128i b = _mm_shuffle_epi8(hiV, hi);
        __m128i r = _mm_and_si128(a, b);
        __m128i eqz = _mm_cmpeq_epi8(r, zero);
        int mask = _mm_movemask_epi8(eqz);
        if (mask != 0xffff) {
            for (int k = 0; k < 16; k++) {
                if (pf->active[ascii_lower_byte(data[i + k])]) return i + k;
            }
        }
        i += 16;
    }
    while (i < len) {
        if (pf->active[ascii_lower_byte(data[i])]) return i;
        i++;
    }
    return len;
}
#endif

static inline size_t skip_to_active(const mrehs_pf *pf, const uint8_t *data,
                                    size_t i, size_t len) {
#if defined(MREHS_X86_SSSE3)
    if (teddy_has_ssse3()) {
        return skip_to_active_ssse3(pf, data, i, len);
    }
    while (i < len) {
        if (pf->active[ascii_lower_byte(data[i])]) return i;
        i++;
    }
    return len;
#elif defined(MREHS_X86)
    while (i < len) {
        if (pf->active[ascii_lower_byte(data[i])]) return i;
        i++;
    }
    return len;
#elif defined(MREHS_ARM64)
    uint8x16_t loV = vld1q_u8(pf->loMask);
    uint8x16_t hiV = vld1q_u8(pf->hiMask);
    uint8x16_t lowNib = vdupq_n_u8(0x0f);
    while (i + 16 <= len) {
        uint8x16_t v = ascii_lower_neon(vld1q_u8(data + i));
        uint8x16_t lo = vandq_u8(v, lowNib);
        uint8x16_t hi = vandq_u8(vshrq_n_u8(v, 4), lowNib);
        uint8x16_t a = vqtbl1q_u8(loV, lo);
        uint8x16_t b = vqtbl1q_u8(hiV, hi);
        uint8x16_t r = vandq_u8(a, b);
        if (vmaxvq_u8(r) != 0) {
            for (int k = 0; k < 16; k++) {
                if (pf->active[ascii_lower_byte(data[i + k])]) return i + k;
            }
        }
        i += 16;
    }
#endif
    while (i < len) {
        if (pf->active[ascii_lower_byte(data[i])]) return i;
        i++;
    }
    return len;
}

static int32_t ac_scan(const mrehs_pf *pf, const uint8_t *data, size_t len,
                       int32_t *outPairs, int32_t capPairs) {
    const int32_t *next = pf->next;
    const int32_t *outOff = pf->outOff;
    const int32_t *outFlat = pf->outFlat;
    int32_t state = 0;
    int32_t total = 0;
    size_t i = 0;
    while (i < len) {
        if (state == 0) {
            i = skip_to_active(pf, data, i, len);
            if (i >= len) break;
        }
        state = next[(state << 8) | ascii_lower_byte(data[i])];
        int32_t off = outOff[state];
        int32_t end = outOff[state + 1];
        for (; off < end; off++) {
            if (total < capPairs) {
                outPairs[(size_t)total * 2] = (int32_t)(i + 1);
                outPairs[(size_t)total * 2 + 1] = outFlat[off];
            }
            total++;
        }
        i++;
    }
    return total;
}

/*
 * 扫描 data, 把每个字面量命中作为 (end, litID) 对写入 outPairs (容量 capPairs 对).
 * 返回命中总对数 (可能 > capPairs, 表示截断, 调用方扩容重扫). Teddy 适用则走 Teddy, 否则 AC.
 */
MREHS_API int32_t mrehs_pf_scan(const mrehs_pf *pf, const uint8_t *data, size_t len,
                      int32_t *outPairs, int32_t capPairs) {
    if (pf->useTeddy) {
        return teddy_scan(pf, data, len, outPairs, capPairs);
    }
    return ac_scan(pf, data, len, outPairs, capPairs);
}

/* 强制走标量孪生 (Teddy 标量 / AC). 供差分测试对照 SIMD 分发结果, 二者命中集合必须逐项一致. */
MREHS_API int32_t mrehs_pf_scan_scalar(const mrehs_pf *pf, const uint8_t *data, size_t len,
                             int32_t *outPairs, int32_t capPairs) {
    if (pf->useTeddy) {
        return teddy_scan_scalar(pf, data, len, outPairs, capPairs);
    }
    return ac_scan(pf, data, len, outPairs, capPairs);
}

/* 可观测: 报告是否启用 Teddy 及指纹长度 (供测试/日志). */
MREHS_API int32_t mrehs_pf_use_teddy(const mrehs_pf *pf) { return pf->useTeddy; }
MREHS_API int32_t mrehs_pf_teddy_m(const mrehs_pf *pf) { return pf->teddyM; }
MREHS_API int32_t mrehs_pf_indexed_confirm(const mrehs_pf *pf) { return pf->confirmHeads != NULL; }
