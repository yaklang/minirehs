/*
 * mvscan.c - mvscan 纯 C99 运行期内核 (AMALGAMATION 单文件发行, 自动生成, 请勿手改).
 *
 * 本文件由 common/minirehs/tools/amalgamate 从下列源拼接而成 (source of truth):
 *   native/mvscan/mvscan.c   (内核主体)
 *   native/mvscan/mvscan_run.inc            (位并行递推体, 以两套 ROW_* 宏 #include 两次)
 *   native/mvscan/mvscan_run_anchored.inc   (锚定式递推体, 以两套 ROW_* 宏 #include 两次)
 * 公共 API 头随附 mvscan.h (与 native/mvscan/mvscan.h 逐字一致).
 *
 * 用法: 宿主工程仅需此 mvscan.c + mvscan.h 两个文件, 任意 C99 编译器一条命令即可编译,
 * 无需 CMake / 第三方库. 若需修改, 请改 native/mvscan/ 源后重新生成 (有漂移护栏测试).
 *
 * 关键词: mvscan, amalgamation, single file, pure C99, drop-in
 */
/*
 * mvscan.c - mvscan 纯 C99 运行期内核 (标量基线档).
 *
 * 职责: 解析平台无关小端 blob -> rune 级 Glushkov 位并行 NFA; 执行存在性扫描
 * (per-pattern existsIn + 合并 always-on scanExist). 与 Go 参考执行器逐位一致.
 *
 * 平台 / CPU 无关 (见 IMPL 第 8/9 节):
 *   - 纯 C99, 只用 <stdint.h><stddef.h><stdlib.h><string.h>; 不碰 OS API / 线程 / dlopen.
 *   - blob 显式小端解码, 任意字节序架构正确; 解析期拷入对齐内存, 无对齐假设.
 *   - 当前为标量执行 (任意架构可编可跑). SIMD 加速档 (M3) 以函数指针分发叠加, 配标量孪生.
 *
 * 正确性基准: Go 侧 mvs_exec.go (existsIn) 与 mvs_merged.go (scanExist) 为可执行规格,
 * 由差分测试 (随机任意字节 + 真实流量) 逐位对照. rune 解码严格复刻 Go unicode/utf8.DecodeRune.
 *
 * 关键词: mvscan, bit-parallel NFA, Glushkov, utf8 decode, RuneError, alphabet compression
 */

#include "mvscan.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* M3: SIMD 加速档. x86_64 用 SSE2 (ABI 基线必有), arm64 用 NEON.
 * 更高指令集必须放在独立的 target 函数里并经运行期 CPU 探测后调用；不能根据
 * __AVX2__ 替换本翻译单元的基线路径，否则用 -mavx2 构建的产物会在旧 CPU 上 SIGILL. */
#if defined(__x86_64__) || defined(_M_X64)
#include <emmintrin.h>
#define MVS_SSE2 1
#elif defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define MVS_NEON 1
#endif

/* ---- ctz64: 取最低置位下标 (跨编译器). ---- */
#if defined(_MSC_VER)
#include <intrin.h>
static inline int mvs_ctz64(uint64_t x) {
    unsigned long idx;
#if defined(_M_X64) || defined(_M_ARM64)
    _BitScanForward64(&idx, x);
    return (int)idx;
#else
    if ((uint32_t)x) { _BitScanForward(&idx, (uint32_t)x); return (int)idx; }
    _BitScanForward(&idx, (uint32_t)(x >> 32)); return (int)idx + 32;
#endif
}
#elif defined(__GNUC__) || defined(__clang__)
static inline int mvs_ctz64(uint64_t x) { return __builtin_ctzll(x); }
#else
static inline int mvs_ctz64(uint64_t x) {
    int n = 0;
    while ((x & 1ull) == 0) { x >>= 1; n++; }
    return n;
}
#endif

/* ---- 小端读取 helper (与机器字节序无关). ---- */
static inline uint32_t le_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline int32_t le_i32(const uint8_t *p) { return (int32_t)le_u32(p); }
static inline uint64_t le_u64(const uint8_t *p) {
    return (uint64_t)le_u32(p) | ((uint64_t)le_u32(p + 4) << 32);
}

/* ====================================================================
 * UTF-8 解码: 严格复刻 Go 标准库 unicode/utf8.DecodeRune.
 * 非法编码返回 (RuneError=0xFFFD, size=1); 与 Go regexp 逐 rune 语义一致.
 * 表 (first / acceptRanges) 取自 Go 源码, 逐字节移植.
 * ==================================================================== */

#define MVS_RUNE_ERROR 0xFFFD
#define MVS_MAX_RUNE 0x10FFFF

#define MVS_LOCB 0x80
#define MVS_HICB 0xBF

/* first[b]: 高 nibble 是 acceptRanges 下标或 F (单字节特例), 低 nibble 是长度 / 状态. */
static const uint8_t mvs_utf8_first[256] = {
    /* 0x00-0x7F: ASCII (as=0xF0) */
    0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,
    0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,
    0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,
    0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,
    0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,
    0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,
    0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,
    0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,0xF0,
    /* 0x80-0xBF: 连续字节作为首字节 -> 非法 (xx=0xF1) */
    0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,
    0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,
    0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,
    0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,
    /* 0xC0-0xDF: 2 字节 (0xC0,0xC1 非法) */
    0xF1,0xF1,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
    /* 0xE0-0xEF: 3 字节 (s2=0x13,s3=0x03,s4=0x23) */
    0x13,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x23,0x03,0x03,
    /* 0xF0-0xFF: 4 字节 (s5=0x34,s6=0x04,s7=0x44) 其余非法 */
    0x34,0x04,0x04,0x04,0x44,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,0xF1,
};

/* acceptRanges[i] = {lo, hi}: 第二字节的合法范围. */
static const uint8_t mvs_accept_lo[5] = { MVS_LOCB, 0xA0, MVS_LOCB, 0x90, MVS_LOCB };
static const uint8_t mvs_accept_hi[5] = { MVS_HICB, MVS_HICB, 0x9F, MVS_HICB, 0x8F };

/* mvs_decode_rune 解码 p[0..len) 的首个 rune, 写入 *rOut, 返回字节长度 (>=1). */
static inline int mvs_decode_rune(const uint8_t *p, size_t len, int32_t *rOut) {
    if (len < 1) { *rOut = MVS_RUNE_ERROR; return 0; }
    uint8_t p0 = p[0];
    uint8_t x = mvs_utf8_first[p0];
    if (x >= 0xF0) { /* as(ASCII) 或 xx(非法): 单字节 */
        /* x==0xF0 -> ASCII, 返回 p0; x==0xF1 -> 非法, 返回 RuneError. */
        if (x == 0xF0) { *rOut = (int32_t)p0; return 1; }
        *rOut = MVS_RUNE_ERROR; return 1;
    }
    int sz = (int)(x & 7);
    int ai = (int)(x >> 4);
    uint8_t accLo = mvs_accept_lo[ai];
    uint8_t accHi = mvs_accept_hi[ai];
    if ((int)len < sz) { *rOut = MVS_RUNE_ERROR; return 1; }
    uint8_t b1 = p[1];
    if (b1 < accLo || accHi < b1) { *rOut = MVS_RUNE_ERROR; return 1; }
    if (sz <= 2) {
        *rOut = ((int32_t)(p0 & 0x1F) << 6) | (int32_t)(b1 & 0x3F);
        return 2;
    }
    uint8_t b2 = p[2];
    if (b2 < MVS_LOCB || MVS_HICB < b2) { *rOut = MVS_RUNE_ERROR; return 1; }
    if (sz <= 3) {
        *rOut = ((int32_t)(p0 & 0x0F) << 12) | ((int32_t)(b1 & 0x3F) << 6) |
                (int32_t)(b2 & 0x3F);
        return 3;
    }
    uint8_t b3 = p[3];
    if (b3 < MVS_LOCB || MVS_HICB < b3) { *rOut = MVS_RUNE_ERROR; return 1; }
    *rOut = ((int32_t)(p0 & 0x07) << 18) | ((int32_t)(b1 & 0x3F) << 12) |
            ((int32_t)(b2 & 0x3F) << 6) | (int32_t)(b3 & 0x3F);
    return 4;
}

/* ====================================================================
 * NFA 结构 (从 blob 解析, 拥有对齐内存). per-pattern 与 merged 共用一个结构:
 * per-pattern 把 firstUnanchored/firstAnchored 由 anchoredStart 分桶填充, posPat 不使用;
 * merged 用全局 posPat 把命中位置映射到成员 idx.
 * ==================================================================== */
typedef struct {
    int32_t npos;
    int32_t nword;
    int32_t nsym;
    int     hasAnchored;       /* 是否有锚定 first (输入起点才注入) */
    int     unanchoredEmpty;   /* firstUnanchored 全零 (可提前停的判据) */

    uint64_t *firstUnanchored; /* [nword] */
    uint64_t *firstAnchored;   /* [nword] */
    uint64_t *lastAny;         /* [nword] */
    uint64_t *lastEnd;         /* [nword] */
    uint64_t *follow;          /* [npos*nword] */
    uint32_t *followOff;       /* CSR row offsets, NULL for dense follow. */
    uint8_t *followCol;        /* word index for each retained word */
    uint64_t *reach;           /* [nsym*nword] */

    int32_t *cuts;             /* [nsym+1] */
    int32_t *asciiSym;         /* [128] */
    int32_t *posPat;           /* [npos] */
    void *baseArena;           /* Owns the nine base arrays above; extensions own theirs. */

    /* ---- LimEx 多字扩展 (v3 blob, merged NFA). ---- */
    int       hasLimEx;
    uint64_t *chainTarget;     /* [nword], 链边目标位 */
    uint64_t *excMask;         /* [nword], 含异常后继的源位置 */
    uint64_t *excFollow;       /* [npos*nword], 已移除 p->p+1 链边 */

    /* ---- 断言扩展 (hasAssert, v2 blob). 对应 Go condFirst/condFollow/condAccept. ---- */
    int      hasAssert;        /* flags bit1: 是否含零宽断言 guard */
    /* LimEx 链/异常拆分 (单字 nword==1 快路径, 对应 Go chainTarget1/excMask1/excFollow1). */
    uint64_t chainTarget1;     /* 位 q 置位 <=> 链边 (q-1)->q */
    uint64_t excMask1;         /* 位 p 置位 <=> excFollow1Flat 中有异常后继 */
    uint64_t *excFollow1Flat;  /* [npos] 每位置的异常后继 (单 uint64) */
    uint64_t condFollowMask1;  /* 位 p 置位 <=> 有 condFollow 条目 */
    /* condFirst: 条件起点注入. nCondFirst 条, 每条 = (u8 guard, u64 bits). */
    int32_t  nCondFirst;
    uint8_t *condFirstGuard;   /* [nCondFirst] */
    uint64_t *condFirstBits;   /* [nCondFirst] */
    /* condFollow: 条件后继 (per-position, jagged). 扁平化为 (pos, guard, bits) 三元组. */
    int32_t  nCondFollow;
    int32_t *condFollowPos;    /* [nCondFollow] */
    uint8_t *condFollowGuard;  /* [nCondFollow] */
    uint64_t *condFollowBits;  /* [nCondFollow] */
    /* condAccept: 条件接受. nCondAccept 条, 每条 = (u8 guard, u64 bits). */
    int32_t  nCondAccept;
    uint8_t *condAcceptGuard;  /* [nCondAccept] */
    uint64_t *condAcceptBits;  /* [nCondAccept] */
    /* guard 求值确定化表 (仅 nword==1): B=0..63 直接映射位集，消除热循环条件扫描。 */
    uint64_t *condFirstEval;   /* [64] */
    uint64_t *condFollowEval;  /* [64*npos], B-major */
    uint64_t *condAcceptEval;  /* [64] */

    /* ---- 必要条件预过滤 (v2 blob). 在 NFA 扫描前做快速字节检查. ---- */
    int32_t  necMinRunLen;     /* 0=无约束; >0 表示需要 >= necMinRunLen 个连续 necRunClass 字节 */
    int32_t  necRunClass;      /* 1=digit, 2=hex. 见 mvs_byte_in_class. */
    int32_t  necRequiredByte;  /* 0-255, -1=无 */
    int32_t  necRequiredCount; /* 最少出现次数 */
    /* Vermicelli 加速 */
    int      hasStartByteMask;
    uint8_t  startByteMask[256];
#ifdef MVS_NEON
    uint8_t  startBits[16]; /* bit hi of entry lo for ASCII (hi << 4) | lo */
#endif

    /* ---- DFA 转换 (小规模 NFA 的确定性化). 当 hasDFA=1 时用 dfa_run 替代 nfa_run. ---- */
    int      hasDFA;     /* 0 absent, 1 canonical blob4, 2 legacy blob3 (NFA fallback) */
    int32_t  dfaNstates;
    int32_t *dfaNext;    /* [nstates*256] 转移表: next[state*256 + byte] (-1=死) */
    uint8_t *dfaAccept;  /* [nstates] 接受状态标记 */
} mvs_nfa;

/* Stop on every non-ASCII byte. Only the rune decoder may advance
 * across it. No load straddles the end of a record, even in a batch. */
static inline size_t mvs_next_start_scalar(const mvs_nfa *a, const uint8_t *data, size_t i, size_t len) {
    while (i < len && data[i] < 128 && !a->startByteMask[data[i]]) i++;
    return i;
}

static inline size_t mvs_next_start(const mvs_nfa *a, const uint8_t *data, size_t i, size_t len) {
#ifdef MVS_NEON
    if (len - i >= 16 && data[i] < 128 && !a->startByteMask[data[i]]) {
        uint8x16_t bits = vld1q_u8(a->startBits);
        do {
            uint8x16_t b = vld1q_u8(data + i);
            uint8x16_t columns = vqtbl1q_u8(bits, vandq_u8(b, vdupq_n_u8(15)));
            uint8x16_t rows = vshlq_u8(vdupq_n_u8(1), vreinterpretq_s8_u8(vshrq_n_u8(b, 4)));
            uint8x16_t hit = vandq_u8(columns, rows);
            if (vmaxvq_u8(vorrq_u8(hit, vandq_u8(b, vdupq_n_u8(128))))) break;
            i += 16;
        } while (len - i >= 16);
    }
#endif
    return mvs_next_start_scalar(a, data, i, len);
}

static inline void sparse_follow_or(const mvs_nfa *a, int p, uint64_t *cand) {
    for (uint32_t k = a->followOff[p]; k < a->followOff[p+1]; k++)
        cand[a->followCol[k]] |= a->follow[k];
}



struct mvscan_db {
    int32_t  npat;
    int32_t  nUnits;
    mvs_nfa *units;       /* [nUnits] 解析后的 NFA */
    int32_t *slotUnit;    /* [npat] pattern idx -> unit 下标 (-1 无 NFA) */
    int32_t  mergedUnit;  /* 合并自动机的 unit 下标 (-1 无) */
};

/* sym_index: 复刻 Go symIndex (cuts[i] <= r < cuts[i+1], 边界 clamp). ncuts = nsym+1. */
static inline int sym_index(const int32_t *cuts, int ncuts, int32_t r) {
    int lo = 0, hi = ncuts; /* 找第一个 cuts[k] > r */
    while (lo < hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (cuts[mid] > r) hi = mid; else lo = mid + 1;
    }
    int i = lo - 1;
    if (i < 0) i = 0;
    if (i > ncuts - 2) i = ncuts - 2;
    return i;
}

/* symbol_of: 复刻 Go mvsNFA.symbolOf. */
static inline int symbol_of(const mvs_nfa *a, int32_t r) {
    if (r >= 0 && r < 128) return (int)a->asciiSym[r];
    if (r > MVS_MAX_RUNE) r = MVS_RUNE_ERROR;
    return sym_index(a->cuts, a->nsym + 1, r);
}

/* ====================================================================
 * 位并行递推核心. mode: 0 = 存在性 (命中即返回 1); 1 = 合并 scan (发射 posPat).
 * 与 Go existsIn / scanExist 同一递推:
 *   cand = firstUnanchored | (atStart? firstAnchored : 0) | OR(follow[p] for p in prev)
 *   active = cand & reach[sym]
 *   acc = active & lastAny; if atEnd: acc |= active & lastEnd
 *
 * 字向量 OR/AND/COPY 抽为 ROW_* 宏, 由 mvscan_run.inc 生成标量孪生与 SIMD 两份 (见下).
 * ==================================================================== */

/* 标量字向量原语 (孪生基线, 任意架构). */
static inline void row_copy_s(uint64_t *d, const uint64_t *s, int n) {
    for (int w = 0; w < n; w++) d[w] = s[w];
}
static inline void row_or_s(uint64_t *d, const uint64_t *s, int n) {
    for (int w = 0; w < n; w++) d[w] |= s[w];
}
static inline void row_and_s(uint64_t *d, const uint64_t *x, const uint64_t *y, int n) {
    for (int w = 0; w < n; w++) d[w] = x[w] & y[w];
}
static inline void row_zero_s(uint64_t *d, int n) {
    for (int w = 0; w < n; w++) d[w] = 0;
}

/* SIMD 字向量原语. SSE2 (128-bit) / NEON (128-bit) 二选一. */
#if defined(MVS_SSE2)
static inline void row_copy_v(uint64_t *d, const uint64_t *s, int n) {
    int w = 0;
    for (; w + 4 <= n; w += 4) {
        _mm_storeu_si128((__m128i *)(d + w), _mm_loadu_si128((const __m128i *)(s + w)));
        _mm_storeu_si128((__m128i *)(d + w + 2), _mm_loadu_si128((const __m128i *)(s + w + 2)));
    }
    for (; w + 2 <= n; w += 2)
        _mm_storeu_si128((__m128i *)(d + w), _mm_loadu_si128((const __m128i *)(s + w)));
    for (; w < n; w++) d[w] = s[w];
}
static inline void row_or_v(uint64_t *d, const uint64_t *s, int n) {
    int w = 0;
    for (; w + 4 <= n; w += 4) {
        __m128i a0 = _mm_loadu_si128((const __m128i *)(d + w));
        __m128i b0 = _mm_loadu_si128((const __m128i *)(s + w));
        _mm_storeu_si128((__m128i *)(d + w), _mm_or_si128(a0, b0));
        __m128i a1 = _mm_loadu_si128((const __m128i *)(d + w + 2));
        __m128i b1 = _mm_loadu_si128((const __m128i *)(s + w + 2));
        _mm_storeu_si128((__m128i *)(d + w + 2), _mm_or_si128(a1, b1));
    }
    for (; w + 2 <= n; w += 2) {
        __m128i a = _mm_loadu_si128((const __m128i *)(d + w));
        __m128i b = _mm_loadu_si128((const __m128i *)(s + w));
        _mm_storeu_si128((__m128i *)(d + w), _mm_or_si128(a, b));
    }
    for (; w < n; w++) d[w] |= s[w];
}
static inline void row_and_v(uint64_t *d, const uint64_t *x, const uint64_t *y, int n) {
    int w = 0;
    for (; w + 4 <= n; w += 4) {
        __m128i a0 = _mm_loadu_si128((const __m128i *)(x + w));
        __m128i b0 = _mm_loadu_si128((const __m128i *)(y + w));
        _mm_storeu_si128((__m128i *)(d + w), _mm_and_si128(a0, b0));
        __m128i a1 = _mm_loadu_si128((const __m128i *)(x + w + 2));
        __m128i b1 = _mm_loadu_si128((const __m128i *)(y + w + 2));
        _mm_storeu_si128((__m128i *)(d + w + 2), _mm_and_si128(a1, b1));
    }
    for (; w + 2 <= n; w += 2) {
        __m128i a = _mm_loadu_si128((const __m128i *)(x + w));
        __m128i b = _mm_loadu_si128((const __m128i *)(y + w));
        _mm_storeu_si128((__m128i *)(d + w), _mm_and_si128(a, b));
    }
    for (; w < n; w++) d[w] = x[w] & y[w];
}
static inline void row_zero_v(uint64_t *d, int n) {
    int w = 0;
    __m128i z = _mm_setzero_si128();
    for (; w + 4 <= n; w += 4) {
        _mm_storeu_si128((__m128i *)(d + w), z);
        _mm_storeu_si128((__m128i *)(d + w + 2), z);
    }
    for (; w + 2 <= n; w += 2)
        _mm_storeu_si128((__m128i *)(d + w), z);
    for (; w < n; w++) d[w] = 0;
}

#elif defined(MVS_NEON)
/* arm64 NEON: 一次处理 4 个 uint64 = 256 位 (两条 vld1q/vst1q 指令, 双发射). */
static inline void row_copy_v(uint64_t *d, const uint64_t *s, int n) {
    int w = 0;
    for (; w + 4 <= n; w += 4) {
        uint64x2_t a = vld1q_u64(s + w);
        uint64x2_t b = vld1q_u64(s + w + 2);
        vst1q_u64(d + w, a);
        vst1q_u64(d + w + 2, b);
    }
    for (; w + 2 <= n; w += 2) vst1q_u64(d + w, vld1q_u64(s + w));
    for (; w < n; w++) d[w] = s[w];
}
static inline void row_or_v(uint64_t *d, const uint64_t *s, int n) {
    int w = 0;
    for (; w + 4 <= n; w += 4) {
        uint64x2_t a0 = vld1q_u64(d + w);
        uint64x2_t b0 = vld1q_u64(s + w);
        uint64x2_t a1 = vld1q_u64(d + w + 2);
        uint64x2_t b1 = vld1q_u64(s + w + 2);
        vst1q_u64(d + w, vorrq_u64(a0, b0));
        vst1q_u64(d + w + 2, vorrq_u64(a1, b1));
    }
    for (; w + 2 <= n; w += 2) vst1q_u64(d + w, vorrq_u64(vld1q_u64(d + w), vld1q_u64(s + w)));
    for (; w < n; w++) d[w] |= s[w];
}
static inline void row_and_v(uint64_t *d, const uint64_t *x, const uint64_t *y, int n) {
    int w = 0;
    for (; w + 4 <= n; w += 4) {
        uint64x2_t a0 = vld1q_u64(x + w);
        uint64x2_t b0 = vld1q_u64(y + w);
        uint64x2_t a1 = vld1q_u64(x + w + 2);
        uint64x2_t b1 = vld1q_u64(y + w + 2);
        vst1q_u64(d + w, vandq_u64(a0, b0));
        vst1q_u64(d + w + 2, vandq_u64(a1, b1));
    }
    for (; w + 2 <= n; w += 2) vst1q_u64(d + w, vandq_u64(vld1q_u64(x + w), vld1q_u64(y + w)));
    for (; w < n; w++) d[w] = x[w] & y[w];
}
static inline void row_zero_v(uint64_t *d, int n) {
    int w = 0;
    uint64x2_t z = vdupq_n_u64(0);
    for (; w + 4 <= n; w += 4) {
        vst1q_u64(d + w, z);
        vst1q_u64(d + w + 2, z);
    }
    for (; w + 2 <= n; w += 2) vst1q_u64(d + w, z);
    for (; w < n; w++) d[w] = 0;
}
#else
/* 未知架构的 combined scanner 也会引用 ROW_V 名称；让它们显式落到标量孪生，
 * 保证非 x86_64 / 非 arm64 构建既能编译，也不会尝试执行任何 SIMD 指令。 */
#define row_copy_v row_copy_s
#define row_or_v row_or_s
#define row_and_v row_and_s
#define row_zero_v row_zero_s
#endif

/* mvs_rune_start: 复刻 Go alignRuneStart — 把字节偏移 off 向左吸附到最近的 rune 起始.
 * 共享 bound 仅在 rune 起始与末尾处写入真实值, 故注入区间端点须 rune 对齐. */
static inline size_t mvs_rune_start(const uint8_t *data, size_t len, size_t off) {
    if (off <= 0) return 0;
    if (off >= len) return len;
    while (off > 0) {
        /* UTF-8 continuation bytes have (b & 0xC0) == 0x80; rune start otherwise. */
        if ((data[off] & 0xC0) != 0x80) break;
        off--;
    }
    return off;
}

/* 标量孪生: nfa_run_scalar. */
#define NFA_RUN_NAME nfa_run_scalar
#define NEXT_START mvs_next_start_scalar
#define ROW_COPY row_copy_s
#define ROW_OR row_or_s
#define ROW_AND row_and_s
/* >>> begin inlined mvscan_run.inc (copy 1) >>> */
/*
 * mvscan_run.inc - 位并行 Glushkov 递推体 (被 mvscan.c 以不同 ROW_* 宏 #include 两次).
 *
 * 生成两份逻辑同源的实现: 标量孪生 (nfa_run_scalar) 与 SIMD 档 (nfa_run_simd), 二者仅
 * 字向量 OR/AND/COPY 和空闲段跳过实现不同 (其余 rune 解码 / 接受收集 / 提前停判据完全一致), 由 nfa_run
 * 按 nword 与架构分发. 差分测试逐位对照两者 (mvscan_db_*_scalar vs 默认分发), 必恒等.
 *
 * 不要单独编译本文件; 它依赖包含处的 mvs_nfa / mvs_decode_rune / symbol_of / mvs_ctz64
 * 及 ROW_COPY / ROW_OR / ROW_AND / NFA_RUN_NAME 宏.
 */
static int NFA_RUN_NAME(const mvs_nfa *a, const uint8_t *data, size_t len, int mode,
                        uint8_t *seen, int32_t seenLen, int32_t *out, int32_t cap,
                        int32_t *outTotal) {
    int nword = a->nword;
    uint64_t stackPrev[8], stackCand[8];
    uint64_t *prev, *cand;
    if (nword <= 8) {
        prev = stackPrev; cand = stackCand;
        memset(prev, 0, (size_t)nword * sizeof(uint64_t));
    } else {
        prev = (uint64_t *)calloc((size_t)nword, sizeof(uint64_t));
        cand = (uint64_t *)malloc((size_t)nword * sizeof(uint64_t));
        if (!prev || !cand) { free(prev); free(cand); return MVS_ERR_NOMEM; }
    }

    int total = 0;
    int found = 0;
    size_t i = 0;
    while (i < len) {
        int atStart = (i == 0);
        /* ASCII 快路径: 单字节 (<0x80) 直接查 asciiSym, 省去 mvs_decode_rune 的
         * mvs_utf8_first 表查 + 多级分支 + symbol_of 调用 (语料绝大多数为 ASCII).
         * 与 mvs_decode_rune(ASCII)->symbol_of 逐位等价: ASCII 字节解码为自身, asciiSym[c]
         * 即其符号. 非 ASCII 才回退完整 UTF-8 解码 + 切点查找. */
        int sym;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            i += 1;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            i += (size_t)size;
            sym = symbol_of(a, r);
        }
        int atEnd = (i == len);

        if (a->hasLimEx) {
            /* LimEx: 所有 p->p+1 链边由一次跨字左移推进；仅枚举稀疏异常源。 */
            uint64_t carry = 0;
            for (int w = 0; w < nword; w++) {
                uint64_t v = prev[w];
                uint64_t shifted = (v << 1) | carry;
                carry = v >> 63;
                cand[w] = a->firstUnanchored[w] | (shifted & a->chainTarget[w]);
            }
            if (atStart && a->hasAnchored) ROW_OR(cand, a->firstAnchored, nword);
            for (int w = 0; w < nword; w++) {
                uint64_t ex = prev[w] & a->excMask[w];
                while (ex) {
                    int p = (w << 6) + mvs_ctz64(ex);
                    ex &= ex - 1;
                    ROW_OR(cand, a->excFollow + (size_t)p * nword, nword);
                }
            }
        } else {
            /* 通用 Glushkov 后继并集。 */
            ROW_COPY(cand, a->firstUnanchored, nword);
            if (atStart && a->hasAnchored) ROW_OR(cand, a->firstAnchored, nword);
            for (int w = 0; w < nword; w++) {
                uint64_t pw = prev[w];
                while (pw) {
                    int p = (w << 6) + mvs_ctz64(pw);
                    pw &= pw - 1;
                    if (a->followOff) sparse_follow_or(a, p, cand);
                    else ROW_OR(cand, a->follow + (size_t)p * nword, nword);
                }
            }
        }

        /* active = cand & reach[sym]; 写入 prev. */
        const uint64_t *rc = a->reach + (size_t)sym * nword;
        ROW_AND(prev, cand, rc, nword);

        uint64_t anyActive = 0;
        for (int w = 0; w < nword; w++) {
            uint64_t v = prev[w];
            anyActive |= v;
            uint64_t acc = v & a->lastAny[w];
            if (atEnd) acc |= v & a->lastEnd[w];
            if (acc) {
                if (mode == 0) { found = 1; goto done; }
                while (acc) {
                    int p = (w << 6) + mvs_ctz64(acc);
                    acc &= acc - 1;
                    int32_t id = a->posPat[p];
                    if (id >= 0 && id < seenLen && !seen[id]) {
                        seen[id] = 1;
                        if (total < cap) out[total] = id;
                        total++;
                    }
                }
            }
        }
        if (anyActive == 0 && a->unanchoredEmpty) break;
        /* Vermicelli 加速: 活跃集空 + firstUnanchored 注入无效 (该字节无法开始新匹配) =>
         * NFA 完全休眠, 跳到下一个能开始匹配的字节 (startByteMask[b] != 0).
         * 省去逐字节走过多数不激活 NFA 的 HTTP 文本. */
        if (anyActive == 0 && a->hasStartByteMask) {
            /* 从当前 i 向前找第一个 startByteMask[data[j]] != 0 的 j.
             * 非 ASCII 字节 (>=0x80) 不跳过 (startByteMask 仅覆盖 ASCII). */
            i = NEXT_START(a, data, i, len);
        }
    }

done:
    if (nword > 8) { free(prev); free(cand); }
    if (outTotal) *outTotal = total;
    return found;
}
/* <<< end inlined mvscan_run.inc (copy 1) <<< */
#undef NEXT_START
#undef NFA_RUN_NAME
#undef ROW_COPY
#undef ROW_OR
#undef ROW_AND

/* SIMD 档: nfa_run_simd (仅在有 SSE2/NEON 时生成). */
#if defined(MVS_SSE2) || defined(MVS_NEON)
#define NFA_RUN_NAME nfa_run_simd
#define NEXT_START mvs_next_start
#define ROW_COPY row_copy_v
#define ROW_OR row_or_v
#define ROW_AND row_and_v
/* >>> begin inlined mvscan_run.inc (copy 2) >>> */
/*
 * mvscan_run.inc - 位并行 Glushkov 递推体 (被 mvscan.c 以不同 ROW_* 宏 #include 两次).
 *
 * 生成两份逻辑同源的实现: 标量孪生 (nfa_run_scalar) 与 SIMD 档 (nfa_run_simd), 二者仅
 * 字向量 OR/AND/COPY 和空闲段跳过实现不同 (其余 rune 解码 / 接受收集 / 提前停判据完全一致), 由 nfa_run
 * 按 nword 与架构分发. 差分测试逐位对照两者 (mvscan_db_*_scalar vs 默认分发), 必恒等.
 *
 * 不要单独编译本文件; 它依赖包含处的 mvs_nfa / mvs_decode_rune / symbol_of / mvs_ctz64
 * 及 ROW_COPY / ROW_OR / ROW_AND / NFA_RUN_NAME 宏.
 */
static int NFA_RUN_NAME(const mvs_nfa *a, const uint8_t *data, size_t len, int mode,
                        uint8_t *seen, int32_t seenLen, int32_t *out, int32_t cap,
                        int32_t *outTotal) {
    int nword = a->nword;
    uint64_t stackPrev[8], stackCand[8];
    uint64_t *prev, *cand;
    if (nword <= 8) {
        prev = stackPrev; cand = stackCand;
        memset(prev, 0, (size_t)nword * sizeof(uint64_t));
    } else {
        prev = (uint64_t *)calloc((size_t)nword, sizeof(uint64_t));
        cand = (uint64_t *)malloc((size_t)nword * sizeof(uint64_t));
        if (!prev || !cand) { free(prev); free(cand); return MVS_ERR_NOMEM; }
    }

    int total = 0;
    int found = 0;
    size_t i = 0;
    while (i < len) {
        int atStart = (i == 0);
        /* ASCII 快路径: 单字节 (<0x80) 直接查 asciiSym, 省去 mvs_decode_rune 的
         * mvs_utf8_first 表查 + 多级分支 + symbol_of 调用 (语料绝大多数为 ASCII).
         * 与 mvs_decode_rune(ASCII)->symbol_of 逐位等价: ASCII 字节解码为自身, asciiSym[c]
         * 即其符号. 非 ASCII 才回退完整 UTF-8 解码 + 切点查找. */
        int sym;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            i += 1;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            i += (size_t)size;
            sym = symbol_of(a, r);
        }
        int atEnd = (i == len);

        if (a->hasLimEx) {
            /* LimEx: 所有 p->p+1 链边由一次跨字左移推进；仅枚举稀疏异常源。 */
            uint64_t carry = 0;
            for (int w = 0; w < nword; w++) {
                uint64_t v = prev[w];
                uint64_t shifted = (v << 1) | carry;
                carry = v >> 63;
                cand[w] = a->firstUnanchored[w] | (shifted & a->chainTarget[w]);
            }
            if (atStart && a->hasAnchored) ROW_OR(cand, a->firstAnchored, nword);
            for (int w = 0; w < nword; w++) {
                uint64_t ex = prev[w] & a->excMask[w];
                while (ex) {
                    int p = (w << 6) + mvs_ctz64(ex);
                    ex &= ex - 1;
                    ROW_OR(cand, a->excFollow + (size_t)p * nword, nword);
                }
            }
        } else {
            /* 通用 Glushkov 后继并集。 */
            ROW_COPY(cand, a->firstUnanchored, nword);
            if (atStart && a->hasAnchored) ROW_OR(cand, a->firstAnchored, nword);
            for (int w = 0; w < nword; w++) {
                uint64_t pw = prev[w];
                while (pw) {
                    int p = (w << 6) + mvs_ctz64(pw);
                    pw &= pw - 1;
                    if (a->followOff) sparse_follow_or(a, p, cand);
                    else ROW_OR(cand, a->follow + (size_t)p * nword, nword);
                }
            }
        }

        /* active = cand & reach[sym]; 写入 prev. */
        const uint64_t *rc = a->reach + (size_t)sym * nword;
        ROW_AND(prev, cand, rc, nword);

        uint64_t anyActive = 0;
        for (int w = 0; w < nword; w++) {
            uint64_t v = prev[w];
            anyActive |= v;
            uint64_t acc = v & a->lastAny[w];
            if (atEnd) acc |= v & a->lastEnd[w];
            if (acc) {
                if (mode == 0) { found = 1; goto done; }
                while (acc) {
                    int p = (w << 6) + mvs_ctz64(acc);
                    acc &= acc - 1;
                    int32_t id = a->posPat[p];
                    if (id >= 0 && id < seenLen && !seen[id]) {
                        seen[id] = 1;
                        if (total < cap) out[total] = id;
                        total++;
                    }
                }
            }
        }
        if (anyActive == 0 && a->unanchoredEmpty) break;
        /* Vermicelli 加速: 活跃集空 + firstUnanchored 注入无效 (该字节无法开始新匹配) =>
         * NFA 完全休眠, 跳到下一个能开始匹配的字节 (startByteMask[b] != 0).
         * 省去逐字节走过多数不激活 NFA 的 HTTP 文本. */
        if (anyActive == 0 && a->hasStartByteMask) {
            /* 从当前 i 向前找第一个 startByteMask[data[j]] != 0 的 j.
             * 非 ASCII 字节 (>=0x80) 不跳过 (startByteMask 仅覆盖 ASCII). */
            i = NEXT_START(a, data, i, len);
        }
    }

done:
    if (nword > 8) { free(prev); free(cand); }
    if (outTotal) *outTotal = total;
    return found;
}
/* <<< end inlined mvscan_run.inc (copy 2) <<< */
#undef NEXT_START
#undef NFA_RUN_NAME
#undef ROW_COPY
#undef ROW_OR
#undef ROW_AND
#endif

/* 单条存在性验证绝大多数是一个 64-bit 状态字。通用 nfa_run 为 merged/multiword
 * 保留了栈数组和 ROW_* 抽象；此处把同一 Glushkov 递推留在寄存器中。merged 的 mode=1
 * 仍走通用实现，因为它需要逐接受位置发射成员。 */
static int nfa_run_1_exists(const mvs_nfa *a, const uint8_t *data, size_t len) {
    uint64_t prev = 0;
    size_t i = 0;
    while (i < len) {
        int atStart = (i == 0);
        int sym;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            i++;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            i += (size_t)size;
            sym = symbol_of(a, r);
        }
        uint64_t cand = a->firstUnanchored[0];
        if (atStart && a->hasAnchored) cand |= a->firstAnchored[0];
        for (uint64_t pw = prev; pw; pw &= pw - 1) {
            cand |= a->follow[mvs_ctz64(pw)];
        }
        prev = cand & a->reach[sym];
        if (prev & a->lastAny[0]) return 1;
        if (i == len && (prev & a->lastEnd[0])) return 1;
        if (prev == 0 && a->unanchoredEmpty) break;
    }
    return 0;
}

/* nfa_find_loc_1 是 nword==1 lean NFA 的单个 leftmost-longest 定位器。
 * 和 Go findLocFrom1 同构：每个活跃位置携带最小起点；接受时取最小起点，
 * 同起点延长到最长终点；当更早起点的活跃线程全部消亡即提前停止。 */
static int nfa_find_loc_1(const mvs_nfa *a, const uint8_t *data, size_t len,
                          size_t searchFrom, int32_t *fromOut, int32_t *toOut) {
    if (searchFrom > len || (a->hasAnchored && searchFrom > 0)) return 0;

    int32_t candStart[64];
    int32_t prevStart[64];
    uint64_t prev = 0;
    int hasPrev = 0;
    int32_t bestStart = -1, bestEnd = -1;
    size_t i = searchFrom;

    while (i < len) {
        size_t runeStart = i;
        int sym;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            i++;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            i += (size_t)size;
            sym = symbol_of(a, r);
        }

        uint64_t cand = 0;
        if (hasPrev) {
            for (uint64_t pw = prev; pw; pw &= pw - 1) {
                int p = mvs_ctz64(pw);
                int32_t start = prevStart[p];
                for (uint64_t fb = a->follow[p]; fb; fb &= fb - 1) {
                    int q = mvs_ctz64(fb);
                    uint64_t bit = UINT64_C(1) << q;
                    if (!(cand & bit) || start < candStart[q]) {
                        cand |= bit;
                        candStart[q] = start;
                    }
                }
            }
        }
        uint64_t first = a->firstUnanchored[0];
        if (runeStart == 0 && a->hasAnchored) first |= a->firstAnchored[0];
        for (uint64_t fb = first; fb; fb &= fb - 1) {
            int q = mvs_ctz64(fb);
            uint64_t bit = UINT64_C(1) << q;
            if (!(cand & bit) || (int32_t)runeStart < candStart[q]) {
                cand |= bit;
                candStart[q] = (int32_t)runeStart;
            }
        }

        uint64_t active = cand & a->reach[sym];
        int32_t minActiveStart = INT32_MAX;
        int32_t minAcceptStart = INT32_MAX;
        uint64_t accept = active & a->lastAny[0];
        if (i == len) accept |= active & a->lastEnd[0];
        for (uint64_t bits = active; bits; bits &= bits - 1) {
            int q = mvs_ctz64(bits);
            int32_t start = candStart[q];
            prevStart[q] = start;
            if (start < minActiveStart) minActiveStart = start;
        }
        for (uint64_t bits = accept; bits; bits &= bits - 1) {
            int q = mvs_ctz64(bits);
            if (candStart[q] < minAcceptStart) minAcceptStart = candStart[q];
        }
        prev = active;
        hasPrev = active != 0;

        if (minAcceptStart != INT32_MAX) {
            if (bestEnd < 0 || minAcceptStart < bestStart ||
                (minAcceptStart == bestStart && (int32_t)i > bestEnd)) {
                bestStart = minAcceptStart;
                bestEnd = (int32_t)i;
            }
        }
        if (!hasPrev) {
            if (a->hasAnchored || bestEnd >= 0) break;
            continue;
        }
        if (bestEnd >= 0 && minActiveStart > bestStart) break;
    }
    if (bestEnd < 0) return 0;
    *fromOut = bestStart;
    *toOut = bestEnd;
    return 1;
}

/* nfa_find_loc_mw 是多字版本的 leftmost-longest 定位器。工作区由调用方在一次
 * find-all 调用中分配并跨非重叠匹配复用，避免 Go 定位器逐 pattern 反复扫整段。 */
static int nfa_find_loc_mw(const mvs_nfa *a, const uint8_t *data, size_t len,
                           size_t searchFrom, uint64_t *prev, uint64_t *cand,
                           int32_t *candStart, int32_t *prevStart,
                           int32_t *fromOut, int32_t *toOut) {
    if (searchFrom > len || (a->hasAnchored && searchFrom > 0)) return 0;
    int nw = a->nword;
    memset(prev, 0, (size_t)nw * sizeof(uint64_t));
    int hasPrev = 0;
    int32_t bestStart = -1, bestEnd = -1;
    size_t i = searchFrom;
    while (i < len) {
        size_t runeStart = i;
        int sym;
        uint8_t c0 = data[i];
        if (c0 < 0x80) { sym = (int)a->asciiSym[c0]; i++; }
        else { int32_t r; int size = mvs_decode_rune(data + i, len - i, &r); i += (size_t)size; sym = symbol_of(a, r); }
        memset(cand, 0, (size_t)nw * sizeof(uint64_t));
        if (hasPrev) {
            for (int w = 0; w < nw; w++) {
                for (uint64_t pw = prev[w]; pw; pw &= pw - 1) {
                    int p = (w << 6) + mvs_ctz64(pw);
                    int32_t start = prevStart[p];
                    size_t begin = (size_t)p * nw, end = begin + nw;
                    if (a->followOff) { begin = a->followOff[p]; end = a->followOff[p+1]; }
                    for (size_t k = begin; k < end; k++) {
                        int fw = a->followOff ? a->followCol[k] : (int)(k-begin);
                        for (uint64_t fb = a->follow[k]; fb; fb &= fb - 1) {
                            int q = (fw << 6) + mvs_ctz64(fb);
                            uint64_t bit = UINT64_C(1) << (q & 63);
                            if (!(cand[fw] & bit) || start < candStart[q]) {
                                cand[fw] |= bit;
                                candStart[q] = start;
                            }
                        }
                    }
                }
            }
        }
        for (int w = 0; w < nw; w++) {
            uint64_t first = a->firstUnanchored[w];
            if (runeStart == 0 && a->hasAnchored) first |= a->firstAnchored[w];
            for (uint64_t fb = first; fb; fb &= fb - 1) {
                int q = (w << 6) + mvs_ctz64(fb);
                uint64_t bit = UINT64_C(1) << (q & 63);
                if (!(cand[w] & bit) || (int32_t)runeStart < candStart[q]) {
                    cand[w] |= bit;
                    candStart[q] = (int32_t)runeStart;
                }
            }
        }
        const uint64_t *rc = a->reach + (size_t)sym * nw;
        int anyActive = 0;
        int32_t minActiveStart = INT32_MAX, minAcceptStart = INT32_MAX;
        for (int w = 0; w < nw; w++) {
            uint64_t active = cand[w] & rc[w];
            prev[w] = active;
            uint64_t accept = active & a->lastAny[w];
            if (i == len) accept |= active & a->lastEnd[w];
            for (uint64_t bits = active; bits; bits &= bits - 1) {
                int q = (w << 6) + mvs_ctz64(bits);
                int32_t start = candStart[q];
                prevStart[q] = start;
                if (start < minActiveStart) minActiveStart = start;
                anyActive = 1;
            }
            for (uint64_t bits = accept; bits; bits &= bits - 1) {
                int q = (w << 6) + mvs_ctz64(bits);
                if (candStart[q] < minAcceptStart) minAcceptStart = candStart[q];
            }
        }
        hasPrev = anyActive;
        if (minAcceptStart != INT32_MAX &&
            (bestEnd < 0 || minAcceptStart < bestStart ||
             (minAcceptStart == bestStart && (int32_t)i > bestEnd))) {
            bestStart = minAcceptStart; bestEnd = (int32_t)i;
        }
        if (!anyActive) { if (a->hasAnchored || bestEnd >= 0) break; }
        else if (bestEnd >= 0 && minActiveStart > bestStart) break;
    }
    if (bestEnd < 0) return 0;
    *fromOut = bestStart; *toOut = bestEnd;
    return 1;
}

/* ====================================================================
 * 断言 NFA: 零宽断言 guard 门控的位并行递推 (对应 Go mvs_assert.go).
 *
 * compute_boundaries: 复刻 Go computeBoundaries. 逐 rune 走 data, 在每个 rune 起始
 * 与末尾处写入边界条件集 bound[i] (uint8, 6 位: BeginText/EndText/BeginLine/EndLine/
 * WordBoundary/NoWordBoundary). bound 长度 = len+1.
 *
 * nfa_run_assert_1: 断言 NFA 的单字 (nword==1) 存在性扫描, 含 LimEx 链/异常拆分 +
 * condFirst/condFollow/condAccept guard 门控. 与 Go existsInAssertShared1 逐位一致.
 * ==================================================================== */

/* 边界条件位 (与 Go condBeginText 等完全一致). */
#define MVS_COND_BEGIN_TEXT      0x01u
#define MVS_COND_END_TEXT        0x02u
#define MVS_COND_BEGIN_LINE      0x04u
#define MVS_COND_END_LINE        0x08u
#define MVS_COND_WORD_BOUNDARY   0x10u
#define MVS_COND_NO_WORD_BOUND   0x20u

/* mvs_is_word_byte: 复刻 Go isWordByte (ASCII [0-9A-Za-z_]). */
static inline int mvs_is_word_byte(uint8_t c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           c == '_';
}

static inline int mvs_is_word_rune(int32_t r) {
    return (r >= '0' && r <= '9') ||
           (r >= 'a' && r <= 'z') ||
           (r >= 'A' && r <= 'Z') ||
           r == '_';
}

/* before/after 为 -1 表示文本端点；与 Go boundaryConds 完全同构。 */
static inline uint8_t mvs_boundary_conds(int32_t before, int32_t after) {
    uint8_t b = 0;
    if (before < 0) b |= MVS_COND_BEGIN_TEXT | MVS_COND_BEGIN_LINE;
    else if (before == '\n') b |= MVS_COND_BEGIN_LINE;
    if (after < 0) b |= MVS_COND_END_TEXT | MVS_COND_END_LINE;
    else if (after == '\n') b |= MVS_COND_END_LINE;
    if (mvs_is_word_rune(before) != mvs_is_word_rune(after)) b |= MVS_COND_WORD_BOUNDARY;
    else b |= MVS_COND_NO_WORD_BOUND;
    return b;
}

/* mvscan_compute_boundaries: 复刻 Go computeBoundaries. 产出 bound[0..len] (len+1 字节).
 * buf 由调用方提供 (容量 >= len+1). ASCII 快路径 (c<0x80 直接字节判定, 省 DecodeRune). */
static void mvscan_compute_boundaries(const uint8_t *data, size_t len, uint8_t *buf) {
    int prevWord = 0;       /* isWordRune(prev); prev==-1 => false */
    int prevIsNewline = 0;  /* prev == '\n' */
    int prevIsStart = 1;    /* prev < 0 (文本始) */
    size_t i = 0;
    while (i < len) {
        uint8_t c = data[i];
        uint8_t b = 0;
        if (prevIsStart) {
            b |= MVS_COND_BEGIN_TEXT | MVS_COND_BEGIN_LINE;
        } else if (prevIsNewline) {
            b |= MVS_COND_BEGIN_LINE;
        }
        if (c < 0x80) {
            int curWord = mvs_is_word_byte(c);
            int curIsNewline = (c == '\n');
            if (curIsNewline) b |= MVS_COND_END_LINE;
            if (prevWord != curWord) b |= MVS_COND_WORD_BOUNDARY;
            else b |= MVS_COND_NO_WORD_BOUND;
            buf[i] = b;
            prevWord = curWord;
            prevIsNewline = curIsNewline;
            prevIsStart = 0;
            i++;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            int curWord = mvs_is_word_rune(r);
            int curIsNewline = (r == '\n');
            if (curIsNewline) b |= MVS_COND_END_LINE;
            if (prevWord != curWord) b |= MVS_COND_WORD_BOUNDARY;
            else b |= MVS_COND_NO_WORD_BOUND;
            buf[i] = b;
            prevWord = curWord;
            prevIsNewline = curIsNewline;
            prevIsStart = 0;
            i += (size_t)size;
        }
    }
    /* 末尾: after = -1 (文本末). */
    uint8_t b = 0;
    if (prevIsStart) {
        b |= MVS_COND_BEGIN_TEXT | MVS_COND_BEGIN_LINE;
    } else if (prevIsNewline) {
        b |= MVS_COND_BEGIN_LINE;
    }
    b |= MVS_COND_END_TEXT | MVS_COND_END_LINE;
    if (prevWord) b |= MVS_COND_WORD_BOUNDARY;
    else b |= MVS_COND_NO_WORD_BOUND;
    buf[len] = b;
}

/* dfa_run: DFA 存在性扫描 — 每字节一次查表 (O(1)); 总收益按实际消费者测量.
 * 仅处理纯 ASCII 输入 (byte < 128); 非 ASCII 字节回退到 NFA.
 * 返回 1 命中 / 0 不命中 / -1 需回退 NFA (旧初态表或非 ASCII 数据). */
static int dfa_run(const mvs_nfa *a, const uint8_t *data, size_t len) {
    /* v3 used first as an already-consumed state, so its DFA can match a
     * missing first character. The authoritative NFA is safe for old plans. */
    if (a->hasDFA != 1) return -1;
    const int32_t *next = a->dfaNext;
    const uint8_t *acc = a->dfaAccept;
    /* Eligibility excludes assertions and end anchors. An accepting
     * ASCII prefix is conclusive even if the suffix contains UTF-8.
     * Otherwise fall back to the full NFA on the first high byte. */
    int32_t state = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        if (b >= 0x80) return -1;
        state = next[state * 256 + b];
        if (state < 0) {
            /* This transition already injected first. State 0 is the empty
             * consumed set; the same input byte must not be consumed again. */
            state = 0;
        }
        if (acc[state]) return 1;
    }
    return 0;
}

/* mvs_byte_in_class: 复刻 Go byteInClass (仅 C 内核用). */
static inline int mvs_byte_in_class_c(uint8_t c, int32_t cls) {
    switch (cls) {
    case 1: return c >= '0' && c <= '9';            /* digit */
    case 2: return (c >= '0' && c <= '9') ||        /* hex */
                 (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F');
    }
    return 0;
}

/* mvs_nec_check: 必要条件预过滤. 返回 0 = 绝不可能命中, 可跳过 NFA 扫描.
 * 在 C 内核中执行, 与 NFA 同侧, 无跨界开销. 对不匹配记录省去整段 NFA 位递推. */
static inline int mvs_nec_check(const mvs_nfa *a, const uint8_t *data, size_t len) {
    int need = a->necRequiredByte >= 0 ? a->necRequiredCount : 0;
    const uint8_t target = (uint8_t)a->necRequiredByte;
    if (a->necMinRunLen > 0) {
        int run = 0;
        for (size_t i = 0; i < len; i++) {
            const uint8_t b = data[i];
            if (need > 0 && b == target) need--;
            run = mvs_byte_in_class_c(b, a->necRunClass) ? run + 1 : 0;
            if (run >= a->necMinRunLen) {
                /* The run is proven. Only count outstanding bytes. */
                data += i + 1;
                len -= i + 1;
                goto count_remaining;
            }
        }
        return 0;
    }
count_remaining:
    if (need > 0) {
        for (size_t i = 0; i < len; i++) {
            if (data[i] == target && --need == 0) return 1;
        }
        return 0;
    }
    return 1; /* 可能命中, 需跑 NFA */
}

/* nfa_run_assert_1: 断言 NFA 单字 (nword==1) 存在性扫描.
 * 与 Go existsInAssertShared1 逐位一致: LimEx 链/异常 + condFirst/condFollow/condAccept guard.
 * bound 由调用方预算 (mvscan_compute_boundaries). 含必要条件预过滤 (C 内核同侧, 零跨界开销). */
static int nfa_run_assert_1(const mvs_nfa *a, const uint8_t *data, size_t len,
                            const uint8_t *bound) {
    /* 必要条件预过滤: C 内核同侧检查, 不满足则直接返回 0 (省去整段位递推). */
    if (!mvs_nec_check(a, data, len)) return 0;
    uint64_t prev = 0;
    size_t i = 0;
    while (i < len) {
        int sym;
        size_t ni;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            ni = i + 1;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            ni = i + (size_t)size;
            sym = symbol_of(a, r);
        }
        uint8_t bpre = bound[i];
        uint8_t bpost = bound[ni];

        /* LimEx: 链边左移批量推进; 异常边逐个 OR. */
        uint64_t shifted = (prev << 1) & a->chainTarget1;
        uint64_t cand = a->firstUnanchored[0] | shifted;

        cand |= a->condFirstEval[bpre & 63u];

        /* 异常边: 仅对活跃的异常位置展开. */
        uint64_t exc = prev & a->excMask1;
        while (exc) {
            int p = mvs_ctz64(exc);
            exc &= exc - 1;
            cand |= a->excFollow1Flat[p];
        }

        /* condFollow: 对有 condFollow 条目的活跃位置展开. */
        uint64_t cfm = prev & a->condFollowMask1;
        while (cfm) {
            int p = mvs_ctz64(cfm);
            cfm &= cfm - 1;
            cand |= a->condFollowEval[(size_t)(bpre & 63u) * a->npos + p];
        }

        uint64_t active = cand & a->reach[sym];
        if (active & a->lastAny[0]) return 1;
        if (active & a->condAcceptEval[bpost & 63u]) return 1;
        prev = active;
        i = ni;
    }
    return 0;
}

/* nfa_run_assert_mw: 断言 NFA 多字 (nword>1) 存在性扫描.
 * 与 Go existsInAssertShared 逐位一致: condFirst/condFollow/condAccept guard 门控.
 * 使用 ROW_* 宏做多字向量 OR/AND/COPY (SIMD 加速). */
static int nfa_run_assert_mw(const mvs_nfa *a, const uint8_t *data, size_t len,
                             const uint8_t *bound) {
    /* 必要条件预过滤 */
    if (!mvs_nec_check(a, data, len)) return 0;
    int nword = a->nword;
    uint64_t stackPrev[8], stackCand[8];
    uint64_t *prev, *cand;
    if (nword <= 8) {
        prev = stackPrev; cand = stackCand;
        memset(prev, 0, (size_t)nword * sizeof(uint64_t));
    } else {
        prev = (uint64_t *)calloc((size_t)nword, sizeof(uint64_t));
        cand = (uint64_t *)malloc((size_t)nword * sizeof(uint64_t));
        if (!prev || !cand) { free(prev); free(cand); return MVS_ERR_NOMEM; }
    }

    size_t i = 0;
    while (i < len) {
        int sym;
        size_t ni;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            ni = i + 1;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            ni = i + (size_t)size;
            sym = symbol_of(a, r);
        }
        uint8_t bpre = bound[i];
        uint8_t bpost = bound[ni];

        /* cand = firstUnanchored + condFirst (按 bpre 门控). */
        row_copy_v(cand, a->firstUnanchored, nword);
        for (int k = 0; k < a->nCondFirst; k++) {
            if ((a->condFirstGuard[k] & bpre) == a->condFirstGuard[k]) {
                for (int w = 0; w < nword; w++) cand[w] |= a->condFirstBits[k * nword + w];
            }
        }
        /* 后继并集: OR follow[p] for p in prev. */
        for (int w = 0; w < nword; w++) {
            uint64_t pw = prev[w];
            while (pw) {
                int p = (w << 6) + mvs_ctz64(pw);
                pw &= pw - 1;
                if (a->followOff) sparse_follow_or(a, p, cand);
                    else row_or_v(cand, a->follow + (size_t)p * nword, nword);
            }
        }
        /* condFollow: 对有 condFollow 条目的活跃位置展开 (扁平三元组, bits 为 [nword]). */
        for (int k = 0; k < a->nCondFollow; k++) {
            int p = a->condFollowPos[k];
            int pw = p >> 6;
            uint64_t pbit = 1ULL << (p & 63);
            if (pw < nword && (prev[pw] & pbit)) {
                if ((a->condFollowGuard[k] & bpre) == a->condFollowGuard[k]) {
                    for (int ww = 0; ww < nword; ww++)
                        cand[ww] |= a->condFollowBits[(size_t)k * nword + ww];
                }
            }
        }

        /* active = cand & reach[sym]; 检查接受. */
        const uint64_t *rc = a->reach + (size_t)sym * nword;
        for (int w = 0; w < nword; w++) {
            prev[w] = cand[w] & rc[w];
            if (prev[w] & a->lastAny[w]) {
                if (nword > 8) { free(prev); free(cand); }
                return 1;
            }
        }
        /* condAccept: 按 bpost 门控. */
        for (int k = 0; k < a->nCondAccept; k++) {
            if ((a->condAcceptGuard[k] & bpost) == a->condAcceptGuard[k]) {
                for (int w = 0; w < nword; w++) {
                    if (prev[w] & a->condAcceptBits[(size_t)k * nword + w]) {
                        if (nword > 8) { free(prev); free(cand); }
                        return 1;
                    }
                }
            }
        }
        i = ni;
    }
    if (nword > 8) { free(prev); free(cand); }
    return 0;
}

/* 多字断言在线边界执行器：lookahead 解码同时生成 bpre/bpost，避免先物化 len+1
 * boundary 数组再二次遍历。LimEx 链边批量推进，仅展开稀疏异常边。 */
static int nfa_run_assert_mw_online(const mvs_nfa *a, const uint8_t *data, size_t len) {
    if (!data || len == 0 || a->nword <= 1) return 0;
    int nword = a->nword;
    uint64_t stackPrev[8], stackCand[8];
    uint64_t *prev, *cand;
    if (nword <= 8) {
        prev = stackPrev; cand = stackCand;
        memset(prev, 0, (size_t)nword * sizeof(uint64_t));
    } else {
        prev = (uint64_t *)calloc((size_t)nword, sizeof(uint64_t));
        cand = (uint64_t *)malloc((size_t)nword * sizeof(uint64_t));
        if (!prev || !cand) { free(prev); free(cand); return MVS_ERR_NOMEM; }
    }
    size_t i = 0;
    int32_t curRune;
    int curSize = mvs_decode_rune(data, len, &curRune);
    uint8_t bpre = mvs_boundary_conds(-1, curRune);
    while (i < len) {
        size_t ni = i + (size_t)curSize;
        int32_t nextRune = -1;
        int nextSize = 0;
        if (ni < len) nextSize = mvs_decode_rune(data + ni, len - ni, &nextRune);
        uint8_t bpost = mvs_boundary_conds(curRune, nextRune);
        int sym = curRune >= 0 && curRune < 0x80 ? (int)a->asciiSym[curRune] : symbol_of(a, curRune);

        if (a->hasLimEx) {
            uint64_t carry = 0;
            for (int w = 0; w < nword; w++) {
                uint64_t v = prev[w];
                uint64_t shifted = (v << 1) | carry;
                carry = v >> 63;
                cand[w] = a->firstUnanchored[w] | (shifted & a->chainTarget[w]);
            }
            for (int w = 0; w < nword; w++) {
                uint64_t ex = prev[w] & a->excMask[w];
                while (ex) {
                    int p = (w << 6) + mvs_ctz64(ex);
                    ex &= ex - 1;
                    row_or_v(cand, a->excFollow + (size_t)p * nword, nword);
                }
            }
        } else {
            row_copy_v(cand, a->firstUnanchored, nword);
            for (int w = 0; w < nword; w++) {
                uint64_t pw = prev[w];
                while (pw) {
                    int p = (w << 6) + mvs_ctz64(pw);
                    pw &= pw - 1;
                    if (a->followOff) sparse_follow_or(a, p, cand);
                    else row_or_v(cand, a->follow + (size_t)p * nword, nword);
                }
            }
        }
        for (int k = 0; k < a->nCondFirst; k++) {
            if ((a->condFirstGuard[k] & bpre) == a->condFirstGuard[k])
                for (int w = 0; w < nword; w++) cand[w] |= a->condFirstBits[k * nword + w];
        }
        for (int k = 0; k < a->nCondFollow; k++) {
            int p = a->condFollowPos[k], pw = p >> 6;
            if (pw < nword && (prev[pw] & (1ULL << (p & 63))) &&
                (a->condFollowGuard[k] & bpre) == a->condFollowGuard[k]) {
                for (int w = 0; w < nword; w++) cand[w] |= a->condFollowBits[(size_t)k * nword + w];
            }
        }
        const uint64_t *rc = a->reach + (size_t)sym * nword;
        for (int w = 0; w < nword; w++) {
            prev[w] = cand[w] & rc[w];
            if (prev[w] & a->lastAny[w]) { if (nword > 8) { free(prev); free(cand); } return 1; }
        }
        for (int k = 0; k < a->nCondAccept; k++) {
            if ((a->condAcceptGuard[k] & bpost) == a->condAcceptGuard[k]) {
                for (int w = 0; w < nword; w++) {
                    if (prev[w] & a->condAcceptBits[(size_t)k * nword + w]) {
                        if (nword > 8) { free(prev); free(cand); }
                        return 1;
                    }
                }
            }
        }
        i = ni; curRune = nextRune; curSize = nextSize; bpre = bpost;
    }
    if (nword > 8) { free(prev); free(cand); }
    return 0;
}

/* ====================================================================
 * 锚定式位并行递推 (对应 Go mvs_anchored.go existsInAnchored).
 * 仅在 spans 注入区间内注入 first, 其余位置不注入, 支持提前消亡.
 * 标量孪生 + SIMD 档 (nword>=2 走 SIMD), 与 Go 逐位一致 (差分护栏).
 * ==================================================================== */

/* 标量孪生: nfa_run_anchored_scalar. */
#define NFA_RUN_ANCHORED_NAME nfa_run_anchored_scalar
#define ROW_COPY row_copy_s
#define ROW_OR row_or_s
#define ROW_AND row_and_s
#define ROW_ZERO row_zero_s
/* >>> begin inlined mvscan_run_anchored.inc (copy 1) >>> */
/*
 * mvscan_run_anchored.inc - 锚定式位并行 Glushkov 递推体 (被 mvscan.c 以不同 ROW_* 宏
 * #include 两次, 生成标量孪生 nfa_run_anchored_scalar 与 SIMD 档 nfa_run_anchored_simd).
 *
 * 与 mvscan_run.inc 的区别 (对应 Go mvs_anchored.go existsInAnchored / existsInAnchored1):
 *   - 不再每步注入 firstUnanchored, 而是仅在 runeStart 落入某 span [lo,hi) 时注入 first.
 *   - firstAnchored 不使用 (锚定式 pattern 均为 !anchoredStart, 故 firstAnchored 为零).
 *   - 提前消亡: 活跃集空且已越过所有注入区间 (runeStart >= lastHi) => 不可能再命中, 立即返回.
 *
 * 正确性与 Go existsInAnchored 同源: 任一匹配 M 必含某必需字面量, 其命中结束于 h.end, 则
 * M.start >= h.end - head_L => M.start 落入某注入区间 [h.end-head_L, h.end] => 锚定式必能
 * 从该起点找到 M (无假阴). 区间外不注入 => 只会找到真实起点的匹配 (无假阳).
 *
 * 不要单独编译本文件; 它依赖包含处的 mvs_nfa / mvs_decode_rune / symbol_of / mvs_ctz64
 * / mvs_rune_start / ROW_COPY / ROW_OR / ROW_AND / NFA_RUN_ANCHORED_NAME 宏.
 */
static int NFA_RUN_ANCHORED_NAME(const mvs_nfa *a, const uint8_t *data, size_t len,
                                 const int32_t *loArr, const int32_t *hiArr, int32_t nspan) {
    if (nspan <= 0) return 0;
    int nword = a->nword;
    uint64_t stackPrev[8], stackCand[8];
    uint64_t *prev, *cand;
    if (nword <= 8) {
        prev = stackPrev; cand = stackCand;
        memset(prev, 0, (size_t)nword * sizeof(uint64_t));
    } else {
        prev = (uint64_t *)calloc((size_t)nword, sizeof(uint64_t));
        cand = (uint64_t *)malloc((size_t)nword * sizeof(uint64_t));
        if (!prev || !cand) { free(prev); free(cand); return MVS_ERR_NOMEM; }
    }

    int found = 0;
    int32_t lastHi = hiArr[nspan - 1];
    int32_t si = 0;
    /* 起始位置: 对齐到 rune 起始 (与 Go alignRuneStart 一致). */
    size_t i = (size_t)mvs_rune_start(data, len, (size_t)loArr[0]);
    int hasActive = 0;

    while (i < len) {
        size_t runeStart = i;
        int sym;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            i += 1;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            i += (size_t)size;
            sym = symbol_of(a, r);
        }
        int atEnd = (i == len);

        /* 推进 si 到第一个 hi > runeStart 的 span (跳过已过去的区间). */
        while (si < nspan && (size_t)hiArr[si] <= runeStart) si++;
        int inject = (si < nspan && (size_t)loArr[si] <= runeStart);

        if (inject) {
            ROW_COPY(cand, a->firstUnanchored, nword);
        } else {
            ROW_ZERO(cand, nword);
        }
        if (hasActive) {
            for (int w = 0; w < nword; w++) {
                uint64_t pw = prev[w];
                while (pw) {
                    int p = (w << 6) + mvs_ctz64(pw);
                    pw &= pw - 1;
                    if (a->followOff) sparse_follow_or(a, p, cand);
                    else ROW_OR(cand, a->follow + (size_t)p * nword, nword);
                }
            }
        }

        const uint64_t *rc = a->reach + (size_t)sym * nword;
        ROW_AND(prev, cand, rc, nword);

        uint64_t anyActive = 0;
        for (int w = 0; w < nword; w++) {
            uint64_t v = prev[w];
            anyActive |= v;
            uint64_t acc = v & a->lastAny[w];
            if (atEnd) acc |= v & a->lastEnd[w];
            if (acc) { found = 1; goto done; }
        }

        hasActive = (anyActive != 0);
        if (!hasActive && (si >= nspan || (size_t)lastHi <= runeStart)) {
            /* 提前消亡: 活跃集空且已越过所有注入区间 => 不可能再命中. */
            goto done;
        }
        /* 大空洞跳跃与 Go existsInAnchored 保持同一策略：活跃集已经消亡时，
         * 下一个 literal 注入区间之前的 rune 不可能影响任何状态。直接跳到该
         * span 的 rune 起点，避免 C 批处理在稀疏触发的长报文上无意义地扫完整个洞。
         * 32 与 Go gapJumpMin 一致；mvs_rune_start 向左对齐且只在 jump>i 时采用，
         * 因而不会破坏前向单调性。 */
        if (!hasActive && si < nspan && (size_t)loArr[si] > runeStart + 32) {
            size_t jump = mvs_rune_start(data, len, (size_t)loArr[si]);
            if (jump > i) {
                i = jump;
                continue;
            }
        }
    }

done:
    if (nword > 8) { free(prev); free(cand); }
    return found;
}
/* <<< end inlined mvscan_run_anchored.inc (copy 1) <<< */
#undef NFA_RUN_ANCHORED_NAME
#undef ROW_COPY
#undef ROW_OR
#undef ROW_AND
#undef ROW_ZERO

/* SIMD 档: nfa_run_anchored_simd. */
#if defined(MVS_SSE2) || defined(MVS_NEON)
#define NFA_RUN_ANCHORED_NAME nfa_run_anchored_simd
#define ROW_COPY row_copy_v
#define ROW_OR row_or_v
#define ROW_AND row_and_v
#define ROW_ZERO row_zero_v
/* >>> begin inlined mvscan_run_anchored.inc (copy 2) >>> */
/*
 * mvscan_run_anchored.inc - 锚定式位并行 Glushkov 递推体 (被 mvscan.c 以不同 ROW_* 宏
 * #include 两次, 生成标量孪生 nfa_run_anchored_scalar 与 SIMD 档 nfa_run_anchored_simd).
 *
 * 与 mvscan_run.inc 的区别 (对应 Go mvs_anchored.go existsInAnchored / existsInAnchored1):
 *   - 不再每步注入 firstUnanchored, 而是仅在 runeStart 落入某 span [lo,hi) 时注入 first.
 *   - firstAnchored 不使用 (锚定式 pattern 均为 !anchoredStart, 故 firstAnchored 为零).
 *   - 提前消亡: 活跃集空且已越过所有注入区间 (runeStart >= lastHi) => 不可能再命中, 立即返回.
 *
 * 正确性与 Go existsInAnchored 同源: 任一匹配 M 必含某必需字面量, 其命中结束于 h.end, 则
 * M.start >= h.end - head_L => M.start 落入某注入区间 [h.end-head_L, h.end] => 锚定式必能
 * 从该起点找到 M (无假阴). 区间外不注入 => 只会找到真实起点的匹配 (无假阳).
 *
 * 不要单独编译本文件; 它依赖包含处的 mvs_nfa / mvs_decode_rune / symbol_of / mvs_ctz64
 * / mvs_rune_start / ROW_COPY / ROW_OR / ROW_AND / NFA_RUN_ANCHORED_NAME 宏.
 */
static int NFA_RUN_ANCHORED_NAME(const mvs_nfa *a, const uint8_t *data, size_t len,
                                 const int32_t *loArr, const int32_t *hiArr, int32_t nspan) {
    if (nspan <= 0) return 0;
    int nword = a->nword;
    uint64_t stackPrev[8], stackCand[8];
    uint64_t *prev, *cand;
    if (nword <= 8) {
        prev = stackPrev; cand = stackCand;
        memset(prev, 0, (size_t)nword * sizeof(uint64_t));
    } else {
        prev = (uint64_t *)calloc((size_t)nword, sizeof(uint64_t));
        cand = (uint64_t *)malloc((size_t)nword * sizeof(uint64_t));
        if (!prev || !cand) { free(prev); free(cand); return MVS_ERR_NOMEM; }
    }

    int found = 0;
    int32_t lastHi = hiArr[nspan - 1];
    int32_t si = 0;
    /* 起始位置: 对齐到 rune 起始 (与 Go alignRuneStart 一致). */
    size_t i = (size_t)mvs_rune_start(data, len, (size_t)loArr[0]);
    int hasActive = 0;

    while (i < len) {
        size_t runeStart = i;
        int sym;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            i += 1;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            i += (size_t)size;
            sym = symbol_of(a, r);
        }
        int atEnd = (i == len);

        /* 推进 si 到第一个 hi > runeStart 的 span (跳过已过去的区间). */
        while (si < nspan && (size_t)hiArr[si] <= runeStart) si++;
        int inject = (si < nspan && (size_t)loArr[si] <= runeStart);

        if (inject) {
            ROW_COPY(cand, a->firstUnanchored, nword);
        } else {
            ROW_ZERO(cand, nword);
        }
        if (hasActive) {
            for (int w = 0; w < nword; w++) {
                uint64_t pw = prev[w];
                while (pw) {
                    int p = (w << 6) + mvs_ctz64(pw);
                    pw &= pw - 1;
                    if (a->followOff) sparse_follow_or(a, p, cand);
                    else ROW_OR(cand, a->follow + (size_t)p * nword, nword);
                }
            }
        }

        const uint64_t *rc = a->reach + (size_t)sym * nword;
        ROW_AND(prev, cand, rc, nword);

        uint64_t anyActive = 0;
        for (int w = 0; w < nword; w++) {
            uint64_t v = prev[w];
            anyActive |= v;
            uint64_t acc = v & a->lastAny[w];
            if (atEnd) acc |= v & a->lastEnd[w];
            if (acc) { found = 1; goto done; }
        }

        hasActive = (anyActive != 0);
        if (!hasActive && (si >= nspan || (size_t)lastHi <= runeStart)) {
            /* 提前消亡: 活跃集空且已越过所有注入区间 => 不可能再命中. */
            goto done;
        }
        /* 大空洞跳跃与 Go existsInAnchored 保持同一策略：活跃集已经消亡时，
         * 下一个 literal 注入区间之前的 rune 不可能影响任何状态。直接跳到该
         * span 的 rune 起点，避免 C 批处理在稀疏触发的长报文上无意义地扫完整个洞。
         * 32 与 Go gapJumpMin 一致；mvs_rune_start 向左对齐且只在 jump>i 时采用，
         * 因而不会破坏前向单调性。 */
        if (!hasActive && si < nspan && (size_t)loArr[si] > runeStart + 32) {
            size_t jump = mvs_rune_start(data, len, (size_t)loArr[si]);
            if (jump > i) {
                i = jump;
                continue;
            }
        }
    }

done:
    if (nword > 8) { free(prev); free(cand); }
    return found;
}
/* <<< end inlined mvscan_run_anchored.inc (copy 2) <<< */
#undef NFA_RUN_ANCHORED_NAME
#undef ROW_COPY
#undef ROW_OR
#undef ROW_AND
#undef ROW_ZERO
#endif

/* nword==1 是真实规则集锚定 verifier 的主路径。通用运行器为任意字宽保留了
 * 栈数组、ROW_* 调用和按 word 的循环；这里将状态留在寄存器中，逐位 OR follow
 * 仍与通用递推完全同构。它只用于 !anchoredStart 的 span 注入语义。 */
static int nfa_run_anchored_1(const mvs_nfa *a, const uint8_t *data, size_t len,
                              const int32_t *loArr, const int32_t *hiArr, int32_t nspan) {
    if (nspan <= 0) return 0;
    uint64_t prev = 0;
    int hasActive = 0;
    int32_t si = 0;
    int32_t lastHi = hiArr[nspan - 1];
    int32_t curLo = loArr[0], curHi = hiArr[0];
    size_t i = mvs_rune_start(data, len, (size_t)curLo);

    while (i < len) {
        size_t runeStart = i;
        int sym;
        uint8_t c0 = data[i];
        if (c0 < 0x80) {
            sym = (int)a->asciiSym[c0];
            i++;
        } else {
            int32_t r;
            int size = mvs_decode_rune(data + i, len - i, &r);
            i += (size_t)size;
            sym = symbol_of(a, r);
        }
        int atEnd = (i == len);

        while (si < nspan && runeStart >= (size_t)curHi) {
            si++;
            if (si < nspan) {
                curLo = loArr[si];
                curHi = hiArr[si];
            }
        }
        uint64_t cand = (si < nspan && runeStart >= (size_t)curLo) ? a->firstUnanchored[0] : 0;
        for (uint64_t pw = prev; pw; pw &= pw - 1) {
            int p = mvs_ctz64(pw);
            cand |= a->follow[p];
        }
        uint64_t active = cand & a->reach[sym];
        if (active & a->lastAny[0]) return 1;
        if (atEnd && (active & a->lastEnd[0])) return 1;

        hasActive = (active != 0);
        if (!hasActive && (si >= nspan || (size_t)lastHi <= runeStart)) return 0;
        if (!hasActive && si < nspan && (size_t)curLo > runeStart + 32) {
            size_t jump = mvs_rune_start(data, len, (size_t)curLo);
            if (jump > i) {
                prev = 0;
                i = jump;
                continue;
            }
        }
        prev = active;
    }
    return 0;
}

/* nfa_run_anchored 分发: nword>=2 且有 SIMD 档时走 SIMD, 否则标量孪生. */
static int nfa_run_anchored_dispatch(const mvs_nfa *a, const uint8_t *data, size_t len,
                                     const int32_t *lo, const int32_t *hi, int32_t nspan,
                                     int forceScalar) {
	if (a->nword == 1)
		return nfa_run_anchored_1(a, data, len, lo, hi, nspan);
#if defined(MVS_SSE2) || defined(MVS_NEON)
    if (!forceScalar && a->nword >= 2)
        return nfa_run_anchored_simd(a, data, len, lo, hi, nspan);
#else
    (void)forceScalar;
#endif
    return nfa_run_anchored_scalar(a, data, len, lo, hi, nspan);
}

/* nfa_run 分发: nword>=2 且有 SIMD 档时走 SIMD (一次 2 字), 否则走标量孪生.
 * forceScalar!=0 强制标量 (供差分测试对照 SIMD 与标量逐位一致). */
static int nfa_run_dispatch(const mvs_nfa *a, const uint8_t *data, size_t len, int mode,
                            uint8_t *seen, int32_t seenLen, int32_t *out, int32_t cap,
                            int32_t *outTotal, int forceScalar) {
	/* DFA 快路径: 存在性模式时优先用 DFA. 非 ASCII 输入回退 NFA. */
	if (mode == 0 && a->hasDFA) {
		int r = dfa_run(a, data, len);
		if (r >= 0) return r; /* DFA 结果确定 (0 或 1) */
		/* r == -1: 非 ASCII 输入, 回退 NFA */
	}
	if (mode == 0 && a->nword == 1)
		return nfa_run_1_exists(a, data, len);
#if defined(MVS_SSE2) || defined(MVS_NEON)
    if (!forceScalar && a->nword >= 2)
        return nfa_run_simd(a, data, len, mode, seen, seenLen, out, cap, outTotal);
#else
    (void)forceScalar;
#endif
    return nfa_run_scalar(a, data, len, mode, seen, seenLen, out, cap, outTotal);
}

static inline int nfa_run(const mvs_nfa *a, const uint8_t *data, size_t len, int mode,
                          uint8_t *seen, int32_t seenLen, int32_t *out, int32_t cap,
                          int32_t *outTotal) {
    return nfa_run_dispatch(a, data, len, mode, seen, seenLen, out, cap, outTotal, 0);
}

/* ====================================================================
 * blob 解析.
 * unit 布局 (LE): u32 npos, u32 nword, u32 nsym, u32 flags(bit0=hasAnchored);
 *   u64[nword] firstUnanchored, firstAnchored, lastAny, lastEnd;
 *   u64[npos*nword] follow; u64[nsym*nword] reach;
 *   i32[nsym+1] cuts; i32[128] asciiSym; i32[npos] posPat.
 * ==================================================================== */
static int unit_size_add(size_t a, size_t b, size_t *out) {
    if (b > SIZE_MAX - a) return 0;
    *out = a + b;
    return 1;
}

static int unit_size_mul(size_t a, size_t b, size_t *out) {
    if (a && b > SIZE_MAX / a) return 0;
    *out = a * b;
    return 1;
}

/* A set padding bit could be consumed as a follow-row index by either
 * layout. Validate on the wire so standalone C callers get the same bound
 * as LoadImage, before allocating an arena or deriving a lookup table. */
static int valid_word_rows(const uint8_t *p, size_t rows, int nw, int np) {
    if (!(np & 63)) return 1;
    uint64_t invalid = UINT64_MAX << (np & 63);
    for (size_t row=0; row<rows; row++) {
        if (le_u64(p + ((row+1)*(size_t)nw-1)*8) & invalid) return 0;
    }
    return 1;
}

static int parse_unit(const uint8_t *blob, size_t blobLen, size_t off, size_t unitLen, int sparse, mvs_nfa *out) {
    memset(out, 0, sizeof(*out));
    if (off > blobLen || unitLen > blobLen - off || unitLen < 16) return -1;
    const uint8_t *p = blob + off;
    int32_t npos = (int32_t)le_u32(p + 0);
    int32_t nword = (int32_t)le_u32(p + 4);
    int32_t nsym = (int32_t)le_u32(p + 8);
    uint32_t flags = le_u32(p + 12);
    if (npos <= 0 || npos > INT32_MAX - 63 || nword != (npos + 63) / 64 ||
        nsym <= 0 || nsym > 0x110000 || (flags & ~15u)) return -1;

    out->npos = npos;
    out->nword = nword;
    out->nsym = nsym;
    out->hasAnchored = (flags & 1u) ? 1 : 0;

    size_t rows, nU64, nI32, u64Bytes, i32Bytes, arenaBytes, need;
    if (!unit_size_add((size_t)npos, (size_t)nsym, &rows) ||
        !unit_size_add(rows, 4, &rows) ||
        !unit_size_mul(rows, (size_t)nword, &nU64) ||
        !unit_size_add((size_t)nsym, 129, &nI32) ||
        !unit_size_add(nI32, (size_t)npos, &nI32) ||
        !unit_size_mul(nU64, 8, &u64Bytes) ||
        !unit_size_mul(nI32, 4, &i32Bytes) ||
        !unit_size_add(u64Bytes, i32Bytes, &arenaBytes) ||
        !unit_size_add(16, arenaBytes, &need) || need > unitLen) return -1;

    /* The wire format stays dense. Choose CSR only if its values, offsets
     * and column indices together cost less than the original words. */
    blobLen = off + unitLen;
    size_t cells = (size_t)npos*nword, stored = cells, packedBytes = 0;
    size_t cur = off + 16;
    if (!valid_word_rows(blob+cur,rows,nword,npos)) return -1;
    if (sparse && nword > 1 && nword <= 256 && cells <= UINT32_MAX) {
        const uint8_t *fp = blob + cur + (size_t)4*nword*8;
        size_t nonzero = 0;
        for (size_t k = 0; k < cells; k++) nonzero += le_u64(fp + 8*k) != 0;
        size_t indexBytes = ((size_t)npos+1)*4 + nonzero;
        if (indexBytes < (cells-nonzero)*8) {
            stored = nonzero; packedBytes = indexBytes;
            u64Bytes -= (cells-stored)*8;
            arenaBytes = u64Bytes + i32Bytes + packedBytes;
        }
    }
    out->baseArena = malloc(arenaBytes);
    if (!out->baseArena) return -1;
    /* malloc aligns the u64 area; all i32 tables follow its multiple-of-eight
     * size. C owns this block; never retain or alias the caller's Go bytes. */
    uint64_t *words = (uint64_t *)out->baseArena;
    out->firstUnanchored = words; words += nword;
    out->firstAnchored = words; words += nword;
    out->lastAny = words; words += nword;
    out->lastEnd = words; words += nword;
    out->follow = words; words += stored;
    out->reach = words;
    int32_t *ints = (int32_t *)((uint8_t *)out->baseArena + u64Bytes);
    out->cuts = ints; ints += (size_t)nsym + 1;
    out->asciiSym = ints; ints += 128;
    out->posPat = ints;
    if (packedBytes) {
        out->followOff = (uint32_t *)(ints+npos);
        out->followCol = (uint8_t *)(out->followOff + (size_t)npos+1);
    }

#define MVS_RD_U64(dst, count)                                     \
    do {                                                           \
        for (size_t _i = 0; _i < (size_t)(count); _i++)            \
            (dst)[_i] = le_u64(blob + cur + _i * 8);               \
        cur += (size_t)(count) * 8;                                \
    } while (0)
#define MVS_RD_I32(dst, count)                                     \
    do {                                                           \
        for (size_t _i = 0; _i < (size_t)(count); _i++)            \
            (dst)[_i] = le_i32(blob + cur + _i * 4);               \
        cur += (size_t)(count) * 4;                                \
    } while (0)

    MVS_RD_U64(out->firstUnanchored, nword);
    MVS_RD_U64(out->firstAnchored, nword);
    MVS_RD_U64(out->lastAny, nword);
    MVS_RD_U64(out->lastEnd, nword);
    if (out->followOff) {
        uint32_t k = 0;
        for (int pidx = 0; pidx < npos; pidx++) {
            out->followOff[pidx] = k;
            for (int w = 0; w < nword; w++, cur+=8) {
                uint64_t word = le_u64(blob+cur);
                if (!word) continue;
                out->followCol[k] = (uint8_t)w;
                out->follow[k++] = word;
            }
        }
        out->followOff[npos] = k;
    } else {
        MVS_RD_U64(out->follow, cells);
    }
    MVS_RD_U64(out->reach, (size_t)nsym * nword);
    MVS_RD_I32(out->cuts, nsym + 1);
    MVS_RD_I32(out->asciiSym, 128);
    MVS_RD_I32(out->posPat, npos);

#undef MVS_RD_U64
#undef MVS_RD_I32

    for (int b = 0; b < 128; b++)
        if ((uint32_t)out->asciiSym[b] >= (uint32_t)nsym) return -1;
    if (out->cuts[0] != 0 || out->cuts[nsym] != 0x110000) return -1;
    for (int sym = 0; sym < nsym; sym++)
        if (out->cuts[sym] >= out->cuts[sym+1]) return -1;

    /* LimEx 多字扩展 (v3, flags bit3): chainTarget[nword], excMask[nword],
     * excFollow[npos*nword]. 仅 merged unit 写入。 */
    out->hasLimEx = (flags & 0x8u) ? 1 : 0;
    if (out->hasLimEx) {
        size_t limexU64 = (size_t)nword * 2 + (size_t)npos * nword;
        if (limexU64 > (blobLen-cur)/8 || !valid_word_rows(blob+cur,2+(size_t)npos,nword,npos)) return -1;
        out->chainTarget = (uint64_t *)malloc((size_t)nword * 8);
        out->excMask = (uint64_t *)malloc((size_t)nword * 8);
        out->excFollow = (uint64_t *)malloc((size_t)npos * nword * 8);
        if (!out->chainTarget || !out->excMask || !out->excFollow) return -1;
        for (int w = 0; w < nword; w++) { out->chainTarget[w] = le_u64(blob + cur); cur += 8; }
        for (int w = 0; w < nword; w++) { out->excMask[w] = le_u64(blob + cur); cur += 8; }
        for (size_t j = 0; j < (size_t)npos * nword; j++) { out->excFollow[j] = le_u64(blob + cur); cur += 8; }
    }

    /* 断言扩展 (v2 blob, flags bit1 = hasAssert): 在 posPat 之后追加 assert 字段.
     * 布局: u64 chainTarget1, u64 excMask1, u64[npos] excFollow1Flat, u64 condFollowMask1,
     *   i32 nCondFirst, {u8[nCondFirst] guard, u64[nCondFirst] bits},
     *   i32 nCondFollow, {i32[nCondFollow] pos, u8[nCondFollow] guard, u64[nCondFollow] bits},
     *   i32 nCondAccept, {u8[nCondAccept] guard, u64[nCondAccept] bits}.
     * 仅 nword==1 的断言 NFA 才有序列化 (Go 侧保证). */
    out->hasAssert = (flags & 0x2u) ? 1 : 0;
    if (out->hasAssert) {
        if (nword == 1 && npos > 64) return -1;
        /* 计算剩余所需字节数. */
        size_t assertU64 = 3 + (size_t)npos; /* chainTarget1, excMask1, condFollowMask1 + excFollow1Flat[npos] */
        /* 先读固定头部 (chainTarget1, excMask1, excFollow1Flat, condFollowMask1) */
        if (assertU64 > (blobLen-cur)/8 || (nword==1 && !valid_word_rows(blob+cur,assertU64,1,npos))) return -1;
        out->chainTarget1 = le_u64(blob + cur); cur += 8;
        out->excMask1 = le_u64(blob + cur); cur += 8;
        out->excFollow1Flat = (uint64_t *)malloc((size_t)npos * 8);
        if (!out->excFollow1Flat) return -1;
        for (int _i = 0; _i < npos; _i++) { out->excFollow1Flat[_i] = le_u64(blob + cur); cur += 8; }
        out->condFollowMask1 = le_u64(blob + cur); cur += 8;

        /* condFirst: 每个 guard 条目的 bits 为 nword 个 uint64 */
        if (blobLen-cur < 4) return -1;
        out->nCondFirst = (int32_t)le_i32(blob + cur); cur += 4;
        if (out->nCondFirst < 0 || (size_t)out->nCondFirst > (blobLen-cur)/(1 + (size_t)nword*8)) return -1;
        if (out->nCondFirst > 0) {
            size_t guardBytes = (size_t)out->nCondFirst;
            size_t bitsBytes = (size_t)out->nCondFirst * (size_t)nword * 8;
            if (!valid_word_rows(blob+cur+guardBytes,(size_t)out->nCondFirst,nword,npos)) return -1;
            out->condFirstGuard = (uint8_t *)malloc(guardBytes);
            out->condFirstBits = (uint64_t *)malloc(bitsBytes);
            if (!out->condFirstGuard || !out->condFirstBits) return -1;
            for (int _i = 0; _i < out->nCondFirst; _i++) { out->condFirstGuard[_i] = blob[cur + _i]; }
            cur += guardBytes;
            for (size_t _i = 0; _i < bitsBytes/8; _i++) { out->condFirstBits[_i] = le_u64(blob + cur + (size_t)_i * 8); }
            cur += bitsBytes;
        }

        /* condFollow (扁平三元组: pos, guard, bits[nword]) */
        if (blobLen-cur < 4) return -1;
        out->nCondFollow = (int32_t)le_i32(blob + cur); cur += 4;
        if (out->nCondFollow < 0 || (size_t)out->nCondFollow > (blobLen-cur)/(5 + (size_t)nword*8)) return -1;
        uint64_t conditionalSources1 = 0;
        if (out->nCondFollow > 0) {
            size_t posBytes = (size_t)out->nCondFollow * 4;
            size_t guardBytes = (size_t)out->nCondFollow;
            size_t bitsBytes = (size_t)out->nCondFollow * (size_t)nword * 8;
            if (!valid_word_rows(blob+cur+posBytes+guardBytes,(size_t)out->nCondFollow,nword,npos)) return -1;
            out->condFollowPos = (int32_t *)malloc(posBytes);
            out->condFollowGuard = (uint8_t *)malloc(guardBytes);
            out->condFollowBits = (uint64_t *)malloc(bitsBytes);
            if (!out->condFollowPos || !out->condFollowGuard || !out->condFollowBits) return -1;
            for (int _i = 0; _i < out->nCondFollow; _i++) {
                int32_t pos = le_i32(blob + cur + (size_t)_i * 4);
                if (pos < 0 || pos >= npos) return -1;
                out->condFollowPos[_i] = pos;
                if (nword == 1) conditionalSources1 |= UINT64_C(1) << pos;
            }
            cur += posBytes;
            for (int _i = 0; _i < out->nCondFollow; _i++) { out->condFollowGuard[_i] = blob[cur + _i]; }
            cur += guardBytes;
            for (size_t _i = 0; _i < bitsBytes/8; _i++) { out->condFollowBits[_i] = le_u64(blob + cur + (size_t)_i * 8); }
            cur += bitsBytes;
        }
        /* Every reader indexes the derived table only through this mask.
         * Validate the complete source set, not just the zero-count case. */
        if (nword == 1 && out->condFollowMask1 != conditionalSources1) return -1;

        /* condAccept: 每个 guard 条目的 bits 为 nword 个 uint64 */
        if (blobLen-cur < 4) return -1;
        out->nCondAccept = (int32_t)le_i32(blob + cur); cur += 4;
        if (out->nCondAccept < 0 || (size_t)out->nCondAccept > (blobLen-cur)/(1 + (size_t)nword*8)) return -1;
        if (out->nCondAccept > 0) {
            size_t guardBytes = (size_t)out->nCondAccept;
            size_t bitsBytes = (size_t)out->nCondAccept * (size_t)nword * 8;
            if (!valid_word_rows(blob+cur+guardBytes,(size_t)out->nCondAccept,nword,npos)) return -1;
            out->condAcceptGuard = (uint8_t *)malloc(guardBytes);
            out->condAcceptBits = (uint64_t *)malloc(bitsBytes);
            if (!out->condAcceptGuard || !out->condAcceptBits) return -1;
            for (int _i = 0; _i < out->nCondAccept; _i++) { out->condAcceptGuard[_i] = blob[cur + _i]; }
            cur += guardBytes;
            for (size_t _i = 0; _i < bitsBytes/8; _i++) { out->condAcceptBits[_i] = le_u64(blob + cur + (size_t)_i * 8); }
            cur += bitsBytes;
        }

        /* 必要条件预过滤字段 (4 个 i32: necMinRunLen, necRunClass, necRequiredByte, necRequiredCount). */
        if (blobLen-cur < 16) return -1;
        out->necMinRunLen = (int32_t)le_i32(blob + cur); cur += 4;
        out->necRunClass = (int32_t)le_i32(blob + cur); cur += 4;
        out->necRequiredByte = (int32_t)le_i32(blob + cur); cur += 4;
        out->necRequiredCount = (int32_t)le_i32(blob + cur); cur += 4;

        if (nword == 1) {
            out->condFirstEval = (uint64_t *)calloc(64, sizeof(uint64_t));
            /* A validated empty mask means all three single-word readers
             * skip this table. Retain first/accept, which are always read. */
            if (out->nCondFollow > 0)
                out->condFollowEval = (uint64_t *)calloc((size_t)64 * npos, sizeof(uint64_t));
            out->condAcceptEval = (uint64_t *)calloc(64, sizeof(uint64_t));
            if (!out->condFirstEval || !out->condAcceptEval ||
                (out->nCondFollow > 0 && !out->condFollowEval)) return -1;
            for (int B = 0; B < 64; B++) {
                for (int k = 0; k < out->nCondFirst; k++) {
                    if ((out->condFirstGuard[k] & B) == out->condFirstGuard[k])
                        out->condFirstEval[B] |= out->condFirstBits[k];
                }
                for (int k = 0; k < out->nCondFollow; k++) {
                    if ((out->condFollowGuard[k] & B) == out->condFollowGuard[k]) {
                        int32_t p = out->condFollowPos[k];
                        if (p >= 0 && p < npos)
                            out->condFollowEval[(size_t)B * npos + p] |= out->condFollowBits[k];
                    }
                }
                for (int k = 0; k < out->nCondAccept; k++) {
                    if ((out->condAcceptGuard[k] & B) == out->condAcceptGuard[k])
                        out->condAcceptEval[B] |= out->condAcceptBits[k];
                }
            }
        }
    }

    uint64_t fu = 0;
    for (int w = 0; w < nword; w++) fu |= out->firstUnanchored[w];
    out->unanchoredEmpty = (fu == 0) ? 1 : 0;

    /* Vermicelli: 构建 startByteMask — 哪些字节可以开始匹配. */
    out->hasStartByteMask = 0;
    if (!out->unanchoredEmpty) {
        memset(out->startByteMask, 0, 256);
        int anyStart = 0;
        for (int b = 0; b < 128; b++) {
            int sym = (int)out->asciiSym[b];
            const uint64_t *rc = out->reach + (size_t)sym * nword;
            uint64_t overlap = 0;
            /* This mask also guards the entire merged record, including
             * anchored members at offset zero. Omitting firstAnchored can
             * reject their matches when no unanchored member can start. */
            for (int w = 0; w < nword; w++) {
                overlap |= rc[w] & (out->firstUnanchored[w] | out->firstAnchored[w]);
            }
            if (overlap) { out->startByteMask[b] = 1; anyStart = 1; }
        }
#ifdef MVS_NEON
        memset(out->startBits, 0, sizeof(out->startBits));
        for (int b = 0; b < 128; b++)
            out->startBits[b & 15] |= (uint8_t)(out->startByteMask[b] << (b >> 4));
#endif
        out->hasStartByteMask = anyStart ? 1 : 0;
    }

    /* DFA 转换 (可选, flags bit2 = hasDFA). 在所有其他字段之后.
     * 布局: i32 dfaNstates, {i32[nstates*256] next, u8[nstates] accept}. */
    out->hasDFA = (flags & 0x4u) ? 1 : 0;
    if (out->hasDFA) {
        if (blobLen-cur < 4) return -1;
        out->dfaNstates = (int32_t)le_i32(blob + cur); cur += 4;
        if (out->dfaNstates <= 0 || out->dfaNstates > 512) return -1;
        size_t nextBytes = (size_t)out->dfaNstates * 256 * 4;
        size_t acceptBytes = (size_t)out->dfaNstates;
        if (nextBytes + acceptBytes > blobLen-cur) return -1;
        out->dfaNext = (int32_t *)malloc(nextBytes);
        out->dfaAccept = (uint8_t *)malloc(acceptBytes);
        if (!out->dfaNext || !out->dfaAccept) return -1;
        for (int _i = 0; _i < out->dfaNstates * 256; _i++) {
            out->dfaNext[_i] = (int32_t)le_i32(blob + cur + (size_t)_i * 4);
            if (out->dfaNext[_i] < -1 || out->dfaNext[_i]>=out->dfaNstates) return -1;
        }
        cur += nextBytes;
        for (int _i = 0; _i < out->dfaNstates; _i++) {
            out->dfaAccept[_i] = blob[cur + _i];
            if (out->dfaAccept[_i]>1) return -1;
        }
        cur += acceptBytes;
    }
    return cur == blobLen ? 0 : -1;
}

static void free_unit(mvs_nfa *u) {
    free(u->baseArena);
    free(u->chainTarget);
    free(u->excMask);
    free(u->excFollow);
    /* 断言扩展字段. */
    free(u->excFollow1Flat);
    free(u->condFirstGuard);
    free(u->condFirstBits);
    free(u->condFollowPos);
    free(u->condFollowGuard);
    free(u->condFollowBits);
    free(u->condAcceptGuard);
    free(u->condAcceptBits);
    free(u->condFirstEval);
    free(u->condFollowEval);
    free(u->condAcceptEval);
    free(u->dfaNext);
    free(u->dfaAccept);
    memset(u, 0, sizeof(*u));
}

/* db 头布局 (LE): magic[4]="MVS1", u32 version, u32 npat, i32 mergedUnit, u32 nUnits;
 *   i32[npat] slotUnit; u32[nUnits] unitOff; u32[nUnits] unitLen; units... */
static mvscan_db *mvscan_db_open_layout(const uint8_t *blob, size_t len, int sparse) {
    if (!blob || len < 20) return NULL;
    if (blob[0] != 'M' || blob[1] != 'V' || blob[2] != 'S' || blob[3] != '1') return NULL;
    uint32_t version = le_u32(blob + 4);
    if (version != 3 && version != 4) return NULL;
    int32_t npat = (int32_t)le_u32(blob + 8);
    int32_t mergedUnit = (int32_t)le_u32(blob + 12);
    int32_t nUnits = (int32_t)le_u32(blob + 16);
    if (npat < 0 || nUnits < 0 || mergedUnit < -1 || mergedUnit >= nUnits) return NULL;

    size_t headFixed = 20;
    size_t slotBytes, offBytes, lenBytes, headerBytes, unitsBytes;
    if (!unit_size_mul((size_t)npat, 4, &slotBytes) ||
        !unit_size_mul((size_t)nUnits, 4, &offBytes) ||
        !unit_size_add(headFixed, slotBytes, &headerBytes) ||
        !unit_size_add(headerBytes, offBytes, &headerBytes) ||
        !unit_size_add(headerBytes, offBytes, &headerBytes) || headerBytes > len ||
        !unit_size_mul((size_t)nUnits, sizeof(mvs_nfa), &unitsBytes)) return NULL;
    lenBytes = offBytes;

    mvscan_db *db = (mvscan_db *)calloc(1, sizeof(mvscan_db));
    if (!db) return NULL;
    db->npat = npat;
    db->nUnits = nUnits;
    db->mergedUnit = mergedUnit;
    db->slotUnit = (int32_t *)malloc(slotBytes > 0 ? slotBytes : 1);
    db->units = nUnits > 0 ? (mvs_nfa *)calloc(1, unitsBytes) : NULL;
    if (!db->slotUnit || (nUnits > 0 && !db->units)) { mvscan_db_close(db); return NULL; }

    size_t cur = headFixed;
    for (int i = 0; i < npat; i++) { db->slotUnit[i] = le_i32(blob + cur); cur += 4; }
    const uint8_t *offTab = blob + cur; cur += offBytes;
    const uint8_t *lenTab = blob + cur; cur += lenBytes;
    for (int i = 0; i < nUnits; i++) {
        uint32_t uoff = le_u32(offTab + (size_t)i * 4);
        uint32_t ulen = le_u32(lenTab + (size_t)i * 4);
        if ((size_t)uoff > len || (size_t)ulen > len - (size_t)uoff ||
            parse_unit(blob, len, uoff, ulen, sparse, &db->units[i]) != 0) {
            mvscan_db_close(db);
            return NULL;
        }
        if (version == 3 && db->units[i].hasDFA) db->units[i].hasDFA = 2;
    }
    return db;
}

MVSCAN_API mvscan_db *mvscan_db_open(const uint8_t *blob, size_t len) {
    return mvscan_db_open_layout(blob, len, 1);
}

MVSCAN_API void mvscan_db_close(mvscan_db *db) {
    if (!db) return;
    if (db->units) {
        for (int i = 0; i < db->nUnits; i++) free_unit(&db->units[i]);
        free(db->units);
    }
    free(db->slotUnit);
    free(db);
}

MVSCAN_API int32_t mvscan_db_npat(const mvscan_db *db) { return db ? db->npat : 0; }

MVSCAN_API int mvscan_db_has_merged(const mvscan_db *db) {
    return (db && db->mergedUnit >= 0 && db->mergedUnit < db->nUnits) ? 1 : 0;
}

MVSCAN_API int mvscan_db_nfa_exists(const mvscan_db *db, int32_t idx,
                         const uint8_t *data, size_t len) {
    if (!db || idx < 0 || idx >= db->npat) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    return nfa_run(&db->units[u], data, len, 0, NULL, 0, NULL, 0, NULL);
}

MVSCAN_API int32_t mvscan_db_nfa_find_all_1(const mvscan_db *db, int32_t idx,
                                  const uint8_t *data, size_t len,
                                  int32_t *out, int32_t capPairs) {
    if (!db || !data || idx < 0 || idx >= db->npat || capPairs < 0) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    const mvs_nfa *a = &db->units[u];
    if (a->nword != 1 || a->hasAssert) return -1;

    int32_t total = 0;
    size_t pos = 0;
    while (pos <= len) {
        int32_t from, to;
        if (!nfa_find_loc_1(a, data, len, pos, &from, &to)) break;
        if (total < capPairs && out) {
            out[(size_t)total * 2] = from;
            out[(size_t)total * 2 + 1] = to;
        }
        total++;
        if (to > (int32_t)pos) pos = (size_t)to;
        else pos++;
    }
    return total;
}

MVSCAN_API int32_t mvscan_db_nfa_find_all(const mvscan_db *db, int32_t idx,
                                const uint8_t *data, size_t len,
                                int32_t *out, int32_t capPairs) {
    if (!db || !data || idx < 0 || idx >= db->npat || capPairs < 0) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    const mvs_nfa *a = &db->units[u];
    if (a->hasAssert) return -1;
    if (a->nword == 1) return mvscan_db_nfa_find_all_1(db, idx, data, len, out, capPairs);

    uint64_t *prev = (uint64_t *)malloc((size_t)a->nword * sizeof(uint64_t));
    uint64_t *cand = (uint64_t *)malloc((size_t)a->nword * sizeof(uint64_t));
    int32_t *candStart = (int32_t *)malloc((size_t)a->npos * sizeof(int32_t));
    int32_t *prevStart = (int32_t *)malloc((size_t)a->npos * sizeof(int32_t));
    if (!prev || !cand || !candStart || !prevStart) {
        free(prev); free(cand); free(candStart); free(prevStart);
        return MVS_ERR_NOMEM;
    }
    int32_t total = 0;
    size_t pos = 0;
    while (pos <= len) {
        int32_t from, to;
        if (!nfa_find_loc_mw(a, data, len, pos, prev, cand, candStart, prevStart, &from, &to)) break;
        if (total < capPairs && out) { out[(size_t)total * 2] = from; out[(size_t)total * 2 + 1] = to; }
        total++;
        if (to > (int32_t)pos) pos = (size_t)to;
        else pos++;
    }
    free(prev); free(cand); free(candStart); free(prevStart);
    return total;
}

MVSCAN_API void mvscan_db_nfa_exists_many(const mvscan_db *db,
                               const uint8_t *data, size_t len,
                               const int32_t *idxs, int32_t nidx,
                               uint8_t *out) {
    if (!out) return;
    for (int32_t i = 0; i < nidx; i++) {
        uint8_t r = (uint8_t)MVS_ERR_INVALID;
        if (db && idxs) {
            int32_t idx = idxs[i];
            if (idx >= 0 && idx < db->npat) {
                int32_t u = db->slotUnit[idx];
                if (u >= 0 && u < db->nUnits) {
                    r = (uint8_t)nfa_run(&db->units[u], data, len, 0, NULL, 0, NULL, 0, NULL);
                }
            }
        }
        out[i] = r;
    }
}

MVSCAN_API int32_t mvscan_db_merged_scan(const mvscan_db *db,
                              const uint8_t *data, size_t len,
                              uint8_t *seen, int32_t seenLen,
                              int32_t *out, int32_t cap) {
    if (!db || (!data && len > 0) || !seen || seenLen < db->npat || cap < 0 || (!out && cap > 0)) return MVS_ERR_INVALID;
    if (db->mergedUnit < 0 || db->mergedUnit >= db->nUnits) return 0;
    /* Rose-lite 必要条件预检: 数据不含任何能开始匹配的字节 => 跳过整段扫描. */
    mvs_nfa *mu = &db->units[db->mergedUnit];
    if (mu->hasStartByteMask && mvs_next_start(mu, data, 0, len) == len) return 0;
    int32_t total = 0;
    int status = nfa_run(mu, data, len, 1, seen, seenLen, out, cap, &total);
    if (status < 0) return status;
    return total;
}

/* mvscan_db_merged_scan_batch: 批量扫描多条记录, 每条记录独立.
 * 对每条记录跑 merged NFA (重置 prev=0), 把 (recIdx, memberIdx) 写入 out. */
MVSCAN_API int32_t mvscan_db_merged_scan_batch(const mvscan_db *db,
                                    const uint8_t *data, size_t totalLen,
                                    const int32_t *recOff, int32_t nrec,
                                    int32_t *out, int32_t capPairs) {
    if (!db || db->mergedUnit < 0 || db->mergedUnit >= db->nUnits) return -1;
    if (nrec < 0 || capPairs < 0 || (!out && capPairs > 0) ||
        (!data && totalLen > 0) || !recOff) return -1;
    if (nrec == 0) return 0;
    for (int32_t r = 0; r < nrec; r++) {
        if (recOff[r] < 0 || recOff[r + 1] < recOff[r] ||
            (size_t)recOff[r + 1] > totalLen) return -1;
    }
    mvs_nfa *mu = &db->units[db->mergedUnit];
    int32_t total = 0;
    /* seen 缓冲: 每条记录重置 (per-record dedup). 用栈缓冲 (npat 通常 < 1024). */
    uint8_t stackSeen[1024];
    uint8_t *seen = (db->npat <= 1024) ? stackSeen : (uint8_t *)malloc((size_t)db->npat);
    if (!seen) return MVS_ERR_NOMEM;
    int32_t stackOut[256];
    /* A record can match every member. Retain the small stack fast path but
     * allocate full member capacity when needed; caller capacity only limits
     * writes, never the returned total required capacity. */
    int32_t *recordOut = stackOut;
    if (db->npat > 256) {
        if ((size_t)db->npat > SIZE_MAX / sizeof(*recordOut)) {
            if (seen != stackSeen) free(seen);
            return MVS_ERR_OVERFLOW;
        }
        recordOut = (int32_t *)malloc((size_t)db->npat * sizeof(*recordOut));
        if (!recordOut) {
            if (seen != stackSeen) free(seen);
            return MVS_ERR_NOMEM;
        }
    }
    for (int32_t r = 0; r < nrec; r++) {
        size_t off0 = (size_t)recOff[r];
        size_t off1 = (size_t)recOff[r + 1];
        if (off0 >= totalLen || off1 > totalLen || off1 <= off0) continue;
        size_t rlen = off1 - off0;
        const uint8_t *rdata = data + off0;
        /* Rose-lite skip */
        if (mu->hasStartByteMask && mvs_next_start(mu, rdata, 0, rlen) == rlen) continue;
        /* 重置 seen */
        memset(seen, 0, (size_t)db->npat);
        int32_t recTotal = 0;
        int status = nfa_run(mu, rdata, rlen, 1, seen, db->npat, recordOut, db->npat, &recTotal);
        if (status < 0) {
            if (recordOut != stackOut) free(recordOut);
            if (seen != stackSeen) free(seen);
            return status;
        }
        /* 输出 (recIdx, memberIdx) 对 */
        for (int32_t k = 0; k < recTotal; k++) {
            if (total == INT32_MAX) {
                if (recordOut != stackOut) free(recordOut);
                if (seen != stackSeen) free(seen);
                return -2;
            }
            if (total < capPairs) {
                out[(size_t)total * 2] = r;
                out[(size_t)total * 2 + 1] = recordOut[k];
            }
            total++;
        }
    }
    if (recordOut != stackOut) free(recordOut);
    if (seen != stackSeen) free(seen);
    return total;
}

/* 强制标量孪生入口: 供差分测试对照默认 (SIMD) 分发, 二者命中必逐位一致. */
MVSCAN_API int mvscan_db_nfa_exists_scalar(const mvscan_db *db, int32_t idx,
                                const uint8_t *data, size_t len) {
    if (!db || idx < 0 || idx >= db->npat) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    return nfa_run_dispatch(&db->units[u], data, len, 0, NULL, 0, NULL, 0, NULL, 1);
}

/* 锚定式存在性: 仅在 spans 注入区间内注入 first (对应 Go existsInAnchored).
 * spans 以平行数组 lo[0..nspan) / hi[0..nspan) 传入, 避免 Go 侧 C 结构体分配. */
MVSCAN_API int mvscan_db_nfa_exists_anchored(const mvscan_db *db, int32_t idx,
                                   const uint8_t *data, size_t len,
                                   const int32_t *lo, const int32_t *hi, int32_t nspan) {
    if (!db || idx < 0 || idx >= db->npat) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    if (!lo || !hi || nspan <= 0) return 0;
    return nfa_run_anchored_dispatch(&db->units[u], data, len, lo, hi, nspan, 0);
}

/* 锚定式存在性 (强制标量孪生, 供差分测试). */
MVSCAN_API int mvscan_db_nfa_exists_anchored_scalar(const mvscan_db *db, int32_t idx,
                                          const uint8_t *data, size_t len,
                                          const int32_t *lo, const int32_t *hi, int32_t nspan) {
    if (!db || idx < 0 || idx >= db->npat) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    if (!lo || !hi || nspan <= 0) return 0;
    return nfa_run_anchored_dispatch(&db->units[u], data, len, lo, hi, nspan, 1);
}

/* 批量锚定式存在性: 一次 cgo 对多条 pattern 各自做锚定式扫描, 摊薄跨界开销. */
MVSCAN_API void mvscan_db_nfa_exists_anchored_many(const mvscan_db *db,
                                         const uint8_t *data, size_t len,
                                         const int32_t *idxs, int32_t npat,
                                         const int32_t *patSpanOff,
                                         const int32_t *spansLo, const int32_t *spansHi,
                                         int32_t totalSpans,
                                         uint8_t *out) {
    if (!out) return;
    if (!db || !idxs || !patSpanOff || totalSpans < 0 ||
        (totalSpans > 0 && (!spansLo || !spansHi)) || (!data && len > 0)) {
        for (int32_t i = 0; i < npat; i++) out[i] = (uint8_t)MVS_ERR_INVALID;
        return;
    }
    for (int32_t i = 0; i < npat; i++) {
        int32_t idx = idxs[i];
        uint8_t r = (uint8_t)MVS_ERR_INVALID;
        if (idx >= 0 && idx < db->npat) {
            int32_t u = db->slotUnit[idx];
            if (u >= 0 && u < db->nUnits) {
                int32_t off0 = patSpanOff[i];
                int32_t off1 = patSpanOff[i + 1];
                if (off0 < 0 || off1 < off0 || off1 > totalSpans) {
                    out[i] = (uint8_t)MVS_ERR_INVALID;
                    continue;
                }
                int32_t nspan = off1 - off0;
                if (nspan > 0) {
                    const int32_t *lo = spansLo + off0;
                    const int32_t *hi = spansHi + off0;
                    r = (uint8_t)nfa_run_anchored_dispatch(&db->units[u], data, len, lo, hi, nspan, 0);
                } else if (nspan == 0) {
                    r = 0;
                }
            }
        }
        out[i] = r;
    }
}

MVSCAN_API int32_t mvscan_db_merged_scan_scalar(const mvscan_db *db,
                                     const uint8_t *data, size_t len,
                                     uint8_t *seen, int32_t seenLen,
                                     int32_t *out, int32_t cap) {
    if (!db || (!data && len > 0) || !seen || seenLen < db->npat || cap < 0 || (!out && cap > 0)) return MVS_ERR_INVALID;
    if (db->mergedUnit < 0 || db->mergedUnit >= db->nUnits) return 0;
    int32_t total = 0;
    int status = nfa_run_dispatch(&db->units[db->mergedUnit], data, len, 1, seen, seenLen, out, cap, &total, 1);
    if (status < 0) return status;
    return total;
}

/* 可观测: 报告是否编入 SIMD 档 (1) 还是纯标量 (0). */
MVSCAN_API int mvscan_simd_enabled(void) {
#if defined(MVS_SSE2) || defined(MVS_NEON)
    return 1;
#else
    return 0;
#endif
}

/* mvscan_db_combined_scan: 单次数据遍历同时跑 merged NFA + 多个 assert NFA.
 * 消除第二次数据遍历 (merged + assert 各扫一遍 -> 合并为一次).
 * 对每个字节: 先推进 merged NFA 状态, 再推进每个 assert NFA 状态.
 * assert NFA 的边界条件与 rune 解码融合在线产出，避免预算边界 + NFA 的双趟扫描. */
MVSCAN_API int32_t mvscan_db_combined_scan(const mvscan_db *db,
                                const uint8_t *data, size_t len,
                                uint8_t *mergedSeen, int32_t mergedSeenLen,
                                int32_t *mergedOut, int32_t mergedCap,
                                int32_t *mergedTotalOut,
                                const int32_t *assertIdxs, int32_t nAssert,
                                uint8_t *boundBuf,
                                int32_t *assertOut, int32_t assertCap) {
    if (mergedTotalOut) *mergedTotalOut = 0;
    if (!db || (!data && len > 0) || nAssert < 0 || (nAssert > 0 && !assertIdxs) ||
        mergedCap < 0 || assertCap < 0 || (!mergedOut && mergedCap > 0) ||
        (!assertOut && assertCap > 0) || !mergedSeen || mergedSeenLen < db->npat) return MVS_ERR_INVALID;
    if (len == 0) return 0;

    /* 获取 assert NFA 单元 */
    mvs_nfa *stackAssertNFAs[16];
    mvs_nfa **assertNFAs = NULL;
    int assertNFAsHeap = 0;
    int32_t nAssertReal = 0;
    if (nAssert > 0 && assertIdxs) {
        if (nAssert <= 16) {
            assertNFAs = stackAssertNFAs;
        } else {
            assertNFAs = (mvs_nfa **)malloc((size_t)nAssert * sizeof(mvs_nfa *));
            assertNFAsHeap = 1;
        }
        if (!assertNFAs) return MVS_ERR_NOMEM;
        for (int32_t i = 0; i < nAssert; i++) {
            int32_t idx = assertIdxs[i];
            if (idx < 0 || idx >= db->npat) { if (assertNFAsHeap) free(assertNFAs); return MVS_ERR_INVALID; }
            int32_t u = db->slotUnit[idx];
            if (u < 0 || u >= db->nUnits) { if (assertNFAsHeap) free(assertNFAs); return MVS_ERR_INVALID; }
            mvs_nfa *a = &db->units[u];
            if (!a->hasAssert || a->nword != 1) { if (assertNFAsHeap) free(assertNFAs); return MVS_ERR_INVALID; }
            assertNFAs[i] = a;
            nAssertReal++;
        }
    }

    /* 获取 merged NFA */
    mvs_nfa *mu = NULL;
    if (db->mergedUnit >= 0 && db->mergedUnit < db->nUnits) {
        mu = &db->units[db->mergedUnit];
        /* Rose-lite skip */
        if (mu->hasStartByteMask && mvs_next_start(mu, data, 0, len) == len) mu = NULL;
    }

    /* 如果没有 merged 也没有 assert, 直接返回 */
    if (!mu && nAssertReal == 0) {
        if (assertNFAsHeap) free(assertNFAs);
        if (mergedTotalOut) *mergedTotalOut = 0;
        return 0;
    }

    /* 分配 merged NFA 工作缓冲 (用栈缓冲避免 malloc) */
    int mw = mu ? mu->nword : 0;
    uint64_t stackMPrev[8], stackMCand[8];
    uint64_t *mPrev = NULL, *mCand = NULL;
    if (mu) {
        if (mw <= 8) { mPrev = stackMPrev; mCand = stackMCand; memset(mPrev, 0, (size_t)mw * 8); }
        else { mPrev = (uint64_t *)calloc((size_t)mw, sizeof(uint64_t)); mCand = (uint64_t *)malloc((size_t)mw * sizeof(uint64_t)); }
    }

    /* 分配 assert NFA 工作缓冲 (用栈缓冲) */
    uint64_t stackAPrev[16];
    uint8_t stackADone[16];
    uint64_t *aPrev = NULL;
    uint8_t *aDone = NULL;
    if (nAssertReal > 0) {
        if (nAssert <= 16) { aPrev = stackAPrev; aDone = stackADone; memset(aPrev, 0, (size_t)nAssert * 8); memset(aDone, 0, (size_t)nAssert); }
        else { aPrev = (uint64_t *)calloc((size_t)nAssert, sizeof(uint64_t)); aDone = (uint8_t *)calloc((size_t)nAssert, 1); }
    }

    if ((mu && (!mPrev || !mCand)) || (nAssertReal > 0 && (!aPrev || !aDone))) {
        if (mu && mw > 8) { free(mPrev); free(mCand); }
        if (nAssertReal > 0 && nAssert > 16) { free(aPrev); free(aDone); }
        if (assertNFAsHeap) free(assertNFAs);
        return MVS_ERR_NOMEM;
    }

    int32_t mergedTotal = 0;
    int32_t assertTotal = 0;
    int mergedDormant = 1;

    size_t i = 0;
    int32_t curRune;
    int curSize = mvs_decode_rune(data, len, &curRune);
    uint8_t bpre = mvs_boundary_conds(-1, curRune);
    while (i < len) {
        /* 当前 rune 已由上一轮 lookahead 解码；同时窥视下一 rune，在线生成两侧边界。 */
        size_t ni = i + (size_t)curSize;
        int32_t nextRune = -1;
        int nextSize = 0;
        if (ni < len) nextSize = mvs_decode_rune(data + ni, len - ni, &nextRune);
        uint8_t bpost = mvs_boundary_conds(curRune, nextRune);
        if (boundBuf) {
            boundBuf[i] = bpre;
            boundBuf[ni] = bpost;
        }
        int atStart = (i == 0);
        int atEnd = (ni == len);
        int skipMerged = mu && mergedDormant && !atStart && curRune >= 0 && curRune < 0x80 &&
                         mu->hasStartByteMask && !mu->startByteMask[curRune];
        int sym = 0;
        if (mu && !skipMerged) {
            sym = curRune >= 0 && curRune < 0x80 ? (int)mu->asciiSym[curRune] : symbol_of(mu, curRune);
        }

        /* ---- merged NFA 递推 ---- */
        if (mu && !skipMerged) {
            if (mu->hasLimEx) {
                uint64_t carry = 0;
                for (int w = 0; w < mw; w++) {
                    uint64_t v = mPrev[w];
                    uint64_t shifted = (v << 1) | carry;
                    carry = v >> 63;
                    mCand[w] = mu->firstUnanchored[w] | (shifted & mu->chainTarget[w]);
                }
                if (atStart && mu->hasAnchored) row_or_v(mCand, mu->firstAnchored, mw);
                for (int w = 0; w < mw; w++) {
                    uint64_t ex = mPrev[w] & mu->excMask[w];
                    while (ex) {
                        int p = (w << 6) + mvs_ctz64(ex);
                        ex &= ex - 1;
                        row_or_v(mCand, mu->excFollow + (size_t)p * mw, mw);
                    }
                }
            } else {
                row_copy_v(mCand, mu->firstUnanchored, mw);
                if (atStart && mu->hasAnchored) row_or_v(mCand, mu->firstAnchored, mw);
                for (int w = 0; w < mw; w++) {
                    uint64_t pw = mPrev[w];
                    while (pw) {
                        int p = (w << 6) + mvs_ctz64(pw);
                        pw &= pw - 1;
                        if (mu->followOff) sparse_follow_or(mu, p, mCand);
                    else row_or_v(mCand, mu->follow + (size_t)p * mw, mw);
                    }
                }
            }
            const uint64_t *rc = mu->reach + (size_t)sym * mw;
            uint64_t anyActive = 0;
            for (int w = 0; w < mw; w++) {
                mPrev[w] = mCand[w] & rc[w];
                anyActive |= mPrev[w];
                uint64_t acc = mPrev[w] & mu->lastAny[w];
                if (atEnd) acc |= mPrev[w] & mu->lastEnd[w];
                while (acc) {
                    int p = (w << 6) + mvs_ctz64(acc);
                    acc &= acc - 1;
                    int32_t id = mu->posPat[p];
                    if (id >= 0 && id < mergedSeenLen && !mergedSeen[id]) {
                        mergedSeen[id] = 1;
                        if (mergedTotal < mergedCap) mergedOut[mergedTotal] = id;
                        mergedTotal++;
                    }
                }
            }
            mergedDormant = (anyActive == 0);
            /* The assertion lanes still need every boundary. */
        }

        /* ---- assert NFA 递推 (每个单字 NFA) ---- */
        if (nAssertReal > 0) {
            for (int32_t k = 0; k < nAssert; k++) {
                if (!assertNFAs[k] || aDone[k]) continue;
                mvs_nfa *a = assertNFAs[k];
                if (a->nword != 1) continue; /* 仅单字 assert */
				/* 每条 NFA 的压缩字母表独立，不能复用 merged unit 的 sym。 */
				int asym = curRune >= 0 && curRune < 0x80 ?
					(int)a->asciiSym[curRune] : symbol_of(a, curRune);

                uint64_t prev = aPrev[k];
                /* LimEx: 链边 + 异常 */
                uint64_t shifted = (prev << 1) & a->chainTarget1;
                uint64_t cand = a->firstUnanchored[0] | shifted;
                cand |= a->condFirstEval[bpre & 63u];
                /* exc */
                uint64_t exc = prev & a->excMask1;
                while (exc) {
                    int p = mvs_ctz64(exc);
                    exc &= exc - 1;
                    cand |= a->excFollow1Flat[p];
                }
                /* condFollow */
                uint64_t cfm = prev & a->condFollowMask1;
                while (cfm) {
                    int p = mvs_ctz64(cfm);
                    cfm &= cfm - 1;
                    cand |= a->condFollowEval[(size_t)(bpre & 63u) * a->npos + p];
                }
                /* active + accept */
                uint64_t active = cand & a->reach[(size_t)asym * a->nword];
                if (active & a->lastAny[0]) {
                    aDone[k] = 1;
                    if (assertTotal < assertCap) assertOut[assertTotal] = assertIdxs[k];
                    assertTotal++;
                }
                if (!aDone[k] && (active & a->condAcceptEval[bpost & 63u])) {
                    aDone[k] = 1;
                    if (assertTotal < assertCap) assertOut[assertTotal] = assertIdxs[k];
                    assertTotal++;
                }
                aPrev[k] = active;
            }
        }

        i = ni;
        curRune = nextRune;
        curSize = nextSize;
        bpre = bpost;
    }

    /* 清理 (仅 free 非栈缓冲) */
    if (mu && mw > 8) { free(mPrev); free(mCand); }
    if (nAssertReal > 0 && nAssert > 16) { free(aPrev); free(aDone); }
    if (assertNFAsHeap) free(assertNFAs);
    if (mergedTotalOut) *mergedTotalOut = mergedTotal;
    return assertTotal;
}

/* 单趟推进多条 always-on assert NFA. 常见的单字 LimEx 单元共享 rune 解码与
 * 边界计算；其余形态走单条正确性回退，不让快路径收窄公共 API 语义. */
MVSCAN_API void mvscan_db_nfa_exists_assert_online_many(const mvscan_db *db,
                                             const uint8_t *data, size_t len,
                                             const int32_t *idxs, int32_t nidx,
                                             uint8_t *out) {
    if (!out || nidx <= 0) return;
    memset(out, 0, (size_t)nidx);
    if (!db || (!data && len > 0) || !idxs) {
        memset(out, (uint8_t)MVS_ERR_INVALID, (size_t)nidx);
        return;
    }
    if (len == 0) return;

    mvs_nfa *stackNFAs[16];
    uint64_t stackPrev[16];
    mvs_nfa **nfas = stackNFAs;
    uint64_t *prev = stackPrev;
    if (nidx > 16) {
        nfas = (mvs_nfa **)malloc((size_t)nidx * sizeof(*nfas));
        prev = (uint64_t *)malloc((size_t)nidx * sizeof(*prev));
        if (!nfas || !prev) {
            free(nfas);
            free(prev);
            memset(out, (uint8_t)MVS_ERR_NOMEM, (size_t)nidx);
            return;
        }
    }
    memset(nfas, 0, (size_t)nidx * sizeof(*nfas));
    memset(prev, 0, (size_t)nidx * sizeof(*prev));

    int32_t activeCount = 0;
    int needBoundFallback = 0;
    for (int32_t k = 0; k < nidx; k++) {
        int32_t idx = idxs[k];
        if (idx < 0 || idx >= db->npat) { out[k] = (uint8_t)MVS_ERR_INVALID; continue; }
        int32_t u = db->slotUnit[idx];
        if (u < 0 || u >= db->nUnits) { out[k] = (uint8_t)MVS_ERR_INVALID; continue; }
        mvs_nfa *a = &db->units[u];
        if (!a->hasAssert) { out[k] = (uint8_t)MVS_ERR_INVALID; continue; }
        if (a->nword == 1 && a->hasLimEx) {
            nfas[k] = a;
            activeCount++;
        } else if (a->nword > 1) {
            out[k] = (uint8_t)nfa_run_assert_mw_online(a, data, len);
        } else {
            needBoundFallback = 1;
        }
    }

    if (needBoundFallback) {
        uint8_t *bound = len < SIZE_MAX ? (uint8_t *)malloc(len + 1) : NULL;
        if (bound) {
            mvscan_compute_boundaries(data, len, bound);
            for (int32_t k = 0; k < nidx; k++) {
                int32_t idx = idxs[k];
                if (idx < 0 || idx >= db->npat) continue;
                int32_t u = db->slotUnit[idx];
                if (u < 0 || u >= db->nUnits) continue;
                mvs_nfa *a = &db->units[u];
                if (a->hasAssert && a->nword == 1 && !a->hasLimEx)
                    out[k] = (uint8_t)nfa_run_assert_1(a, data, len, bound);
            }
            free(bound);
        } else {
            for (int32_t k = 0; k < nidx; k++) {
                int32_t idx = idxs[k];
                if (idx < 0 || idx >= db->npat) continue;
                int32_t u = db->slotUnit[idx];
                if (u < 0 || u >= db->nUnits) continue;
                mvs_nfa *a = &db->units[u];
                if (a->hasAssert && a->nword == 1 && !a->hasLimEx)
                    out[k] = (uint8_t)MVS_ERR_NOMEM;
            }
        }
    }

    if (activeCount > 0) {
        size_t i = 0;
        int32_t curRune;
        int curSize = mvs_decode_rune(data, len, &curRune);
        uint8_t bpre = mvs_boundary_conds(-1, curRune);
        while (i < len && activeCount > 0) {
            size_t ni = i + (size_t)curSize;
            int32_t nextRune = -1;
            int nextSize = 0;
            if (ni < len) nextSize = mvs_decode_rune(data + ni, len - ni, &nextRune);
            uint8_t bpost = mvs_boundary_conds(curRune, nextRune);

            for (int32_t k = 0; k < nidx; k++) {
                mvs_nfa *a = nfas[k];
                if (!a) continue;
                int sym = curRune >= 0 && curRune < 0x80 ?
                    (int)a->asciiSym[curRune] : symbol_of(a, curRune);
                uint64_t old = prev[k];
                uint64_t cand = a->firstUnanchored[0] |
                    ((old << 1) & a->chainTarget1) |
                    a->condFirstEval[bpre & 63u];
                uint64_t exc = old & a->excMask1;
                while (exc) {
                    int p = mvs_ctz64(exc);
                    exc &= exc - 1;
                    cand |= a->excFollow1Flat[p];
                }
                uint64_t cfm = old & a->condFollowMask1;
                while (cfm) {
                    int p = mvs_ctz64(cfm);
                    cfm &= cfm - 1;
                    cand |= a->condFollowEval[(size_t)(bpre & 63u) * a->npos + p];
                }
                uint64_t now = cand & a->reach[(size_t)sym];
                if ((now & a->lastAny[0]) || (now & a->condAcceptEval[bpost & 63u])) {
                    out[k] = 1;
                    nfas[k] = NULL;
                    activeCount--;
                } else {
                    prev[k] = now;
                }
            }
            i = ni;
            curRune = nextRune;
            curSize = nextSize;
            bpre = bpost;
        }
    }

    if (nidx > 16) {
        free(nfas);
        free(prev);
    }
}

/* mvscan_db_dfa_scan_batch: 在单次调用中对多个 DFA 模式扫描同一段 data.
 * 对每个 idx 逐个跑 dfa_run, 把命中的 idx 写入 out. 返回命中数.
 * 非 ASCII 输入时 DFA 回退 NFA (逐个 idx). 一次 cgo 调用完成所有 DFA 模式. */
MVSCAN_API int32_t mvscan_db_dfa_scan_batch(const mvscan_db *db,
                                 const uint8_t *data, size_t len,
                                 const int32_t *idxs, int32_t nidx,
                                 int32_t *out, int32_t cap) {
    if (!db || !data || !idxs || nidx <= 0) return 0;
    int32_t total = 0;
    for (int32_t i = 0; i < nidx; i++) {
        int32_t idx = idxs[i];
        if (idx < 0 || idx >= db->npat) continue;
        int32_t u = db->slotUnit[idx];
        if (u < 0 || u >= db->nUnits) continue;
        mvs_nfa *a = &db->units[u];
        if (!a->hasDFA) continue;
        /* Dispatch already tries the DFA once before the NFA fallback. */
        int r = nfa_run_dispatch(a, data, len, 0, NULL, 0, NULL, 0, NULL, 0);
        if (r < 0) return r;
        if (r == 1) {
            if (total < cap) out[total] = idx;
            total++;
        }
    }
    return total;
}

/* mvscan_db_nfa_exists_assert_self: 自包含断言扫描 — 内部预算边界, 不需外部 bound 参数.
 * 省去 Go 侧 sharedBound 一次 cgo 调用 (每报文省 1 次跨界). */
MVSCAN_API int mvscan_db_nfa_exists_assert_self(const mvscan_db *db, int32_t idx,
                                     const uint8_t *data, size_t len,
                                     uint8_t *boundBuf) {
    if (!db || idx < 0 || idx >= db->npat) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    mvs_nfa *a = &db->units[u];
    if (!a->hasAssert) return -1;
    /* 内部预算边界 */
    if (data && len > 0 && boundBuf) {
        mvscan_compute_boundaries(data, len, boundBuf);
    } else if (boundBuf && len == 0) {
        boundBuf[0] = MVS_COND_BEGIN_TEXT | MVS_COND_END_TEXT | MVS_COND_BEGIN_LINE | MVS_COND_END_LINE | MVS_COND_NO_WORD_BOUND;
    }
    if (a->nword == 1)
        return nfa_run_assert_1(a, data, len, boundBuf);
    return nfa_run_assert_mw(a, data, len, boundBuf);
}

MVSCAN_API int mvscan_db_nfa_exists_assert_online(const mvscan_db *db, int32_t idx,
                                       const uint8_t *data, size_t len) {
    if (!db || idx < 0 || idx >= db->npat || !data || len == 0) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    mvs_nfa *a = &db->units[u];
    if (!a->hasAssert || a->nword <= 1) return -1;
    return nfa_run_assert_mw_online(a, data, len);
}

/* ====================================================================
 * 断言 NFA 公共 API (v2 blob 扩展).
 * ==================================================================== */

/* mvscan_compute_boundaries: 公共入口, 复刻 Go computeBoundaries. */
MVSCAN_API void mvscan_compute_boundaries_pub(const uint8_t *data, size_t len, uint8_t *buf) {
    mvscan_compute_boundaries(data, len, buf);
}

/* mvscan_db_nfa_exists_assert: 断言 NFA 单字存在性扫描 (含 guard 门控).
 * bound 由调用方预算 (mvscan_compute_boundaries_pub). 仅用于 hasAssert 且 nword==1 的 NFA.
 * 返回 1 命中 / 0 不命中 / -1 无 NFA 或非断言 NFA. */
MVSCAN_API int mvscan_db_nfa_exists_assert(const mvscan_db *db, int32_t idx,
                                const uint8_t *data, size_t len,
                                const uint8_t *bound) {
    if (!db || idx < 0 || idx >= db->npat) return -1;
    int32_t u = db->slotUnit[idx];
    if (u < 0 || u >= db->nUnits) return -1;
    mvs_nfa *a = &db->units[u];
    if (!a->hasAssert) return -1;
    if (a->nword == 1)
        return nfa_run_assert_1(a, data, len, bound);
    return nfa_run_assert_mw(a, data, len, bound);
}

/* mvscan_db_nfa_exists_assert_many: 一次 cgo 对多条断言 always-on NFA 各自做断言存在性,
 * 内部预算边界 (每报文一次), 摊薄 "每 pattern 一次 cgo" 的跨界开销.
 * boundBuf 由调用方提供 (容量 >= len+1). 仅用于 hasAssert 且 nword==1 的 NFA. */
MVSCAN_API void mvscan_db_nfa_exists_assert_many(const mvscan_db *db,
                                      const uint8_t *data, size_t len,
                                      const int32_t *idxs, int32_t nidx,
                                      uint8_t *boundBuf,
                                      uint8_t *out) {
    if (!out) return;
    if (nidx <= 0) return;
    /* 预算边界一次 (跨多条断言 NFA 共享). */
    if (data && len > 0 && boundBuf) {
        mvscan_compute_boundaries(data, len, boundBuf);
    } else if (boundBuf && len == 0) {
        boundBuf[0] = MVS_COND_BEGIN_TEXT | MVS_COND_END_TEXT | MVS_COND_BEGIN_LINE | MVS_COND_END_LINE | MVS_COND_NO_WORD_BOUND;
    }
    for (int32_t i = 0; i < nidx; i++) {
        uint8_t r = (uint8_t)MVS_ERR_INVALID;
        if (db && idxs && boundBuf) {
            int32_t idx = idxs[i];
            if (idx >= 0 && idx < db->npat) {
                int32_t u = db->slotUnit[idx];
                if (u >= 0 && u < db->nUnits) {
                    mvs_nfa *a = &db->units[u];
                    if (a->hasAssert && a->nword == 1) {
                        r = (uint8_t)nfa_run_assert_1(a, data, len, boundBuf);
                    }
                }
            }
        }
        out[i] = r;
    }
}

#define MREHS_API static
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
#undef MREHS_API
/* Private, pointer-free host/runtime records. All indices address immutable
 * database slices or scratch-local storage for this invocation only. */
#ifndef MVSCAN_TRIGGER_H
#define MVSCAN_TRIGGER_H
#include <stdint.h>
enum { TR_BATCH, TR_WINDOW, TR_ANCHOR, TR_BI, TR_GO, TR_ASSERT_ANCHOR };
enum { TR_HIT, TR_VERIFY, TR_DEFER, TR_REVERSE, TR_ASSERT, TR_ERROR, TR_ANCHOR_ERROR };
typedef struct {
    int32_t route, width, head, tail, gateHead, chain, clamp, wide;
} tr_rule;
typedef struct {
    int32_t start, slot;
} tr_literal;
typedef struct {
    int32_t idx, head, tail;
} tr_edge;
typedef struct {
    int32_t start, split, count, minGap, maxGap, head, tail, prefix;
} tr_chain;
typedef struct {
    uint32_t gen;
    int32_t lo, hi, revLo, revHi, done, chainLo, chainHi;
} tr_state;
typedef struct {
    uint32_t gen;
    int32_t first, last;
} tr_history;
typedef struct {
    int32_t idx, kind, lo, hi;
} tr_event;
#endif
/* Ordered joins use per-literal, forward hit lists. Teddy emits starts in
 * ascending order, so the ends of any one literal are also sorted. */
typedef struct {
    const int32_t *pairs, *next, *offset, *slots;
    const uint8_t *text, *data;
    const tr_history *history;
    uint32_t gen;
    int32_t len;
} tr_input;

static int32_t tr_low(int32_t end, int32_t width) { return width < 0 || width > end ? 0 : end - width; }
static int32_t tr_high(int32_t end, int32_t width, int32_t len) {
    return width < 0 || width > len - end ? len : end + width;
}
static int32_t tr_rune_edge(const tr_input *in, int32_t cut, int upper) {
    if (cut > 0 && cut < in->len && (in->data[cut] & 192) == 128) {
        for (int32_t j = cut - 1; j >= 0 && cut - j <= 3; j--) {
            if ((in->data[j] & 192) != 128) {
                int32_t rune;
                int32_t end = j + mvs_decode_rune(in->data + j, (size_t)(in->len - j), &rune);
                if (end > cut)
                    return upper ? end : j;
                break;
            }
        }
    }
    return cut;
}
static void tr_union(int32_t *lo, int32_t *hi, int32_t a, int32_t b) {
    if (a < *lo)
        *lo = a;
    if (b > *hi)
        *hi = b;
}
static int32_t tr_end(const tr_input *in, int32_t hit) { return in->pairs[(size_t)hit * 2]; }

/* Match alignRuneStart used by the localized PCRE2 verifier, including
 * its conservative leftward adjustment on malformed UTF-8. */
static int32_t tr_gate_start(const uint8_t *data, int32_t end, int32_t head) {
    if (head < 0)
        return -1;
    int32_t lo = end <= head ? 0 : end - head - 1;
    while (lo > 0 && (data[lo] & 192) == 128)
        lo--;
    return lo;
}

static void tr_join(const tr_input *in, const tr_chain *plan, tr_state *st) {
    st->chainLo = in->len;
    st->chainHi = -1;
    const int32_t *slots = in->slots + plan->start;
    for (int a = 0; a < plan->split; a++) {
        int slot = slots[a], off = in->offset[slot], width = in->offset[slot + 1] - off;
        const tr_history *left = &in->history[slot];
        if (plan->prefix) {
            if (width > in->len || !ascii_equal_lower(in->data, in->text + off, (size_t)width))
                continue;
        } else if (left->gen != in->gen)
            continue;
        for (int b = plan->split; b < plan->count; b++) {
            int rs = slots[b], rw = in->offset[rs + 1] - in->offset[rs];
            const tr_history *right = &in->history[rs];
            if (right->gen != in->gen)
                continue;
            int32_t first = plan->prefix ? width : tr_end(in, left->first), last = tr_end(in, right->last);
            if ((int64_t)last - rw - first < plan->minGap)
                continue;
            if (plan->maxGap >= 0) {
                int32_t i = plan->prefix ? -1 : left->first;
                first = -1;
                last = -1;
                for (int32_t j = right->first; j >= 0; j = in->next[j]) {
                    int32_t end = tr_end(in, j), start = end - rw;
                    while (i >= 0 && (int64_t)start - tr_end(in, i) > plan->maxGap)
                        i = in->next[i];
                    if (i < 0 && !plan->prefix)
                        break;
                    int32_t le = plan->prefix ? width : tr_end(in, i);
                    int64_t gap = (int64_t)start - le;
                    if (gap < plan->minGap || gap > plan->maxGap)
                        continue;
                    if (first < 0)
                        first = le;
                    last = end;
                }
                if (last < 0)
                    continue;
            }
            tr_union(&st->chainLo, &st->chainHi, tr_low(first - width, plan->head),
                     tr_high(last, plan->tail, in->len));
        }
    }
}

/* No pointers escape. On a cold hit-buffer overflow, publish only the
 * required capacity. Each pattern produces at most one replay event. */
static int32_t tr_scan(const mvscan_db *db, const mrehs_pf *pf, const uint8_t *data, int32_t len,
                       const tr_rule *rules, const tr_literal *lits, const tr_edge *edges,
                       const tr_chain *chains, const int32_t *slots, const uint8_t *text,
                       const int32_t *offset, tr_state *state, tr_history *history, uint32_t gen,
                       int32_t *pairs, int32_t capacity, int32_t *next, int32_t *queues, tr_event *out,
                       int deferred, int32_t *required) {
    int32_t hits = mrehs_pf_scan(pf, data, (size_t)len, pairs, capacity);
    if (hits > capacity) {
        *required = hits;
        return -1;
    }
    tr_input in = {pairs, next, offset, slots, text, data, history, gen, len};
    for (int32_t i = 0; i < hits; i++) {
        int slot = lits[pairs[(size_t)i * 2 + 1]].slot - 1;
        if (slot < 0)
            continue;
        tr_history *h = &history[slot];
        if (h->gen != gen) {
            h->gen = gen;
            h->first = i;
        } else
            next[h->last] = i;
        h->last = i;
        next[i] = -1;
    }
    /* Queues retain first encounter order independently at each original
     * replay stage: immediate, batch, anchored, bidirectional, deferred. */
    int32_t *batch = queues, *anchor = batch + db->npat, *bi = anchor + db->npat, *gates = bi + db->npat;
    int32_t nb = 0, na = 0, ni = 0, ng = 0, no = 0;
    for (int32_t i = 0; i < hits; i++) {
        int32_t end = tr_end(&in, i), lit = pairs[(size_t)i * 2 + 1];
        for (int32_t j = lits[lit].start; j < lits[lit + 1].start; j++) {
            const tr_edge *edge = &edges[j];
            int32_t idx = edge->idx;
            const tr_rule *r = &rules[idx];
            tr_state *s = &state[idx];
            int fresh = s->gen != gen;
            if (fresh) {
                *s = (tr_state){.gen = gen, .lo = len, .hi = -1, .revLo = len, .revHi = -1};
                if (r->chain > 0) {
                    tr_join(&in, &chains[r->chain - 1], s);
                    if (s->chainHi < 0)
                        s->done = 1;
                }
            }
            if (s->done)
                continue;
            if (r->wide)
                return -2; /* use original large-unit workspace */
            switch (r->route) {
            case TR_WINDOW: {
                /* Keep decoded runes intact on both sides of the window. */
                int32_t lo = tr_rune_edge(&in, tr_low(end, r->width), 0);
                int32_t hi = tr_rune_edge(&in, tr_high(end, r->width, len), 1);
                int rc = mvscan_db_nfa_exists(db, idx, data + lo, (size_t)(hi - lo));
                if (rc < 0)
                    return -2;
                if (rc) {
                    out[no++] = (tr_event){idx, TR_HIT, 0, 0};
                    s->done = 1;
                }
                break;
            }
            case TR_BATCH:
                if (fresh)
                    batch[nb++] = idx;
                if (r->chain > 0 && r->clamp) {
                    s->lo = s->chainLo;
                    s->hi = s->chainHi;
                    s->done = 1;
                } else
                    tr_union(&s->lo, &s->hi, tr_low(end, r->head), tr_high(end, r->tail, len));
                break;
            case TR_ANCHOR:
            case TR_ASSERT_ANCHOR:
            case TR_BI:
                if (fresh) {
                    if (r->route == TR_BI)
                        bi[ni++] = idx;
                    else
                        anchor[na++] = idx;
                }
                if (r->route != TR_BI || edge->head >= 0)
                    tr_union(&s->lo, &s->hi, tr_low(end, edge->head), end);
                if (r->route == TR_BI && edge->tail >= 0)
                    tr_union(&s->revLo, &s->revHi, end, tr_high(end, edge->tail, len));
                break;
            case TR_GO:
                if (end < s->lo)
                    s->lo = end;
                if (fresh) {
                    if (deferred)
                        gates[ng++] = idx;
                    else
                        out[no++] = (tr_event){idx, TR_VERIFY, 0, 0};
                }
                break;
            }
        }
    }
    if (!deferred) {
        for (int32_t j = 0; j < no; j++) {
            tr_event *e = &out[j];
            if (e->kind == TR_VERIFY)
                e->lo = tr_gate_start(data, state[e->idx].lo, rules[e->idx].gateHead);
        }
    }
    for (int32_t j = 0; j < nb; j++) {
        int32_t idx = batch[j];
        const tr_state *s = &state[idx];
        /* Align after union, for both ordinary literals and ordered chains. */
        int32_t lo = tr_rune_edge(&in, s->lo, 0), hi = tr_rune_edge(&in, s->hi, 1);
        int rc = mvscan_db_nfa_exists(db, idx, data + lo, (size_t)(hi - lo));
        if (rc)
            out[no++] = (tr_event){idx, rc < 0 ? TR_ERROR : TR_HIT, rc, 0};
    }
    for (int phase = 0; phase < 2; phase++) {
        int32_t *queue = phase ? bi : anchor, count = phase ? ni : na;
        for (int32_t j = 0; j < count; j++) {
            int32_t idx = queue[j];
            const tr_state *s = &state[idx];
            if (rules[idx].route == TR_ASSERT_ANCHOR) {
                out[no++] = (tr_event){idx, TR_ASSERT, s->lo, s->hi};
                continue;
            }
            /* A convex hull adds only legal injection sites for the same
             * full-language NFA. False candidates cannot become matches. */
            int rc =
                s->hi < 0 ? 0 : mvscan_db_nfa_exists_anchored(db, idx, data, (size_t)len, &s->lo, &s->hi, 1);
            if (rc)
                out[no++] = (tr_event){idx, rc < 0 ? TR_ANCHOR_ERROR : TR_HIT, rc, 0};
            else if (phase && s->revHi >= 0)
                out[no++] = (tr_event){idx, TR_REVERSE, s->revLo, s->revHi};
        }
    }
    for (int32_t j = 0; j < ng; j++) {
        int32_t idx = gates[j];
        out[no++] = (tr_event){idx, TR_DEFER, tr_gate_start(data, state[idx].lo, rules[idx].gateHead), 0};
    }
    return no;
}
