// SPDX-License-Identifier: Apache-2.0
#include "zstd_codec.hpp"

#ifdef ZILK_ROLLUP_HAVE_ZSTD
#include <zstd.h>
#endif

#include <memory>

namespace zilk::rollup {

#ifdef ZILK_ROLLUP_HAVE_ZSTD

bool zstd_available() { return true; }

Result<std::string> zstd_compress(std::string_view in, int level) {
    std::string out(ZSTD_compressBound(in.size()), '\0');
    const size_t n = ZSTD_compress(out.data(), out.size(), in.data(), in.size(), level);
    if (ZSTD_isError(n)) return fail(std::string("zstd compress: ") + ZSTD_getErrorName(n));
    out.resize(n);
    return out;
}

uint64_t zstd_stated_size(std::string_view in) {
    const unsigned long long size = ZSTD_getFrameContentSize(in.data(), in.size());
    return size == ZSTD_CONTENTSIZE_ERROR || size == ZSTD_CONTENTSIZE_UNKNOWN ? 0 : size;
}

Result<std::string> zstd_decompress(std::string_view in, size_t max_out, size_t max_ratio) {
    const unsigned long long size = ZSTD_getFrameContentSize(in.data(), in.size());
    if (size == ZSTD_CONTENTSIZE_ERROR) return fail("body is not a zstd frame");
    if (size == ZSTD_CONTENTSIZE_UNKNOWN) return fail("zstd frame does not state its content size");
    if (size > max_out) return fail("zstd body decompresses to " + std::to_string(size) + " bytes, over the cap of " + std::to_string(max_out));
    if (size > static_cast<unsigned long long>(in.size()) * max_ratio)
        return fail("zstd body ratio over " + std::to_string(max_ratio) + "x");
    std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> dctx(ZSTD_createDCtx(), &ZSTD_freeDCtx);
    if (!dctx) return fail("zstd: out of memory");
    ZSTD_DCtx_setParameter(dctx.get(), ZSTD_d_windowLogMax, kZstdMaxWindowLog);
    std::string out;
    out.reserve(static_cast<size_t>(size));  // address space only until written
    std::string chunk(ZSTD_DStreamOutSize(), '\0');
    ZSTD_inBuffer ib{in.data(), in.size(), 0};
    for (;;) {
        ZSTD_outBuffer ob{chunk.data(), chunk.size(), 0};
        const size_t r = ZSTD_decompressStream(dctx.get(), &ob, &ib);
        if (ZSTD_isError(r)) return fail(std::string("zstd decompress: ") + ZSTD_getErrorName(r));
        if (out.size() + ob.pos > size) return fail("zstd body is longer than its stated content size");
        out.append(chunk.data(), ob.pos);
        if (r == 0) break;
        if (ib.pos == ib.size && ob.pos < ob.size) return fail("zstd body is truncated");
    }
    if (ib.pos != ib.size) return fail("zstd body has data after its first frame");
    if (out.size() != size) return fail("zstd body is shorter than its stated content size");
    return out;
}

#else

bool zstd_available() { return false; }
uint64_t zstd_stated_size(std::string_view) { return 0; }
Result<std::string> zstd_compress(std::string_view, int) { return fail("built without zstd (ZILK_ROLLUP_ZSTD=OFF)"); }
Result<std::string> zstd_decompress(std::string_view, size_t, size_t) { return fail("built without zstd (ZILK_ROLLUP_ZSTD=OFF)"); }

#endif

}  // namespace zilk::rollup
