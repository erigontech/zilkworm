// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// HOST_EXEC build-configuration tag and link-time ABI guard.
//
// HOST_EXEC selects the host-execution / witness-generator path: DirectState
// gains members (a HostDb pointer, a WitnessRecorder pointer and the
// db_resident_ / db_initial_slots_ overlays), so the *layout* of DirectState
// differs between the two configurations. Every translation unit that sees
// direct_state.hpp must therefore agree on the flag, or the program has an ODR
// violation that manifests as heap corruption rather than a diagnostic.
//
// The primary mechanism that keeps them in agreement is CMake: the definition
// is attached to silkworm_core and silkworm_dev as PUBLIC, so it propagates to
// every consumer that links them. This header is the backstop for the case
// CMake cannot cover -- a target that includes the headers without linking the
// libraries, or a hand-rolled compile command.
//
// See zilk_core/../docs/host-exec/impl/14-build-and-ci.md.

#pragma once

namespace zilkworm {

#ifdef HOST_EXEC
inline constexpr bool kHostExecBuild = true;
#else
inline constexpr bool kHostExecBuild = false;
#endif

namespace abi {

    // Distinct symbols per configuration. Only the specialization matching the
    // library's own build is defined (host_exec.cpp), so a consumer compiled
    // with the opposite setting references an undefined symbol and fails to
    // link -- which is the whole point.
    template <bool HostExec>
    struct BuildConfig {
        static const char tag;
    };

    // ODR-uses BuildConfig<kHostExecBuild>::tag as seen by *this* translation
    // unit. Call it once from a program entry point; a mismatch against the
    // linked library then surfaces as:
    //   undefined reference to `zilkworm::abi::BuildConfig<true>::tag'
    inline const char* build_tag() noexcept {
        return &BuildConfig<kHostExecBuild>::tag;
    }

    // Human-readable form, for --version output and log banners.
    inline const char* build_config_name() noexcept {
        return kHostExecBuild ? "HOST_EXEC" : "guest";
    }

}  // namespace abi
}  // namespace zilkworm
