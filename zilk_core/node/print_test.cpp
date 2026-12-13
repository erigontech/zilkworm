// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// sys_println (print.hpp) under concurrent writers: each call is one write, so a
// reader parsing the live log line by line never sees two lines' bytes mixed.

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/print.hpp>

namespace {

struct Redirect {
    std::ostringstream text;
    std::streambuf* before;
    Redirect() : before{std::cout.rdbuf(text.rdbuf())} {}
    ~Redirect() { std::cout.rdbuf(before); }
    Redirect(const Redirect&) = delete;
    Redirect& operator=(const Redirect&) = delete;
};

}  // namespace

TEST_CASE("sys_println: every line whole under concurrent writers", "[print]") {
    Redirect out;
    constexpr int kThreads = 8;
    constexpr int kLines = 200;
    const std::string body(256, 'x');  // longer than a stream buffer's small chunks

    std::set<std::string> expected;
    for (int t = 0; t < kThreads; ++t) expected.insert("stdout: " + body + "#" + std::to_string(t));

    std::vector<std::thread> writers;
    writers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        writers.emplace_back([t, &body] {
            const std::string line = body + "#" + std::to_string(t);
            for (int i = 0; i < kLines; ++i) sys_println(line);
        });
    }
    for (auto& w : writers) w.join();

    std::istringstream in{out.text.str()};
    std::string line;
    size_t whole = 0;
    while (std::getline(in, line)) {
        INFO("line: " << line.substr(0, 48) << " (" << line.size() << " bytes)");
        REQUIRE(expected.count(line) == 1);
        ++whole;
    }
    REQUIRE(whole == static_cast<size_t>(kThreads) * kLines);
}

TEST_CASE("log level: the component's diagnostic JSON is hidden at info and printed at debug", "[print]") {
    const int before = zilk_print_detail::level();
    Redirect out;
    sys_set_log_level(0);
    sys_println(std::string_view{R"({"flat_cache":{"block":1})"});
    sys_println(std::string_view{R"({"diff_saver":"written","from":1})"});
    sys_println(std::string_view{R"({"warmrec":"snapshot","keys":1})"});
    sys_println(std::string_view{R"({"flat_cache":"thread_start_failed"})"});
    sys_println(std::string_view{R"({"flat_cache":"exception"})"});
    sys_println(std::string_view{R"({"db_trace":"off","why":"cannot create dir /x"})"});
    sys_println(std::string_view{R"({"stub_fault":"hash_bad","owner":"0x00"})"});   // a correctness fault: always
    sys_println(std::string_view{R"({"stub_fault":"unresolved","owner":"0xbadd00d"})"});  // hex "bad" is not a fault
    sys_println(std::string_view{R"({"stub_fault":"unresolved","owner":"0x01"})"});  // the steady-state noise: debug
    sys_println(std::string_view{R"({"warmrec":"load","ok":false,"why":"bad"})"});   // a failed load: always
    sys_println(std::string_view{R"({"newPayload":"VALID","block":1})"});
    sys_println(std::string_view{R"({"err":"fold: no node"})"});
    sys_println(std::string_view{R"({"warmrec":"load","ok":false})"});
    sys_println(std::string_view{R"({"diff_saver":"failed","from":1})"});
    sys_println(std::string_view{"head 1  valid=1 invalid=0\n"});
    REQUIRE_FALSE(sys_debug_on());
    sys_set_log_level(1);
    REQUIRE(sys_debug_on());
    sys_println(std::string_view{R"({"flat_cache":{"block":2})"});
    sys_set_log_level(before);

    const std::string text = out.text.str();
    INFO("text: " << text);
    REQUIRE(text.find(R"("flat_cache":{"block":1})") == std::string::npos);  // a meter: debug only
    REQUIRE(text.find("\"diff_saver\":\"written\"") == std::string::npos);
    REQUIRE(text.find("\"warmrec\":\"snapshot\"") == std::string::npos);
    REQUIRE(text.find(R"("flat_cache":{"block":2})") != std::string::npos);  // the same line at debug
    REQUIRE(text.find("\"newPayload\":\"VALID\"") != std::string::npos);     // one line per block: always
    REQUIRE(text.find("\"err\":") != std::string::npos);             // a fault: always
    REQUIRE(text.find("\"warmrec\":\"load\",\"ok\":false") != std::string::npos);
    REQUIRE(text.find("\"diff_saver\":\"failed\"") != std::string::npos);
    REQUIRE(text.find("\"flat_cache\":\"thread_start_failed\"") != std::string::npos);  // a meter tag's failure
    REQUIRE(text.find("\"flat_cache\":\"exception\"") != std::string::npos);
    REQUIRE(text.find("\"db_trace\":\"off\"") != std::string::npos);
    REQUIRE(text.find("\"ok\":false") != std::string::npos);
    REQUIRE(text.find("\"stub_fault\":\"hash_bad\"") != std::string::npos);  // a correctness fault: always
    REQUIRE(text.find("\"stub_fault\":\"unresolved\"") == std::string::npos);  // the noise: debug only
    REQUIRE(text.find("head 1  valid=1") != std::string::npos);      // the status line: always
}

TEST_CASE("debug log: the gated meter goes into the file at info, nothing to stdout, one rollover at the cap", "[print]") {
    const int before = zilk_print_detail::level();
    const std::string path = "print-test-debug-log.txt";
    std::remove(path.c_str());
    std::remove((path + ".1").c_str());
    Redirect out;
    sys_set_log_level(0);
    REQUIRE_FALSE(sys_debug_on());
    REQUIRE(zilk_print_detail::debug_log_open(path, 64));  // three ~26-byte lines: the third rolls over
    REQUIRE(sys_debug_wanted());                            // the gate every debug build site tests
    sys_debugln(std::string_view{R"({"flat_cache":{"block":1})"});  // the real gated path production uses
    sys_println(std::string_view{R"({"newPayload":"VALID","block":1})"});  // info: stdout, not the file
    sys_debugln(std::string_view{R"({"flat_cache":{"block":2})"});  // a plain sys_println of the same line routes the same way
    sys_println(std::string_view{R"({"flat_cache":{"block":3})"});
    zilk_print_detail::debug_log_close();
    REQUIRE_FALSE(sys_debug_wanted());
    sys_set_log_level(before);

    const std::string text = out.text.str();
    REQUIRE(text.find("\"newPayload\":\"VALID\"") != std::string::npos);
    REQUIRE(text.find("flat_cache") == std::string::npos);  // info's stdout stays clean
    const auto slurp = [](const std::string& p) {
        std::ifstream f{p};
        return std::string{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
    };
    const std::string file = slurp(path), rolled = slurp(path + ".1");
    INFO("file: " << file << " rolled: " << rolled);
    REQUIRE(rolled.find("\"block\":1") != std::string::npos);  // the first lines went to <path>.1
    REQUIRE(rolled.find("\"block\":2") != std::string::npos);
    REQUIRE(file.find("\"block\":3") != std::string::npos);
    REQUIRE(file.find("newPayload") == std::string::npos);
    std::remove(path.c_str());
    std::remove((path + ".1").c_str());
    // A plain-text debug line (the catch-up trace) takes the same route: not JSON, so only sys_debugln can carry it.
    const std::string tpath = "print-test-debug-trace.txt";
    std::remove(tpath.c_str());
    sys_set_log_level(0);
    REQUIRE(zilk_print_detail::debug_log_open(tpath, 1u << 20));
    sys_debugln(std::string_view{"cl-catchup-commit trace: chunk 26490001..26490002 pending 3"});
    zilk_print_detail::debug_log_close();
    REQUIRE(out.text.str().find("cl-catchup-commit trace") == std::string::npos);  // info's stdout stays clean
    REQUIRE(slurp(tpath).find("cl-catchup-commit trace: chunk 26490001..26490002") != std::string::npos);
    std::remove(tpath.c_str());
    // The other direction: at debug the same gated line goes to stdout and not to the file.
    REQUIRE(zilk_print_detail::debug_log_open(path, 1u << 20));
    out.text.str("");  // the earlier lines are checked above
    sys_set_log_level(1);
    sys_debugln(std::string_view{R"({"flat_cache":{"block":4})"});
    zilk_print_detail::debug_log_close();
    sys_set_log_level(before);
    REQUIRE(out.text.str().find("\"block\":4") != std::string::npos);
    REQUIRE(slurp(path).find("\"block\":4") == std::string::npos);
    std::remove(path.c_str());
}

TEST_CASE("debug log: concurrent writers queue whole lines; close drains every one into the file", "[print]") {
    const int before = zilk_print_detail::level();
    const std::string path = "print-test-debug-mt.txt";
    std::remove(path.c_str());
    sys_set_log_level(0);
    REQUIRE(zilk_print_detail::debug_log_open(path, 1u << 30));
    constexpr int kThreads = 4, kLines = 2000;
    std::vector<std::thread> ts;
    for (int t = 0; t < kThreads; ++t) {
        ts.emplace_back([t] {
            for (int i = 0; i < kLines; ++i) {
                sys_debugln(R"({"flat_cache":{"t":)" + std::to_string(t) + ",\"i\":" + std::to_string(i) + "}}");
            }
        });
    }
    for (auto& th : ts) th.join();
    zilk_print_detail::debug_log_close();
    sys_set_log_level(before);
    std::ifstream f{path};
    std::set<std::string> seen;
    for (std::string l; std::getline(f, l);) {
        REQUIRE(l.starts_with(R"({"flat_cache":{"t":)"));
        REQUIRE(l.ends_with("}}"));
        seen.insert(l);
    }
    REQUIRE(seen.size() == size_t{kThreads} * kLines);
    std::remove(path.c_str());
}

TEST_CASE("debug log: a full queue drops lines, counts them and says so in the file", "[print]") {
    const int before = zilk_print_detail::level();
    const std::string path = "print-test-debug-full.txt";
    std::remove(path.c_str());
    sys_set_log_level(0);
    REQUIRE(zilk_print_detail::debug_log_open(path, 1u << 30, 100));  // ~3 of the 30-byte lines fit
    constexpr int kLines = 40;
    for (int i = 0; i < kLines; ++i) sys_debugln(R"({"flat_cache":{"i":)" + std::to_string(1000 + i) + "}}");
    zilk_print_detail::debug_log_close();
    sys_set_log_level(before);
    std::ifstream f{path};
    int kept = 0, dropped = 0;
    for (std::string l; std::getline(f, l);) {
        if (l.starts_with(R"({"debug_log":"queue_full","lines":)")) {
            dropped += std::stoi(l.substr(l.find(':', 13) + 1));
        } else {
            REQUIRE(l.starts_with(R"({"flat_cache":{"i":)"));
            ++kept;
        }
    }
    REQUIRE(dropped >= 1);
    REQUIRE(kept + dropped == kLines);
    std::remove(path.c_str());
}

TEST_CASE("debug log: a line reaches the file within the writer's period, without a close", "[print]") {
    const int before = zilk_print_detail::level();
    const std::string path = "print-test-debug-drain.txt";
    std::remove(path.c_str());
    sys_set_log_level(0);
    REQUIRE(zilk_print_detail::debug_log_open(path, 1u << 20));
    sys_debugln(std::string_view{R"({"flat_cache":{"block":7}})"});
    const auto t0 = std::chrono::steady_clock::now();
    bool seen = false;
    while (!seen && std::chrono::steady_clock::now() - t0 < std::chrono::seconds{5}) {
        std::this_thread::sleep_for(std::chrono::milliseconds{2});
        std::ifstream f{path};
        const std::string text{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
        seen = text.find(R"("block":7)") != std::string::npos;
    }
    REQUIRE(seen);  // a crash after this point keeps the line
    zilk_print_detail::debug_log_close();
    sys_set_log_level(before);
    std::remove(path.c_str());
}

TEST_CASE("debug log: a rollover that cannot reopen the file counts the lost lines and turns the file off", "[print]") {
    const int before = zilk_print_detail::level();
    const std::filesystem::path dir = "print-test-debug-gone";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directory(dir);
    sys_set_log_level(0);
    REQUIRE(zilk_print_detail::debug_log_open((dir / "log").string(), 64));  // the third ~26-byte line rolls over
    std::filesystem::remove_all(dir);  // rename and reopen both fail now
    for (int i = 1; i <= 3; ++i) sys_debugln(R"({"flat_cache":{"block":)" + std::to_string(i) + "}}");
    const auto t0 = std::chrono::steady_clock::now();
    while (sys_debug_wanted() && std::chrono::steady_clock::now() - t0 < std::chrono::seconds{5}) {
        std::this_thread::sleep_for(std::chrono::milliseconds{2});
    }
    REQUIRE_FALSE(sys_debug_wanted());  // the build sites stop making lines
    REQUIRE(zilk_print_detail::debug_log_lost() == 1);
    zilk_print_detail::debug_log_close();
    sys_set_log_level(before);
}
