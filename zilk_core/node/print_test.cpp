// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// sys_println (print.hpp) under concurrent writers: each call is one write, so a
// reader parsing the live log line by line never sees two lines' bytes mixed.

#include <catch2/catch_test_macros.hpp>

#include <cstdio>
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
    sys_println(std::string_view{R"({"warmrefill":"tier","tier":1})"});
    sys_println(std::string_view{R"({"fillwarm":"thread_start_failed"})"});
    sys_println(std::string_view{R"({"fillwarm":"exception"})"});
    sys_println(std::string_view{R"({"db_trace":"off","why":"cannot create dir /x"})"});
    sys_println(std::string_view{R"({"warmrec":"load","ok":false,"why":"bad"})"});
    sys_println(std::string_view{R"({"newPayload":"VALID","block":1})"});
    sys_println(std::string_view{R"({"err":"fold: no node"})"});
    sys_println(std::string_view{R"({"warmrefill":"start_failed"})"});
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
    REQUIRE(text.find("\"warmrefill\":\"tier\"") == std::string::npos);
    REQUIRE(text.find(R"("flat_cache":{"block":2})") != std::string::npos);  // the same line at debug
    REQUIRE(text.find("\"newPayload\":\"VALID\"") != std::string::npos);     // one line per block: always
    REQUIRE(text.find("\"err\":") != std::string::npos);             // a fault: always
    REQUIRE(text.find("\"warmrefill\":\"start_failed\"") != std::string::npos);
    REQUIRE(text.find("\"diff_saver\":\"failed\"") != std::string::npos);
    REQUIRE(text.find("\"fillwarm\":\"thread_start_failed\"") != std::string::npos);  // a meter tag's failure
    REQUIRE(text.find("\"fillwarm\":\"exception\"") != std::string::npos);
    REQUIRE(text.find("\"db_trace\":\"off\"") != std::string::npos);
    REQUIRE(text.find("\"ok\":false") != std::string::npos);
    REQUIRE(text.find("head 1  valid=1") != std::string::npos);      // the status line: always
}

TEST_CASE("debug log: info drops the meter into the file, one rollover at the cap", "[print]") {
    const int before = zilk_print_detail::level();
    const std::string path = "print-test-debug-log.txt";
    std::remove(path.c_str());
    std::remove((path + ".1").c_str());
    Redirect out;
    sys_set_log_level(0);
    REQUIRE(zilk_print_detail::debug_log_open(path, 64));  // three ~26-byte lines: the third rolls over
    sys_println(std::string_view{R"({"flat_cache":{"block":1})"});
    sys_println(std::string_view{R"({"newPayload":"VALID","block":1})"});  // info: stdout, not the file
    sys_println(std::string_view{R"({"flat_cache":{"block":2})"});
    sys_println(std::string_view{R"({"flat_cache":{"block":3})"});
    zilk_print_detail::debug_log_close();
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
}
