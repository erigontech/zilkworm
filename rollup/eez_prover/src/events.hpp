#pragma once
#include <cstdint>
#include <string>

namespace eez {

// JSON lines for the dashboard's tracker.
void events_open(const std::string& path, uint64_t max_bytes);
// fields: object body without braces.
void events_emit(const std::string& fields);
std::string json_quote(const std::string& s);

}  // namespace eez
