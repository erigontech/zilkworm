#pragma once
#include <algorithm>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "keccak.hpp"

namespace eez_test {
using eez::Hash;

inline const std::string kDir = EEZ_TESTDATA_DIR "/devnet-211-216";
inline const std::string kRegistry = "0x5fbdb2315678afecb367f032d93f642f64180aa3";

inline std::string slurp(const std::string& p) {
  std::ifstream f(p, std::ios::binary);
  std::stringstream ss;
  ss << f.rdbuf();
  return ss.str();
}
inline std::string trim(std::string s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
  return s;
}
inline std::string unhex(std::string h) {
  h = trim(h);
  if (h.rfind("0x", 0) == 0) h = h.substr(2);
  std::string o;
  for (size_t i = 0; i + 1 < h.size(); i += 2) o.push_back(static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16)));
  return o;
}
inline Hash hash_of(const std::string& h) {
  const std::string b = unhex(h);
  Hash out;
  std::copy(b.begin(), b.end(), out.begin());
  return out;
}
inline std::string str(const Hash& h) { return std::string(reinterpret_cast<const char*>(h.data()), 32); }
inline std::string hexs(const std::string& b) {
  static const char* d = "0123456789abcdef";
  std::string s;
  for (unsigned char c : b) {
    s.push_back(d[c >> 4]);
    s.push_back(d[c & 15]);
  }
  return s;
}

// Quoted hex strings of the array that follows "key" in a flat JSON object.
inline std::vector<std::string> json_list(const std::string& js, const std::string& key) {
  std::vector<std::string> out;
  size_t i = js.find("\"" + key + "\"");
  i = js.find('[', i);
  const size_t end = js.find(']', i);
  for (size_t q = js.find('"', i); q != std::string::npos && q < end; q = js.find('"', q + 1)) {
    const size_t e = js.find('"', q + 1);
    out.push_back(unhex(js.substr(q + 1, e - q - 1)));
    q = e;
  }
  return out;
}
// The quoted hex string of the first element of the array that follows "key", kept as hex text.
inline std::string json_list_raw(const std::string& js, const std::string& key) {
  size_t i = js.find("\"" + key + "\"");
  i = js.find('"', js.find('[', i));
  return js.substr(i + 1, js.find('"', i + 1) - i - 1);
}
inline std::string json_field(const std::string& js, const std::string& key) {
  size_t i = js.find("\"" + key + "\"");
  i = js.find('"', js.find(':', i));
  return js.substr(i + 1, js.find('"', i + 1) - i - 1);
}
}  // namespace eez_test
