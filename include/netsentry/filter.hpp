#pragma once
// Wireshark-compatible display filter subset.
//
//   expr    := or
//   or      := and (("or" | "||") and)*
//   and     := unary (("and" | "&&") unary)*
//   unary   := ("not" | "!") unary | "(" expr ")" | test
//   test    := field [ op value | "in" "{" value... "}" ]
//   op      := == eq != ne > gt < lt >= ge <= le contains matches ~
//
// Values: numbers (decimal/0x hex), IPv4/IPv6 with optional /prefix, MAC
// addresses, "strings", hex byte strings (aa:bb:cc) and ranges (a..b) in sets.
#include "netsentry/dissect.hpp"
#include <memory>
#include <string>
#include <vector>

namespace netsentry {

class DisplayFilter {
 public:
  DisplayFilter() = default;
  // Compiles `text`. On failure the returned filter is invalid and `error` explains why.
  static DisplayFilter compile(const std::string& text, std::string* error = nullptr);
  bool valid() const noexcept { return valid_; }
  bool empty() const noexcept { return !root_; }
  const std::string& text() const noexcept { return text_; }
  // An empty filter matches everything; an invalid one matches nothing.
  bool matches(const Dissection& dissection, const std::uint8_t* data, std::size_t length) const;
  struct Node;

 private:
  std::shared_ptr<const Node> root_;
  std::string text_;
  bool valid_{true};
};

struct FieldCompletion {
  std::string name, description;
};
// Field and protocol names starting with `prefix` (case-insensitive), best matches first.
std::vector<FieldCompletion> filter_completions(const std::string& prefix, std::size_t limit = 50);

}  // namespace netsentry
