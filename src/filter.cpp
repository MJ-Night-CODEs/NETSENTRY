#include "netsentry/filter.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <regex>
#include <stdexcept>

namespace netsentry {

namespace {
enum class Op { eq, ne, gt, lt, ge, le, contains, matches };

struct Value {
  std::uint64_t num{0}, num_hi{0};
  double real{0.0};
  std::string bytes;   // text, raw IPv6 (16), raw MAC (6), raw byte string
  int prefix{-1};      // CIDR prefix for addresses
  bool range{false};
};

struct Token {
  enum Type { word, string, lparen, rparen, lbrace, rbrace, op, end } type{end};
  std::string text;
  std::size_t pos{0};
};

struct FilterError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

std::vector<Token> lex(const std::string& s) {
  std::vector<Token> out;
  std::size_t i = 0;
  while (i < s.size()) {
    const char c = s[i];
    if (std::isspace(static_cast<unsigned char>(c))) { ++i; continue; }
    const std::size_t start = i;
    if (c == '(') { out.push_back({Token::lparen, "(", i++}); continue; }
    if (c == ')') { out.push_back({Token::rparen, ")", i++}); continue; }
    if (c == '{') { out.push_back({Token::lbrace, "{", i++}); continue; }
    if (c == '}') { out.push_back({Token::rbrace, "}", i++}); continue; }
    if (c == ',') { ++i; continue; }  // optional separators inside sets
    if (c == '"') {
      std::string text;
      ++i;
      bool closed = false;
      while (i < s.size()) {
        if (s[i] == '\\' && i + 1 < s.size()) {
          const char e = s[i + 1];
          text += e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e;
          i += 2;
          continue;
        }
        if (s[i] == '"') { closed = true; ++i; break; }
        text += s[i++];
      }
      if (!closed) throw FilterError("Unterminated string starting at position " + std::to_string(start + 1));
      out.push_back({Token::string, text, start});
      continue;
    }
    auto two = s.substr(i, 2);
    if (two == "==" || two == "!=" || two == ">=" || two == "<=" || two == "&&" || two == "||") { out.push_back({Token::op, two, i}); i += 2; continue; }
    if (c == '>' || c == '<' || c == '!' || c == '~') { out.push_back({Token::op, std::string(1, c), i++}); continue; }
    if (c == '=') { out.push_back({Token::op, "==", i++}); continue; }
    std::string w;
    while (i < s.size()) {
      const char x = s[i];
      if (std::isspace(static_cast<unsigned char>(x)) || x == '(' || x == ')' || x == '{' || x == '}' || x == '"' || x == '=' || x == '<' || x == '>' || x == '~' || x == ',') break;
      if (x == '!' && i + 1 < s.size() && s[i + 1] == '=') break;
      if ((x == '&' || x == '|') && i + 1 < s.size() && s[i + 1] == x) break;
      w += x;
      ++i;
    }
    if (w.empty()) throw FilterError(std::string("Unexpected character '") + c + "' at position " + std::to_string(start + 1));
    out.push_back({Token::word, w, start});
  }
  out.push_back({Token::end, "", s.size()});
  return out;
}

std::string lower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

bool parse_uint(const std::string& s, std::uint64_t& v) {
  if (s.empty()) return false;
  char* end = nullptr;
  errno = 0;
  if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) v = std::strtoull(s.c_str() + 2, &end, 16);
  else if (std::isdigit(static_cast<unsigned char>(s[0]))) v = std::strtoull(s.c_str(), &end, 10);
  else return false;
  return errno == 0 && end && *end == '\0';
}

bool parse_hex_bytes(const std::string& s, std::string& out) {
  // aa:bb:cc, aa-bb-cc, aa.bb.cc or aabbcc (even length)
  out.clear();
  std::string digits;
  for (char c : s) {
    if (c == ':' || c == '-' || c == '.') continue;
    if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    digits += c;
  }
  if (digits.empty() || digits.size() % 2) return false;
  for (std::size_t i = 0; i < digits.size(); i += 2) out += static_cast<char>(std::strtoul(digits.substr(i, 2).c_str(), nullptr, 16));
  return true;
}

}  // namespace

struct DisplayFilter::Node {
  enum Type { and_, or_, not_, exists, compare, in } type{exists};
  std::shared_ptr<const Node> a, b;
  int field{-1};
  FieldKind kind{FieldKind::protocol};
  Op op{Op::eq};
  Value value;
  std::vector<Value> set;
  std::shared_ptr<const std::regex> re;
};

namespace {
using Node = DisplayFilter::Node;

struct Parser {
  std::vector<Token> t;
  std::size_t i{0};

  const Token& peek() const { return t[i]; }
  bool word_is(const char* w) const { return t[i].type == Token::word && lower(t[i].text) == w; }
  bool is_or() const { return (t[i].type == Token::op && t[i].text == "||") || word_is("or"); }
  bool is_and() const { return (t[i].type == Token::op && t[i].text == "&&") || word_is("and"); }
  bool is_not() const { return (t[i].type == Token::op && t[i].text == "!") || word_is("not"); }

  std::shared_ptr<const Node> parse() {
    if (t[i].type == Token::end) return nullptr;
    auto n = parse_or();
    if (t[i].type != Token::end) throw FilterError("Unexpected \"" + t[i].text + "\" at position " + std::to_string(t[i].pos + 1));
    return n;
  }
  std::shared_ptr<const Node> parse_or() {
    auto left = parse_and();
    while (is_or()) {
      ++i;
      auto n = std::make_shared<Node>();
      n->type = Node::or_;
      n->a = left;
      n->b = parse_and();
      left = n;
    }
    return left;
  }
  std::shared_ptr<const Node> parse_and() {
    auto left = parse_unary();
    while (is_and()) {
      ++i;
      auto n = std::make_shared<Node>();
      n->type = Node::and_;
      n->a = left;
      n->b = parse_unary();
      left = n;
    }
    return left;
  }
  std::shared_ptr<const Node> parse_unary() {
    if (is_not()) {
      ++i;
      auto n = std::make_shared<Node>();
      n->type = Node::not_;
      n->a = parse_unary();
      return n;
    }
    if (t[i].type == Token::lparen) {
      ++i;
      auto n = parse_or();
      if (t[i].type != Token::rparen) throw FilterError("Missing closing parenthesis");
      ++i;
      return n;
    }
    return parse_test();
  }

  bool read_op(Op& op) {
    const auto& tok = t[i];
    std::string s = tok.type == Token::op ? tok.text : tok.type == Token::word ? lower(tok.text) : "";
    if (s == "==" || s == "eq") op = Op::eq;
    else if (s == "!=" || s == "ne") op = Op::ne;
    else if (s == ">" || s == "gt") op = Op::gt;
    else if (s == "<" || s == "lt") op = Op::lt;
    else if (s == ">=" || s == "ge") op = Op::ge;
    else if (s == "<=" || s == "le") op = Op::le;
    else if (s == "contains") op = Op::contains;
    else if (s == "matches" || s == "~") op = Op::matches;
    else return false;
    ++i;
    return true;
  }

  std::shared_ptr<const Node> parse_test() {
    const auto& tok = t[i];
    if (tok.type == Token::end) throw FilterError("Unexpected end of filter");
    if (tok.type != Token::word) throw FilterError("Expected a field name at position " + std::to_string(tok.pos + 1) + " but found \"" + tok.text + "\"");
    const auto name = tok.text;
    const int field = field_index(lower(name));
    if (field < 0) throw FilterError("\"" + name + "\" is neither a field nor a protocol name.");
    ++i;
    auto n = std::make_shared<Node>();
    n->field = field;
    n->kind = field_registry()[static_cast<std::size_t>(field)].kind;
    Op op{};
    if (word_is("in")) {
      ++i;
      if (t[i].type != Token::lbrace) throw FilterError("Expected '{' after 'in'");
      ++i;
      n->type = Node::in;
      while (t[i].type != Token::rbrace) {
        if (t[i].type == Token::end) throw FilterError("Missing '}' in set");
        n->set.push_back(parse_value(n->kind, Op::eq, name, true));
      }
      ++i;
      if (n->set.empty()) throw FilterError("Empty set");
      return n;
    }
    if (!read_op(op)) {
      n->type = Node::exists;
      return n;
    }
    n->type = Node::compare;
    n->op = op;
    const auto kind = n->kind;
    if (kind == FieldKind::protocol && op != Op::contains)
      throw FilterError("\"" + name + "\" is a protocol or presence field and can only be tested for presence (try just \"" + name + "\").");
    if ((op == Op::gt || op == Op::lt || op == Op::ge || op == Op::le) && kind != FieldKind::unsigned_int && kind != FieldKind::real && kind != FieldKind::ipv4)
      throw FilterError("\"" + name + "\" cannot be compared with an ordering operator.");
    if (op == Op::contains && kind != FieldKind::text && kind != FieldKind::bytes && kind != FieldKind::protocol)
      throw FilterError("\"" + name + "\" does not support \"contains\".");
    if (op == Op::matches && kind != FieldKind::text && kind != FieldKind::bytes)
      throw FilterError("\"" + name + "\" does not support \"matches\".");
    n->value = parse_value(kind == FieldKind::protocol ? FieldKind::bytes : kind, op, name, false);
    if (op == Op::matches) {
      try {
        n->re = std::make_shared<const std::regex>(n->value.bytes, std::regex::ECMAScript | std::regex::icase);
      } catch (const std::regex_error& e) {
        throw FilterError(std::string("Invalid regular expression: ") + e.what());
      }
    }
    return n;
  }

  Value parse_value(FieldKind kind, Op op, const std::string& field, bool in_set) {
    const auto& tok = t[i];
    if (tok.type != Token::word && tok.type != Token::string) throw FilterError("Expected a value for \"" + field + "\"");
    std::string s = tok.text;
    const bool quoted = tok.type == Token::string;
    ++i;
    Value v;
    if (op == Op::matches) { v.bytes = s; return v; }
    switch (kind) {
      case FieldKind::boolean: {
        const auto l = lower(s);
        if (l == "1" || l == "true") v.num = 1;
        else if (l == "0" || l == "false") v.num = 0;
        else throw FilterError("\"" + s + "\" is not a valid boolean (use 1/0 or true/false)");
        return v;
      }
      case FieldKind::unsigned_int: {
        const auto dots = s.find("..");
        if (in_set && dots != std::string::npos) {
          if (!parse_uint(s.substr(0, dots), v.num) || !parse_uint(s.substr(dots + 2), v.num_hi)) throw FilterError("\"" + s + "\" is not a valid range");
          v.range = true;
          return v;
        }
        if (!parse_uint(s, v.num)) throw FilterError("\"" + s + "\" is not a valid number for \"" + field + "\"");
        return v;
      }
      case FieldKind::real: {
        char* end = nullptr;
        v.real = std::strtod(s.c_str(), &end);
        if (!end || *end) throw FilterError("\"" + s + "\" is not a valid number");
        return v;
      }
      case FieldKind::ipv4: {
        std::string addr = s;
        const auto slash = s.find('/');
        if (slash != std::string::npos) {
          addr = s.substr(0, slash);
          std::uint64_t pre = 0;
          if (!parse_uint(s.substr(slash + 1), pre) || pre > 32) throw FilterError("Invalid prefix length in \"" + s + "\"");
          v.prefix = static_cast<int>(pre);
        }
        in_addr a{};
        if (inet_pton(AF_INET, addr.c_str(), &a) != 1) throw FilterError("\"" + s + "\" is not a valid IPv4 address");
        v.num = ntohl(a.s_addr);
        return v;
      }
      case FieldKind::ipv6: {
        std::string addr = s;
        const auto slash = s.find('/');
        if (slash != std::string::npos) {
          addr = s.substr(0, slash);
          std::uint64_t pre = 0;
          if (!parse_uint(s.substr(slash + 1), pre) || pre > 128) throw FilterError("Invalid prefix length in \"" + s + "\"");
          v.prefix = static_cast<int>(pre);
        }
        in6_addr a{};
        if (inet_pton(AF_INET6, addr.c_str(), &a) != 1) throw FilterError("\"" + s + "\" is not a valid IPv6 address");
        v.bytes.assign(reinterpret_cast<const char*>(&a), 16);
        return v;
      }
      case FieldKind::mac: {
        if (!parse_hex_bytes(s, v.bytes) || v.bytes.size() != 6) throw FilterError("\"" + s + "\" is not a valid MAC address");
        return v;
      }
      case FieldKind::bytes: {
        if (quoted) v.bytes = s;
        else if (!parse_hex_bytes(s, v.bytes)) throw FilterError("\"" + s + "\" is not a valid byte string (use \"text\" or aa:bb:cc)");
        return v;
      }
      case FieldKind::text:
      case FieldKind::protocol:
        v.bytes = s;
        return v;
    }
    return v;
  }
};

bool mask_eq(const std::string& a, const std::string& b, int prefix) {
  if (a.size() != b.size()) return false;
  if (prefix < 0) return a == b;
  const auto full = static_cast<std::size_t>(prefix / 8);
  if (std::memcmp(a.data(), b.data(), std::min(full, a.size())) != 0) return false;
  const int rem = prefix % 8;
  if (rem == 0 || full >= a.size()) return true;
  const auto mask = static_cast<unsigned char>(0xffU << (8 - rem));
  return (static_cast<unsigned char>(a[full]) & mask) == (static_cast<unsigned char>(b[full]) & mask);
}

std::string field_bytes(const FieldValue& f, FieldKind kind, const std::uint8_t* data, std::size_t length) {
  if (kind == FieldKind::bytes) {
    const auto off = static_cast<std::size_t>(f.number >> 32U);
    const auto len = static_cast<std::size_t>(f.number & 0xffffffffULL);
    if (!data || off > length) return {};
    return std::string(reinterpret_cast<const char*>(data + off), std::min(len, length - off));
  }
  return f.text;
}

bool eq_value(const FieldValue& f, FieldKind kind, const Value& v, const std::uint8_t* data, std::size_t length) {
  switch (kind) {
    case FieldKind::boolean:
      return (f.number != 0) == (v.num != 0);
    case FieldKind::unsigned_int:
      return v.range ? (f.number >= v.num && f.number <= v.num_hi) : f.number == v.num;
    case FieldKind::real:
      return f.real == v.real;
    case FieldKind::ipv4: {
      if (v.prefix < 0) return f.number == v.num;
      if (v.prefix == 0) return true;
      const std::uint64_t mask = (0xffffffffULL << (32 - v.prefix)) & 0xffffffffULL;
      return (f.number & mask) == (v.num & mask);
    }
    case FieldKind::ipv6:
      return mask_eq(f.text, v.bytes, v.prefix);
    case FieldKind::mac:
      return f.text == v.bytes;
    case FieldKind::text:
      return f.text == v.bytes;
    case FieldKind::bytes:
      return field_bytes(f, kind, data, length) == v.bytes;
    case FieldKind::protocol:
      return true;
  }
  return false;
}

bool compare(const FieldValue& f, FieldKind kind, Op op, const Value& v, const std::regex* re, const std::uint8_t* data, std::size_t length) {
  switch (op) {
    case Op::eq: return eq_value(f, kind, v, data, length);
    case Op::ne: return !eq_value(f, kind, v, data, length);
    case Op::contains: {
      const auto hay = field_bytes(f, kind == FieldKind::protocol ? FieldKind::bytes : kind, data, length);
      return hay.find(v.bytes) != std::string::npos;
    }
    case Op::matches: {
      const auto hay = field_bytes(f, kind, data, length);
      return re && std::regex_search(hay, *re);
    }
    default: break;
  }
  double a = 0, b = 0;
  if (kind == FieldKind::real) { a = f.real; b = v.real; }
  else { a = static_cast<double>(f.number); b = static_cast<double>(v.num); }
  switch (op) {
    case Op::gt: return a > b;
    case Op::lt: return a < b;
    case Op::ge: return a >= b;
    case Op::le: return a <= b;
    default: return false;
  }
}

bool eval(const Node& n, const Dissection& d, const std::uint8_t* data, std::size_t length) {
  switch (n.type) {
    case Node::and_: return eval(*n.a, d, data, length) && eval(*n.b, d, data, length);
    case Node::or_: return eval(*n.a, d, data, length) || eval(*n.b, d, data, length);
    case Node::not_: return !eval(*n.a, d, data, length);
    case Node::exists: {
      for (const auto& f : d.fields) if (f.id == n.field) return true;
      return false;
    }
    case Node::in: {
      for (const auto& f : d.fields) {
        if (f.id != n.field) continue;
        for (const auto& v : n.set) if (eq_value(f, n.kind, v, data, length)) return true;
      }
      return false;
    }
    case Node::compare: {
      bool present = false;
      if (n.op == Op::ne) {
        // Wireshark semantics: "a != b" is "!(a == b)" over all occurrences, field must exist.
        for (const auto& f : d.fields) {
          if (f.id != n.field) continue;
          present = true;
          if (eq_value(f, n.kind, n.value, data, length)) return false;
        }
        return present;
      }
      for (const auto& f : d.fields) {
        if (f.id != n.field) continue;
        if (compare(f, n.kind, n.op, n.value, n.re.get(), data, length)) return true;
      }
      return false;
    }
  }
  return false;
}
}  // namespace

DisplayFilter DisplayFilter::compile(const std::string& text, std::string* error) {
  DisplayFilter f;
  f.text_ = text;
  try {
    Parser p{lex(text), 0};
    f.root_ = p.parse();
    f.valid_ = true;
    if (error) error->clear();
  } catch (const FilterError& e) {
    f.valid_ = false;
    f.root_.reset();
    if (error) *error = e.what();
  }
  return f;
}

bool DisplayFilter::matches(const Dissection& d, const std::uint8_t* data, std::size_t length) const {
  if (!valid_) return false;
  if (!root_) return true;
  return eval(*root_, d, data, length);
}

std::vector<FieldCompletion> filter_completions(const std::string& prefix, std::size_t limit) {
  std::vector<FieldCompletion> out;
  const auto p = lower(prefix);
  for (const auto& def : field_registry()) {
    const std::string name = def.name;
    if (name.compare(0, p.size(), p) == 0) out.push_back({name, def.description});
  }
  std::stable_sort(out.begin(), out.end(), [](const FieldCompletion& a, const FieldCompletion& b) {
    const auto da = std::count(a.name.begin(), a.name.end(), '.');
    const auto db = std::count(b.name.begin(), b.name.end(), '.');
    if (da != db) return da < db;
    return a.name < b.name;
  });
  if (out.size() > limit) out.resize(limit);
  return out;
}

}  // namespace netsentry
