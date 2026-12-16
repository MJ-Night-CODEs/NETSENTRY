#pragma once
// Wireshark-style packet dissection: a protocol tree with byte ranges, a flat
// list of filterable fields, expert information, and one-line summaries.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace netsentry {

enum class FieldKind : std::uint8_t { protocol, boolean, unsigned_int, real, ipv4, ipv6, mac, text, bytes };

struct FieldDef {
  const char* name;
  FieldKind kind;
  const char* description;
};

// Every field and protocol name that the dissector can emit, in a stable order.
const std::vector<FieldDef>& field_registry();
// Index into field_registry() or -1 when the name is unknown.
int field_index(const std::string& name);

enum class Severity : std::uint8_t { none = 0, chat = 1, note = 2, warn = 3, error = 4 };
const char* severity_name(Severity severity) noexcept;

struct FieldValue {
  std::uint16_t id{0};
  std::uint64_t number{0};  // integers, booleans, IPv4 (host order), bytes (offset<<32|length)
  double real{0.0};
  std::string text;         // strings; raw 16 bytes for IPv6; raw 6 bytes for MAC
};

struct ProtoNode {
  std::string label;
  std::string filter;  // display-filter expression that selects this item, if any
  std::uint32_t offset{0}, length{0};
  Severity expert{Severity::none};
  std::vector<ProtoNode> children;
};

struct ExpertItem {
  Severity severity{Severity::note};
  std::string group;    // "Sequence", "Checksum", "Malformed", "Protocol", "Security"
  std::string message;
};

// Facts the capture session needs to analyse conversations across packets.
struct PacketMeta {
  bool ip{false}, ipv6{false}, tcp{false}, udp{false};
  std::string net_src, net_dst;
  std::uint8_t l4{0};
  std::uint16_t sport{0}, dport{0};
  std::uint32_t seq{0}, ack{0};
  std::uint16_t window{0};
  std::uint8_t tcp_flags{0};
  int window_scale{-1};
  std::uint32_t payload_offset{0}, payload_length{0};
  bool bad_checksum{false};
  std::vector<std::pair<std::string, std::string>> learned_names;  // address -> name
  std::string tls_sni, http_host, ja3, dns_query;
  std::uint16_t tls_server_version{0};  // negotiated version seen in a Server Hello
};

// TCP sequence analysis computed by the session (order dependent).
struct TcpAnalysis {
  enum Flag : std::uint32_t {
    retransmission = 1U << 0, fast_retransmission = 1U << 1, spurious_retransmission = 1U << 2,
    out_of_order = 1U << 3, lost_segment = 1U << 4, ack_lost_segment = 1U << 5,
    duplicate_ack = 1U << 6, zero_window = 1U << 7, zero_window_probe = 1U << 8,
    keep_alive = 1U << 9, keep_alive_ack = 1U << 10, window_update = 1U << 11,
    window_full = 1U << 12, reused_ports = 1U << 13
  };
  std::uint32_t stream{UINT32_MAX};
  std::uint32_t flags{0};
  std::uint32_t rel_seq{0}, rel_ack{0}, next_rel_seq{0}, payload{0};
  std::int64_t ack_rtt_us{-1}, initial_rtt_us{-1};
  std::uint64_t acked_frame{0};
  std::uint32_t dup_ack_of{0}, dup_ack_num{0};
  std::int64_t calculated_window{-1};
  std::uint16_t tls_version{0};  // negotiated TLS version for the stream, if known
  bool relative{false};
};
const char* tcp_analysis_label(std::uint32_t flag) noexcept;
Severity tcp_analysis_severity(std::uint32_t flag) noexcept;
bool tcp_analysis_is_problem(std::uint32_t flags) noexcept;

// Per-frame information known only to the session (numbering, timing, analysis, alerts).
struct FrameContext {
  std::uint64_t number{0};
  double time_relative{0.0}, time_delta{0.0};
  std::uint64_t absolute_us{0};
  const TcpAnalysis* tcp{nullptr};
  std::uint32_t udp_stream{UINT32_MAX};
  Severity alert{Severity::none};
  std::string alert_rule, alert_text;
  bool marked{false};
};

struct Dissection {
  std::vector<ProtoNode> tree;
  std::vector<FieldValue> fields;
  std::vector<ExpertItem> expert;
  std::string src, dst, protocol, info, layers, insight;
  Severity max_expert{Severity::none};
  bool malformed{false};
  PacketMeta meta;
  bool has(std::uint16_t id) const noexcept;
};

// Dissects one frame. `want_tree` builds the protocol tree (slower); fields and
// summaries are always produced. `context` adds frame/analysis/alert items.
Dissection dissect(const std::uint8_t* data, std::size_t captured, std::uint32_t original_length,
                   std::uint32_t link_type, std::uint64_t timestamp_us, bool want_tree,
                   const FrameContext* context = nullptr, bool validate_checksums = true);

// Appends the session context (frame.*, tcp.analysis.*, netsentry.alert.*) to an
// existing dissection and prefixes the summary with analysis tags.
void apply_context(Dissection& dissection, const FrameContext& context);

std::string well_known_service(std::uint16_t port, bool tcp);
std::string format_mac(const std::uint8_t* bytes);
std::string format_ipv6(const std::uint8_t* bytes);
std::string md5_hex(const std::string& input);
// Looks up the vendor for a MAC address using the IEEE OUI database if present.
std::string mac_vendor(const std::string& mac);

}  // namespace netsentry
