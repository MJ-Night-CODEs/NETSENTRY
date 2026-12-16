#pragma once
// In-memory capture session used by the GUI: stores every frame, runs TCP
// sequence analysis, threat detection, conversation/endpoint statistics, and
// serves dissections on demand. One writer thread appends frames while any
// number of reader threads may read frames below size().
#include "netsentry/core.hpp"
#include "netsentry/dissect.hpp"
#include "netsentry/filter.hpp"
#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace netsentry {

struct ColoringRule {
  std::string name, filter;
  std::uint32_t fg_light, bg_light, fg_dark, bg_dark;  // 0xRRGGBB
};
const std::vector<ColoringRule>& default_coloring_rules();

struct PacketEntry {
  const std::uint8_t* data{nullptr};
  std::uint32_t captured{0}, original{0}, link_type{1};
  std::uint64_t timestamp_us{0};
  std::string src, dst, protocol, info;
  TcpAnalysis tcp;
  std::uint32_t udp_stream{UINT32_MAX};
  std::int16_t color_rule{-1};
  Severity expert{Severity::none};
  Severity alert{Severity::none};
  std::uint32_t alert_index{UINT32_MAX};
  std::uint16_t layers_id{0};
  std::uint8_t l4{0};
  std::uint16_t sport{0}, dport{0};
  std::string net_src, net_dst;
  mutable std::atomic<bool> marked{false};
};

struct SessionAlert {
  Finding finding;
  std::uint64_t frame{0};
  Severity severity{Severity::note};
};

struct Conversation {
  std::string a, b;
  std::uint16_t port_a{0}, port_b{0};
  std::uint8_t protocol{0};  // 6 TCP, 17 UDP, other IP protocol numbers
  std::uint64_t packets_ab{0}, bytes_ab{0}, packets_ba{0}, bytes_ba{0};
  std::uint64_t first_us{0}, last_us{0};
  std::uint32_t stream{UINT32_MAX};
  std::uint32_t problems{0};
  std::string state;  // TCP: SYN sent, established, reset, closed
  std::string service;
};

struct Endpoint {
  std::string address, name, mac;
  std::uint64_t tx_packets{0}, tx_bytes{0}, rx_packets{0}, rx_bytes{0};
  std::uint64_t first_us{0}, last_us{0};
  std::uint32_t alerts{0}, tcp_problems{0};
  std::uint32_t risk{0};  // 0-100
  std::string top_rule;
  std::vector<std::string> ja3, server_names;
};

struct IoBucket {
  std::uint64_t packets{0}, bytes{0}, alerts{0}, tcp_problems{0};
};

struct ProtocolStat {
  std::string path;  // "eth:ip:tcp"
  std::uint64_t packets{0}, bytes{0};
};

struct FollowSegment {
  bool from_client{true};
  std::uint64_t frame{0};
  std::string data;
};
struct FollowResult {
  std::string client, server;
  std::vector<FollowSegment> segments;
  std::uint64_t client_bytes{0}, server_bytes{0};
};

struct SessionTotals {
  std::uint64_t packets{0}, bytes{0}, first_us{0}, last_us{0};
  std::uint64_t alerts{0}, tcp_problems{0}, malformed{0}, bad_checksums{0};
  std::array<std::uint64_t, 5> expert{};  // index by Severity
  std::uint64_t tcp_streams{0}, udp_streams{0};
};

class CaptureSession {
 public:
  struct Options {
    DetectionConfig detection;
    std::size_t max_flows{100000};
    std::uint64_t flow_idle_timeout_us{300000000};
    bool validate_checksums{true};
    bool detection_enabled{true};
  };
  CaptureSession();
  explicit CaptureSession(Options options);
  ~CaptureSession();
  CaptureSession(const CaptureSession&) = delete;
  CaptureSession& operator=(const CaptureSession&) = delete;

  // ---- writer side: call from exactly one thread --------------------------
  std::size_t add(const PacketRecord& record);

  // ---- reader side --------------------------------------------------------
  std::size_t size() const noexcept { return published_.load(std::memory_order_acquire); }
  const PacketEntry& entry(std::size_t index) const;
  FrameContext context(std::size_t index) const;
  Dissection dissect(std::size_t index, bool tree) const;
  bool matches(std::size_t index, const DisplayFilter& filter) const;

  std::vector<SessionAlert> alerts(std::size_t from = 0) const;
  std::size_t alert_count() const;
  std::vector<Conversation> conversations() const;
  std::vector<Endpoint> endpoints() const;
  std::vector<IoBucket> io_buckets() const;  // one bucket per second since the first frame
  std::vector<ProtocolStat> protocol_hierarchy() const;
  std::string resolve(const std::string& address) const;  // passive name learned from DNS/SNI/HTTP/DHCP
  SessionTotals totals() const;
  FollowResult follow_tcp(std::uint32_t stream) const;
  FollowResult follow_udp(std::uint32_t stream) const;
  const std::vector<ColoringRule>& coloring_rules() const noexcept { return rules_; }
  void set_marked(std::size_t index, bool marked);

  void write_json_report(const std::string& path, const std::string& source) const;
  void write_csv_report(const std::string& path) const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
  std::atomic<std::size_t> published_{0};
  std::vector<ColoringRule> rules_;
};

}  // namespace netsentry
