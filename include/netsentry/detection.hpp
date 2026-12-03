#pragma once
#include "netsentry/core.hpp"
#include <array>
#include <mutex>
#include <unordered_set>

namespace netsentry {
class DetectionEngine {
 public:
  struct AlertCounters {std::uint64_t emitted{0},suppressed{0};};
  explicit DetectionEngine(DetectionConfig config = {});
  void evaluate(const ParsedPacket& packet,std::vector<Finding>& output);
  AlertCounters alert_counters() const noexcept;
 private:
  struct CounterBucket {std::uint64_t start{0},syn{0},synack{0},resets{0};bool valid{false};};
  struct WindowCounter {
    std::array<CounterBucket,64> buckets{};
    void add(std::uint64_t timestamp,std::uint8_t kind,std::uint64_t window);
    std::array<std::uint64_t,3> totals(std::uint64_t timestamp,std::uint64_t window) const;
  };
  struct IpMac {std::string mac;std::uint64_t timestamp;};
  struct Offer {std::string assigned,server;std::uint64_t timestamp;};
  struct Shard {
    std::mutex mutex;
    std::unordered_map<std::string,IpMac> arp;
    std::unordered_map<std::string,std::unordered_map<std::uint16_t,std::uint64_t>> tcp_ports,udp_ports;
    std::unordered_map<std::string,std::unordered_map<std::string,std::uint64_t>> hosts;
    std::unordered_map<std::string,WindowCounter> dns_queries,nxdomain;
    std::unordered_map<std::string,std::unordered_map<std::string,std::uint64_t>> dns_tunnel_names;
    std::unordered_map<std::string,WindowCounter> tcp_events;
    std::unordered_map<std::string,Offer> offers;
    std::unordered_map<std::string,std::uint64_t> last_alert;
  };
  bool suppressed(Shard& shard,const std::string& rule,const std::string& source,std::uint64_t timestamp);
  void emit(Shard& shard,std::vector<Finding>& output,Finding finding);
  void tcp_event(const std::string& host,std::uint64_t timestamp,std::uint8_t kind,
                std::vector<Finding>& output,const std::string& peer,std::uint16_t port);
  DetectionConfig config_;
  std::atomic<std::uint64_t> emitted_{0},suppressed_{0};
  std::array<Shard,64> shards_;
  std::mutex dhcp_mutex_;
  std::unordered_set<std::string> dhcp_servers_;
};
}
