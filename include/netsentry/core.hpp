#pragma once

#include <atomic>
#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <future>
#include <mutex>
#include <memory>
#include <queue>
#include <string>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace netsentry {

struct PacketRecord {
  std::vector<std::uint8_t> bytes;
  std::uint64_t timestamp_us{0};
  std::uint32_t original_length{0};
  std::uint32_t link_type{1};
};

struct FlowKey {
  std::string src, dst;
  std::uint16_t sport{0}, dport{0};
  std::uint8_t protocol{0};
  bool operator==(const FlowKey& other) const noexcept;
};
struct FlowHash { std::size_t operator()(const FlowKey& key) const noexcept; };
struct FlowSummary {
  FlowKey key;
  std::uint64_t packets{0}, bytes{0}, first_us{0}, last_us{0};
  std::uint8_t tcp_flags{0};
};
struct Finding {
  std::string rule, severity, category, src, dst, evidence, recommendation;
  std::uint64_t timestamp_us{0};
  std::uint16_t port{0};
  double confidence{0.5};
};
struct Stats {
  std::uint64_t packets{0}, bytes{0}, malformed{0}, unsupported{0};
  std::uint64_t capture_received{0},capture_dropped{0},capture_interface_dropped{0},queue_dropped{0};
  std::uint64_t flows_expired{0}, flows_evicted{0}, alerts_emitted{0}, alerts_suppressed{0};
  std::uint64_t ipv4{0}, ipv6{0}, tcp{0}, udp{0}, icmp{0}, arp{0}, dns{0}, dhcp{0}, other{0};
  std::uint32_t min_packet{0}, max_packet{0};
  std::unordered_map<std::string, std::uint64_t> sources, destinations, ports;
};
struct DnsMetadata {
  bool present{false}, response{false};
  std::uint16_t transaction_id{0}, query_type{0}, answer_count{0};
  std::uint8_t response_code{0};
  std::string query_name;
  std::uint32_t response_size{0};
};
struct DhcpMetadata {
  bool present{false};
  std::uint8_t message_type{0};
  std::uint32_t transaction_id{0}, lease_seconds{0};
  std::string client_mac, client_ip, assigned_ip, requested_ip, server_ip;
  std::string subnet_mask, router;
  std::vector<std::string> dns_servers;
};
struct ArpMetadata {
  bool present{false};
  std::uint16_t operation{0};
  std::string sender_mac, sender_ip, target_mac, target_ip;
};
struct ParsedPacket {
  bool malformed{false}, supported{false};
  std::string src, dst;
  std::uint16_t sport{0}, dport{0};
  std::uint8_t protocol{0}, tcp_flags{0};
  std::uint64_t timestamp_us{0};
  std::uint32_t length{0};
  std::string detail;
  DnsMetadata dns;
  DhcpMetadata dhcp;
  ArpMetadata arp;
};
class DetectionEngine;
struct DetectionConfig {
  std::size_t tcp_scan_ports{20}, udp_scan_ports{30}, horizontal_scan_hosts{50};
  std::size_t dns_queries_per_window{200}, nxdomain_per_window{20};
  std::size_t dns_tunnel_unique_names{20};
  std::size_t syn_imbalance_threshold{100}, reset_threshold{100};
  std::size_t max_tracking_entries{100000};
  std::uint32_t min_packet_size{40}, max_packet_size{9000};
  std::uint32_t long_dns_name_bytes{80}, large_dns_response_bytes{1232};
  std::uint32_t dns_tunnel_label_bytes{24};
  std::uint64_t window_us{10000000}, arp_cache_us{300000000}, suppression_us{60000000};
  std::unordered_set<std::string> disabled_rules;
};

ParsedPacket parse_packet(const PacketRecord& record);

template <class T> class BoundedQueue {
 public:
  explicit BoundedQueue(std::size_t capacity) : capacity_(capacity ? capacity : 1) {}
  bool push(T value) {
    std::unique_lock<std::mutex> lock(mutex_);
    not_full_.wait(lock, [&] { return closed_ || queue_.size() < capacity_; });
    if (closed_) return false;
    queue_.push(std::move(value));
    if (queue_.size() > high_water_) high_water_ = queue_.size();
    not_empty_.notify_one();
    return true;
  }
  bool push_batch(std::vector<T>& items) {
    std::unique_lock<std::mutex> lock(mutex_);
    std::size_t moved=0;
    while(moved<items.size()) {
      not_full_.wait(lock,[&]{return closed_||queue_.size()<capacity_;});
      if(closed_) return false;
      while(moved<items.size()&&queue_.size()<capacity_) {
        queue_.push(std::move(items[moved++]));
      }
      if(queue_.size()>high_water_)high_water_=queue_.size();
      not_empty_.notify_all();
    }
    items.clear();
    return true;
  }
  bool pop(T& out) {
    std::unique_lock<std::mutex> lock(mutex_);
    not_empty_.wait(lock, [&] { return closed_ || !queue_.empty(); });
    if (queue_.empty()) return false;
    out = std::move(queue_.front()); queue_.pop(); not_full_.notify_one(); return true;
  }
  std::size_t pop_batch(std::vector<T>& out, std::size_t limit) {
    if (limit == 0) return 0;
    std::unique_lock<std::mutex> lock(mutex_);
    not_empty_.wait(lock, [&] { return closed_ || !queue_.empty(); });
    if (queue_.empty()) return 0;
    out.clear();
    const auto count = std::min(limit, queue_.size());
    for (std::size_t i=0; i<count; ++i) {
      out.push_back(std::move(queue_.front()));
      queue_.pop();
    }
    not_full_.notify_all();
    return count;
  }
  void close() { std::lock_guard<std::mutex> lock(mutex_); closed_ = true; not_empty_.notify_all(); not_full_.notify_all(); }
  std::size_t size() const { std::lock_guard<std::mutex> lock(mutex_); return queue_.size(); }
  std::size_t high_water() const { std::lock_guard<std::mutex> lock(mutex_); return high_water_; }
 private:
  const std::size_t capacity_;
  mutable std::mutex mutex_; std::condition_variable not_empty_, not_full_;
  std::queue<T> queue_; std::size_t high_water_{0}; bool closed_{false};
};

class ThreadPool {
 public:
  explicit ThreadPool(std::size_t count);
  ~ThreadPool();
  ThreadPool(const ThreadPool&) = delete; ThreadPool& operator=(const ThreadPool&) = delete;
  template<class F, class... A> auto submit(F&& f, A&&... args) -> std::future<typename std::invoke_result<F,A...>::type> {
    using R = typename std::invoke_result<F,A...>::type;
    auto task = std::make_shared<std::packaged_task<R()>>(
      std::bind(std::forward<F>(f), std::forward<A>(args)...));
    auto future = task->get_future();
    { std::lock_guard<std::mutex> lock(mutex_); if (stopping_) throw std::runtime_error("submit after ThreadPool shutdown");
      jobs_.emplace([task] { (*task)(); }); }
    ready_.notify_one(); return future;
  }
  void shutdown();
 private:
  std::vector<std::thread> workers_; std::queue<std::function<void()>> jobs_;
  std::mutex mutex_; std::condition_variable ready_; bool stopping_{false};
};

class Analyzer {
 public:
  struct ProgressSnapshot { std::uint64_t packets{0},bytes{0},flows{0},alerts{0}; };
  struct WorkerState {
    Stats stats;
    std::vector<Finding> findings;
  };
  explicit Analyzer(std::size_t max_flows = 100000, DetectionConfig config = {},
                    std::uint64_t flow_idle_timeout_us = 300000000,
                    std::size_t expected_workers = 1);
  ~Analyzer();
  std::shared_ptr<WorkerState> make_worker();
  void process(const PacketRecord& record, WorkerState& worker);
  ProgressSnapshot progress_snapshot() const noexcept;
  Stats stats() const;
  std::vector<FlowSummary> flows() const;
  std::vector<Finding> findings() const;
 private:
  struct FlowShard {
    mutable std::mutex mutex;
    std::unordered_map<FlowKey, FlowSummary, FlowHash> flows;
  };
  void expire_flows(std::uint64_t now_us);
  void evict_oldest_flow();
  static constexpr std::size_t shard_count_ = 64;
  mutable std::mutex workers_mutex_;
  std::vector<std::shared_ptr<WorkerState>> workers_;
  std::array<FlowShard, shard_count_> shards_;
  std::atomic<std::size_t> flow_count_{0};
  std::atomic<std::uint64_t> flow_packet_count_{0};
  std::atomic<std::uint64_t> flow_expired_count_{0},flow_evicted_count_{0};
  std::atomic<std::uint64_t> processed_packets_{0},processed_bytes_{0};
  std::mutex flow_capacity_mutex_;
  std::uint64_t flow_idle_timeout_us_;
  std::size_t max_flows_;
  std::size_t stats_key_limit_;
  std::unique_ptr<DetectionEngine> detection_;
};
std::string protocol_name(std::uint8_t protocol);
std::string json_escape(const std::string& value);

}  // namespace netsentry
