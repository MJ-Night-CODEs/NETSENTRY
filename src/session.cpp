#include "netsentry/session.hpp"
#include "netsentry/report.hpp"
#include <algorithm>
#include <functional>
#include <map>
#include <set>

namespace netsentry {

const std::vector<ColoringRule>& default_coloring_rules() {
  static const std::vector<ColoringRule> rules = {
      {"NetSentry Threat", "netsentry.alert", 0xffffff, 0xc62828, 0xffffff, 0x9b1c1c},
      {"Bad TCP", "tcp.analysis.flags && !tcp.analysis.window_update && !tcp.analysis.keep_alive && !tcp.analysis.keep_alive_ack", 0xff5f5f, 0x121212, 0xff6b6b, 0x0b0b0b},
      {"Checksum Errors", "ip.checksum.status == \"bad\" || tcp.checksum.status == \"bad\" || udp.checksum.status == \"bad\" || icmp.checksum.status == \"bad\"", 0xff5f5f, 0x121212, 0xff6b6b, 0x0b0b0b},
      {"Malformed", "_ws.malformed", 0xffe066, 0x121212, 0xffe066, 0x0b0b0b},
      {"TCP RST", "tcp.flags.reset == 1", 0xfffc9c, 0xa40000, 0xfffc9c, 0x7a0d0d},
      {"ICMP errors", "icmp.type in {3 4 5 11} || icmpv6.type in {1 2 3 4}", 0xb7f774, 0x121212, 0xb7f774, 0x0b0b0b},
      {"ARP", "arp", 0x121212, 0xfaf0d7, 0xf2e6c6, 0x4a3f22},
      {"ICMP", "icmp || icmpv6", 0x121212, 0xfce0ff, 0xf6dcfa, 0x4b2d52},
      {"TCP SYN/FIN", "tcp.flags.syn == 1 || tcp.flags.fin == 1", 0x121212, 0xa0a0a0, 0xececec, 0x4d4d55},
      {"HTTP", "http || tcp.port == 80", 0x121212, 0xe4ffc7, 0xdff5cc, 0x2d4a23},
      {"Routing", "igmp || ssdp || mdns || llmnr", 0x121212, 0xfff3d6, 0xf5ead1, 0x4a4130},
      {"Broadcast", "eth.dst == ff:ff:ff:ff:ff:ff", 0x6b6b6b, 0xffffff, 0xb0b0b0, 0x2a2a2a},
      {"TCP", "tcp", 0x121212, 0xe7e6ff, 0xe4e2ff, 0x2b2950},
      {"UDP", "udp", 0x121212, 0xdaeeff, 0xd6eaff, 0x1c3650},
  };
  return rules;
}

namespace {
constexpr std::size_t kPerBlock = 1U << 14U;
constexpr std::size_t kMaxBlocks = 1U << 16U;
constexpr std::size_t kArenaChunk = 4U << 20U;

struct EntryBlock {
  std::array<PacketEntry, kPerBlock> entries;
};

Severity finding_severity(const std::string& s) {
  if (s == "critical" || s == "high") return Severity::error;
  if (s == "medium" || s == "warning") return Severity::warn;
  return Severity::note;
}

bool seq_lt(std::uint32_t a, std::uint32_t b) { return static_cast<std::int32_t>(a - b) < 0; }
bool seq_gt(std::uint32_t a, std::uint32_t b) { return static_cast<std::int32_t>(a - b) > 0; }
bool seq_le(std::uint32_t a, std::uint32_t b) { return !seq_gt(a, b); }

struct TcpDir {
  bool init{false}, syn{false}, ack_seen{false}, win_seen{false}, last_keepalive{false};
  std::uint32_t base{0}, next{0}, last_seq{0}, last_ack{0};
  std::uint32_t last_win{0};
  std::int64_t calc_win{-1};
  int wscale{-1};
  std::uint64_t last_seg_ts{0}, last_ack_frame{0}, last_ack_ts{0};
  std::uint32_t dup_count{0};
  struct Unacked { std::uint32_t seq_end; std::uint64_t frame, ts; };
  std::vector<Unacked> unacked;
};

struct TcpStream {
  std::uint32_t index{0};
  std::string addr0;
  std::uint16_t port0{0};
  TcpDir dir[2];
  std::uint64_t syn_ts{0}, synack_ts{0}, last_ts{0};
  std::int64_t irtt{-1};
  bool rst{false};
  std::uint16_t tls_version{0};
};

std::string conv_key(std::uint8_t proto, const std::string& a, std::uint16_t pa, const std::string& b, std::uint16_t pb, bool& forward) {
  forward = std::tie(a, pa) <= std::tie(b, pb);
  const auto& x = forward ? a : b;
  const auto& y = forward ? b : a;
  return std::to_string(proto) + "|" + x + "|" + std::to_string(forward ? pa : pb) + "|" + y + "|" + std::to_string(forward ? pb : pa);
}
}  // namespace

struct CaptureSession::Impl {
  Options options;
  std::unique_ptr<std::atomic<EntryBlock*>[]> blocks;
  std::vector<std::unique_ptr<std::uint8_t[]>> arena;
  std::size_t arena_used{kArenaChunk};
  std::vector<DisplayFilter> rule_filters;

  // writer-only state
  std::uint64_t first_ts{0}, prev_ts{0};
  bool have_first{false};
  std::unordered_map<std::string, TcpStream> tcp_streams;
  std::unordered_map<std::string, std::uint32_t> udp_streams;
  std::uint32_t tcp_count{0}, udp_count{0};

  // shared state (stats_mutex)
  mutable std::mutex stats_mutex;
  std::vector<SessionAlert> alerts;
  std::unordered_map<std::string, Conversation> conversations;
  std::unordered_map<std::string, Endpoint> endpoints;
  std::vector<IoBucket> io;
  std::unordered_map<std::string, std::uint16_t> layer_ids;
  std::vector<std::string> layer_names;
  std::vector<std::pair<std::uint64_t, std::uint64_t>> layer_counts;
  std::unordered_map<std::string, std::string> names;
  std::vector<std::vector<std::uint32_t>> tcp_frames, udp_frames;
  std::vector<std::string> tcp_conv_keys;
  SessionTotals totals;

  // detection
  mutable std::mutex analyzer_mutex;
  Analyzer analyzer;
  std::shared_ptr<Analyzer::WorkerState> worker;

  explicit Impl(const Options& o)
      : options(o), blocks(new std::atomic<EntryBlock*>[kMaxBlocks]),
        analyzer(o.max_flows, o.detection, o.flow_idle_timeout_us, 1) {
    for (std::size_t i = 0; i < kMaxBlocks; ++i) blocks[i].store(nullptr, std::memory_order_relaxed);
    worker = analyzer.make_worker();
    for (const auto& rule : default_coloring_rules()) {
      std::string error;
      rule_filters.push_back(DisplayFilter::compile(rule.filter, &error));
    }
  }
  ~Impl() {
    for (std::size_t i = 0; i < kMaxBlocks; ++i) delete blocks[i].load(std::memory_order_relaxed);
  }

  PacketEntry& slot(std::size_t index) {
    const auto b = index / kPerBlock;
    auto* block = blocks[b].load(std::memory_order_relaxed);
    if (!block) {
      block = new EntryBlock();
      blocks[b].store(block, std::memory_order_release);
    }
    return block->entries[index % kPerBlock];
  }

  const std::uint8_t* store_bytes(const std::vector<std::uint8_t>& bytes) {
    if (bytes.size() > kArenaChunk) {
      arena.emplace_back(new std::uint8_t[bytes.size()]);
      std::copy(bytes.begin(), bytes.end(), arena.back().get());
      const auto* p = arena.back().get();
      // keep the current chunk as the active one
      if (arena.size() >= 2) std::swap(arena[arena.size() - 1], arena[arena.size() - 2]);
      return p;
    }
    if (arena_used + bytes.size() > kArenaChunk) {
      arena.emplace_back(new std::uint8_t[kArenaChunk]);
      arena_used = 0;
    }
    auto* p = arena.back().get() + arena_used;
    std::copy(bytes.begin(), bytes.end(), p);
    arena_used += bytes.size();
    return p;
  }

  void analyse_tcp(std::size_t frame, const PacketMeta& m, std::uint64_t ts, TcpAnalysis& a) {
    bool forward = true;
    const auto key = conv_key(6, m.net_src, m.sport, m.net_dst, m.dport, forward);
    const bool syn = (m.tcp_flags & 0x02U) != 0, ack = (m.tcp_flags & 0x10U) != 0;
    const bool fin = (m.tcp_flags & 0x01U) != 0, rst = (m.tcp_flags & 0x04U) != 0;
    auto it = tcp_streams.find(key);
    bool reused = false;
    if (it != tcp_streams.end() && syn && !ack) {
      auto& s = it->second;
      const bool same_dir = s.addr0 == m.net_src && s.port0 == m.sport;
      const auto& d0 = s.dir[same_dir ? 0 : 1];
      if (!(d0.syn && d0.base == m.seq) && (s.rst || ts - s.last_ts > 1000000 || d0.syn)) {
        tcp_streams.erase(it);
        it = tcp_streams.end();
        reused = true;
      }
    }
    if (it == tcp_streams.end()) {
      TcpStream s;
      s.index = tcp_count++;
      s.addr0 = m.net_src;
      s.port0 = m.sport;
      it = tcp_streams.emplace(key, std::move(s)).first;
      std::lock_guard<std::mutex> lock(stats_mutex);
      tcp_frames.emplace_back();
      tcp_conv_keys.push_back(key);
      totals.tcp_streams = tcp_count;
    }
    auto& s = it->second;
    const int di = (s.addr0 == m.net_src && s.port0 == m.sport) ? 0 : 1;
    TcpDir& d = s.dir[di];
    TcpDir& r = s.dir[1 - di];
    a.stream = s.index;
    if (reused) a.flags |= TcpAnalysis::reused_ports;
    const std::uint32_t seglen = m.payload_length + (syn ? 1U : 0U) + (fin ? 1U : 0U);
    a.payload = m.payload_length;

    const bool repeated_syn = syn && d.syn && d.base == m.seq && !reused;
    if (syn) {
      d.base = m.seq;
      d.init = true;
      d.syn = true;
      d.next = m.seq;
      d.wscale = m.window_scale;
      if (!ack) s.syn_ts = ts;
      else s.synack_ts = ts;
    } else if (!d.init) {
      d.base = m.seq - 1;
      d.init = true;
      d.next = m.seq;
    }
    if (!r.init && ack && !syn) {
      // mid-stream capture: anchor the peer's base so relative acks start at 1
      r.base = m.ack - 1;
      r.next = m.ack;
      r.init = true;
    }

    // Window scaling applies once both SYNs carried the option.
    std::int64_t calc = m.window;
    if (!syn && d.syn && r.syn && d.wscale >= 0 && r.wscale >= 0) calc = static_cast<std::int64_t>(m.window) << std::min(d.wscale, 14);
    a.calculated_window = calc;

    const bool control = syn || fin || rst;
    if (d.win_seen) {
      if (m.window == 0 && !control) a.flags |= TcpAnalysis::zero_window;
      if (seglen == 1 && m.seq == d.next && r.win_seen && r.last_win == 0) a.flags |= TcpAnalysis::zero_window_probe;
      if (seglen <= 1 && !control && m.seq == d.next - 1) a.flags |= TcpAnalysis::keep_alive;
      if (seglen > 0 && !syn && !rst && seq_gt(m.seq, d.next)) a.flags |= TcpAnalysis::lost_segment;
      if (seglen > 0 && r.ack_seen && r.calc_win >= 0 && m.seq + seglen == r.last_ack + static_cast<std::uint32_t>(r.calc_win) && !(a.flags & TcpAnalysis::keep_alive))
        a.flags |= TcpAnalysis::window_full;
      // As in Wireshark, a duplicate ACK must sit at the next expected sequence
      // number, which rules out keep-alives (seq = next - 1).
      if (seglen == 0 && ack && !control && d.ack_seen && m.ack == d.last_ack && m.seq == d.next && !(a.flags & TcpAnalysis::keep_alive)) {
        if (m.window == d.last_win) {
          if (r.last_keepalive) a.flags |= TcpAnalysis::keep_alive_ack;
          else if (d.last_win != 0 || m.window != 0) {
            a.flags |= TcpAnalysis::duplicate_ack;
            ++d.dup_count;
            a.dup_ack_num = d.dup_count;
            a.dup_ack_of = static_cast<std::uint32_t>(d.last_ack_frame);
          }
        } else {
          a.flags |= TcpAnalysis::window_update;
        }
      }
      if (seglen > 0 && !(a.flags & (TcpAnalysis::keep_alive | TcpAnalysis::zero_window_probe)) && seq_lt(m.seq, d.next) && !syn) {
        const std::uint64_t ooo_threshold = s.irtt > 0 ? static_cast<std::uint64_t>(s.irtt) : 3000;
        if (r.dup_count >= 2 && r.last_ack == m.seq && ts - r.last_ack_ts < 20000) a.flags |= TcpAnalysis::fast_retransmission;
        else if (ts - d.last_seg_ts < ooo_threshold && m.seq != d.last_seq) a.flags |= TcpAnalysis::out_of_order;
        else a.flags |= TcpAnalysis::retransmission;
        if (r.ack_seen && seq_le(m.seq + seglen, r.last_ack) && (a.flags & TcpAnalysis::retransmission)) {
          a.flags &= ~static_cast<std::uint32_t>(TcpAnalysis::retransmission);
          a.flags |= TcpAnalysis::spurious_retransmission;
        }
      }
      if (repeated_syn) a.flags |= TcpAnalysis::retransmission;
    }
    if (ack && r.init && r.syn && seq_gt(m.ack, r.next) && !(rst)) a.flags |= TcpAnalysis::ack_lost_segment;

    // relative numbers
    a.rel_seq = m.seq - d.base;
    a.rel_ack = ack ? m.ack - r.base : 0;
    a.next_rel_seq = a.rel_seq + seglen;
    a.relative = true;

    // update state
    if (seglen > 0) {
      if (!d.win_seen || seq_gt(m.seq + seglen, d.next)) d.next = m.seq + seglen;
      d.last_seg_ts = ts;
      d.last_seq = m.seq;
      if (!(a.flags & (TcpAnalysis::retransmission | TcpAnalysis::fast_retransmission | TcpAnalysis::spurious_retransmission | TcpAnalysis::keep_alive))) {
        d.unacked.push_back({m.seq + seglen, frame + 1, ts});
        if (d.unacked.size() > 512) d.unacked.erase(d.unacked.begin());
      }
    }
    if (ack) {
      if (!(a.flags & TcpAnalysis::duplicate_ack)) {  // the newest original ACK is what later duplicates repeat
        d.dup_count = 0;
        d.last_ack_frame = frame + 1;
      }
      if (!(a.flags & TcpAnalysis::duplicate_ack)) d.last_ack_ts = ts;
      else if (d.dup_count == 1) d.last_ack_ts = ts;
      d.last_ack = m.ack;
      d.ack_seen = true;
      // RTT to the most recent fully acknowledged segment of the reverse direction
      if (!(a.flags & TcpAnalysis::duplicate_ack) && !r.unacked.empty()) {
        std::size_t acked = 0;
        while (acked < r.unacked.size() && seq_le(r.unacked[acked].seq_end, m.ack)) ++acked;
        if (acked) {
          const auto& seg = r.unacked[acked - 1];
          a.acked_frame = seg.frame;
          a.ack_rtt_us = static_cast<std::int64_t>(ts >= seg.ts ? ts - seg.ts : 0);
          r.unacked.erase(r.unacked.begin(), r.unacked.begin() + static_cast<std::ptrdiff_t>(acked));
        }
      }
    }
    d.last_win = m.window;
    d.calc_win = calc;
    d.win_seen = true;
    d.last_keepalive = (a.flags & TcpAnalysis::keep_alive) != 0;
    if (ack && !syn && s.syn_ts && s.synack_ts && s.irtt < 0 && di == 0) s.irtt = static_cast<std::int64_t>(ts - s.syn_ts);
    a.initial_rtt_us = s.irtt;
    if (rst) s.rst = true;
    if (m.tls_server_version) s.tls_version = m.tls_server_version;
    a.tls_version = s.tls_version;
    s.last_ts = ts;
  }

  std::uint32_t udp_stream(const PacketMeta& m) {
    bool forward = true;
    const auto key = conv_key(17, m.net_src, m.sport, m.net_dst, m.dport, forward);
    auto it = udp_streams.find(key);
    if (it != udp_streams.end()) return it->second;
    const auto index = udp_count++;
    udp_streams.emplace(key, index);
    std::lock_guard<std::mutex> lock(stats_mutex);
    udp_frames.emplace_back();
    totals.udp_streams = udp_count;
    return index;
  }
};

CaptureSession::CaptureSession() : CaptureSession(Options{}) {}
CaptureSession::CaptureSession(Options options) : impl_(std::make_unique<Impl>(options)), rules_(default_coloring_rules()) {}
CaptureSession::~CaptureSession() = default;

std::size_t CaptureSession::add(const PacketRecord& record) {
  auto& im = *impl_;
  const std::size_t index = published_.load(std::memory_order_relaxed);
  if (index / kPerBlock >= kMaxBlocks) return index;
  PacketEntry& e = im.slot(index);
  e.data = im.store_bytes(record.bytes);
  e.captured = static_cast<std::uint32_t>(record.bytes.size());
  e.original = record.original_length ? record.original_length : e.captured;
  e.link_type = record.link_type;
  e.timestamp_us = record.timestamp_us;
  if (!im.have_first) { im.first_ts = record.timestamp_us; im.prev_ts = record.timestamp_us; im.have_first = true; }

  // Threat detection (reuses the CLI analyzer so findings match reports)
  std::size_t new_findings_from = 0;
  std::vector<Finding> fresh;
  if (im.options.detection_enabled) {
    std::lock_guard<std::mutex> lock(im.analyzer_mutex);
    new_findings_from = im.worker->findings.size();
    im.analyzer.process(record, *im.worker);
    for (std::size_t i = new_findings_from; i < im.worker->findings.size(); ++i) fresh.push_back(im.worker->findings[i]);
  }

  Dissection d = netsentry::dissect(e.data, e.captured, e.original, e.link_type, e.timestamp_us, false, nullptr, im.options.validate_checksums);
  const auto& m = d.meta;
  if (m.tcp && (m.ip || m.ipv6) && !d.malformed) im.analyse_tcp(index, m, e.timestamp_us, e.tcp);
  if (m.udp && (m.ip || m.ipv6)) e.udp_stream = im.udp_stream(m);

  FrameContext ctx;
  ctx.number = index + 1;
  ctx.absolute_us = e.timestamp_us;
  ctx.time_relative = static_cast<double>(static_cast<std::int64_t>(e.timestamp_us - im.first_ts)) / 1e6;
  ctx.time_delta = static_cast<double>(static_cast<std::int64_t>(e.timestamp_us - im.prev_ts)) / 1e6;
  ctx.tcp = &e.tcp;
  ctx.udp_stream = e.udp_stream;
  im.prev_ts = e.timestamp_us;

  std::uint32_t alert_index = UINT32_MAX;
  if (!fresh.empty()) {
    Severity worst = Severity::none;
    const Finding* top = nullptr;
    for (const auto& f : fresh) {
      const auto sev = finding_severity(f.severity);
      if (sev > worst || !top) { worst = sev; top = &f; }
    }
    e.alert = worst;
    ctx.alert = worst;
    ctx.alert_rule = top->rule;
    ctx.alert_text = top->evidence;
  }
  apply_context(d, ctx);

  e.src = d.src;
  e.dst = d.dst;
  e.protocol = d.protocol;
  e.info = d.info;
  e.expert = d.max_expert;
  e.l4 = m.l4;
  e.sport = m.sport;
  e.dport = m.dport;
  e.net_src = m.net_src;
  e.net_dst = m.net_dst;
  for (std::size_t r = 0; r < im.rule_filters.size(); ++r) {
    if (im.rule_filters[r].matches(d, e.data, e.captured)) { e.color_rule = static_cast<std::int16_t>(r); break; }
  }

  const auto bytes = static_cast<std::uint64_t>(e.original);
  const bool problem = tcp_analysis_is_problem(e.tcp.flags & ~static_cast<std::uint32_t>(TcpAnalysis::keep_alive | TcpAnalysis::keep_alive_ack));
  {
    std::lock_guard<std::mutex> lock(im.stats_mutex);
    for (const auto& f : fresh) {
      if (alert_index == UINT32_MAX) alert_index = static_cast<std::uint32_t>(im.alerts.size());
      im.alerts.push_back(SessionAlert{f, index + 1, finding_severity(f.severity)});
    }
    e.alert_index = alert_index;
    auto& t = im.totals;
    ++t.packets;
    t.bytes += bytes;
    if (t.packets == 1) t.first_us = e.timestamp_us;
    t.first_us = std::min(t.first_us, e.timestamp_us);
    t.last_us = std::max(t.last_us, e.timestamp_us);
    t.alerts += fresh.size();
    if (problem) ++t.tcp_problems;
    if (d.malformed) ++t.malformed;
    if (m.bad_checksum) ++t.bad_checksums;
    ++t.expert[static_cast<std::size_t>(d.max_expert)];

    // I/O buckets (1 s)
    const std::uint64_t rel = e.timestamp_us >= im.first_ts ? e.timestamp_us - im.first_ts : 0;
    const std::size_t bucket = static_cast<std::size_t>(std::min<std::uint64_t>(rel / 1000000ULL, 7ULL * 86400ULL));
    if (im.io.size() <= bucket) im.io.resize(bucket + 1);
    auto& io = im.io[bucket];
    ++io.packets;
    io.bytes += bytes;
    io.alerts += fresh.size();
    if (problem) ++io.tcp_problems;

    // protocol hierarchy
    auto lit = im.layer_ids.find(d.layers);
    if (lit == im.layer_ids.end()) {
      const auto id = static_cast<std::uint16_t>(std::min<std::size_t>(im.layer_names.size(), 65535));
      lit = im.layer_ids.emplace(d.layers, id).first;
      if (id == im.layer_names.size()) { im.layer_names.push_back(d.layers); im.layer_counts.emplace_back(0, 0); }
    }
    e.layers_id = lit->second;
    im.layer_counts[lit->second].first += 1;
    im.layer_counts[lit->second].second += bytes;

    // names learned passively
    for (const auto& [addr, name] : m.learned_names) {
      if (addr.empty() || name.empty()) continue;
      im.names[addr] = name;
    }

    // stream frame lists
    if (e.tcp.stream != UINT32_MAX && e.tcp.stream < im.tcp_frames.size()) im.tcp_frames[e.tcp.stream].push_back(static_cast<std::uint32_t>(index));
    if (e.udp_stream != UINT32_MAX && e.udp_stream < im.udp_frames.size()) im.udp_frames[e.udp_stream].push_back(static_cast<std::uint32_t>(index));

    // endpoints
    const std::string src_addr = m.net_src.empty() ? d.src : m.net_src;
    const std::string dst_addr = m.net_dst.empty() ? d.dst : m.net_dst;
    if (!src_addr.empty()) {
      auto& ep = im.endpoints[src_addr];
      if (ep.address.empty()) { ep.address = src_addr; ep.first_us = e.timestamp_us; }
      ++ep.tx_packets;
      ep.tx_bytes += bytes;
      ep.last_us = std::max(ep.last_us, e.timestamp_us);
      if (ep.mac.empty() && e.link_type == 1 && e.captured >= 14 && !m.net_src.empty()) ep.mac = format_mac(e.data + 6);
      if (!m.ja3.empty() && ep.ja3.size() < 8 && std::find(ep.ja3.begin(), ep.ja3.end(), m.ja3) == ep.ja3.end()) ep.ja3.push_back(m.ja3);
      if (!m.tls_sni.empty() && ep.server_names.size() < 32 && std::find(ep.server_names.begin(), ep.server_names.end(), m.tls_sni) == ep.server_names.end()) ep.server_names.push_back(m.tls_sni);
      if (!m.http_host.empty() && ep.server_names.size() < 32 && std::find(ep.server_names.begin(), ep.server_names.end(), m.http_host) == ep.server_names.end()) ep.server_names.push_back(m.http_host);
      if (problem) ++ep.tcp_problems;
      for (const auto& f : fresh) if (f.src == src_addr) ++ep.alerts;
    }
    if (!dst_addr.empty() && dst_addr != src_addr) {
      auto& ep = im.endpoints[dst_addr];
      if (ep.address.empty()) { ep.address = dst_addr; ep.first_us = e.timestamp_us; }
      ++ep.rx_packets;
      ep.rx_bytes += bytes;
      ep.last_us = std::max(ep.last_us, e.timestamp_us);
      if (ep.mac.empty() && e.link_type == 1 && e.captured >= 14 && !m.net_dst.empty() && e.data[0] != 0xff && !(e.data[0] & 1U)) ep.mac = format_mac(e.data);
    }

    // conversations
    if (m.ip || m.ipv6) {
      bool forward = true;
      const auto key = conv_key(m.l4, m.net_src, m.sport, m.net_dst, m.dport, forward);
      (void)forward;
      auto& c = im.conversations[key];
      if (c.a.empty()) {
        // Address A is whoever started the conversation: the sender of the first
        // packet seen, or the receiver when that first packet is a SYN-ACK.
        const bool reply_first = m.tcp && (m.tcp_flags & 0x12U) == 0x12U;
        c.a = reply_first ? m.net_dst : m.net_src;
        c.b = reply_first ? m.net_src : m.net_dst;
        c.port_a = reply_first ? m.dport : m.sport;
        c.port_b = reply_first ? m.sport : m.dport;
        c.protocol = m.l4;
        c.first_us = e.timestamp_us;
        c.service = well_known_service(std::min(m.sport, m.dport), m.l4 == 6);
      }
      const bool a_to_b = m.net_src == c.a && m.sport == c.port_a && !(m.net_dst == c.a && m.dport == c.port_a && m.net_src != m.net_dst);
      if (a_to_b) { ++c.packets_ab; c.bytes_ab += bytes; } else { ++c.packets_ba; c.bytes_ba += bytes; }
      c.last_us = std::max(c.last_us, e.timestamp_us);
      if (m.tcp) {
        c.stream = e.tcp.stream;
        if (problem) ++c.problems;
        const auto f = m.tcp_flags;
        if (f & 0x04U) c.state = "reset";
        else if ((f & 0x01U) && c.state != "reset") c.state = "closing";
        else if ((f & 0x12U) == 0x02U && c.state.empty()) c.state = "SYN sent";
        else if ((f & 0x12U) == 0x12U && c.state != "reset") c.state = "SYN-ACK";
        else if (c.state == "SYN-ACK" || c.state.empty()) c.state = (c.state.empty() ? "mid-stream" : "established");
      } else if (m.udp) {
        c.stream = e.udp_stream;
      }
    }
  }
  published_.store(index + 1, std::memory_order_release);
  return index;
}

const PacketEntry& CaptureSession::entry(std::size_t index) const {
  return impl_->blocks[index / kPerBlock].load(std::memory_order_acquire)->entries[index % kPerBlock];
}

FrameContext CaptureSession::context(std::size_t index) const {
  const auto& e = entry(index);
  FrameContext c;
  c.number = index + 1;
  c.absolute_us = e.timestamp_us;
  const auto first = entry(0).timestamp_us;
  const auto prev = index ? entry(index - 1).timestamp_us : e.timestamp_us;
  c.time_relative = static_cast<double>(static_cast<std::int64_t>(e.timestamp_us - first)) / 1e6;
  c.time_delta = static_cast<double>(static_cast<std::int64_t>(e.timestamp_us - prev)) / 1e6;
  c.tcp = &e.tcp;
  c.udp_stream = e.udp_stream;
  c.marked = e.marked.load(std::memory_order_relaxed);
  if (e.alert != Severity::none && e.alert_index != UINT32_MAX) {
    std::lock_guard<std::mutex> lock(impl_->stats_mutex);
    if (e.alert_index < impl_->alerts.size()) {
      // pick the most severe alert for this frame
      const SessionAlert* best = nullptr;
      for (std::size_t i = e.alert_index; i < impl_->alerts.size() && impl_->alerts[i].frame == index + 1; ++i)
        if (!best || impl_->alerts[i].severity > best->severity) best = &impl_->alerts[i];
      if (best) {
        c.alert = best->severity;
        c.alert_rule = best->finding.rule;
        c.alert_text = best->finding.evidence;
      }
    }
  }
  return c;
}

Dissection CaptureSession::dissect(std::size_t index, bool tree) const {
  const auto& e = entry(index);
  const auto ctx = context(index);
  return netsentry::dissect(e.data, e.captured, e.original, e.link_type, e.timestamp_us, tree, &ctx, impl_->options.validate_checksums);
}

bool CaptureSession::matches(std::size_t index, const DisplayFilter& filter) const {
  if (filter.empty()) return filter.valid();
  const auto& e = entry(index);
  const auto d = dissect(index, false);
  return filter.matches(d, e.data, e.captured);
}

std::vector<SessionAlert> CaptureSession::alerts(std::size_t from) const {
  std::lock_guard<std::mutex> lock(impl_->stats_mutex);
  if (from >= impl_->alerts.size()) return {};
  return std::vector<SessionAlert>(impl_->alerts.begin() + static_cast<std::ptrdiff_t>(from), impl_->alerts.end());
}
std::size_t CaptureSession::alert_count() const {
  std::lock_guard<std::mutex> lock(impl_->stats_mutex);
  return impl_->alerts.size();
}

std::vector<Conversation> CaptureSession::conversations() const {
  std::lock_guard<std::mutex> lock(impl_->stats_mutex);
  std::vector<Conversation> out;
  out.reserve(impl_->conversations.size());
  for (const auto& [k, c] : impl_->conversations) out.push_back(c);
  std::sort(out.begin(), out.end(), [](const Conversation& a, const Conversation& b) { return a.bytes_ab + a.bytes_ba > b.bytes_ab + b.bytes_ba; });
  return out;
}

std::vector<Endpoint> CaptureSession::endpoints() const {
  std::lock_guard<std::mutex> lock(impl_->stats_mutex);
  std::unordered_map<std::string, std::pair<std::uint32_t, std::string>> scores;
  std::unordered_map<std::string, std::map<std::string, std::uint32_t>> rules;
  for (const auto& a : impl_->alerts) {
    const auto weight = a.severity == Severity::error ? 35U : a.severity == Severity::warn ? 15U : 5U;
    std::vector<std::string> owners{a.finding.src};
    // An ARP IP-to-MAC change names the impersonated address as its source;
    // the risk belongs to the host owning the new MAC, i.e. the claimant.
    if (a.finding.rule == "arp_ip_mac_change") {
      const auto at = a.finding.evidence.rfind(" to ");
      if (at != std::string::npos && a.finding.evidence.size() >= at + 4 + 17) {
        const auto claimant = a.finding.evidence.substr(at + 4, 17);
        std::vector<std::string> found;
        for (const auto& [addr, ep] : impl_->endpoints)
          if (addr == claimant || ep.mac == claimant) found.push_back(addr);
        if (!found.empty()) owners = std::move(found);
      }
    }
    for (const auto& owner : owners) {
      scores[owner].first += weight;
      rules[owner][a.finding.rule] += 1;
    }
  }
  std::vector<Endpoint> out;
  out.reserve(impl_->endpoints.size());
  for (const auto& [addr, ep] : impl_->endpoints) {
    Endpoint copy = ep;
    const auto nit = impl_->names.find(addr);
    if (nit != impl_->names.end()) copy.name = nit->second;
    std::uint32_t risk = 0;
    const auto sit = scores.find(addr);
    if (sit != scores.end()) risk += sit->second.first;
    const auto total = ep.tx_packets ? ep.tx_packets : 1;
    risk += std::min<std::uint32_t>(15, static_cast<std::uint32_t>(ep.tcp_problems * 100 / total / 4));
    copy.risk = std::min<std::uint32_t>(100, risk);
    const auto rit = rules.find(addr);
    if (rit != rules.end()) {
      std::uint32_t best = 0;
      for (const auto& [rule, count] : rit->second) if (count > best) { best = count; copy.top_rule = rule; }
      copy.alerts = 0;
      for (const auto& [rule, count] : rit->second) copy.alerts += count;
    }
    out.push_back(std::move(copy));
  }
  std::sort(out.begin(), out.end(), [](const Endpoint& a, const Endpoint& b) {
    if (a.risk != b.risk) return a.risk > b.risk;
    return a.tx_bytes + a.rx_bytes > b.tx_bytes + b.rx_bytes;
  });
  return out;
}

std::vector<IoBucket> CaptureSession::io_buckets() const {
  std::lock_guard<std::mutex> lock(impl_->stats_mutex);
  return impl_->io;
}

std::vector<ProtocolStat> CaptureSession::protocol_hierarchy() const {
  std::lock_guard<std::mutex> lock(impl_->stats_mutex);
  std::map<std::string, ProtocolStat> agg;
  for (std::size_t i = 0; i < impl_->layer_names.size(); ++i) {
    const auto& path = impl_->layer_names[i];
    const auto& [packets, bytes] = impl_->layer_counts[i];
    std::size_t pos = 0;
    // skip the leading "frame" layer so the hierarchy starts at the link layer
    std::string acc;
    while (pos <= path.size()) {
      auto next = path.find(':', pos);
      if (next == std::string::npos) next = path.size();
      const auto part = path.substr(pos, next - pos);
      acc += (acc.empty() ? "" : ":") + part;
      auto& s = agg[acc];
      s.path = acc;
      s.packets += packets;
      s.bytes += bytes;
      pos = next + 1;
    }
  }
  std::vector<ProtocolStat> out;
  for (auto& [k, v] : agg) out.push_back(v);
  return out;
}

std::string CaptureSession::resolve(const std::string& address) const {
  std::lock_guard<std::mutex> lock(impl_->stats_mutex);
  const auto it = impl_->names.find(address);
  return it == impl_->names.end() ? std::string() : it->second;
}

SessionTotals CaptureSession::totals() const {
  std::lock_guard<std::mutex> lock(impl_->stats_mutex);
  return impl_->totals;
}

void CaptureSession::set_marked(std::size_t index, bool marked) {
  if (index < size()) entry(index).marked.store(marked, std::memory_order_relaxed);
}

FollowResult CaptureSession::follow_tcp(std::uint32_t stream) const {
  FollowResult out;
  std::vector<std::uint32_t> frames;
  {
    std::lock_guard<std::mutex> lock(impl_->stats_mutex);
    if (stream >= impl_->tcp_frames.size()) return out;
    frames = impl_->tcp_frames[stream];
  }
  if (frames.empty()) return out;
  const auto& first = entry(frames.front());
  std::string client = first.net_src;
  std::uint16_t client_port = first.sport;
  // Prefer the SYN sender as the client.
  for (auto f : frames) {
    const auto& e = entry(f);
    const auto d = netsentry::dissect(e.data, e.captured, e.original, e.link_type, e.timestamp_us, false, nullptr, false);
    if ((d.meta.tcp_flags & 0x12U) == 0x02U) { client = e.net_src; client_port = e.sport; break; }
    if ((d.meta.tcp_flags & 0x12U) == 0x12U) { client = e.net_dst; client_port = e.dport; break; }
  }
  bool found_server = false;
  for (auto f : frames) {
    const auto& e = entry(f);
    if (!(e.net_src == client && e.sport == client_port)) { out.server = e.net_src + ":" + std::to_string(e.sport); found_server = true; break; }
  }
  out.client = client + ":" + std::to_string(client_port);
  if (!found_server) out.server = first.net_dst + ":" + std::to_string(first.dport);
  // Reassemble each direction in sequence order. Data that arrives ahead of a
  // hole waits until a retransmission fills it; holes that are never filled
  // are labelled once the stream ends (or too much data is waiting).
  struct Pending { std::uint32_t frame; std::string data; };
  struct Direction {
    bool have{false};
    std::uint32_t next{0};
    std::map<std::uint32_t, Pending, std::function<bool(std::uint32_t, std::uint32_t)>> pending{[](std::uint32_t a, std::uint32_t b) { return seq_lt(a, b); }};
    std::size_t pending_bytes{0};
  } dirs[2];
  auto append = [&out](bool from_client, std::uint64_t frame, std::string chunk) {
    if (chunk.empty()) return;
    if (!out.segments.empty() && out.segments.back().from_client == from_client) out.segments.back().data += chunk;
    else out.segments.push_back(FollowSegment{from_client, frame, std::move(chunk)});
  };
  // Delivers in-order bytes starting at |start|, trimming anything already delivered.
  auto deliver = [&](int dir, std::uint32_t start, const char* bytes, std::uint32_t len, std::uint32_t frame) {
    auto& d = dirs[dir];
    std::uint32_t skip = 0;
    if (d.have) {
      if (seq_le(start + len, d.next)) return;
      if (seq_lt(start, d.next)) skip = d.next - start;
    }
    append(dir == 0, frame + 1ULL, std::string(bytes + skip, len - skip));
    if (dir == 0) out.client_bytes += len - skip; else out.server_bytes += len - skip;
    d.next = start + len;
    d.have = true;
  };
  auto drain = [&](int dir, bool force) {
    auto& d = dirs[dir];
    while (!d.pending.empty()) {
      auto it = d.pending.begin();
      if (seq_gt(it->first, d.next)) {
        if (!force) break;
        append(dir == 0, it->second.frame + 1ULL, "[" + std::to_string(it->first - d.next) + " bytes missing in capture]");
        d.next = it->first;
      }
      const auto seq = it->first;
      Pending p = std::move(it->second);
      d.pending_bytes -= p.data.size();
      d.pending.erase(it);
      deliver(dir, seq, p.data.data(), static_cast<std::uint32_t>(p.data.size()), p.frame);
    }
  };
  constexpr std::size_t kMaxPendingBytes = 4U << 20U;
  for (auto f : frames) {
    const auto& e = entry(f);
    const auto d = netsentry::dissect(e.data, e.captured, e.original, e.link_type, e.timestamp_us, false, nullptr, false);
    const bool from_client = e.net_src == client && e.sport == client_port;
    const int dir = from_client ? 0 : 1;
    if ((d.meta.tcp_flags & 0x02U) != 0 && !dirs[dir].have) {
      dirs[dir].have = true;  // data starts right after the SYN
      dirs[dir].next = e.tcp.rel_seq + 1U;
    }
    const auto len = d.meta.payload_length;
    if (e.tcp.payload == 0 || len == 0) continue;
    const std::uint32_t start = e.tcp.rel_seq + (((d.meta.tcp_flags & 0x02U) != 0) ? 1U : 0U);
    const char* bytes = reinterpret_cast<const char*>(e.data + d.meta.payload_offset);
    auto& dd = dirs[dir];
    if (dd.have && seq_gt(start, dd.next)) {
      auto [it, inserted] = dd.pending.try_emplace(start, Pending{f, std::string(bytes, len)});
      if (inserted) dd.pending_bytes += len;
      else if (it->second.data.size() < len) {
        dd.pending_bytes += len - it->second.data.size();
        it->second.data.assign(bytes, len);
      }
      if (dd.pending_bytes > kMaxPendingBytes) drain(dir, true);
      continue;
    }
    deliver(dir, start, bytes, len, f);
    drain(dir, false);
  }
  drain(0, true);
  drain(1, true);
  return out;
}

FollowResult CaptureSession::follow_udp(std::uint32_t stream) const {
  FollowResult out;
  std::vector<std::uint32_t> frames;
  {
    std::lock_guard<std::mutex> lock(impl_->stats_mutex);
    if (stream >= impl_->udp_frames.size()) return out;
    frames = impl_->udp_frames[stream];
  }
  if (frames.empty()) return out;
  const auto& first = entry(frames.front());
  out.client = first.net_src + ":" + std::to_string(first.sport);
  out.server = first.net_dst + ":" + std::to_string(first.dport);
  for (auto f : frames) {
    const auto& e = entry(f);
    const auto d = netsentry::dissect(e.data, e.captured, e.original, e.link_type, e.timestamp_us, false, nullptr, false);
    if (!d.meta.payload_length) continue;
    const bool from_client = e.net_src == first.net_src && e.sport == first.sport;
    std::string chunk(reinterpret_cast<const char*>(e.data + d.meta.payload_offset), d.meta.payload_length);
    if (from_client) out.client_bytes += chunk.size(); else out.server_bytes += chunk.size();
    out.segments.push_back(FollowSegment{from_client, f + 1ULL, std::move(chunk)});
  }
  return out;
}

void CaptureSession::write_json_report(const std::string& path, const std::string& source) const {
  std::lock_guard<std::mutex> lock(impl_->analyzer_mutex);
  const auto t = totals();
  const auto elapsed_ms = t.last_us > t.first_us ? (t.last_us - t.first_us) / 1000ULL : 0;
  netsentry::write_json_report(path, impl_->analyzer.stats(), impl_->analyzer.flows(), impl_->analyzer.findings(), source, elapsed_ms, 1, 0);
}

void CaptureSession::write_csv_report(const std::string& path) const {
  std::lock_guard<std::mutex> lock(impl_->analyzer_mutex);
  netsentry::write_csv_report(path, impl_->analyzer.flows());
}

}  // namespace netsentry
