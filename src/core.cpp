#include "netsentry/core.hpp"
#include "netsentry/detection.hpp"
#include "netsentry/parsers.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace netsentry { namespace {
bool has(const std::vector<std::uint8_t>& b, std::size_t p, std::size_t n, std::size_t end) {
  return p <= end && n <= end - p && end <= b.size();
}
std::uint16_t u16(const std::vector<std::uint8_t>& b, std::size_t p) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(b[p]) << 8U) | b[p+1]);
}
std::string ip4(const std::vector<std::uint8_t>& b, std::size_t p) {
  return std::to_string(b[p])+"."+std::to_string(b[p+1])+"."+std::to_string(b[p+2])+"."+std::to_string(b[p+3]);
}
std::string ip6(const std::vector<std::uint8_t>& b, std::size_t p) {
  static const char* hex="0123456789abcdef"; std::string s;
  for (std::size_t i=0;i<16;i+=2) { if (i) s+=':'; const auto v=u16(b,p+i); s+=hex[(v>>12U)&15U]; s+=hex[(v>>8U)&15U]; s+=hex[(v>>4U)&15U]; s+=hex[v&15U]; }
  return s;
}
void malformed(ParsedPacket& out, const char* reason) { out.malformed=true; out.detail=reason; }
void bounded_increment(std::unordered_map<std::string,std::uint64_t>& values,const std::string& key,std::size_t limit){auto it=values.find(key);if(it!=values.end())++it->second;else if(values.size()<limit)values.emplace(key,1);}
} // namespace

ParsedPacket parse_packet(const PacketRecord& r) {
  ParsedPacket o; o.timestamp_us=r.timestamp_us; o.length=static_cast<std::uint32_t>(std::min<std::size_t>(r.bytes.size(), UINT32_MAX));
  const auto& b=r.bytes; const std::size_t end=b.size(); std::size_t p=0; std::uint16_t type=0;
  if (r.link_type==1) {
    if (!has(b,0,14,end)) { malformed(o,"truncated Ethernet header"); return o; }
    type=u16(b,12); p=14;
  } else if (r.link_type==113) {
    if (!has(b,0,16,end)) { malformed(o,"truncated Linux cooked header"); return o; }
    type=u16(b,14); p=16;
  } else if (r.link_type==276) {
    if (!has(b,0,20,end)) { malformed(o,"truncated Linux cooked v2 header"); return o; }
    type=u16(b,0); p=20;
  } else { o.detail="unsupported link type"; return o; }
  unsigned vlan_depth=0;
  while ((type==0x8100 || type==0x88a8 || type==0x9100) && vlan_depth<4) {
    if (!has(b,p,4,end)) { malformed(o,"truncated VLAN header"); return o; }
    type=u16(b,p+2); p+=4; ++vlan_depth;
  }
  if (type==0x8100 || type==0x88a8 || type==0x9100) { malformed(o,"excessive VLAN nesting"); return o; }
  std::size_t transport_end=end;
  if (type==0x0800) {
    if (!has(b,p,20,end)) { malformed(o,"truncated IPv4 header"); return o; }
    const unsigned version=b[p]>>4U, ihl=(b[p]&15U)*4U;
    if (version!=4 || ihl<20 || !has(b,p,ihl,end)) { malformed(o,"invalid IPv4 header length or version"); return o; }
    const std::size_t total=u16(b,p+2);
    if (total<ihl) { malformed(o,"IPv4 total length smaller than header"); return o; }
    if (total>end-p) { malformed(o,"truncated IPv4 packet"); return o; }
    transport_end=p+total; const auto frag=u16(b,p+6); const bool noninitial=(frag&0x1fffU)!=0;
    o.src=ip4(b,p+12); o.dst=ip4(b,p+16); o.protocol=b[p+9]; o.supported=true;
    p+=ihl;
    if (noninitial) { o.detail="IPv4 non-initial fragment"; return o; }
  } else if (type==0x86dd) {
    if (!has(b,p,40,end) || (b[p]>>4U)!=6) { malformed(o,"truncated or invalid IPv6 header"); return o; }
    const std::size_t payload=u16(b,p+4);
    if (payload>end-(p+40)) { malformed(o,"truncated IPv6 payload"); return o; }
    transport_end=p+40+payload; std::uint8_t next=b[p+6]; o.src=ip6(b,p+8); o.dst=ip6(b,p+24); p+=40;
    for (unsigned ext=0; ext<8 && (next==0 || next==43 || next==60 || next==51 || next==44); ++ext) {
      if (!has(b,p,2,transport_end)) { malformed(o,"truncated IPv6 extension header"); return o; }
      const auto old=next; next=b[p]; std::size_t n=old==44?8:(old==51?(static_cast<std::size_t>(b[p+1])+2)*4:(static_cast<std::size_t>(b[p+1])+1)*8);
      if (!has(b,p,n,transport_end)) { malformed(o,"invalid IPv6 extension length"); return o; }
      if (old==44 && (u16(b,p+2)&0xfff8U)!=0) { o.protocol=next; o.supported=true; o.detail="IPv6 non-initial fragment"; return o; }
      p+=n;
    }
    if (next==0 || next==43 || next==60 || next==51 || next==44) { o.detail="IPv6 extension chain exceeds parser limit"; return o; }
    o.protocol=next; o.supported=true;
  } else if (type==0x0806) {
    std::string error;
    if(!decode_arp(b,p,end-p,o.arp,error)){malformed(o,error.c_str());return o;}
    o.protocol=255;o.supported=true;o.detail="ARP";return o;
  }
  else { o.detail="unsupported EtherType"; return o; }

  if (o.protocol==6) {
    if (!has(b,p,20,transport_end)) { malformed(o,"truncated TCP header"); return o; }
    const std::size_t h=(b[p+12]>>4U)*4U;
    if (h<20 || !has(b,p,h,transport_end)) { malformed(o,"invalid TCP data offset"); return o; }
    o.sport=u16(b,p); o.dport=u16(b,p+2); o.tcp_flags=b[p+13];
  } else if (o.protocol==17) {
    if (!has(b,p,8,transport_end)) { malformed(o,"truncated UDP header"); return o; }
    const std::size_t n=u16(b,p+4);
    if (n<8 || n>transport_end-p) { malformed(o,"invalid UDP length"); return o; }
    o.sport=u16(b,p); o.dport=u16(b,p+2);
    const auto app_start=p+8,app_length=n-8;
    std::string error;
    if(o.sport==53||o.dport==53){
      if(!decode_dns(b,app_start,app_length,o.dns,error)){malformed(o,("malformed DNS: "+error).c_str());return o;}
    }else if(o.sport==67||o.sport==68||o.dport==67||o.dport==68){
      if(!decode_dhcp(b,app_start,app_length,o.dhcp,error)){malformed(o,("malformed DHCP: "+error).c_str());return o;}
    }
  } else if (o.protocol==1 || o.protocol==58) { if (!has(b,p,4,transport_end)) malformed(o,"truncated ICMP header"); }
  return o;
}

bool FlowKey::operator==(const FlowKey& x) const noexcept { return src==x.src && dst==x.dst && sport==x.sport && dport==x.dport && protocol==x.protocol; }
std::size_t FlowHash::operator()(const FlowKey& k) const noexcept {
  std::size_t h=std::hash<std::string>{}(k.src); auto mix=[&](std::size_t x){ h^=x+0x9e3779b97f4a7c15ULL+(h<<6U)+(h>>2U); };
  mix(std::hash<std::string>{}(k.dst)); mix(k.sport); mix(k.dport); mix(k.protocol); return h;
}
ThreadPool::ThreadPool(std::size_t count) {
  if (!count) throw std::invalid_argument("worker count must be positive");
  for (std::size_t i=0;i<count;++i) workers_.emplace_back([this]{ for (;;) { std::function<void()> job; { std::unique_lock<std::mutex> l(mutex_); ready_.wait(l,[this]{return stopping_||!jobs_.empty();}); if(stopping_&&jobs_.empty()) return; job=std::move(jobs_.front()); jobs_.pop(); } job(); }});
}
ThreadPool::~ThreadPool(){ shutdown(); }
void ThreadPool::shutdown(){ {std::lock_guard<std::mutex> l(mutex_); if(stopping_) return; stopping_=true;} ready_.notify_all(); for(auto& w:workers_) if(w.joinable()) w.join(); }

Analyzer::Analyzer(std::size_t max_flows,DetectionConfig config,std::uint64_t flow_idle_timeout_us,std::size_t expected_workers):flow_idle_timeout_us_(flow_idle_timeout_us),max_flows_(max_flows),stats_key_limit_(std::max<std::size_t>(1,config.max_tracking_entries/std::max<std::size_t>(1,expected_workers))) {
  detection_=std::make_unique<DetectionEngine>(config);
}
Analyzer::~Analyzer()=default;
std::shared_ptr<Analyzer::WorkerState> Analyzer::make_worker() {
  auto worker=std::make_shared<WorkerState>();
  std::lock_guard<std::mutex> lock(workers_mutex_);
  workers_.push_back(worker);
  return worker;
}
void Analyzer::process(const PacketRecord& r,WorkerState& worker) {
  auto p=parse_packet(r); auto& stats=worker.stats;
  ++stats.packets; stats.bytes+=r.original_length?r.original_length:r.bytes.size();
  processed_packets_.fetch_add(1,std::memory_order_relaxed);
  processed_bytes_.fetch_add(r.original_length?r.original_length:static_cast<std::uint64_t>(r.bytes.size()),std::memory_order_relaxed);
  const auto length=static_cast<std::uint32_t>(std::min<std::size_t>(r.bytes.size(),UINT32_MAX));
  if(stats.packets==1||length<stats.min_packet) stats.min_packet=length;
  if(length>stats.max_packet) stats.max_packet=length;
  detection_->evaluate(p,worker.findings);
  if(p.malformed){ ++stats.malformed; return; }
  if(!p.supported){++stats.unsupported; return;}
  if(p.arp.present){++stats.arp;return;}
  if(p.dns.present)++stats.dns;
  if(p.dhcp.present)++stats.dhcp;
  if(p.src.size() && p.src.find('.')!=std::string::npos) ++stats.ipv4; else if(p.src.size()) ++stats.ipv6;
  if(p.protocol==6) ++stats.tcp; else if(p.protocol==17) ++stats.udp; else if(p.protocol==1||p.protocol==58) ++stats.icmp; else ++stats.other;
  if(!p.src.empty()) bounded_increment(stats.sources,p.src,stats_key_limit_);
  if(!p.dst.empty()) bounded_increment(stats.destinations,p.dst,stats_key_limit_);
  if(p.sport) bounded_increment(stats.ports,std::to_string(p.sport),stats_key_limit_);
  if(p.dport) bounded_increment(stats.ports,std::to_string(p.dport),stats_key_limit_);
  FlowKey flow_key;
  if(p.protocol==6||p.protocol==17){
    flow_key={std::move(p.src),std::move(p.dst),p.sport,p.dport,p.protocol};
    const auto shard_index=FlowHash{}(flow_key)%shard_count_;
    auto& shard=shards_[shard_index];
    auto update=[&](FlowSummary& f){++f.packets;f.bytes+=length;f.first_us=std::min(f.first_us,p.timestamp_us);f.last_us=std::max(f.last_us,p.timestamp_us);f.tcp_flags|=p.tcp_flags;};
    bool found=false;
    {std::lock_guard<std::mutex> lock(shard.mutex);auto it=shard.flows.find(flow_key);if(it!=shard.flows.end()){update(it->second);found=true;}}
    const auto seen=flow_packet_count_.fetch_add(1,std::memory_order_relaxed)+1;
    if((seen&1023U)==0)expire_flows(p.timestamp_us);
    if(!found&&max_flows_){
      std::lock_guard<std::mutex> capacity_lock(flow_capacity_mutex_);
      {std::lock_guard<std::mutex> lock(shard.mutex);auto it=shard.flows.find(flow_key);if(it!=shard.flows.end()){update(it->second);found=true;}}
      if(!found){
        if(flow_count_.load(std::memory_order_relaxed)>=max_flows_)evict_oldest_flow();
        std::lock_guard<std::mutex> lock(shard.mutex);
        auto it=shard.flows.find(flow_key);
        if(it!=shard.flows.end())update(it->second);
        else {shard.flows.emplace(flow_key,FlowSummary{flow_key,1,length,p.timestamp_us,p.timestamp_us,p.tcp_flags});flow_count_.fetch_add(1,std::memory_order_relaxed);}
      }
    }
  }
}
Analyzer::ProgressSnapshot Analyzer::progress_snapshot() const noexcept {
  const auto alerts=detection_->alert_counters();
  return {processed_packets_.load(std::memory_order_relaxed),processed_bytes_.load(std::memory_order_relaxed),
          static_cast<std::uint64_t>(flow_count_.load(std::memory_order_relaxed)),alerts.emitted};
}
void Analyzer::expire_flows(std::uint64_t now){
  for(auto& shard:shards_){std::lock_guard<std::mutex> lock(shard.mutex);for(auto it=shard.flows.begin();it!=shard.flows.end();){if(now>=it->second.last_us&&now-it->second.last_us>flow_idle_timeout_us_){it=shard.flows.erase(it);flow_count_.fetch_sub(1,std::memory_order_relaxed);flow_expired_count_.fetch_add(1,std::memory_order_relaxed);}else ++it;}}
}
void Analyzer::evict_oldest_flow(){
  std::size_t victim_shard=shard_count_;FlowKey victim;std::uint64_t oldest=UINT64_MAX;
  for(std::size_t i=0;i<shard_count_;++i){auto& shard=shards_[i];std::lock_guard<std::mutex> lock(shard.mutex);for(const auto& item:shard.flows){if(item.second.last_us<oldest){oldest=item.second.last_us;victim=item.first;victim_shard=i;}}}
  if(victim_shard==shard_count_)return;
  auto& shard=shards_[victim_shard];std::lock_guard<std::mutex> lock(shard.mutex);if(shard.flows.erase(victim)){flow_count_.fetch_sub(1,std::memory_order_relaxed);flow_evicted_count_.fetch_add(1,std::memory_order_relaxed);}
}
Stats Analyzer::stats() const {
  Stats result;
  std::vector<std::shared_ptr<WorkerState>> workers;
  {std::lock_guard<std::mutex> lock(workers_mutex_);workers=workers_;}
  for(const auto& worker:workers){
    const auto& s=worker->stats; result.packets+=s.packets; result.bytes+=s.bytes; result.malformed+=s.malformed; result.unsupported+=s.unsupported;
    result.ipv4+=s.ipv4;result.ipv6+=s.ipv6;result.tcp+=s.tcp;result.udp+=s.udp;result.icmp+=s.icmp;result.arp+=s.arp;result.dns+=s.dns;result.dhcp+=s.dhcp;result.other+=s.other;
    if(s.packets){result.min_packet=result.min_packet?std::min(result.min_packet,s.min_packet):s.min_packet;result.max_packet=std::max(result.max_packet,s.max_packet);}
    for(const auto& x:s.sources)result.sources[x.first]+=x.second;
    for(const auto& x:s.destinations)result.destinations[x.first]+=x.second;
    for(const auto& x:s.ports)result.ports[x.first]+=x.second;
  }
  result.flows_expired=flow_expired_count_.load(std::memory_order_relaxed);result.flows_evicted=flow_evicted_count_.load(std::memory_order_relaxed);
  const auto alerts=detection_->alert_counters();result.alerts_emitted=alerts.emitted;result.alerts_suppressed=alerts.suppressed;
  return result;
}
std::vector<FlowSummary> Analyzer::flows() const {
  std::vector<FlowSummary> result;
  for(const auto& shard:shards_){std::lock_guard<std::mutex> lock(shard.mutex);result.reserve(result.size()+shard.flows.size());for(const auto& x:shard.flows)result.push_back(x.second);}
  return result;
}
std::vector<Finding> Analyzer::findings() const {
  std::vector<Finding> result;
  std::vector<std::shared_ptr<WorkerState>> workers;
  {std::lock_guard<std::mutex> lock(workers_mutex_);workers=workers_;}
  for(const auto& worker:workers)result.insert(result.end(),worker->findings.begin(),worker->findings.end());
  return result;
}
std::string protocol_name(std::uint8_t p){switch(p){case 1:return "ICMP";case 6:return "TCP";case 17:return "UDP";case 58:return "ICMPv6";default:return "OTHER";}}
std::string json_escape(const std::string& s){std::string o;for(unsigned char c:s){switch(c){case '"':o+="\\\"";break;case '\\':o+="\\\\";break;case '\n':o+="\\n";break;case '\r':o+="\\r";break;case '\t':o+="\\t";break;default:if(c<0x20){static const char*h="0123456789abcdef";o+="\\u00";o+=h[c>>4U];o+=h[c&15U];}else o+=static_cast<char>(c);}}return o;}
} // namespace netsentry
