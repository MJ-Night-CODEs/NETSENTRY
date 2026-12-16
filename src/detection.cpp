#include "netsentry/detection.hpp"
#include <algorithm>
#include <array>
#include <cmath>

namespace netsentry { namespace {
std::size_t shard_for(const std::string& key){return std::hash<std::string>{}(key)%64;}
double longest_label_entropy(const std::string& name){
  double highest=0.0;std::size_t begin=0;
  while(begin<name.size()){
    const auto end=name.find('.',begin);const auto stop=end==std::string::npos?name.size():end;
    std::array<std::size_t,256> counts{};for(std::size_t i=begin;i<stop;++i)++counts[static_cast<unsigned char>(name[i])];
    const auto length=stop-begin;double entropy=0.0;
    if(length>0)for(const auto count:counts)if(count){const double probability=static_cast<double>(count)/static_cast<double>(length);entropy-=probability*std::log2(probability);}
    highest=std::max(highest,entropy);if(end==std::string::npos)break;begin=end+1;
  }
  return highest;
}
}
DetectionEngine::DetectionEngine(DetectionConfig config):config_(config){}
void DetectionEngine::WindowCounter::add(std::uint64_t timestamp,std::uint8_t kind,std::uint64_t window){
  const auto width=std::max<std::uint64_t>(1,window/64);const auto tick=timestamp/width;const auto start=tick*width;auto& bucket=buckets[static_cast<std::size_t>(tick%64)];
  if(!bucket.valid||bucket.start<start)bucket={start,0,0,0,true};else if(bucket.start>start)return;
  if(kind==1)++bucket.syn;else if(kind==2)++bucket.synack;else if(kind==3)++bucket.resets;
}
std::array<std::uint64_t,3> DetectionEngine::WindowCounter::totals(std::uint64_t timestamp,std::uint64_t window)const{
  std::array<std::uint64_t,3> result{};for(const auto& b:buckets)if(b.valid&&timestamp>=b.start&&timestamp-b.start<=window){result[0]+=b.syn;result[1]+=b.synack;result[2]+=b.resets;}return result;
}
bool DetectionEngine::suppressed(Shard& shard,const std::string& rule,const std::string& source,std::uint64_t timestamp){
  const auto key=rule+"|"+source;auto it=shard.last_alert.find(key);
  if(it!=shard.last_alert.end()&&timestamp>=it->second&&timestamp-it->second<config_.suppression_us)return true;
  const auto limit=std::max<std::size_t>(1,config_.max_tracking_entries/64);
  if(shard.last_alert.size()>=limit&&it==shard.last_alert.end())return true;
  shard.last_alert[key]=timestamp;return false;
}
void DetectionEngine::emit(Shard& shard,std::vector<Finding>& out,Finding f){if(config_.disabled_rules.count(f.rule))return;if(suppressed(shard,f.rule,f.src,f.timestamp_us)){suppressed_.fetch_add(1,std::memory_order_relaxed);return;}emitted_.fetch_add(1,std::memory_order_relaxed);out.push_back(std::move(f));}
DetectionEngine::AlertCounters DetectionEngine::alert_counters()const noexcept{return {emitted_.load(std::memory_order_relaxed),suppressed_.load(std::memory_order_relaxed)};}
void DetectionEngine::tcp_event(const std::string& host,std::uint64_t ts,std::uint8_t kind,std::vector<Finding>& out,const std::string& peer,std::uint16_t port){
  auto& shard=shards_[shard_for(host)];std::lock_guard<std::mutex> lock(shard.mutex);
  const auto limit=std::max<std::size_t>(1,config_.max_tracking_entries/64);if(shard.tcp_events.size()>=limit&&!shard.tcp_events.count(host))return;
  auto& events=shard.tcp_events[host];events.add(ts,kind,config_.window_us);const auto counts=events.totals(ts,config_.window_us);const auto syn=counts[0],synack=counts[1],resets=counts[2];
  if(syn>=config_.syn_imbalance_threshold&&synack*4<syn)emit(shard,out,{"tcp_syn_imbalance","medium","tcp-behavior",host,peer,"Observed "+std::to_string(syn)+" inbound SYNs and fewer than one SYN-ACK per four SYNs in the configured window.","Inspect listener health, filtering, and whether the traffic is authorized.",ts,port,.65});
  if(resets>=config_.reset_threshold)emit(shard,out,{"tcp_reset_storm","medium","tcp-behavior",host,peer,"Observed "+std::to_string(resets)+" TCP reset packets in the configured window.","Review connection failures and the affected endpoint or service.",ts,port,.6});
}
void DetectionEngine::evaluate(const ParsedPacket& p,std::vector<Finding>& out){
  if(p.length<config_.min_packet_size||p.length>config_.max_packet_size){const auto key=p.src.empty()?p.dst:p.src;auto& s=shards_[shard_for(key)];std::lock_guard<std::mutex> lock(s.mutex);emit(s,out,{"packet_size_anomaly","low","packet-anomaly",p.src,p.dst,"Captured frame size "+std::to_string(p.length)+" is outside configured bounds.","Check the capture link type, MTU, truncation, and the originating host.",p.timestamp_us,0,.4});}
  if(p.malformed){const auto key=p.src.empty()?p.dst:p.src;auto& s=shards_[shard_for(key)];std::lock_guard<std::mutex> lock(s.mutex);emit(s,out,{"malformed_packet","warning","packet-anomaly",p.src,p.dst,"Malformed packet: "+p.detail,"Review capture truncation and the originating host or capture path.",p.timestamp_us,0,.9});}
  if(p.arp.present){auto& s=shards_[shard_for(p.arp.sender_ip)];std::lock_guard<std::mutex> lock(s.mutex);const auto limit=std::max<std::size_t>(1,config_.max_tracking_entries/64);auto it=s.arp.find(p.arp.sender_ip);
    if(it!=s.arp.end()&&it->second.mac!=p.arp.sender_mac&&p.timestamp_us>=it->second.timestamp&&p.timestamp_us-it->second.timestamp<=config_.arp_cache_us)emit(s,out,{"arp_ip_mac_change","high","arp-anomaly",p.arp.sender_ip,p.arp.target_ip,"ARP sender IP changed MAC from "+it->second.mac+" to "+p.arp.sender_mac+" within the mapping cache interval.","Verify the host identity and network change history; confirm whether redundancy or failover explains the change.",p.timestamp_us,0,.7});
    if(it==s.arp.end()&&s.arp.size()<limit)s.arp.emplace(p.arp.sender_ip,IpMac{p.arp.sender_mac,p.timestamp_us});else if(it!=s.arp.end()){it->second={p.arp.sender_mac,p.timestamp_us};}
  }
  if(p.dns.present){const std::string subject=p.dns.response?p.dst:p.src;auto& s=shards_[shard_for(subject)];std::lock_guard<std::mutex> lock(s.mutex);
    const auto limit=std::max<std::size_t>(1,config_.max_tracking_entries/64);
    if(!p.dns.response){if(p.dns.query_name.size()>=config_.long_dns_name_bytes)emit(s,out,{"dns_long_query","low","dns-anomaly",p.src,p.dst,"DNS query name length is "+std::to_string(p.dns.query_name.size())+" bytes.","Inspect the queried name and host behavior; length alone does not establish tunneling or malicious intent.",p.timestamp_us,53,.35});
      if(s.dns_queries.size()<limit||s.dns_queries.count(subject)){auto& q=s.dns_queries[subject];q.add(p.timestamp_us,1,config_.window_us);const auto count=q.totals(p.timestamp_us,config_.window_us)[0];if(count>=config_.dns_queries_per_window)emit(s,out,{"dns_query_rate","medium","dns-anomaly",p.src,p.dst,"DNS query rate reached "+std::to_string(count)+" requests per configured window.","Check the client process, resolver policy, and whether a scheduled workload explains the burst.",p.timestamp_us,53,.55});}
      if(longest_label_entropy(p.dns.query_name)>=3.5&&[&]{std::size_t longest=0,begin=0;while(begin<p.dns.query_name.size()){const auto end=p.dns.query_name.find('.',begin);const auto stop=end==std::string::npos?p.dns.query_name.size():end;longest=std::max(longest,stop-begin);if(end==std::string::npos)break;begin=end+1;}return longest>=config_.dns_tunnel_label_bytes;}()){
        if(s.dns_tunnel_names.size()<limit||s.dns_tunnel_names.count(subject)){auto& names=s.dns_tunnel_names[subject];for(auto it=names.begin();it!=names.end();)if(p.timestamp_us>=it->second&&p.timestamp_us-it->second>config_.window_us)it=names.erase(it);else ++it;
          const auto name_limit=std::min<std::size_t>(4096,std::max<std::size_t>(config_.dns_tunnel_unique_names,config_.max_tracking_entries/64));
          if(names.size()<name_limit||names.count(p.dns.query_name))names[p.dns.query_name]=p.timestamp_us;
          if(names.size()>=config_.dns_tunnel_unique_names)emit(s,out,{"dns_tunnel_heuristic","medium","dns-anomaly",p.src,p.dst,"Observed "+std::to_string(names.size())+" unique DNS names in the configured window with a long, high-entropy label.","Review resolver logs and the querying process; encoded or generated labels can have legitimate uses and this heuristic does not establish tunneling.",p.timestamp_us,53,.45});
        }
      }
    }
    else {if(p.dns.response_code==3){if(s.nxdomain.size()<limit||s.nxdomain.count(subject)){auto& q=s.nxdomain[subject];q.add(p.timestamp_us,1,config_.window_us);const auto count=q.totals(p.timestamp_us,config_.window_us)[0];if(count>=config_.nxdomain_per_window)emit(s,out,{"dns_nxdomain_burst","medium","dns-anomaly",subject,p.src,"NXDOMAIN responses reached "+std::to_string(count)+" per configured window.","Review client lookup patterns and resolver logs; failed lookups can have benign causes.",p.timestamp_us,53,.55});}}
      if(p.dns.response_size>=config_.large_dns_response_bytes)emit(s,out,{"dns_large_response","low","dns-anomaly",p.src,p.dst,"DNS response size is "+std::to_string(p.dns.response_size)+" bytes.","Review the response and query context; large DNS replies can be legitimate.",p.timestamp_us,53,.4});}
  }
  if(p.dhcp.present&&(p.dhcp.message_type==2||p.dhcp.message_type==5)){
    const auto server=p.dhcp.server_ip.empty()?p.src:p.dhcp.server_ip;
    {std::lock_guard<std::mutex> lock(dhcp_mutex_);if(dhcp_servers_.size()<config_.max_tracking_entries)dhcp_servers_.insert(server);if(dhcp_servers_.size()>1){auto& s=shards_[0];std::lock_guard<std::mutex> sl(s.mutex);emit(s,out,{"dhcp_multiple_servers","medium","dhcp-anomaly",p.src,p.dst,"Multiple DHCP server identifiers observed; current set size is "+std::to_string(dhcp_servers_.size())+".","Confirm the approved DHCP server list and inspect offers from each identifier.",p.timestamp_us,67,.55});}}
    const auto key=std::to_string(p.dhcp.transaction_id)+"|"+p.dhcp.client_mac;auto& s=shards_[shard_for(key)];std::lock_guard<std::mutex> lock(s.mutex);const auto offer_limit=std::max<std::size_t>(1,config_.max_tracking_entries/64);auto it=s.offers.find(key);const auto assigned=p.dhcp.assigned_ip;
    if(it!=s.offers.end()&&(it->second.assigned!=assigned||it->second.server!=server))emit(s,out,{"dhcp_conflicting_offer","high","dhcp-anomaly",p.src,p.dst,"Conflicting DHCP offer/ack metadata for transaction "+std::to_string(p.dhcp.transaction_id)+".","Compare server identifiers, offered addresses, VLAN scope, and authorized failover behavior.",p.timestamp_us,67,.65});
    if(it==s.offers.end()&&s.offers.size()<offer_limit)s.offers.emplace(key,Offer{assigned,server,p.timestamp_us});else if(it!=s.offers.end())it->second={assigned,server,p.timestamp_us};
  }
  if(p.protocol==6){const bool syn=(p.tcp_flags&0x02U)!=0,ack=(p.tcp_flags&0x10U)!=0,fin=(p.tcp_flags&0x01U)!=0,rst=(p.tcp_flags&0x04U)!=0;
    if((syn&&(fin||rst))||(fin&&rst)) {auto& s=shards_[shard_for(p.src)];std::lock_guard<std::mutex> lock(s.mutex);emit(s,out,{"tcp_invalid_flag_combo","medium","tcp-behavior",p.src,p.dst,"TCP packet combines SYN/FIN, SYN/RST, or FIN/RST flags.","Inspect the packet source and capture integrity; unusual flag combinations may also be generated by middleboxes.",p.timestamp_us,p.dport,.7});}
    if(syn&&!ack){tcp_event(p.dst,p.timestamp_us,1,out,p.src,p.dport);}
    if(syn&&ack){tcp_event(p.src,p.timestamp_us,2,out,p.dst,p.sport);}
    if(rst)tcp_event(p.src,p.timestamp_us,3,out,p.dst,p.sport);
  }
  if(p.protocol==6||p.protocol==17){const bool tcp=p.protocol==6;// UDP replies from a service port (DNS, NTP, SSDP, ...) to a client's ephemeral port are
    // answers, not probes; counting them made busy resolvers look like port scanners.
    const bool service_reply=!tcp&&p.dport>=1024U&&(p.sport<1024U||p.sport==1900U||p.sport==3478U||p.sport==5353U||p.sport==5355U);
    const bool probe=tcp?((p.tcp_flags&0x12U)==0x02U):!service_reply;if(probe){const auto& source=p.src;auto& s=shards_[shard_for(source)];std::lock_guard<std::mutex> lock(s.mutex);const auto limit=std::max<std::size_t>(1,config_.max_tracking_entries/64);
      auto& outer=tcp?s.tcp_ports:s.udp_ports;auto port_it=outer.find(source);
      if(port_it!=outer.end()||outer.size()<limit){auto& ports=outer[source];for(auto it=ports.begin();it!=ports.end();)if(p.timestamp_us>=it->second&&p.timestamp_us-it->second>config_.window_us)it=ports.erase(it);else ++it;if(ports.size()<4096||ports.count(p.dport))ports[p.dport]=p.timestamp_us;
        const auto threshold=tcp?config_.tcp_scan_ports:config_.udp_scan_ports;if(ports.size()>=threshold)emit(s,out,{tcp?"tcp_port_sweep":"udp_port_sweep","medium","port-scan-indicator",p.src,p.dst,"Source contacted "+std::to_string(ports.size())+" distinct "+(tcp?"TCP":"UDP")+" destination ports in the configured window.","Check whether the activity matches an authorized inventory, monitoring, or service-discovery task.",p.timestamp_us,p.dport,.6});if(ports.size()>=threshold)ports.clear();}
      auto host_it=s.hosts.find(source);if(host_it!=s.hosts.end()||s.hosts.size()<limit){auto& hosts=s.hosts[source];for(auto it=hosts.begin();it!=hosts.end();)if(p.timestamp_us>=it->second&&p.timestamp_us-it->second>config_.window_us)it=hosts.erase(it);else ++it;if(hosts.size()<4096||hosts.count(p.dst))hosts[p.dst]=p.timestamp_us;if(hosts.size()>=config_.horizontal_scan_hosts)emit(s,out,{"horizontal_scan","medium","port-scan-indicator",p.src,p.dst,"Source contacted "+std::to_string(hosts.size())+" distinct destination addresses in the configured window.","Confirm whether the source is an approved inventory or monitoring system.",p.timestamp_us,p.dport,.55});if(hosts.size()>=config_.horizontal_scan_hosts)hosts.clear();}}}
}
} // namespace netsentry
