#include "netsentry/core.hpp"
#include "netsentry/report.hpp"
#include "netsentry/parsers.hpp"
#include "netsentry/detection.hpp"
#include "netsentry/config.hpp"
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {
void check(bool condition,const char* message){if(!condition)throw std::runtime_error(message);}
void put16(std::vector<std::uint8_t>& b,std::uint16_t v){b.push_back(static_cast<std::uint8_t>(v>>8U));b.push_back(static_cast<std::uint8_t>(v));}
void put32(std::vector<std::uint8_t>& b,std::uint32_t v){b.push_back(static_cast<std::uint8_t>(v>>24U));b.push_back(static_cast<std::uint8_t>(v>>16U));b.push_back(static_cast<std::uint8_t>(v>>8U));b.push_back(static_cast<std::uint8_t>(v));}
void test_dns(){
  using namespace netsentry;std::vector<std::uint8_t> d{0x12,0x34,0x81,0x80,0,1,0,1,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0};put16(d,1);put16(d,1);d.push_back(0xc0);d.push_back(0x0c);put16(d,1);put16(d,1);put32(d,30);put16(d,4);d.insert(d.end(),{1,2,3,4});DnsMetadata info;std::string error;check(decode_dns(d,0,d.size(),info,error)&&info.response&&info.query_name=="example.com"&&info.query_type==1&&info.answer_count==1,"valid DNS query/answer decode failed");
  std::vector<std::uint8_t> loop{0,1,0,0,0,1,0,0,0,0,0,0,0xc0,0x0c};check(!decode_dns(loop,0,loop.size(),info,error),"DNS compression pointer loop accepted");check(!decode_dns(d,0,0,info,error),"zero-length DNS message accepted");
}
void test_dhcp(){
  using namespace netsentry;std::vector<std::uint8_t> d(240,0);d[2]=6;d[28]=2;d[29]=0;d[30]=0;d[31]=0;d[32]=0;d[33]=1;d[236]=0x63;d[237]=0x82;d[238]=0x53;d[239]=0x63;d.insert(d.end(),{53,1,2,54,4,192,0,2,1,255});DhcpMetadata info;std::string error;check(decode_dhcp(d,0,d.size(),info,error)&&info.message_type==2&&info.server_ip=="192.0.2.1","valid DHCP offer decode failed");
  auto bad=d;bad.resize(243);bad[240]=53;bad[241]=5;check(!decode_dhcp(bad,0,bad.size(),info,error),"out-of-bounds DHCP option accepted");check(!decode_dhcp(d,0,0,info,error),"zero-length DHCP payload accepted");
}
void test_arp(){
  using namespace netsentry;std::vector<std::uint8_t> a;put16(a,1);put16(a,0x0800);a.push_back(6);a.push_back(4);put16(a,1);a.insert(a.end(),{0x02,0,0,0,0,1,192,0,2,1,0,0,0,0,0,0,0,0,192,0,2,2});ArpMetadata info;std::string error;check(decode_arp(a,0,a.size(),info,error)&&info.operation==1&&info.sender_ip=="192.0.2.1"&&info.sender_mac=="02:00:00:00:00:01","valid ARP request decode failed");check(!decode_arp(a,0,7,info,error),"truncated ARP header accepted");a[4]=255;check(!decode_arp(a,0,a.size(),info,error),"invalid ARP address lengths accepted");
}
bool has_rule(const std::vector<netsentry::Finding>& findings,const std::string& rule){for(const auto& f:findings)if(f.rule==rule)return true;return false;}
std::size_t rule_count(const std::vector<netsentry::Finding>& findings,const std::string& rule){std::size_t n=0;for(const auto& f:findings)if(f.rule==rule)++n;return n;}
void test_detection(){
  using namespace netsentry;DetectionConfig c;c.min_packet_size=20;c.tcp_scan_ports=3;c.udp_scan_ports=3;c.horizontal_scan_hosts=3;c.dns_queries_per_window=3;c.nxdomain_per_window=3;c.syn_imbalance_threshold=3;c.reset_threshold=3;c.long_dns_name_bytes=10;c.large_dns_response_bytes=100;c.suppression_us=0;
  ParsedPacket p;p.supported=true;p.length=54;p.protocol=6;p.src="10.0.0.1";p.dst="10.0.0.2";p.sport=40000;p.dport=80;p.tcp_flags=0x02;p.timestamp_us=1000000;
  DetectionEngine normal(c);std::vector<Finding> out;normal.evaluate(p,out);ParsedPacket synack=p;synack.src=p.dst;synack.dst=p.src;synack.tcp_flags=0x12;synack.timestamp_us+=1000;normal.evaluate(synack,out);check(out.empty(),"normal TCP handshake triggered a detection");
  DetectionEngine tcp_scan(c);out.clear();for(std::uint16_t port=1;port<=2;++port){p.dport=port;p.timestamp_us+=1000000;tcp_scan.evaluate(p,out);}check(out.empty(),"normal two-port TCP activity was flagged");p.dport=3;p.timestamp_us+=1000000;tcp_scan.evaluate(p,out);check(has_rule(out,"tcp_port_sweep"),"TCP scan rule did not trigger");
  DetectionConfig suppressed_config=c;suppressed_config.suppression_us=10000000;DetectionEngine suppressed(suppressed_config);out.clear();for(std::uint16_t port=1;port<=6;++port){p.dport=port;p.timestamp_us=static_cast<std::uint64_t>(port)*1000000;suppressed.evaluate(p,out);}check(rule_count(out,"tcp_port_sweep")==1,"repeat alert suppression failed inside interval");for(std::uint16_t port=7;port<=9;++port){p.dport=port;p.timestamp_us=static_cast<std::uint64_t>(port+13)*1000000;suppressed.evaluate(p,out);}check(rule_count(out,"tcp_port_sweep")==2,"repeat alert was not allowed after suppression interval");check(suppressed.alert_counters().suppressed>=1,"suppressed alert counter not incremented");
  DetectionConfig disabled_config=c;disabled_config.disabled_rules.insert("tcp_port_sweep");DetectionEngine disabled(disabled_config);out.clear();for(std::uint16_t port=1;port<=3;++port){p.dport=port;p.timestamp_us+=1000000;disabled.evaluate(p,out);}check(!has_rule(out,"tcp_port_sweep"),"disabled rule emitted a finding");
  DetectionEngine udp_scan(c);out.clear();p.protocol=17;p.tcp_flags=0;for(std::uint16_t port=1;port<=2;++port){p.dport=port;p.timestamp_us+=1000000;udp_scan.evaluate(p,out);}check(out.empty(),"normal two-port UDP activity was flagged");p.dport=3;p.timestamp_us+=1000000;udp_scan.evaluate(p,out);check(has_rule(out,"udp_port_sweep"),"UDP probe rule did not trigger");
  DetectionEngine horizontal(c);out.clear();p.protocol=6;p.tcp_flags=2;for(int i=1;i<=2;++i){p.dst="10.0.1."+std::to_string(i);p.dport=80;p.timestamp_us+=1000000;horizontal.evaluate(p,out);}check(out.empty(),"normal two-host TCP activity was flagged");p.dst="10.0.1.3";p.timestamp_us+=1000000;horizontal.evaluate(p,out);check(has_rule(out,"horizontal_scan"),"horizontal scan rule did not trigger");
  DetectionEngine flags(c);out.clear();p.dst="10.0.0.2";p.tcp_flags=0x03;flags.evaluate(p,out);check(has_rule(out,"tcp_invalid_flag_combo"),"invalid TCP flag rule did not trigger");
  DetectionEngine resets(c);out.clear();p.tcp_flags=0x04;resets.evaluate(p,out);check(out.empty(),"single normal TCP reset was flagged as a storm");for(int i=0;i<2;++i){p.timestamp_us+=1000;resets.evaluate(p,out);}check(has_rule(out,"tcp_reset_storm"),"TCP reset threshold did not trigger");
  DetectionEngine imbalance(c);out.clear();p.tcp_flags=2;p.dst="10.0.0.9";for(int i=0;i<3;++i){p.timestamp_us+=1000;imbalance.evaluate(p,out);}check(has_rule(out,"tcp_syn_imbalance"),"SYN imbalance rule did not trigger");
  DetectionEngine dns_normal(c);out.clear();ParsedPacket d=p;d.protocol=17;d.dns.present=true;d.dns.query_name="example";d.timestamp_us+=1000;dns_normal.evaluate(d,out);check(out.empty(),"ordinary DNS query was flagged");
  DetectionConfig tunnel_config=c;tunnel_config.dns_tunnel_label_bytes=16;tunnel_config.dns_tunnel_unique_names=3;DetectionEngine benign_dns(tunnel_config);out.clear();d.dns.query_name="api.example.com";for(int i=0;i<4;++i){d.timestamp_us+=1000;benign_dns.evaluate(d,out);}check(!has_rule(out,"dns_tunnel_heuristic"),"ordinary DNS names triggered the tunneling heuristic");
  DetectionEngine tunnel(tunnel_config);out.clear();for(int i=0;i<3;++i){d.dns.query_name="abcdefghijklmnopqrstuvwxyz"+std::to_string(i)+".example.com";d.timestamp_us+=1000;tunnel.evaluate(d,out);}check(has_rule(out,"dns_tunnel_heuristic"),"high-entropy unique DNS names did not trigger tunneling heuristic");
  DetectionEngine dns(c);out.clear();d.dns.query_name="verylongdomain.example";for(int i=0;i<3;++i){d.timestamp_us+=1000;dns.evaluate(d,out);}check(has_rule(out,"dns_long_query")&&has_rule(out,"dns_query_rate"),"DNS long-name/rate rule did not trigger");
  DetectionEngine nx(c);out.clear();d.dns.response=true;d.dns.response_code=3;d.dns.query_name="ok";d.dns.response_size=120;for(int i=0;i<3;++i){d.timestamp_us+=1000;nx.evaluate(d,out);}check(has_rule(out,"dns_nxdomain_burst")&&has_rule(out,"dns_large_response"),"DNS response anomaly rule did not trigger");
  DetectionEngine dhcp(c);out.clear();ParsedPacket h=p;h.protocol=17;h.dhcp.present=true;h.dhcp.message_type=2;h.dhcp.transaction_id=77;h.dhcp.client_mac="02:00:00:00:00:01";h.dhcp.server_ip="10.0.0.2";h.dhcp.assigned_ip="10.0.0.20";dhcp.evaluate(h,out);check(out.empty(),"single DHCP offer was flagged");h.dhcp.server_ip="10.0.0.3";h.dhcp.assigned_ip="10.0.0.30";h.timestamp_us+=1000;dhcp.evaluate(h,out);check(has_rule(out,"dhcp_multiple_servers")&&has_rule(out,"dhcp_conflicting_offer"),"DHCP conflict rules did not trigger");
  DetectionEngine arp(c);out.clear();ParsedPacket a;a.length=42;a.timestamp_us=1000;a.arp.present=true;a.arp.sender_ip="10.0.0.1";a.arp.sender_mac="02:00:00:00:00:01";arp.evaluate(a,out);a.timestamp_us+=1000;arp.evaluate(a,out);check(out.empty(),"stable ARP mapping was flagged");a.arp.sender_mac="02:00:00:00:00:02";a.timestamp_us+=1000;arp.evaluate(a,out);check(has_rule(out,"arp_ip_mac_change"),"ARP mapping conflict rule did not trigger");
  DetectionEngine size(c);out.clear();ParsedPacket small;small.length=54;small.timestamp_us=1;size.evaluate(small,out);check(out.empty(),"normal frame size was flagged");small.length=10;size.evaluate(small,out);check(has_rule(out,"packet_size_anomaly"),"packet size rule did not trigger");
}
void test_config(){
  using namespace netsentry;auto c=parse_config(R"({"scan_ports":32,"window_seconds":7,"max_flows":500,"dns_tunnel_unique_names":12,"dns_tunnel_label_bytes":30,"disabled_rules":["tcp_reset_storm"]})");check(c.detection.tcp_scan_ports==32&&c.detection.window_us==7000000&&c.max_flows==500&&c.detection.dns_tunnel_unique_names==12&&c.detection.dns_tunnel_label_bytes==30&&c.detection.disabled_rules.count("tcp_reset_storm")==1,"valid configuration was not applied");
  auto rejects=[](const std::string& text){try{(void)parse_config(text);return false;}catch(const std::exception&){return true;}};
  check(rejects("{\"unknown_key\":1}"),"unknown configuration key accepted");check(rejects("{\"scan_ports\":\"20\"}"),"wrong configuration value type accepted");check(rejects("{\"scan_ports\":0}"),"out-of-range configuration accepted");check(rejects("{\"scan_ports\":20,}"),"malformed JSON accepted");check(rejects("{\"disabled_rules\":[\"made_up_rule\"]}"),"unknown disabled rule accepted");
}
}

int main(){
  using namespace netsentry;
  PacketRecord r; r.link_type=1;r.original_length=54;r.timestamp_us=123;
  r.bytes={0,1,2,3,4,5,6,7,8,9,10,11,8,0, 0x45,0,0,40,0,1,0x40,0,64,6,0,0,192,168,1,10,192,168,1,20,
    0x30,0x39,0,80,0,0,0,1,0,0,0,0,0x50,0x02,0x20,0,0,0,0,0};
  auto p=parse_packet(r);check(p.supported&&!p.malformed&&p.src=="192.168.1.10"&&p.dport==80&&(p.tcp_flags&2),"IPv4/TCP packet decode failed");
  const auto valid=r;
  r.bytes.resize(4);check(parse_packet(r).malformed,"truncated Ethernet was not rejected");
  Analyzer a; auto worker=a.make_worker();a.process(PacketRecord{std::vector<std::uint8_t>{},4,0,1},*worker);check(a.stats().malformed==1,"malformed packet counter mismatch");
  BoundedQueue<int> q(1);check(q.push(7),"queue push failed");q.close();int n=0;check(q.pop(n)&&n==7,"queue did not drain item after close");check(!q.pop(n),"closed empty queue did not terminate");
  BoundedQueue<int> qb(4);std::vector<int> batch{1,2,3};check(qb.push_batch(batch)&&batch.empty(),"queue batch push failed");qb.close();std::vector<int> received;check(qb.pop_batch(received,4)==3,"queue batch pop count mismatch");check(received[0]==1&&received[2]==3,"queue batch order mismatch");
  ThreadPool pool(2);auto f=pool.submit([]{return 42;});check(f.get()==42,"thread pool result mismatch");pool.shutdown();
  Analyzer concurrent;std::vector<std::shared_ptr<Analyzer::WorkerState>> states;for(int i=0;i<4;++i)states.push_back(concurrent.make_worker());std::vector<std::thread> producers;for(int i=0;i<4;++i)producers.emplace_back([&,i]{for(int j=0;j<1000;++j)concurrent.process(valid,*states[static_cast<std::size_t>(i)]);});for(auto& t:producers)t.join();check(concurrent.stats().packets==4000,"concurrent worker-local counter merge mismatch");auto concurrent_flows=concurrent.flows();check(concurrent_flows.size()==1&&concurrent_flows[0].packets==4000,"sharded flow updates lost concurrent packets");
  Analyzer limited(2);auto lw=limited.make_worker();auto f1=valid;f1.timestamp_us=1000000;limited.process(f1,*lw);auto f2=valid;f2.bytes[37]=81;f2.timestamp_us=2000000;limited.process(f2,*lw);auto f3=valid;f3.bytes[29]=11;f3.timestamp_us=3000000;limited.process(f3,*lw);auto bounded=limited.flows();check(bounded.size()==2,"flow maximum was exceeded or capacity was not replenished");bool oldest_present=false;for(const auto& flow:bounded)if(flow.key.dport==80&&flow.key.src=="192.168.1.10")oldest_present=true;check(!oldest_present,"oldest flow was not evicted at capacity");check(limited.stats().flows_evicted==1,"flow eviction counter mismatch");
  DetectionConfig ec;Analyzer expiring(2000,ec,1000);auto ew=expiring.make_worker();auto old=valid;old.timestamp_us=1000;expiring.process(old,*ew);for(unsigned i=0;i<1023;++i){auto packet=valid;packet.bytes[29]=static_cast<std::uint8_t>(10+(i%200));const auto port=static_cast<std::uint16_t>(1000+i);packet.bytes[36]=static_cast<std::uint8_t>(port>>8U);packet.bytes[37]=static_cast<std::uint8_t>(port);packet.timestamp_us=10000;expiring.process(packet,*ew);}auto fresh=expiring.flows();bool old_present=false;for(const auto& flow:fresh)if(flow.key.dport==80&&flow.key.src=="192.168.1.10")old_present=true;check(!old_present,"idle flow was not expired on maintenance interval");check(expiring.stats().flows_expired>0,"flow expiration counter mismatch");
  check(csv_escape("a,b")=="\"a,b\"","CSV escaping failed");
  test_dns();test_dhcp();test_arp();test_detection();test_config();
  std::cout<<"NetSentry self-tests passed\n";
}
