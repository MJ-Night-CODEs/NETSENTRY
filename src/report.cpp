#include "netsentry/report.hpp"
#include <algorithm>
#include <fstream>
#include <stdexcept>

namespace {
template<class Map> std::vector<std::pair<std::string,std::uint64_t>> top_entries(const Map& map,std::size_t count){
  std::vector<std::pair<std::string,std::uint64_t>> rows(map.begin(),map.end());
  std::sort(rows.begin(),rows.end(),[](const auto& a,const auto& b){return a.second!=b.second?a.second>b.second:a.first<b.first;});
  if(rows.size()>count)rows.resize(count);
  return rows;
}
void write_top(std::ostream& out,const std::vector<std::pair<std::string,std::uint64_t>>& rows){out<<'[';for(std::size_t i=0;i<rows.size();++i){if(i)out<<',';out<<"{\"key\":\""<<netsentry::json_escape(rows[i].first)<<"\",\"count\":"<<rows[i].second<<'}';}out<<']';}
}

namespace netsentry {
std::string csv_escape(const std::string& s){if(s.find_first_of(",\"\r\n")==std::string::npos)return s;std::string o="\"";for(char c:s){if(c=='"')o+='"';o+=c;}o+='"';return o;}
void write_csv_report(const std::string& path,const std::vector<FlowSummary>& flows){std::ofstream f(path);if(!f)throw std::runtime_error("cannot write CSV report: "+path);f<<"source,destination,source_port,destination_port,protocol,packets,bytes,first_seen_us,last_seen_us,tcp_flags\n";for(const auto& x:flows)f<<csv_escape(x.key.src)<<','<<csv_escape(x.key.dst)<<','<<x.key.sport<<','<<x.key.dport<<','<<protocol_name(x.key.protocol)<<','<<x.packets<<','<<x.bytes<<','<<x.first_us<<','<<x.last_us<<','<<static_cast<unsigned>(x.tcp_flags)<<'\n';if(!f)throw std::runtime_error("failed while writing CSV report: "+path);}
void write_json_report(const std::string& path,const Stats& s,const std::vector<FlowSummary>& flows,const std::vector<Finding>& findings,const std::string& input,std::uint64_t elapsed,std::size_t threads,std::size_t high){
  std::ofstream f(path);if(!f)throw std::runtime_error("cannot write JSON report: "+path);
  f<<"{\n  \"application\":\"NetSentry\",\n  \"version\":\"0.1.0\",\n  \"input\":\""<<json_escape(input)<<"\",\n  \"elapsed_ms\":"<<elapsed<<",\n  \"worker_threads\":"<<threads<<",\n  \"queue_high_water\":"<<high<<",\n  \"statistics\":{\"packets\":"<<s.packets<<",\"bytes\":"<<s.bytes<<",\"average_packet_size\":"<<(s.packets?static_cast<double>(s.bytes)/static_cast<double>(s.packets):0.0)<<",\"malformed\":"<<s.malformed<<",\"unsupported\":"<<s.unsupported<<",\"capture_received\":"<<s.capture_received<<",\"capture_dropped\":"<<s.capture_dropped<<",\"capture_interface_dropped\":"<<s.capture_interface_dropped<<",\"queue_dropped\":"<<s.queue_dropped<<",\"flows_expired\":"<<s.flows_expired<<",\"flows_evicted\":"<<s.flows_evicted<<",\"alerts_emitted\":"<<s.alerts_emitted<<",\"alerts_suppressed\":"<<s.alerts_suppressed<<",\"min_packet\":"<<s.min_packet<<",\"max_packet\":"<<s.max_packet<<",\"ipv4\":"<<s.ipv4<<",\"ipv6\":"<<s.ipv6<<",\"tcp\":"<<s.tcp<<",\"udp\":"<<s.udp<<",\"icmp\":"<<s.icmp<<",\"arp\":"<<s.arp<<",\"dns\":"<<s.dns<<",\"dhcp\":"<<s.dhcp<<",\"other\":"<<s.other<<"},\n  \"top_sources\":";
  write_top(f,top_entries(s.sources,10));f<<",\n  \"top_destinations\":";write_top(f,top_entries(s.destinations,10));f<<",\n  \"top_ports\":";write_top(f,top_entries(s.ports,10));
  f<<",\n  \"flows\":[";
  for(std::size_t i=0;i<flows.size();++i){const auto& x=flows[i];if(i)f<<',';f<<"{\"src\":\""<<json_escape(x.key.src)<<"\",\"dst\":\""<<json_escape(x.key.dst)<<"\",\"src_port\":"<<x.key.sport<<",\"dst_port\":"<<x.key.dport<<",\"protocol\":\""<<protocol_name(x.key.protocol)<<"\",\"packets\":"<<x.packets<<",\"bytes\":"<<x.bytes<<",\"first_seen_us\":"<<x.first_us<<",\"last_seen_us\":"<<x.last_us<<",\"tcp_flags\":"<<static_cast<unsigned>(x.tcp_flags)<<'}';}
  f<<"],\n  \"findings\":[";
  for(std::size_t i=0;i<findings.size();++i){const auto& x=findings[i];if(i)f<<',';f<<"{\"rule\":\""<<json_escape(x.rule)<<"\",\"severity\":\""<<json_escape(x.severity)<<"\",\"category\":\""<<json_escape(x.category)<<"\",\"src\":\""<<json_escape(x.src)<<"\",\"dst\":\""<<json_escape(x.dst)<<"\",\"port\":"<<x.port<<",\"timestamp_us\":"<<x.timestamp_us<<",\"confidence\":"<<x.confidence<<",\"evidence\":\""<<json_escape(x.evidence)<<"\",\"recommendation\":\""<<json_escape(x.recommendation)<<"\"}";}
  f<<"]\n}\n";if(!f)throw std::runtime_error("failed while writing JSON report: "+path);
}
} // namespace netsentry
