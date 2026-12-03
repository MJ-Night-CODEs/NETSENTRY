#include "netsentry/config.hpp"
#include <charconv>
#include <cctype>
#include <fstream>
#include <stdexcept>
#include <unordered_map>
#include <variant>

namespace netsentry { namespace {
using Value=std::variant<std::uint64_t,std::vector<std::string>>;
class Parser {
 public:
  explicit Parser(const std::string& input):s_(input){}
  std::unordered_map<std::string,Value> parse(){
    std::unordered_map<std::string,Value> values;ws();expect('{');ws();if(take('}'))return finish(std::move(values));
    for(;;){ws();const auto key=string();if(!known(key))throw std::runtime_error("unknown configuration key: "+key);ws();expect(':');ws();Value value;
      if(key=="disabled_rules")value=string_array();else value=number();
      if(!values.emplace(key,std::move(value)).second)throw std::runtime_error("duplicate configuration key: "+key);
      ws();if(take('}'))break;expect(',');
    }
    return finish(std::move(values));
  }
 private:
  static bool known(const std::string& k){static const std::unordered_set<std::string> keys={"max_flows","flow_idle_timeout_seconds","scan_ports","udp_scan_ports","horizontal_scan_hosts","dns_queries_per_window","nxdomain_per_window","dns_tunnel_unique_names","syn_imbalance_threshold","reset_threshold","max_tracking_entries","min_packet_size","max_packet_size","long_dns_name_bytes","large_dns_response_bytes","dns_tunnel_label_bytes","window_seconds","arp_cache_seconds","suppression_seconds","disabled_rules"};return keys.count(k)!=0;}
  void ws(){while(p_<s_.size()&&std::isspace(static_cast<unsigned char>(s_[p_])))++p_;}
  bool take(char c){if(p_<s_.size()&&s_[p_]==c){++p_;return true;}return false;}
  void expect(char c){if(!take(c))throw std::runtime_error(std::string("invalid configuration JSON: expected '")+c+"'");}
  static void append_utf8(std::string& out,std::uint32_t cp){if(cp<0x80)out+=static_cast<char>(cp);else if(cp<0x800){out+=static_cast<char>(0xc0U|(cp>>6U));out+=static_cast<char>(0x80U|(cp&63U));}else{out+=static_cast<char>(0xe0U|(cp>>12U));out+=static_cast<char>(0x80U|((cp>>6U)&63U));out+=static_cast<char>(0x80U|(cp&63U));}}
  std::uint32_t hex4(){if(s_.size()-p_<4)throw std::runtime_error("invalid JSON unicode escape");std::uint32_t cp=0;for(unsigned i=0;i<4;++i){const char c=s_[p_++];cp<<=4U;if(c>='0'&&c<='9')cp|=static_cast<unsigned>(c-'0');else if(c>='a'&&c<='f')cp|=static_cast<unsigned>(c-'a'+10);else if(c>='A'&&c<='F')cp|=static_cast<unsigned>(c-'A'+10);else throw std::runtime_error("invalid JSON unicode escape");}return cp;}
  std::string string(){expect('"');std::string out;while(p_<s_.size()){const auto c=static_cast<unsigned char>(s_[p_++]);if(c=='"')return out;if(c<0x20)throw std::runtime_error("control byte in JSON string");if(c!='\\'){out+=static_cast<char>(c);continue;}if(p_>=s_.size())throw std::runtime_error("truncated JSON escape");switch(s_[p_++]){case '"':out+='"';break;case '\\':out+='\\';break;case '/':out+='/';break;case 'b':out+='\b';break;case 'f':out+='\f';break;case 'n':out+='\n';break;case 'r':out+='\r';break;case 't':out+='\t';break;case 'u':{const auto cp=hex4();if(cp>=0xd800&&cp<=0xdfff)throw std::runtime_error("surrogate escapes are unsupported in configuration strings");append_utf8(out,cp);break;}default:throw std::runtime_error("invalid JSON escape");}}throw std::runtime_error("unterminated JSON string");}
  std::uint64_t number(){const auto begin=p_;while(p_<s_.size()&&s_[p_]>='0'&&s_[p_]<='9')++p_;if(begin==p_)throw std::runtime_error("configuration values must be unsigned integers");if(p_-begin>1&&s_[begin]=='0')throw std::runtime_error("leading zero in configuration integer");std::uint64_t value=0;auto r=std::from_chars(s_.data()+begin,s_.data()+p_,value);if(r.ec!=std::errc{})throw std::runtime_error("configuration integer is out of range");return value;}
  std::vector<std::string> string_array(){expect('[');ws();std::vector<std::string> values;if(take(']'))return values;for(;;){ws();values.push_back(string());ws();if(take(']'))return values;expect(',');}}
  std::unordered_map<std::string,Value> finish(std::unordered_map<std::string,Value> values){ws();if(p_!=s_.size())throw std::runtime_error("trailing data after configuration object");return values;}
  const std::string& s_;std::size_t p_{0};
};
std::uint64_t get(const std::unordered_map<std::string,Value>& v,const char* key,std::uint64_t fallback,std::uint64_t min,std::uint64_t max){auto it=v.find(key);if(it==v.end())return fallback;if(!std::holds_alternative<std::uint64_t>(it->second))throw std::runtime_error(std::string("configuration key '" )+key+"' must be an unsigned integer");const auto n=std::get<std::uint64_t>(it->second);if(n<min||n>max)throw std::runtime_error(std::string("configuration key '" )+key+"' must be in range "+std::to_string(min)+".."+std::to_string(max));return n;}
}
AppConfig parse_config(const std::string& json){
  if(json.size()>1024U*1024U)throw std::runtime_error("configuration exceeds 1 MiB limit");
  const auto v=Parser(json).parse();AppConfig c;
  c.max_flows=static_cast<std::size_t>(get(v,"max_flows",c.max_flows,1,1000000));
  c.flow_idle_timeout_us=get(v,"flow_idle_timeout_seconds",300,1,86400)*1000000ULL;
  c.detection.tcp_scan_ports=static_cast<std::size_t>(get(v,"scan_ports",20,1,4096));
  c.detection.udp_scan_ports=static_cast<std::size_t>(get(v,"udp_scan_ports",30,1,4096));
  c.detection.horizontal_scan_hosts=static_cast<std::size_t>(get(v,"horizontal_scan_hosts",50,1,4096));
  c.detection.dns_queries_per_window=static_cast<std::size_t>(get(v,"dns_queries_per_window",200,1,1000000));
  c.detection.nxdomain_per_window=static_cast<std::size_t>(get(v,"nxdomain_per_window",20,1,1000000));
  c.detection.dns_tunnel_unique_names=static_cast<std::size_t>(get(v,"dns_tunnel_unique_names",20,2,4096));
  c.detection.syn_imbalance_threshold=static_cast<std::size_t>(get(v,"syn_imbalance_threshold",100,1,1000000));
  c.detection.reset_threshold=static_cast<std::size_t>(get(v,"reset_threshold",100,1,1000000));
  c.detection.max_tracking_entries=static_cast<std::size_t>(get(v,"max_tracking_entries",100000,64,1000000));
  c.detection.min_packet_size=static_cast<std::uint32_t>(get(v,"min_packet_size",40,0,65535));
  c.detection.max_packet_size=static_cast<std::uint32_t>(get(v,"max_packet_size",9000,40,65535));
  if(c.detection.min_packet_size>c.detection.max_packet_size)throw std::runtime_error("min_packet_size must not exceed max_packet_size");
  c.detection.long_dns_name_bytes=static_cast<std::uint32_t>(get(v,"long_dns_name_bytes",80,1,253));
  c.detection.large_dns_response_bytes=static_cast<std::uint32_t>(get(v,"large_dns_response_bytes",1232,512,65535));
  c.detection.dns_tunnel_label_bytes=static_cast<std::uint32_t>(get(v,"dns_tunnel_label_bytes",24,16,63));
  c.detection.window_us=get(v,"window_seconds",10,1,86400)*1000000ULL;
  c.detection.arp_cache_us=get(v,"arp_cache_seconds",300,1,86400)*1000000ULL;
  c.detection.suppression_us=get(v,"suppression_seconds",60,0,86400)*1000000ULL;
  const auto disabled=v.find("disabled_rules");if(disabled!=v.end()){
    if(!std::holds_alternative<std::vector<std::string>>(disabled->second))throw std::runtime_error("configuration key 'disabled_rules' must be an array of rule identifiers");
    static const std::unordered_set<std::string> rules={"malformed_packet","packet_size_anomaly","tcp_invalid_flag_combo","tcp_port_sweep","udp_port_sweep","horizontal_scan","tcp_syn_imbalance","tcp_reset_storm","arp_ip_mac_change","dhcp_multiple_servers","dhcp_conflicting_offer","dns_long_query","dns_query_rate","dns_nxdomain_burst","dns_large_response","dns_tunnel_heuristic"};
    for(const auto& rule:std::get<std::vector<std::string>>(disabled->second)){if(!rules.count(rule))throw std::runtime_error("unknown rule identifier in disabled_rules: "+rule);c.detection.disabled_rules.insert(rule);}
  }
  return c;
}
AppConfig load_config(const std::string& path){std::ifstream file(path,std::ios::binary);if(!file)throw std::runtime_error("cannot open configuration file: "+path);std::string text((std::istreambuf_iterator<char>(file)),{});return parse_config(text);}
} // namespace netsentry
