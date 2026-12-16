#include "netsentry/parsers.hpp"

namespace netsentry { namespace {
bool range_ok(std::size_t start,std::size_t count,std::size_t end) noexcept {
  return start<=end && count<=end-start;
}
std::uint16_t be16(const std::vector<std::uint8_t>& b,std::size_t p){return static_cast<std::uint16_t>((std::uint16_t(b[p])<<8U)|b[p+1]);}
std::uint32_t be32(const std::vector<std::uint8_t>& b,std::size_t p){return (std::uint32_t(b[p])<<24U)|(std::uint32_t(b[p+1])<<16U)|(std::uint32_t(b[p+2])<<8U)|b[p+3];}
std::string ipv4(const std::vector<std::uint8_t>& b,std::size_t p){return std::to_string(b[p])+"."+std::to_string(b[p+1])+"."+std::to_string(b[p+2])+"."+std::to_string(b[p+3]);}
std::string mac(const std::vector<std::uint8_t>& b,std::size_t p,std::size_t count){
  static constexpr char hex[]="0123456789abcdef";std::string out;out.reserve(count?count*3-1:0);
  for(std::size_t i=0;i<count;++i){if(i)out+=':';const auto v=b[p+i];out+=hex[v>>4U];out+=hex[v&15U];}return out;
}
bool dns_name(const std::vector<std::uint8_t>& b,std::size_t message_start,std::size_t end,
              std::size_t start,std::size_t& next,std::string& name,std::string& error){
  if(start<message_start||start>=end){error="DNS name starts outside message";return false;}
  std::size_t cursor=start,consumed=start;unsigned jumps=0;bool jumped=false;name.clear();
  for(unsigned steps=0;steps<128;++steps){
    if(cursor>=end){error="truncated DNS name";return false;}
    const auto label=b[cursor];
    if((label&0xc0U)==0xc0U){
      if(!range_ok(cursor,2,end)){error="truncated DNS compression pointer";return false;}
      // Compression offsets count from the start of the DNS message.
      const std::size_t target=message_start+((static_cast<std::size_t>(label&0x3fU)<<8U)|b[cursor+1]);
      if(target>=end||target>=cursor){error="invalid DNS compression pointer target";return false;}
      if(!jumped)consumed=cursor+2;
      if(++jumps>16){error="DNS compression pointer depth exceeded";return false;}
      cursor=target;jumped=true;continue;
    }
    if(label&0xc0U){error="unsupported DNS label encoding";return false;}
    ++cursor;
    if(label==0){if(!jumped)consumed=cursor;next=consumed;return true;}
    if(label>63||!range_ok(cursor,label,end)){error="invalid or truncated DNS label";return false;}
    if(name.size()+label+(name.empty()?0U:1U)>253){error="DNS name exceeds 253 bytes";return false;}
    if(!name.empty())name+='.';
    for(std::size_t i=0;i<label;++i){const auto ch=b[cursor+i];if(ch==0||ch<0x20||ch==0x7f){error="DNS label contains a control byte";return false;}name+=static_cast<char>(ch);}
    cursor+=label;
  }
  error="DNS name traversal limit exceeded";return false;
}
}

bool decode_dns(const std::vector<std::uint8_t>& b,std::size_t start,std::size_t length,DnsMetadata& out,std::string& error){
  out={};error.clear();if(start>b.size()||length>b.size()-start){error="DNS payload exceeds packet bounds";return false;}
  const std::size_t end=start+length;if(length<12){error="DNS header is truncated";return false;}
  const auto flags=be16(b,start+2),questions=be16(b,start+4),answers=be16(b,start+6),authority=be16(b,start+8),additional=be16(b,start+10);
  if(questions>128||answers>4096||authority>4096||additional>4096){error="DNS section count exceeds parser limit";return false;}
  out.present=true;out.transaction_id=be16(b,start);out.response=(flags&0x8000U)!=0;out.response_code=static_cast<std::uint8_t>(flags&0x0fU);out.answer_count=answers;out.response_size=static_cast<std::uint32_t>(length);
  std::size_t p=start+12;
  for(std::uint16_t i=0;i<questions;++i){std::string qname;std::size_t next=0;if(!dns_name(b,start,end,p,next,qname,error))return false;if(!range_ok(next,4,end)){error="truncated DNS question";return false;}if(i==0){out.query_name=std::move(qname);out.query_type=be16(b,next);}p=next+4;}
  const std::uint32_t total_records=static_cast<std::uint32_t>(answers)+authority+additional;
  for(std::uint32_t i=0;i<total_records;++i){std::string owner;std::size_t next=0;if(!dns_name(b,start,end,p,next,owner,error))return false;if(!range_ok(next,10,end)){error="truncated DNS resource record";return false;}const auto data_length=be16(b,next+8);p=next+10;if(!range_ok(p,data_length,end)){error="DNS resource data exceeds message bounds";return false;}p+=data_length;}
  return true;
}

bool decode_dhcp(const std::vector<std::uint8_t>& b,std::size_t start,std::size_t length,DhcpMetadata& out,std::string& error){
  out={};error.clear();if(start>b.size()||length>b.size()-start){error="DHCP payload exceeds packet bounds";return false;}
  const std::size_t end=start+length;if(length<240){error="BOOTP/DHCP fixed header or cookie is truncated";return false;}
  if(b[start+236]!=0x63||b[start+237]!=0x82||b[start+238]!=0x53||b[start+239]!=0x63){error="invalid BOOTP/DHCP magic cookie";return false;}
  const auto hlen=b[start+2];if(hlen>16){error="DHCP client hardware address length is invalid";return false;}
  out.present=true;out.transaction_id=be32(b,start+4);out.client_mac=mac(b,start+28,std::min<std::size_t>(hlen,6));
  out.client_ip=ipv4(b,start+12);out.assigned_ip=ipv4(b,start+16);
  std::uint8_t overload=0;
  auto options=[&](std::size_t pos,std::size_t count,bool main_options)->bool{
    if(!range_ok(pos,count,end)){error="DHCP option region exceeds payload";return false;}const auto option_end=pos+count;
    while(pos<option_end){const auto code=b[pos++];if(code==0)continue;if(code==255)return true;
      if(pos>=option_end){error="DHCP option is missing its length byte";return false;}const auto n=static_cast<std::size_t>(b[pos++]);if(!range_ok(pos,n,option_end)){error="DHCP option length exceeds remaining payload";return false;}
      switch(code){
        case 1: if(n!=4){error="DHCP subnet mask option must be four bytes";return false;}out.subnet_mask=ipv4(b,pos);break;
        case 3: if(n<4||n%4!=0){error="DHCP router option has invalid length";return false;}out.router=ipv4(b,pos);break;
        case 6: if(n<4||n%4!=0){error="DHCP DNS server option has invalid length";return false;}for(std::size_t i=0;i<n;i+=4)out.dns_servers.push_back(ipv4(b,pos+i));break;
        case 50: if(n!=4){error="DHCP requested-IP option must be four bytes";return false;}out.requested_ip=ipv4(b,pos);break;
        case 51: if(n!=4){error="DHCP lease-time option must be four bytes";return false;}out.lease_seconds=be32(b,pos);break;
        case 52: if(main_options){if(n!=1||b[pos]>3){error="DHCP overload option is invalid";return false;}overload=b[pos];}break;
        case 53: if(n!=1){error="DHCP message-type option must be one byte";return false;}out.message_type=b[pos];break;
        case 54: if(n!=4){error="DHCP server-identifier option must be four bytes";return false;}out.server_ip=ipv4(b,pos);break;
        default: break;
      }
      pos+=n;
    }
    return true;
  };
  if(!options(start+240,length-240,true))return false;
  if((overload&1U)&&!options(start+108,128,false))return false;
  if((overload&2U)&&!options(start+44,64,false))return false;
  return true;
}

bool decode_arp(const std::vector<std::uint8_t>& b,std::size_t start,std::size_t length,ArpMetadata& out,std::string& error){
  out={};error.clear();if(start>b.size()||length>b.size()-start){error="ARP payload exceeds packet bounds";return false;}
  const std::size_t end=start+length;if(length<8){error="ARP header is truncated";return false;}
  const auto hardware=be16(b,start),protocol=be16(b,start+2);const auto hlen=b[start+4],plen=b[start+5];
  const std::size_t addresses=2U*static_cast<std::size_t>(hlen)+2U*static_cast<std::size_t>(plen);
  if(!range_ok(start+8,addresses,end)){error="ARP address fields exceed payload";return false;}
  if(hardware!=1||protocol!=0x0800||hlen!=6||plen!=4){error="unsupported ARP address format";return false;}
  out.present=true;out.operation=be16(b,start+6);out.sender_mac=mac(b,start+8,6);out.sender_ip=ipv4(b,start+14);out.target_mac=mac(b,start+18,6);out.target_ip=ipv4(b,start+24);
  return true;
}
} // namespace netsentry
