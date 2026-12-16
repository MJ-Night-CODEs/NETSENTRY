#include "netsentry/capture.hpp"
#include <array>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <filesystem>
#include <netinet/in.h>
#include <sys/socket.h>
#ifdef NETSENTRY_HAVE_PCAP
#include <pcap/pcap.h>
#endif

namespace netsentry { namespace {
std::uint32_t read32(const std::uint8_t* p,bool le){return le?(std::uint32_t(p[0])|(std::uint32_t(p[1])<<8U)|(std::uint32_t(p[2])<<16U)|(std::uint32_t(p[3])<<24U)):(std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[2])<<8U)|p[3];}
std::uint16_t read16(const std::uint8_t* p,bool le){return le?static_cast<std::uint16_t>(p[0]|(std::uint16_t(p[1])<<8U)):static_cast<std::uint16_t>((std::uint16_t(p[0])<<8U)|p[1]);}
bool exact(std::istream& f,char* p,std::size_t n){f.read(p,static_cast<std::streamsize>(n));return static_cast<std::size_t>(f.gcount())==n;}
}
struct CaptureReader::Impl {
  std::ifstream file; std::string error,format; bool pcapng=false, little=true, nano=false, ended=false;
  std::uint32_t link=1, snap=65535; struct Interface{std::uint32_t link; double units;}; std::vector<Interface> interfaces;
  explicit Impl(const std::string& path):file(path,std::ios::binary){
    if(!file){error="cannot open input file: "+path;return;}
    std::array<std::uint8_t,24> h{}; if(!exact(file,reinterpret_cast<char*>(h.data()),4)){error="empty or truncated capture file";return;}
    const std::array<std::uint8_t,4> sig{h[0],h[1],h[2],h[3]};
    if(sig==std::array<std::uint8_t,4>{0x0a,0x0d,0x0d,0x0a}){
      pcapng=true;format="pcapng"; std::array<std::uint8_t,8> rest{};if(!exact(file,reinterpret_cast<char*>(rest.data()),8)){error="truncated PCAPNG section header";return;}
      if(rest[4]==0x4d&&rest[5]==0x3c&&rest[6]==0x2b&&rest[7]==0x1a)little=true;
      else if(rest[4]==0x1a&&rest[5]==0x2b&&rest[6]==0x3c&&rest[7]==0x4d)little=false;
      else {error="invalid PCAPNG byte-order magic";return;}
      const auto len=read32(rest.data(),little); if(len<28||len>16U*1024U*1024U){error="invalid PCAPNG section length";return;}
      std::vector<std::uint8_t> tail(len-12);if(!exact(file,reinterpret_cast<char*>(tail.data()),tail.size())){error="truncated PCAPNG section header";return;}
      if(read32(tail.data()+tail.size()-4,little)!=len){error="inconsistent PCAPNG section length";return;}
    } else {
      pcapng=false;format="pcap"; std::copy(sig.begin(),sig.end(),h.begin()); if(!exact(file,reinterpret_cast<char*>(h.data()+4),20)){error="truncated PCAP header";return;}
      if(sig==std::array<std::uint8_t,4>{0xd4,0xc3,0xb2,0xa1}){little=true;nano=false;}
      else if(sig==std::array<std::uint8_t,4>{0xa1,0xb2,0xc3,0xd4}){little=false;nano=false;}
      else if(sig==std::array<std::uint8_t,4>{0x4d,0x3c,0xb2,0xa1}){little=true;nano=true;}
      else if(sig==std::array<std::uint8_t,4>{0xa1,0xb2,0x3c,0x4d}){little=false;nano=true;}
      else {error="unsupported capture format (expected PCAP or PCAPNG)";return;}
      if(read16(h.data()+4,little)!=2){error="unsupported PCAP version";return;}
      snap=read32(h.data()+16,little);link=read32(h.data()+20,little);
    }
  }
  bool next(PacketRecord& r){
    if(ended||!error.empty())return false;
    if(!pcapng){std::array<std::uint8_t,16> h{};file.read(reinterpret_cast<char*>(h.data()),16);auto got=file.gcount();if(got==0){ended=true;return false;}if(got!=16){error="truncated PCAP record header";return false;}
      auto sec=read32(h.data(),little),frac=read32(h.data()+4,little),cap=read32(h.data()+8,little),orig=read32(h.data()+12,little);
      if(cap>snap||cap>64U*1024U*1024U||cap>orig){error="invalid or excessive PCAP record length";return false;}
      r.bytes.resize(cap);if(!exact(file,reinterpret_cast<char*>(r.bytes.data()),cap)){error="truncated PCAP packet data";return false;}
      r.timestamp_us=std::uint64_t(sec)*1000000ULL+(nano?frac/1000U:frac);r.original_length=orig;r.link_type=link;return true;
    }
    for(;;){std::array<std::uint8_t,8> h{};file.read(reinterpret_cast<char*>(h.data()),8);auto got=file.gcount();if(got==0){ended=true;return false;}if(got!=8){error="truncated PCAPNG block header";return false;}
      auto type=read32(h.data(),little),len=read32(h.data()+4,little);if(len<12||len>64U*1024U*1024U||(len&3U)){error="invalid PCAPNG block length";return false;}
      std::vector<std::uint8_t> b(len-8);if(!exact(file,reinterpret_cast<char*>(b.data()),b.size())){error="truncated PCAPNG block";return false;}
      if(read32(b.data()+b.size()-4,little)!=len){error="inconsistent PCAPNG block length";return false;}
      if(type==1){if(len<20){error="short PCAPNG interface block";return false;}std::uint32_t dl=read16(b.data(),little);double units=1e-6;std::size_t q=8;
        while(q+4<=b.size()-4){auto code=read16(b.data()+q,little),n=read16(b.data()+q+2,little);q+=4;if(code==0)break;if(q+n>b.size()-4){error="invalid PCAPNG interface option";return false;}if(code==9&&n==1){auto v=b[q];units=(v&0x80U)?1.0/static_cast<double>(std::uint64_t(1)<<(v&0x7fU)):1.0;for(unsigned i=0;i<v;i++)units/=10.0;}q+=(n+3U)&~std::size_t(3U);}
        interfaces.push_back({dl,units});
      } else if(type==6){if(len<32){error="short PCAPNG enhanced packet block";return false;}auto id=read32(b.data(),little),hi=read32(b.data()+4,little),lo=read32(b.data()+8,little),cap=read32(b.data()+12,little),orig=read32(b.data()+16,little);
        if(id>=interfaces.size()||cap>64U*1024U*1024U||cap>orig||20ULL+((cap+3U)&~3U)>b.size()-4){error="invalid PCAPNG enhanced packet lengths or interface";return false;}
        r.bytes.assign(b.begin()+20,b.begin()+20+cap);const auto ticks=(std::uint64_t(hi)<<32U)|lo;r.timestamp_us=static_cast<std::uint64_t>(static_cast<double>(ticks)*interfaces[id].units*1e6);r.original_length=orig;r.link_type=interfaces[id].link;return true;
      } else if(type==3){if(interfaces.empty()||len<16){error="invalid PCAPNG simple packet block";return false;}auto orig=read32(b.data(),little);auto cap=std::min<std::uint32_t>(orig,static_cast<std::uint32_t>(b.size()-8));r.bytes.assign(b.begin()+4,b.begin()+4+cap);r.timestamp_us=0;r.original_length=orig;r.link_type=interfaces[0].link;return true;}
      else if(type==0x0a0d0d0a){ // next section can have a different byte order
        if(b.size()<16){error="short PCAPNG section header";return false;}const auto* bom=b.data();if(bom[0]==0x4d&&bom[1]==0x3c&&bom[2]==0x2b&&bom[3]==0x1a)little=true;else if(bom[0]==0x1a&&bom[1]==0x2b&&bom[2]==0x3c&&bom[3]==0x4d)little=false;else{error="invalid PCAPNG byte-order magic";return false;}interfaces.clear();
      }
    }
  }
};
CaptureReader::CaptureReader(const std::string& p):impl_(new Impl(p)){}
CaptureReader::~CaptureReader()=default;
bool CaptureReader::next(PacketRecord& r){return impl_->next(r);}
const std::string& CaptureReader::error()const{return impl_->error;}
const std::string& CaptureReader::format()const{return impl_->format;}

struct LiveCapture::Impl {
  std::string interface_name,error_text;
  std::uint32_t link{0};
#ifdef NETSENTRY_HAVE_PCAP
  pcap_t* handle{nullptr};
#endif
  explicit Impl(const LiveCaptureOptions& options):interface_name(options.interface){
#ifdef NETSENTRY_HAVE_PCAP
    if(interface_name.empty())throw std::invalid_argument("live capture interface is empty");
    std::array<char,PCAP_ERRBUF_SIZE> errbuf{};
    handle=pcap_create(interface_name.c_str(),errbuf.data());
    if(!handle)throw std::runtime_error(std::string("cannot create libpcap capture: ")+errbuf.data());
    const auto require=[&](int status,const char* name){if(status!=0){error_text=std::string("libpcap ")+name+" failed: "+pcap_statustostr(status);throw std::runtime_error(error_text);}};
    try {
      require(pcap_set_snaplen(handle,options.snapshot_length),"snapshot-length setup");
      require(pcap_set_promisc(handle,options.promiscuous?1:0),"promiscuous-mode setup");
      require(pcap_set_timeout(handle,options.timeout_ms),"read-timeout setup");
      require(pcap_set_buffer_size(handle,options.buffer_size),"buffer-size setup");
      if(options.immediate)require(pcap_set_immediate_mode(handle,1),"immediate-mode setup");
      const int activated=pcap_activate(handle);
      if(activated<0)throw std::runtime_error(std::string("cannot activate capture on ")+interface_name+": "+pcap_geterr(handle));
      const int datalink=pcap_datalink(handle);
      if(datalink<0)throw std::runtime_error(std::string("cannot query capture link type: ")+pcap_geterr(handle));
      link=static_cast<std::uint32_t>(datalink);
      if(!options.filter.empty()){
        bpf_program program{};
        if(pcap_compile(handle,&program,options.filter.c_str(),1,PCAP_NETMASK_UNKNOWN)!=0)
          throw std::runtime_error(std::string("invalid BPF filter: ")+pcap_geterr(handle));
        const int filter_status=pcap_setfilter(handle,&program);
        pcap_freecode(&program);
        if(filter_status!=0)throw std::runtime_error(std::string("cannot install BPF filter: ")+pcap_geterr(handle));
      }
    } catch(...) {pcap_close(handle);handle=nullptr;throw;}
#else
    (void)options;
    throw std::runtime_error("live capture requires NetSentry to be built with NETSENTRY_ENABLE_LIVE and libpcap");
#endif
  }
  ~Impl(){
#ifdef NETSENTRY_HAVE_PCAP
    if(handle)pcap_close(handle);
#endif
  }
  LiveReadResult next(PacketRecord& record){
#ifdef NETSENTRY_HAVE_PCAP
    pcap_pkthdr* header=nullptr;const u_char* bytes=nullptr;
    const int result=pcap_next_ex(handle,&header,&bytes);
    if(result==0)return LiveReadResult::timeout;
    if(result==-2)return LiveReadResult::end;
    if(result<0){error_text=pcap_geterr(handle);return LiveReadResult::error;}
    if(!header||(header->caplen!=0&&!bytes)){error_text="libpcap returned an invalid packet buffer";return LiveReadResult::error;}
    if(header->caplen>64U*1024U*1024U){error_text="captured packet exceeds the 64 MiB safety limit";return LiveReadResult::error;}
    record.bytes.resize(header->caplen);
    if(header->caplen)std::copy_n(bytes,header->caplen,record.bytes.begin());
    const auto sec=header->ts.tv_sec<0?0ULL:static_cast<std::uint64_t>(header->ts.tv_sec);
    const auto usec=header->ts.tv_usec<0?0ULL:static_cast<std::uint64_t>(header->ts.tv_usec);
    record.timestamp_us=sec>std::numeric_limits<std::uint64_t>::max()/1000000ULL?std::numeric_limits<std::uint64_t>::max():sec*1000000ULL;
    if(record.timestamp_us!=std::numeric_limits<std::uint64_t>::max()&&usec<=std::numeric_limits<std::uint64_t>::max()-record.timestamp_us)record.timestamp_us+=usec;
    record.original_length=header->len;record.link_type=link;
    return LiveReadResult::packet;
#else
    (void)record;error_text="live capture is unavailable in this build";return LiveReadResult::error;
#endif
  }
  LiveCaptureStats stats() const noexcept {
#ifdef NETSENTRY_HAVE_PCAP
    pcap_stat stats{};if(handle&&pcap_stats(handle,&stats)==0)return {stats.ps_recv,stats.ps_drop,stats.ps_ifdrop};
#endif
    return {};
  }
};
LiveCapture::LiveCapture(const LiveCaptureOptions& options):impl_(std::make_unique<Impl>(options)){}
LiveCapture::~LiveCapture()=default;
LiveReadResult LiveCapture::next(PacketRecord& record){return impl_->next(record);}
const std::string& LiveCapture::error()const{return impl_->error_text;}
const std::string& LiveCapture::interface()const{return impl_->interface_name;}
std::uint32_t LiveCapture::link_type()const noexcept{return impl_->link;}
LiveCaptureStats LiveCapture::stats()const noexcept{return impl_->stats();}
bool live_capture_available() noexcept {
#ifdef NETSENTRY_HAVE_PCAP
  return true;
#else
  return false;
#endif
}

std::vector<InterfaceInfo> list_interfaces(std::string* error){
  std::vector<InterfaceInfo> out;
#ifdef NETSENTRY_HAVE_PCAP
  std::array<char,PCAP_ERRBUF_SIZE> errbuf{};
  pcap_if_t* devices=nullptr;
  if(pcap_findalldevs(&devices,errbuf.data())!=0){if(error)*error=errbuf.data();return out;}
  for(auto* dev=devices;dev;dev=dev->next){
    InterfaceInfo info;info.name=dev->name?dev->name:"";info.description=dev->description?dev->description:"";
    info.loopback=(dev->flags&PCAP_IF_LOOPBACK)!=0;
#ifdef PCAP_IF_UP
    info.up=(dev->flags&PCAP_IF_UP)!=0;info.running=(dev->flags&PCAP_IF_RUNNING)!=0;
#endif
#ifdef PCAP_IF_WIRELESS
    info.wireless=(dev->flags&PCAP_IF_WIRELESS)!=0;
#endif
    for(auto* a=dev->addresses;a;a=a->next){
      if(!a->addr)continue;
      char buf[INET6_ADDRSTRLEN]{};
      if(a->addr->sa_family==AF_INET){if(inet_ntop(AF_INET,&reinterpret_cast<sockaddr_in*>(a->addr)->sin_addr,buf,sizeof(buf)))info.addresses.emplace_back(buf);}
      else if(a->addr->sa_family==AF_INET6){if(inet_ntop(AF_INET6,&reinterpret_cast<sockaddr_in6*>(a->addr)->sin6_addr,buf,sizeof(buf)))info.addresses.emplace_back(buf);}
    }
    out.push_back(std::move(info));
  }
  pcap_freealldevs(devices);
#else
  std::error_code ec;
  for(const auto& entry:std::filesystem::directory_iterator("/sys/class/net",ec)){
    InterfaceInfo info;info.name=entry.path().filename().string();info.loopback=info.name=="lo";
    std::ifstream state(entry.path()/"operstate");std::string s;state>>s;
    info.up=info.running=(s=="up"||info.loopback);
    info.wireless=std::filesystem::exists(entry.path()/"wireless",ec);
    out.push_back(std::move(info));
  }
  if(ec&&error)*error=ec.message();
#endif
  std::stable_sort(out.begin(),out.end(),[](const InterfaceInfo& a,const InterfaceInfo& b){
    auto rank=[](const InterfaceInfo& i){return i.name=="any"?2:i.loopback?1:(i.up&&i.running)?0:3;};
    return rank(a)<rank(b);
  });
  return out;
}

std::string validate_capture_filter(const std::string& filter,std::uint32_t link_type){
  if(filter.empty())return {};
#ifdef NETSENTRY_HAVE_PCAP
  pcap_t* dead=pcap_open_dead(static_cast<int>(link_type),65535);
  if(!dead)return "cannot create a libpcap handle to compile the filter";
  bpf_program program{};
  std::string result;
  if(pcap_compile(dead,&program,filter.c_str(),1,PCAP_NETMASK_UNKNOWN)!=0)result=pcap_geterr(dead);
  else pcap_freecode(&program);
  pcap_close(dead);
  return result;
#else
  (void)link_type;
  return "capture filters require a libpcap build";
#endif
}

namespace {
void put16(std::string& b,std::uint16_t v){b.push_back(static_cast<char>(v&0xffU));b.push_back(static_cast<char>(v>>8U));}
void put32(std::string& b,std::uint32_t v){for(unsigned i=0;i<4;++i)b.push_back(static_cast<char>((v>>(8U*i))&0xffU));}
void pad4(std::string& b){while(b.size()%4)b.push_back('\0');}
}

struct PcapngWriter::Impl {
  std::ofstream out;std::string error;std::vector<std::uint32_t> links;
  void block(std::uint32_t type,const std::string& body){
    std::string b;put32(b,type);put32(b,static_cast<std::uint32_t>(body.size()+12));b+=body;put32(b,static_cast<std::uint32_t>(body.size()+12));
    out.write(b.data(),static_cast<std::streamsize>(b.size()));
  }
};
PcapngWriter::PcapngWriter(const std::string& path,const std::string& application):impl_(std::make_unique<Impl>()){
  impl_->out.open(path,std::ios::binary|std::ios::trunc);
  if(!impl_->out){impl_->error="cannot open "+path+" for writing";return;}
  std::string body;put32(body,0x1a2b3c4dU);put16(body,1);put16(body,0);put32(body,0xffffffffU);put32(body,0xffffffffU);
  // shb_userappl option
  put16(body,4);put16(body,static_cast<std::uint16_t>(application.size()));body+=application;pad4(body);put16(body,0);put16(body,0);
  impl_->block(0x0a0d0d0aU,body);
}
PcapngWriter::~PcapngWriter(){close();}
bool PcapngWriter::ok()const noexcept{return impl_->error.empty()&&impl_->out.good();}
const std::string& PcapngWriter::error()const noexcept{return impl_->error;}
bool PcapngWriter::write(const std::uint8_t* data,std::uint32_t captured,std::uint32_t original,std::uint32_t link_type,std::uint64_t ts){
  if(!ok())return false;
  auto it=std::find(impl_->links.begin(),impl_->links.end(),link_type);
  std::uint32_t id;
  if(it==impl_->links.end()){
    std::string idb;put16(idb,static_cast<std::uint16_t>(link_type));put16(idb,0);put32(idb,262144);
    put16(idb,9);put16(idb,1);idb.push_back(6);pad4(idb);put16(idb,0);put16(idb,0);  // if_tsresol = 10^-6
    impl_->block(1,idb);id=static_cast<std::uint32_t>(impl_->links.size());impl_->links.push_back(link_type);
  } else id=static_cast<std::uint32_t>(it-impl_->links.begin());
  std::string epb;put32(epb,id);put32(epb,static_cast<std::uint32_t>(ts>>32U));put32(epb,static_cast<std::uint32_t>(ts&0xffffffffU));
  put32(epb,captured);put32(epb,original?original:captured);epb.append(reinterpret_cast<const char*>(data),captured);pad4(epb);
  impl_->block(6,epb);
  return impl_->out.good();
}
bool PcapngWriter::close(){if(impl_->out.is_open()){impl_->out.flush();const bool good=impl_->out.good();impl_->out.close();return good;}return impl_->error.empty();}

struct PcapWriter::Impl{std::ofstream out;};
PcapWriter::PcapWriter(const std::string& path,std::uint32_t link_type,std::uint32_t snaplen):impl_(std::make_unique<Impl>()){
  impl_->out.open(path,std::ios::binary|std::ios::trunc);
  if(!impl_->out)return;
  std::string h;put32(h,0xa1b2c3d4U);put16(h,2);put16(h,4);put32(h,0);put32(h,0);put32(h,snaplen);put32(h,link_type);
  impl_->out.write(h.data(),static_cast<std::streamsize>(h.size()));
}
PcapWriter::~PcapWriter(){close();}
bool PcapWriter::ok()const noexcept{return impl_->out.is_open()&&impl_->out.good();}
bool PcapWriter::write(const std::uint8_t* data,std::uint32_t captured,std::uint32_t original,std::uint64_t ts){
  if(!ok())return false;
  std::string h;put32(h,static_cast<std::uint32_t>(ts/1000000ULL));put32(h,static_cast<std::uint32_t>(ts%1000000ULL));put32(h,captured);put32(h,original?original:captured);
  impl_->out.write(h.data(),static_cast<std::streamsize>(h.size()));impl_->out.write(reinterpret_cast<const char*>(data),static_cast<std::streamsize>(captured));return impl_->out.good();
}
bool PcapWriter::close(){if(impl_->out.is_open()){impl_->out.flush();const bool good=impl_->out.good();impl_->out.close();return good;}return true;}
} // namespace netsentry
