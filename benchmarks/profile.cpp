#include "netsentry/capture.hpp"
#include <chrono>
#include <iostream>
#include <stdexcept>

int main(int argc,char** argv){
  if(argc!=2){std::cerr<<"usage: netsentry_profile capture.pcap[ng]\n";return 2;}
  for(int mode=0;mode<3;++mode){
    netsentry::CaptureReader reader(argv[1]);
    if(!reader.error().empty())throw std::runtime_error(reader.error());
    netsentry::Analyzer analyzer;auto worker=analyzer.make_worker();
    netsentry::PacketRecord record;std::uint64_t packets=0;
    const auto start=std::chrono::steady_clock::now();
    while(reader.next(record)){
      if(mode==1)(void)netsentry::parse_packet(record);
      if(mode==2)analyzer.process(record,*worker);
      ++packets;
    }
    const auto us=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
    if(!reader.error().empty())throw std::runtime_error(reader.error());
    const char* name=mode==0?"reader_only":(mode==1?"reader_plus_parse":"reader_plus_analyzer");
    const double sec=static_cast<double>(us)/1e6;
    std::cout<<name<<" packets="<<packets<<" elapsed_ms="<<static_cast<double>(us)/1000.0
             <<" rate_pps="<<(sec?static_cast<double>(packets)/sec:0.0)<<'\n';
  }
}
