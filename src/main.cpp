#include "netsentry/capture.hpp"
#include "netsentry/config.hpp"
#include "netsentry/report.hpp"
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <csignal>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <limits>
#include <stdexcept>
#include <unistd.h>

namespace { std::atomic<bool> interrupted{false}; void on_signal(int){interrupted.store(true);} }
int main(int argc,char** argv){
  std::string input,json_path,csv_path,iface,filter,config;std::size_t threads=std::thread::hardware_concurrency();if(!threads)threads=1;std::size_t queue_size=4096;bool quiet=false,verbose=false,no_color=false,stats_interval_explicit=false;unsigned duration=0,stats_interval=5;netsentry::LiveCaptureOptions live_options;
  auto help=[&]{std::cout<<"NetSentry 0.1.0 - passive packet capture analysis\n\nUsage: netsentry (--file capture.pcap | --interface NAME) [options]\n\nOptions:\n  --file PATH          Read PCAP or PCAPNG offline\n  --interface NAME     Capture from a live interface (libpcap build)\n  --threads N          Analysis worker count (default: hardware concurrency)\n  --queue-size N       Bounded packet queue capacity\n  --filter EXPR        BPF filter (live capture only)\n  --snaplen N          Live capture snapshot bytes (default 65535)\n  --buffer-size N      Live capture buffer bytes (default 4194304)\n  --timeout-ms N       Live capture read timeout (default 250)\n  --promiscuous        Enable promiscuous mode (default off)\n  --duration SEC       Stop after this many seconds (0 means no limit)\n  --stats-interval SEC Live summary interval (default 5)\n  --config PATH        JSON settings file (see config/netsentry.json)\n  --report-json PATH   Write JSON summary\n  --report-csv PATH    Write flow CSV\n  --verbose            Print findings\n  --quiet              Suppress summary output\n  --no-color           Disable terminal colors\n  --help               Show this help\n  --version            Show version\n\nExamples:\n  netsentry --file samples/test.pcap --threads 4 --report-json report.json\n  netsentry --interface lo --filter 'tcp or udp' --duration 30\n";};
  auto number=[&](const char* opt,const char* value)->std::size_t{std::size_t n=0;auto e=value+std::char_traits<char>::length(value);auto r=std::from_chars(value,e,n);if(r.ec!=std::errc{}||r.ptr!=e||n==0)throw std::invalid_argument(std::string("invalid value for ")+opt);return n;};
  auto int_number=[&](const char* opt,const char* value)->int{const auto n=number(opt,value);if(n>static_cast<std::size_t>(std::numeric_limits<int>::max()))throw std::invalid_argument(std::string("value out of range for ")+opt);return static_cast<int>(n);};
  try {for(int i=1;i<argc;++i){std::string a=argv[i];auto val=[&]()->const char*{if(i+1>=argc)throw std::invalid_argument("missing value for "+a);return argv[++i];};
    if(a=="--help"||a=="-h"){help();return 0;}else if(a=="--version"){std::cout<<"NetSentry 0.1.0\n";return 0;}else if(a=="--file")input=val();else if(a=="--interface"){iface=val();live_options.interface=iface;}else if(a=="--filter"){filter=val();live_options.filter=filter;}else if(a=="--config")config=val();else if(a=="--threads")threads=number("--threads",val());else if(a=="--queue-size")queue_size=number("--queue-size",val());else if(a=="--snaplen")live_options.snapshot_length=int_number("--snaplen",val());else if(a=="--buffer-size")live_options.buffer_size=int_number("--buffer-size",val());else if(a=="--timeout-ms")live_options.timeout_ms=int_number("--timeout-ms",val());else if(a=="--promiscuous")live_options.promiscuous=true;else if(a=="--stats-interval"){stats_interval=static_cast<unsigned>(number("--stats-interval",val()));stats_interval_explicit=true;}else if(a=="--duration"){const char* value=val();std::size_t seconds=0;const auto end=value+std::char_traits<char>::length(value);const auto parsed=std::from_chars(value,end,seconds);if(parsed.ec!=std::errc{}||parsed.ptr!=end||seconds>86400)throw std::invalid_argument("--duration must be an integer from 0 to 86400 seconds");duration=static_cast<unsigned>(seconds);}else if(a=="--report-json")json_path=val();else if(a=="--report-csv")csv_path=val();else if(a=="--quiet")quiet=true;else if(a=="--verbose")verbose=true;else if(a=="--no-color")no_color=true;else throw std::invalid_argument("unknown option: "+a);
  }
  if((input.empty())==(iface.empty()))throw std::invalid_argument("specify exactly one of --file or --interface");
  if(!filter.empty()&&iface.empty())throw std::invalid_argument("--filter requires --interface");
  if((live_options.snapshot_length<64)||(live_options.snapshot_length>262144))throw std::invalid_argument("--snaplen must be between 64 and 262144 bytes");
  if((live_options.buffer_size<4096)||(live_options.buffer_size>64*1024*1024))throw std::invalid_argument("--buffer-size must be between 4096 and 67108864 bytes");
  if((live_options.timeout_ms<1)||(live_options.timeout_ms>60000))throw std::invalid_argument("--timeout-ms must be between 1 and 60000");
  if(stats_interval<1||stats_interval>3600)throw std::invalid_argument("--stats-interval must be between 1 and 3600 seconds");
  if(input.empty()&&!netsentry::live_capture_available())throw netsentry::CaptureFailure("live capture requires a build with NETSENTRY_ENABLE_LIVE=ON and libpcap");
  if(!iface.empty()&&live_options.interface!=iface)live_options.interface=iface;
  if(!iface.empty()&&live_options.filter!=filter)live_options.filter=filter;
  if(input.empty()&&filter.empty())live_options.filter.clear();
  if(input.empty()&&iface.empty())throw std::invalid_argument("live source requires an interface");
  if(!input.empty()&&(stats_interval_explicit||live_options.promiscuous||live_options.snapshot_length!=65535||live_options.buffer_size!=4*1024*1024||live_options.timeout_ms!=250))throw std::invalid_argument("live capture options require --interface");
  if(threads>256)throw std::invalid_argument("--threads must be between 1 and 256");
  if(queue_size>1000000)throw std::invalid_argument("--queue-size must not exceed 1000000");
  const auto app_config=config.empty()?netsentry::AppConfig{}:netsentry::load_config(config);
  std::unique_ptr<netsentry::CaptureReader> reader;
  std::unique_ptr<netsentry::LiveCapture> live;
  if(!input.empty()){reader=std::make_unique<netsentry::CaptureReader>(input);if(!reader->error().empty())throw std::runtime_error(reader->error());}
  else live=std::make_unique<netsentry::LiveCapture>(live_options);
  netsentry::Analyzer analyzer(app_config.max_flows,app_config.detection,app_config.flow_idle_timeout_us,threads);
  netsentry::BoundedQueue<netsentry::PacketRecord> queue(queue_size);
  const auto buffer_count=std::min(queue_size,threads*64+threads);
  netsentry::BoundedQueue<netsentry::PacketRecord> free_buffers(buffer_count);
  for(std::size_t i=0;i<buffer_count;++i)free_buffers.push(netsentry::PacketRecord{});
  netsentry::ThreadPool pool(threads);std::atomic<std::uint64_t> worker_failures{0};
  for(std::size_t i=0;i<threads;++i){
    auto worker=analyzer.make_worker();
    pool.submit([&,worker]{
      std::vector<netsentry::PacketRecord> batch;
      batch.reserve(64);
      while(queue.pop_batch(batch,64)){
        for(auto& packet:batch){
          try { analyzer.process(packet,*worker); } catch(...) { worker_failures.fetch_add(1,std::memory_order_relaxed); }
          packet.bytes.clear();
        }
        free_buffers.push_batch(batch);
      }
    });
  }
  static_assert(std::atomic<bool>::is_always_lock_free,"signal flag must be lock-free");
  std::signal(SIGINT,on_signal);std::signal(SIGTERM,on_signal);const auto begin=std::chrono::steady_clock::now();
  const std::string input_label=input.empty()?iface:input;
  const std::string input_format=reader?reader->format():"live";
  const bool color=!no_color&&::isatty(STDOUT_FILENO)!=0;
  bool stop_input=false;
  std::vector<netsentry::PacketRecord> buffers;buffers.reserve(64);
  std::vector<netsentry::PacketRecord> ready;ready.reserve(64);
  std::vector<netsentry::PacketRecord> unused;unused.reserve(64);
  auto last_status=begin;std::uint64_t previous_packets=0;
  const auto report_live_status=[&]{
    if(!live||quiet)return;
    const auto now=std::chrono::steady_clock::now();
    if(now-last_status<std::chrono::seconds(stats_interval))return;
    const auto progress=analyzer.progress_snapshot();
    const auto capture_stats=live->stats();
    const double seconds=std::chrono::duration<double>(now-last_status).count();
    const auto rate=seconds>0.0?static_cast<std::uint64_t>(static_cast<double>(progress.packets-previous_packets)/seconds):0;
    if(color)std::cout<<"\033[36m";
    if(::isatty(STDOUT_FILENO))std::cout<<'\r';
    std::cout<<"Live "<<iface<<" processed="<<progress.packets<<" bytes="<<progress.bytes<<" rate="<<rate<<" pkt/s"
      <<" queue="<<queue.size()<<'/'<<queue_size<<" queue_drops=0 capture_drops="<<capture_stats.dropped
      <<" flows="<<progress.flows<<" alerts="<<progress.alerts;
    if(!::isatty(STDOUT_FILENO))std::cout<<'\n';
    std::cout.flush();if(color)std::cout<<"\033[0m";
    previous_packets=progress.packets;last_status=now;
  };
  while(!stop_input&&!interrupted.load()){
    if(free_buffers.pop_batch(buffers,64)==0)break;
    ready.clear();unused.clear();
    std::size_t used=0;
    while(used<buffers.size()){
      if(interrupted.load()||(duration&&std::chrono::steady_clock::now()-begin>=std::chrono::seconds(duration))){stop_input=true;break;}
      report_live_status();
      netsentry::LiveReadResult result=netsentry::LiveReadResult::packet;
      if(reader){if(!reader->next(buffers[used]))result=netsentry::LiveReadResult::end;}
      else result=live->next(buffers[used]);
      if(result==netsentry::LiveReadResult::timeout){report_live_status();continue;}
      if(result==netsentry::LiveReadResult::error)throw netsentry::CaptureFailure("live capture failed: "+live->error());
      if(result==netsentry::LiveReadResult::end){stop_input=true;break;}
      ready.push_back(std::move(buffers[used]));
      ++used;
      if(ready.size()==64)queue.push_batch(ready);
    }
    if(!ready.empty())queue.push_batch(ready);
    if(used<buffers.size()){
      for(std::size_t i=used;i<buffers.size();++i)unused.push_back(std::move(buffers[i]));
      free_buffers.push_batch(unused);
    }
  }
  queue.close();pool.shutdown();free_buffers.close();const auto elapsed_us=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-begin).count();const auto elapsed=elapsed_us/1000;
  if(worker_failures.load(std::memory_order_relaxed)!=0)throw std::runtime_error("one or more packet workers failed while processing input");
  if(reader&&!reader->error().empty())throw std::runtime_error(reader->error());
  if(live&&!live->error().empty())throw netsentry::CaptureFailure(live->error());
  auto stats=analyzer.stats();auto flows=analyzer.flows();auto findings=analyzer.findings();
  if(live){const auto capture_stats=live->stats();stats.capture_received=capture_stats.received;stats.capture_dropped=capture_stats.dropped;stats.capture_interface_dropped=capture_stats.interface_dropped;}
  if(!json_path.empty())netsentry::write_json_report(json_path,stats,flows,findings,input_label,static_cast<std::uint64_t>(elapsed),threads,queue.high_water());
  if(!csv_path.empty())netsentry::write_csv_report(csv_path,flows);
  if(live&&::isatty(STDOUT_FILENO))std::cout<<'\n';
  if(!quiet){const double sec=std::max(1.0,static_cast<double>(elapsed_us))/1000000.0;const auto rate=static_cast<std::uint64_t>(static_cast<double>(stats.packets)/sec);const double mbps=(static_cast<double>(stats.bytes)/(1024.0*1024.0))/sec;if(color)std::cout<<"\033[36m";std::cout<<"Input: "<<input_label<<" ("<<input_format<<")\nPackets: "<<stats.packets<<"  Bytes: "<<stats.bytes<<"  Malformed: "<<stats.malformed<<"  Unsupported: "<<stats.unsupported<<"\nElapsed: "<<std::fixed<<std::setprecision(3)<<static_cast<double>(elapsed_us)/1000.0<<" ms  Throughput: "<<rate<<" packets/s, "<<mbps<<" MiB/s  Queue high-water: "<<queue.high_water()<<"/"<<queue_size<<"  Workers: "<<threads<<"\nFlows: "<<flows.size()<<"  Findings: "<<findings.size()<<"\n";if(live)std::cout<<"Capture received: "<<stats.capture_received<<"  Capture drops: "<<stats.capture_dropped<<"  Interface drops: "<<stats.capture_interface_dropped<<"  Queue drops: "<<stats.queue_dropped<<"\n";if(color)std::cout<<"\033[0m";}
  if(verbose)for(const auto& f:findings){const char* tone=f.severity=="critical"||f.severity=="high"?"\033[1;31m":(f.severity=="medium"||f.severity=="warning"?"\033[33m":"\033[36m");if(color)std::cout<<tone;std::cout<<'['<<f.severity<<"] "<<f.rule<<": "<<f.evidence<<" ("<<f.recommendation<<")\n";if(color)std::cout<<"\033[0m";}
  return 0;
  }catch(const std::invalid_argument& e){std::cerr<<"netsentry: argument error: "<<e.what()<<"\nUse --help for usage.\n";return 2;}catch(const netsentry::CaptureFailure& e){std::cerr<<"netsentry: capture error: "<<e.what()<<'\n';return 4;}catch(const std::exception& e){std::cerr<<"netsentry: "<<e.what()<<'\n';return 3;}
}
