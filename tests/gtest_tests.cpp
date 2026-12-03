#include "netsentry/capture.hpp"
#include "netsentry/config.hpp"
#include "netsentry/detection.hpp"
#include "netsentry/parsers.hpp"
#include "netsentry/report.hpp"
#include <gtest/gtest.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <thread>
#include <cstdio>

namespace {
netsentry::PacketRecord tcp_packet(){
  netsentry::PacketRecord r;r.link_type=1;r.timestamp_us=1;r.original_length=54;
  r.bytes={0,1,2,3,4,5,6,7,8,9,10,11,8,0,0x45,0,0,40,0,1,0x40,0,64,6,0,0,192,168,1,10,192,168,1,20,0x30,0x39,0,80,0,0,0,1,0,0,0,0,0x50,0x02,0x20,0,0,0,0,0};return r;
}
void append_le(std::vector<std::uint8_t>& b,std::uint32_t n){for(unsigned i=0;i<4;++i)b.push_back(static_cast<std::uint8_t>(n>>(8U*i)));}
std::string write_capture(const std::vector<std::uint8_t>& bytes,const std::string& suffix){
  const auto path=(std::filesystem::temp_directory_path()/("netsentry-capture-"+suffix+"-"+
    std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))).string();
  std::ofstream output(path,std::ios::binary);output.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));output.close();return path;
}
std::vector<std::uint8_t> minimal_pcap(){
  std::vector<std::uint8_t> b{0xd4,0xc3,0xb2,0xa1,2,0,4,0};append_le(b,0);append_le(b,0);append_le(b,65535);append_le(b,1);
  append_le(b,1);append_le(b,0);append_le(b,14);append_le(b,14);b.insert(b.end(),14,0);return b;
}
std::vector<std::uint8_t> minimal_pcapng(){
  std::vector<std::uint8_t> b{0x0a,0x0d,0x0d,0x0a};append_le(b,28);b.insert(b.end(),{0x4d,0x3c,0x2b,0x1a,1,0,0,0});append_le(b,0xffffffffU);append_le(b,0xffffffffU);append_le(b,28);
  append_le(b,1);append_le(b,20);b.insert(b.end(),{1,0,0,0});b.insert(b.end(),{0xff,0xff,0,0});append_le(b,20);
  append_le(b,6);append_le(b,48);append_le(b,0);append_le(b,0);append_le(b,1);append_le(b,14);append_le(b,14);b.insert(b.end(),14,0);b.insert(b.end(),2,0);append_le(b,48);return b;
}
}

TEST(PacketParser, DecodesIPv4TcpAndRejectsTruncation){
  auto r=tcp_packet();auto p=netsentry::parse_packet(r);EXPECT_TRUE(p.supported);EXPECT_FALSE(p.malformed);EXPECT_EQ(p.src,"192.168.1.10");EXPECT_EQ(p.dport,80);r.bytes.resize(4);EXPECT_TRUE(netsentry::parse_packet(r).malformed);
}
TEST(ApplicationParsers, DNSCompressionLoopAndDHCPBoundsAreRejected){
  netsentry::DnsMetadata dns;std::string error;std::vector<std::uint8_t> loop{0,1,0,0,0,1,0,0,0,0,0,0,0xc0,0x0c};EXPECT_FALSE(netsentry::decode_dns(loop,0,loop.size(),dns,error));
  std::vector<std::uint8_t> dhcp(243,0);dhcp[236]=0x63;dhcp[237]=0x82;dhcp[238]=0x53;dhcp[239]=0x63;dhcp[240]=53;dhcp[241]=5;netsentry::DhcpMetadata info;EXPECT_FALSE(netsentry::decode_dhcp(dhcp,0,dhcp.size(),info,error));
}
TEST(CaptureInput, ReadsClassicPCAPAndPCAPNGAndRejectsTruncatedRecord){
  for(const auto& item:std::vector<std::pair<std::string,std::vector<std::uint8_t>>>{{"pcap",minimal_pcap()},{"pcapng",minimal_pcapng()}}){
    const auto path=write_capture(item.second,item.first);netsentry::CaptureReader reader(path);ASSERT_TRUE(reader.error().empty())<<reader.error();netsentry::PacketRecord packet;ASSERT_TRUE(reader.next(packet));EXPECT_EQ(packet.bytes.size(),14U);EXPECT_FALSE(reader.next(packet));EXPECT_TRUE(reader.error().empty())<<reader.error();std::filesystem::remove(path);
  }
  auto truncated=minimal_pcap();truncated.resize(truncated.size()-3);const auto path=write_capture(truncated,"truncated");netsentry::CaptureReader reader(path);ASSERT_TRUE(reader.error().empty());netsentry::PacketRecord packet;EXPECT_FALSE(reader.next(packet));EXPECT_NE(reader.error().find("truncated PCAP packet data"),std::string::npos);std::filesystem::remove(path);
}
TEST(Configuration, ValidatesTypesRangesAndUnknownKeys){
  auto c=netsentry::parse_config(R"({"scan_ports":24,"disabled_rules":["tcp_reset_storm"]})");
  EXPECT_EQ(c.detection.tcp_scan_ports,24U);
  EXPECT_TRUE(c.detection.disabled_rules.count("tcp_reset_storm"));
  EXPECT_THROW(netsentry::parse_config(R"({"extra":1})"),std::runtime_error);
  EXPECT_THROW(netsentry::parse_config(R"({"scan_ports":0})"),std::runtime_error);
  EXPECT_THROW(netsentry::parse_config(R"({"scan_ports":"24"})"),std::runtime_error);
}
TEST(Concurrency, WorkerLocalCountersAndShardedFlowDoNotLoseUpdates){
  netsentry::Analyzer analyzer;auto packet=tcp_packet();std::vector<std::shared_ptr<netsentry::Analyzer::WorkerState>> workers;for(unsigned i=0;i<4;++i)workers.push_back(analyzer.make_worker());std::vector<std::thread> threads;for(unsigned i=0;i<4;++i)threads.emplace_back([&,i]{for(unsigned n=0;n<500;++n)analyzer.process(packet,*workers[i]);});for(auto& t:threads)t.join();EXPECT_EQ(analyzer.stats().packets,2000U);ASSERT_EQ(analyzer.flows().size(),1U);EXPECT_EQ(analyzer.flows()[0].packets,2000U);
}
TEST(Detection, TCPScanTriggersButNormalSingleConnectionDoesNot){
  netsentry::DetectionConfig config;config.tcp_scan_ports=3;config.syn_imbalance_threshold=100;config.min_packet_size=0;config.suppression_us=0;netsentry::DetectionEngine normal(config);netsentry::ParsedPacket p;p.protocol=6;p.length=54;p.src="192.0.2.1";p.dst="198.51.100.2";p.tcp_flags=2;p.dport=80;p.timestamp_us=1;std::vector<netsentry::Finding> findings;normal.evaluate(p,findings);EXPECT_TRUE(findings.empty());
  netsentry::DetectionEngine scan(config);for(std::uint16_t port=1;port<=3;++port){p.dport=port;p.timestamp_us+=1000;scan.evaluate(p,findings);}EXPECT_TRUE(std::any_of(findings.begin(),findings.end(),[](const auto& f){return f.rule=="tcp_port_sweep";}));
}
TEST(Detection, DNSLongEntropyUniqueQueryHeuristicHasNormalNegativeCase){
  netsentry::DetectionConfig config;config.min_packet_size=0;config.dns_tunnel_label_bytes=16;config.dns_tunnel_unique_names=3;config.suppression_us=0;
  netsentry::ParsedPacket packet;packet.protocol=17;packet.length=70;packet.src="192.0.2.10";packet.dst="192.0.2.53";packet.dns.present=true;std::vector<netsentry::Finding> findings;
  netsentry::DetectionEngine normal(config);packet.dns.query_name="api.example.com";for(unsigned i=0;i<4;++i){packet.timestamp_us+=1000;normal.evaluate(packet,findings);}EXPECT_FALSE(std::any_of(findings.begin(),findings.end(),[](const auto& f){return f.rule=="dns_tunnel_heuristic";}));
  netsentry::DetectionEngine heuristic(config);findings.clear();for(unsigned i=0;i<3;++i){packet.dns.query_name="abcdefghijklmnopqrstuvwxyz"+std::to_string(i)+".example.com";packet.timestamp_us+=1000;heuristic.evaluate(packet,findings);}EXPECT_TRUE(std::any_of(findings.begin(),findings.end(),[](const auto& f){return f.rule=="dns_tunnel_heuristic";}));
}
TEST(Reporting, JSONAndCSVFilesAreWritten){
  const auto stem="netsentry-gtest-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());const auto json=(std::filesystem::temp_directory_path()/(stem+".json")).string();const auto csv=(std::filesystem::temp_directory_path()/(stem+".csv")).string();netsentry::Stats stats;stats.packets=1;stats.bytes=54;netsentry::FlowSummary flow;flow.key={"192.0.2.1","198.51.100.1",1,80,6};flow.packets=1;flow.bytes=54;netsentry::write_json_report(json,stats,{flow},{},"test.pcap",1,1,1);netsentry::write_csv_report(csv,{flow});std::ifstream jf(json);std::string text((std::istreambuf_iterator<char>(jf)),{});EXPECT_NE(text.find("\"packets\":1"),std::string::npos);std::ifstream cf(csv);std::string header;std::getline(cf,header);EXPECT_NE(header.find("source,destination"),std::string::npos);std::filesystem::remove(json);std::filesystem::remove(csv);
}
