// Tests for the dissector, display filters, capture session (TCP analysis,
// detection linkage, follow stream) and capture writers.
#include "netsentry/capture.hpp"
#include "netsentry/dissect.hpp"
#include "netsentry/filter.hpp"
#include "netsentry/parsers.hpp"
#include "netsentry/session.hpp"
#include <gtest/gtest.h>
#include <chrono>
#include <cstdio>
#include <atomic>
#include <filesystem>
#include <thread>
#include <fstream>
#include <iterator>
#include <string>

using namespace netsentry;

namespace {
std::uint32_t ip(const char* text) {
  unsigned a, b, c, d;
  std::sscanf(text, "%u.%u.%u.%u", &a, &b, &c, &d);
  return (a << 24U) | (b << 16U) | (c << 8U) | d;
}
void put16(std::vector<std::uint8_t>& v, std::size_t at, std::uint16_t x) { v[at] = static_cast<std::uint8_t>(x >> 8U); v[at + 1] = static_cast<std::uint8_t>(x); }
void put32(std::vector<std::uint8_t>& v, std::size_t at, std::uint32_t x) { for (unsigned i = 0; i < 4; ++i) v[at + i] = static_cast<std::uint8_t>(x >> (24U - 8U * i)); }
std::uint16_t csum(const std::vector<std::uint8_t>& v, std::size_t from, std::size_t len, std::uint32_t sum = 0) {
  for (std::size_t i = 0; i + 1 < len; i += 2) sum += (static_cast<std::uint32_t>(v[from + i]) << 8U) | v[from + i + 1];
  if (len % 2) sum += static_cast<std::uint32_t>(v[from + len - 1]) << 8U;
  while (sum >> 16U) sum = (sum & 0xffffU) + (sum >> 16U);
  return static_cast<std::uint16_t>(~sum & 0xffffU);
}

// Ethernet + IPv4 + L4 with valid checksums.
std::vector<std::uint8_t> ipv4_frame(std::uint8_t proto, const char* src, const char* dst, const std::vector<std::uint8_t>& l4, std::size_t checksum_at) {
  std::vector<std::uint8_t> f(14 + 20 + l4.size());
  const std::uint8_t macs[12] = {0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01};
  std::copy(macs, macs + 12, f.begin());
  put16(f, 12, 0x0800);
  f[14] = 0x45;
  put16(f, 16, static_cast<std::uint16_t>(20 + l4.size()));
  put16(f, 18, 0x1234);
  put16(f, 20, 0x4000);
  f[22] = 64;
  f[23] = proto;
  put32(f, 26, ip(src));
  put32(f, 30, ip(dst));
  put16(f, 24, csum(f, 14, 20));
  std::copy(l4.begin(), l4.end(), f.begin() + 34);
  if (checksum_at != SIZE_MAX) {
    std::uint32_t pseudo = (ip(src) >> 16U) + (ip(src) & 0xffffU) + (ip(dst) >> 16U) + (ip(dst) & 0xffffU) + proto + static_cast<std::uint32_t>(l4.size());
    put16(f, 34 + checksum_at, csum(f, 34, l4.size(), pseudo));
  }
  return f;
}

std::vector<std::uint8_t> tcp(const char* src, const char* dst, std::uint16_t sport, std::uint16_t dport, std::uint32_t seq, std::uint32_t ack,
                              std::uint8_t flags, std::uint16_t win = 64240, const std::string& payload = {}, std::vector<std::uint8_t> options = {}) {
  while (options.size() % 4) options.push_back(1);
  std::vector<std::uint8_t> s(20 + options.size() + payload.size());
  put16(s, 0, sport);
  put16(s, 2, dport);
  put32(s, 4, seq);
  put32(s, 8, ack);
  s[12] = static_cast<std::uint8_t>(((20 + options.size()) / 4) << 4U);
  s[13] = flags;
  put16(s, 14, win);
  std::copy(options.begin(), options.end(), s.begin() + 20);
  std::copy(payload.begin(), payload.end(), s.begin() + 20 + static_cast<std::ptrdiff_t>(options.size()));
  return ipv4_frame(6, src, dst, s, 16);
}

std::vector<std::uint8_t> udp(const char* src, const char* dst, std::uint16_t sport, std::uint16_t dport, const std::vector<std::uint8_t>& payload) {
  std::vector<std::uint8_t> s(8 + payload.size());
  put16(s, 0, sport);
  put16(s, 2, dport);
  put16(s, 4, static_cast<std::uint16_t>(s.size()));
  std::copy(payload.begin(), payload.end(), s.begin() + 8);
  return ipv4_frame(17, src, dst, s, 6);
}

PacketRecord record(std::vector<std::uint8_t> bytes, std::uint64_t ts) {
  PacketRecord r;
  r.original_length = static_cast<std::uint32_t>(bytes.size());
  r.bytes = std::move(bytes);
  r.timestamp_us = ts;
  r.link_type = 1;
  return r;
}

Dissection run(const std::vector<std::uint8_t>& f, bool tree = true) {
  FrameContext ctx;
  ctx.number = 1;
  return dissect(f.data(), f.size(), static_cast<std::uint32_t>(f.size()), 1, 0, tree, &ctx);
}

bool match(const std::string& expr, const std::vector<std::uint8_t>& f) {
  std::string error;
  const auto filter = DisplayFilter::compile(expr, &error);
  EXPECT_TRUE(filter.valid()) << expr << ": " << error;
  const auto d = run(f, false);
  return filter.matches(d, f.data(), f.size());
}

std::vector<std::uint8_t> dns_response() {
  std::vector<std::uint8_t> m = {0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
                                 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
                                 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 93, 184, 216, 34};
  return udp("10.0.0.53", "10.0.0.5", 53, 40000, m);
}

std::vector<std::uint8_t> client_hello(const std::string& sni) {
  std::vector<std::uint8_t> ext_sni;
  const auto n = static_cast<std::uint16_t>(sni.size());
  auto push16 = [](std::vector<std::uint8_t>& v, std::uint16_t x) { v.push_back(static_cast<std::uint8_t>(x >> 8U)); v.push_back(static_cast<std::uint8_t>(x)); };
  push16(ext_sni, 0);
  push16(ext_sni, static_cast<std::uint16_t>(n + 5));
  push16(ext_sni, static_cast<std::uint16_t>(n + 3));
  ext_sni.push_back(0);
  push16(ext_sni, n);
  ext_sni.insert(ext_sni.end(), sni.begin(), sni.end());
  // supported_groups: GREASE + x25519 + secp256r1
  std::vector<std::uint8_t> groups = {0, 10, 0, 8, 0, 6, 0x0a, 0x0a, 0, 29, 0, 23};
  std::vector<std::uint8_t> formats = {0, 11, 0, 2, 1, 0};
  std::vector<std::uint8_t> exts;
  exts.insert(exts.end(), ext_sni.begin(), ext_sni.end());
  exts.insert(exts.end(), groups.begin(), groups.end());
  exts.insert(exts.end(), formats.begin(), formats.end());
  std::vector<std::uint8_t> body = {0x03, 0x03};
  body.insert(body.end(), 32, 0xab);
  body.push_back(0);                                  // session id
  body.insert(body.end(), {0, 6, 0x1a, 0x1a, 0x13, 0x01, 0xc0, 0x2f});  // GREASE + 2 suites
  body.insert(body.end(), {1, 0});                    // compression
  push16(body, static_cast<std::uint16_t>(exts.size()));
  body.insert(body.end(), exts.begin(), exts.end());
  std::vector<std::uint8_t> hs = {1, 0, static_cast<std::uint8_t>(body.size() >> 8U), static_cast<std::uint8_t>(body.size())};
  hs.insert(hs.end(), body.begin(), body.end());
  std::vector<std::uint8_t> rec = {22, 3, 1, static_cast<std::uint8_t>(hs.size() >> 8U), static_cast<std::uint8_t>(hs.size())};
  rec.insert(rec.end(), hs.begin(), hs.end());
  return rec;
}
}  // namespace

TEST(Md5, KnownVectors) {
  EXPECT_EQ(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
  EXPECT_EQ(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
  EXPECT_EQ(md5_hex("The quick brown fox jumps over the lazy dog"), "9e107d9d372bb6826bd81d3542a419d6");
}

TEST(Dissector, TcpSynWithOptionsAndChecksums) {
  const auto f = tcp("192.168.1.10", "93.184.216.34", 51000, 443, 1000, 0, 0x02, 64240, {}, {2, 4, 0x05, 0xb4, 3, 3, 7, 4, 2});
  const auto d = run(f);
  EXPECT_EQ(d.protocol, "TCP");
  EXPECT_EQ(d.src, "192.168.1.10");
  EXPECT_EQ(d.dst, "93.184.216.34");
  EXPECT_NE(d.info.find("51000 → 443 [SYN]"), std::string::npos) << d.info;
  EXPECT_NE(d.info.find("MSS=1460"), std::string::npos) << d.info;
  EXPECT_NE(d.info.find("WS=128"), std::string::npos) << d.info;
  EXPECT_FALSE(d.malformed);
  EXPECT_EQ(d.meta.window_scale, 7);
  EXPECT_TRUE(match("ip.checksum.status == \"good\" && tcp.checksum.status == \"good\"", f));
  EXPECT_TRUE(match("tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.options.mss_val == 1460", f));
  EXPECT_EQ(d.layers, "frame:eth:ip:tcp");
  EXPECT_FALSE(d.tree.empty());
  EXPECT_NE(d.insight.find("step 1 of the 3-way handshake"), std::string::npos);
}

TEST(Dissector, DetectsBadChecksumsButToleratesOffload) {
  auto f = tcp("10.0.0.1", "10.0.0.2", 1234, 80, 1, 0, 0x02);
  f[34 + 16] ^= 0x55;
  const auto bad = run(f);
  EXPECT_TRUE(bad.meta.bad_checksum);
  EXPECT_EQ(bad.max_expert, Severity::error);
  EXPECT_TRUE(match("tcp.checksum.status == \"bad\"", f));
  // Offloaded checksum: the folded pseudo-header sum, as Linux writes for local traffic.
  auto off = tcp("10.0.0.1", "10.0.0.2", 1234, 80, 1, 0, 0x02);
  std::uint32_t pseudo = (ip("10.0.0.1") >> 16U) + (ip("10.0.0.1") & 0xffffU) + (ip("10.0.0.2") >> 16U) + (ip("10.0.0.2") & 0xffffU) + 6 + 20;
  while (pseudo >> 16U) pseudo = (pseudo & 0xffffU) + (pseudo >> 16U);
  put16(off, 34 + 16, static_cast<std::uint16_t>(pseudo));
  EXPECT_FALSE(run(off).meta.bad_checksum);
  EXPECT_TRUE(match("tcp.checksum.status == \"unverified\"", off));
}

TEST(Dissector, DnsResponseAnswersAndPassiveNames) {
  const auto f = dns_response();
  const auto d = run(f);
  EXPECT_EQ(d.protocol, "DNS");
  EXPECT_NE(d.info.find("Standard query response 0x1234 A example.com A 93.184.216.34"), std::string::npos) << d.info;
  ASSERT_EQ(d.meta.learned_names.size(), 1U);
  EXPECT_EQ(d.meta.learned_names[0].first, "93.184.216.34");
  EXPECT_EQ(d.meta.learned_names[0].second, "example.com");
  EXPECT_TRUE(match("dns.a == 93.184.216.34 && dns.qry.name == \"example.com\" && dns.flags.response == 1", f));
  EXPECT_TRUE(match("udp.checksum.status == \"good\"", f));
}

TEST(Dissector, DnsCompressionLoopIsMalformedNotHang) {
  std::vector<std::uint8_t> m = {0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1};
  const auto d = run(udp("10.0.0.53", "10.0.0.5", 53, 4000, m));
  EXPECT_TRUE(d.malformed);
}

TEST(Dissector, TlsClientHelloSniAndJa3) {
  const auto hello = client_hello("example.com");
  const auto f = tcp("10.0.0.5", "93.184.216.34", 50000, 443, 1, 1, 0x18, 502, std::string(hello.begin(), hello.end()));
  const auto d = run(f);
  EXPECT_EQ(d.protocol, "TLSv1.2");
  EXPECT_NE(d.info.find("Client Hello (SNI=example.com)"), std::string::npos) << d.info;
  // JA3 ignores GREASE values: version,ciphers,extensions,groups,formats
  const std::string ja3 = "771,4865-49199,0-10-11,29-23,0";
  EXPECT_EQ(d.meta.ja3, md5_hex(ja3));
  EXPECT_TRUE(match("tls.handshake.extensions_server_name == \"example.com\"", f));
  EXPECT_TRUE(match("tls.handshake.ja3_full == \"" + ja3 + "\"", f));
  EXPECT_TRUE(match("tls.sni contains \"example\"", f));
}

TEST(Dissector, HttpRequestAndCleartextCredentials) {
  const std::string req = "GET /admin HTTP/1.1\r\nHost: intranet.local\r\nUser-Agent: curl/8\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n";
  const auto f = tcp("10.0.0.5", "10.0.0.80", 50001, 80, 1, 1, 0x18, 502, req);
  const auto d = run(f);
  EXPECT_EQ(d.protocol, "HTTP");
  EXPECT_EQ(d.info, "GET /admin HTTP/1.1");
  EXPECT_EQ(d.meta.http_host, "intranet.local");
  bool cred = false;
  for (const auto& e : d.expert) cred |= e.group == "Security" && e.severity == Severity::warn;
  EXPECT_TRUE(cred);
  EXPECT_TRUE(match("http.request.method == \"GET\" && http.host == \"intranet.local\"", f));
  EXPECT_TRUE(match("frame contains \"Basic\"", f));
  EXPECT_TRUE(match("http.user_agent matches \"^CURL\"", f));  // case-insensitive regex
}

TEST(Dissector, ArpAndTruncatedFrames) {
  std::vector<std::uint8_t> arp = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 8, 6,
                                   0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2};
  const auto d = run(arp);
  EXPECT_EQ(d.protocol, "ARP");
  EXPECT_EQ(d.info, "Who has 192.0.2.2? Tell 192.0.2.1");
  EXPECT_EQ(d.dst, "Broadcast");
  std::vector<std::uint8_t> shortf(arp.begin(), arp.begin() + 10);
  EXPECT_TRUE(run(shortf).malformed);
  // Snaplen-truncated TCP is not malformed and checksums are unverified.
  auto f = tcp("10.0.0.1", "10.0.0.2", 1, 2, 1, 1, 0x18, 100, std::string(200, 'x'));
  const auto wire = static_cast<std::uint32_t>(f.size());
  f.resize(80);
  const auto t = dissect(f.data(), f.size(), wire, 1, 0, true);
  EXPECT_FALSE(t.malformed);
  EXPECT_FALSE(t.meta.bad_checksum);
}

TEST(DisplayFilter, SyntaxErrorsAreReported) {
  std::string error;
  EXPECT_FALSE(DisplayFilter::compile("foo.bar == 1", &error).valid());
  EXPECT_NE(error.find("neither a field nor a protocol"), std::string::npos);
  EXPECT_FALSE(DisplayFilter::compile("http.host == \"abc", &error).valid());
  EXPECT_FALSE(DisplayFilter::compile("(tcp", &error).valid());
  EXPECT_FALSE(DisplayFilter::compile("ip.src == 300.1.1.1", &error).valid());
  EXPECT_FALSE(DisplayFilter::compile("tcp > 3", &error).valid());
  EXPECT_FALSE(DisplayFilter::compile("http.host matches \"(\"", &error).valid());
  EXPECT_TRUE(DisplayFilter::compile("", &error).valid());
  EXPECT_TRUE(DisplayFilter::compile("", &error).empty());
}

TEST(DisplayFilter, SemanticsMatchWireshark) {
  const auto f = tcp("10.1.2.3", "192.168.1.9", 51000, 443, 1, 1, 0x10);
  EXPECT_TRUE(match("tcp", f));
  EXPECT_FALSE(match("udp", f));
  EXPECT_TRUE(match("ip.addr == 10.0.0.0/8", f));
  EXPECT_TRUE(match("ip.src == 10.1.2.3 and ip.dst eq 192.168.1.9", f));
  EXPECT_TRUE(match("tcp.port in {80 443 8000..8080}", f));
  EXPECT_FALSE(match("tcp.port in {80 8000..8080}", f));
  EXPECT_TRUE(match("tcp.dstport >= 400 && tcp.dstport < 500", f));
  EXPECT_FALSE(match("ip.addr != 10.1.2.3", f));  // != means "no address equals"
  EXPECT_TRUE(match("!(ip.addr == 1.1.1.1)", f));
  EXPECT_TRUE(match("tcp.flags.syn == 1 || tcp.flags.ack == 1 && tcp.port == 443", f));  // and binds tighter
  EXPECT_FALSE(match("not tcp or udp", f));
  EXPECT_TRUE(match("eth.src == 02:00:00:00:00:01", f));
  EXPECT_TRUE(match("eth.addr == 02-00-00-00-00-02", f));
  EXPECT_TRUE(match("frame.len == 54 && frame.number == 1", f));
  EXPECT_TRUE(match("tcp.flags == 0x10", f));
}

TEST(DisplayFilter, CompletionsIncludeFields) {
  const auto c = filter_completions("tcp.analysis.re");
  ASSERT_FALSE(c.empty());
  EXPECT_EQ(c.front().name, "tcp.analysis.retransmission");
}

TEST(CaptureSession, TcpSequenceAnalysis) {
  CaptureSession s;
  const char* C = "10.0.0.5";
  const char* S = "10.0.0.80";
  std::uint64_t t = 1000000;
  const std::vector<std::uint8_t> ws = {3, 3, 7};
  s.add(record(tcp(C, S, 50000, 80, 1000, 0, 0x02, 64240, {}, ws), t));            // 1 SYN
  s.add(record(tcp(S, C, 80, 50000, 5000, 1001, 0x12, 65160, {}, ws), t += 20000)); // 2 SYN-ACK
  s.add(record(tcp(C, S, 50000, 80, 1001, 5001, 0x10, 502), t += 20000));          // 3 ACK
  s.add(record(tcp(C, S, 50000, 80, 1001, 5001, 0x18, 502, "GET / HTTP/1.1\r\n\r\n"), t += 1000));  // 4 request
  s.add(record(tcp(S, C, 80, 50000, 5001, 1019, 0x10, 509), t += 15000));          // 5 ACK (RTT 15ms)
  s.add(record(tcp(S, C, 80, 50000, 5001, 1019, 0x18, 509, std::string(100, 'a')), t += 1000));  // 6 data 1..100
  s.add(record(tcp(S, C, 80, 50000, 5201, 1019, 0x18, 509, std::string(100, 'c')), t += 1000));  // 7 gap: 5101..5200 lost
  s.add(record(tcp(C, S, 50000, 80, 1019, 5101, 0x10, 502), t += 1000));          // 8 ACK 5101
  s.add(record(tcp(C, S, 50000, 80, 1019, 5101, 0x10, 502), t += 100));           // 9 dup ack #1
  s.add(record(tcp(C, S, 50000, 80, 1019, 5101, 0x10, 502), t += 100));           // 10 dup ack #2
  s.add(record(tcp(S, C, 80, 50000, 5101, 1019, 0x18, 509, std::string(100, 'b')), t += 1000));  // 11 fast retransmission
  s.add(record(tcp(S, C, 80, 50000, 5001, 1019, 0x18, 509, std::string(100, 'a')), t += 400000)); // 12 retransmission
  ASSERT_EQ(s.size(), 12U);
  EXPECT_EQ(s.entry(0).tcp.stream, 0U);
  EXPECT_EQ(s.entry(0).tcp.rel_seq, 0U);
  EXPECT_EQ(s.entry(2).tcp.rel_seq, 1U);
  EXPECT_EQ(s.entry(2).tcp.rel_ack, 1U);
  EXPECT_EQ(s.entry(3).tcp.payload, 18U);
  EXPECT_EQ(s.entry(4).tcp.acked_frame, 4U);
  EXPECT_EQ(s.entry(4).tcp.ack_rtt_us, 15000);
  EXPECT_EQ(s.entry(2).tcp.initial_rtt_us, 40000);
  EXPECT_EQ(s.entry(4).tcp.calculated_window, 509 << 7);
  EXPECT_TRUE(s.entry(6).tcp.flags & TcpAnalysis::lost_segment);
  EXPECT_TRUE(s.entry(8).tcp.flags & TcpAnalysis::duplicate_ack);
  EXPECT_EQ(s.entry(9).tcp.dup_ack_num, 2U);
  EXPECT_EQ(s.entry(9).tcp.dup_ack_of, 8U);
  EXPECT_TRUE(s.entry(10).tcp.flags & TcpAnalysis::fast_retransmission) << s.entry(10).tcp.flags;
  EXPECT_TRUE(s.entry(11).tcp.flags & (TcpAnalysis::retransmission | TcpAnalysis::spurious_retransmission));
  EXPECT_NE(s.entry(8).info.find("[TCP Dup ACK 8#1]"), std::string::npos) << s.entry(8).info;
  EXPECT_EQ(s.entry(8).color_rule, 1);  // Bad TCP
  std::string error;
  const auto filter = DisplayFilter::compile("tcp.analysis.duplicate_ack_num == 2 && tcp.stream == 0", &error);
  EXPECT_TRUE(s.matches(9, filter));
  EXPECT_FALSE(s.matches(8, filter));
  // Follow stream: out-of-order data waits for the retransmission that fills
  // the gap, and retransmitted data is delivered once.
  const auto follow = s.follow_tcp(0);
  EXPECT_EQ(follow.client, "10.0.0.5:50000");
  EXPECT_EQ(follow.server, "10.0.0.80:80");
  std::string server;
  for (const auto& seg : follow.segments) if (!seg.from_client) server += seg.data;
  EXPECT_EQ(server, std::string(100, 'a') + std::string(100, 'b') + std::string(100, 'c'));
  EXPECT_EQ(follow.server_bytes, 300U);
  const auto totals = s.totals();
  EXPECT_EQ(totals.packets, 12U);
  EXPECT_GE(totals.tcp_problems, 4U);
  const auto conversations = s.conversations();
  ASSERT_EQ(conversations.size(), 1U);
  EXPECT_EQ(conversations[0].packets_ab + conversations[0].packets_ba, 12U);
}

TEST(CaptureSession, LinksFindingsToFramesAndColoring) {
  CaptureSession s;
  std::uint64_t t = 1000000;
  for (std::uint16_t port = 1; port <= 25; ++port) s.add(record(tcp("10.9.9.9", "10.0.0.1", 40000, port, 7, 0, 0x02), t += 1000));
  ASSERT_GE(s.alert_count(), 1U);
  const auto alerts = s.alerts();
  EXPECT_EQ(alerts.front().finding.rule, "tcp_port_sweep");
  const auto frame = alerts.front().frame;
  EXPECT_EQ(s.entry(frame - 1).color_rule, 0);  // NetSentry Threat
  std::string error;
  EXPECT_TRUE(s.matches(frame - 1, DisplayFilter::compile("netsentry.alert.rule == \"tcp_port_sweep\"", &error)));
  const auto eps = s.endpoints();
  ASSERT_FALSE(eps.empty());
  EXPECT_EQ(eps.front().address, "10.9.9.9");
  EXPECT_GT(eps.front().risk, 0U);
  // Passive naming
  s.add(record(dns_response(), t += 1000));
  EXPECT_EQ(s.resolve("93.184.216.34"), "example.com");
  const auto tree = s.dissect(frame - 1, true);
  EXPECT_EQ(tree.tree.at(1).label.rfind("NetSentry Threat Detection", 0), 0U);
}

TEST(CaptureWriters, PcapngRoundTrip) {
  const auto path = (std::filesystem::temp_directory_path() / ("netsentry-writer-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".pcapng")).string();
  const auto a = tcp("10.0.0.1", "10.0.0.2", 1, 2, 3, 4, 0x18, 10, "hello");
  const auto b = dns_response();
  {
    PcapngWriter w(path);
    ASSERT_TRUE(w.ok());
    EXPECT_TRUE(w.write(a.data(), static_cast<std::uint32_t>(a.size()), static_cast<std::uint32_t>(a.size()), 1, 1700000000123456ULL));
    EXPECT_TRUE(w.write(b.data(), static_cast<std::uint32_t>(b.size()), 1500, 1, 1700000001000001ULL));
    EXPECT_TRUE(w.close());
  }
  CaptureReader r(path);
  ASSERT_TRUE(r.error().empty()) << r.error();
  EXPECT_EQ(r.format(), "pcapng");
  PacketRecord rec;
  ASSERT_TRUE(r.next(rec));
  EXPECT_EQ(rec.bytes, a);
  EXPECT_EQ(rec.timestamp_us, 1700000000123456ULL);
  ASSERT_TRUE(r.next(rec));
  EXPECT_EQ(rec.bytes, b);
  EXPECT_EQ(rec.original_length, 1500U);
  EXPECT_FALSE(r.next(rec));
  EXPECT_TRUE(r.error().empty());
  std::filesystem::remove(path);
}

TEST(CaptureFilters, ValidationReportsErrors) {
  if (!live_capture_available()) GTEST_SKIP() << "libpcap not built in";
  EXPECT_EQ(validate_capture_filter("tcp port 80 or udp"), "");
  EXPECT_NE(validate_capture_filter("tcp port banana"), "");
}

TEST(LegacyDnsDecoder, CompressionPointersAreRelativeToMessage) {
  // 42 bytes of link/IP/UDP headers precede the DNS message, as in a real frame.
  std::vector<std::uint8_t> b(42, 0);
  const std::vector<std::uint8_t> msg{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
                                      7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
                                      0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 93, 184, 216, 34};
  b.insert(b.end(), msg.begin(), msg.end());
  DnsMetadata info;
  std::string error;
  ASSERT_TRUE(decode_dns(b, 42, msg.size(), info, error)) << error;
  EXPECT_EQ(info.query_name, "example.com");
  EXPECT_EQ(info.answer_count, 1U);
  // A pointer into the bytes before the message must still be rejected.
  std::vector<std::uint8_t> bad(b);
  bad[42 + 29] = 0xc0;
  bad[42 + 30] = 0x40;  // offset 64: beyond the question, not a backwards label
  EXPECT_FALSE(decode_dns(bad, 42, msg.size(), info, error));
}

TEST(Detection, ServiceRepliesAreNotUdpPortSweeps) {
  CaptureSession s;
  std::uint64_t t = 1000000;
  const std::vector<std::uint8_t> payload(24, 0);
  // A DNS server answering 40 clients' lookups, each to a fresh ephemeral port.
  for (std::uint16_t i = 0; i < 40; ++i) s.add(record(udp("10.0.0.53", "10.0.0.7", 53, static_cast<std::uint16_t>(40000 + i), payload), t += 1000));
  for (const auto& a : s.alerts()) EXPECT_NE(a.finding.rule, "udp_port_sweep") << "false positive on DNS replies";
  // A host probing 40 UDP service ports is still reported.
  for (std::uint16_t port = 1; port <= 40; ++port) s.add(record(udp("10.9.9.9", "10.0.0.7", 51000, port, payload), t += 1000));
  bool found = false;
  for (const auto& a : s.alerts()) found = found || (a.finding.rule == "udp_port_sweep" && a.finding.src == "10.9.9.9");
  EXPECT_TRUE(found);
}

TEST(CaptureSession, FollowStreamLabelsUnrecoveredGaps) {
  CaptureSession s;
  const char* C = "10.0.0.5";
  const char* S = "10.0.0.80";
  std::uint64_t t = 1000000;
  s.add(record(tcp(C, S, 50001, 80, 1000, 0, 0x02, 64240), t));
  s.add(record(tcp(S, C, 80, 50001, 5000, 1001, 0x12, 65160), t += 20000));
  s.add(record(tcp(C, S, 50001, 80, 1001, 5001, 0x10, 502), t += 20000));
  s.add(record(tcp(S, C, 80, 50001, 5001, 1001, 0x18, 509, std::string(100, 'a')), t += 1000));
  s.add(record(tcp(S, C, 80, 50001, 5201, 1001, 0x18, 509, std::string(100, 'c')), t += 1000));  // 5101..5200 never seen
  s.add(record(tcp(C, S, 50001, 80, 1001, 5101, 0x10, 502), t += 1000));
  const auto follow = s.follow_tcp(0);
  std::string server;
  for (const auto& seg : follow.segments) if (!seg.from_client) server += seg.data;
  EXPECT_EQ(server, std::string(100, 'a') + "[100 bytes missing in capture]" + std::string(100, 'c'));
  EXPECT_EQ(follow.server_bytes, 200U);
}

TEST(CaptureSession, ConversationAddressAIsTheInitiator) {
  CaptureSession s;
  // Scanner on a high port probes a low service port: A must be the scanner.
  s.add(record(tcp("10.9.9.9", "10.0.0.1", 61000, 22, 7, 0, 0x02), 1000000));
  s.add(record(tcp("10.0.0.1", "10.9.9.9", 22, 61000, 9, 8, 0x12), 1000100));
  const auto c = s.conversations();
  ASSERT_EQ(c.size(), 1U);
  EXPECT_EQ(c[0].a, "10.9.9.9");
  EXPECT_EQ(c[0].port_a, 61000);
  EXPECT_EQ(c[0].packets_ab, 1U);
  EXPECT_EQ(c[0].packets_ba, 1U);
}

namespace {
std::vector<std::uint8_t> arp_reply(std::uint8_t mac_last, const std::uint8_t (&sender_ip)[4]) {
  std::vector<std::uint8_t> f = {0, 0, 0, 0, 0, 0x20, 2, 0, 0, 0, 0, mac_last, 8, 6, 0, 1, 8, 0, 6, 4, 0, 2,
                                 2, 0, 0, 0, 0, mac_last, sender_ip[0], sender_ip[1], sender_ip[2], sender_ip[3],
                                 0, 0, 0, 0, 0, 0x20, 10, 0, 0, 20};
  f.resize(60, 0);
  return f;
}
}  // namespace

TEST(CaptureSession, ArpSpoofRiskGoesToTheClaimingHost) {
  CaptureSession s;
  const std::uint8_t gateway[4] = {10, 0, 0, 1};
  s.add(record(arp_reply(0x01, gateway), 1000000));            // genuine gateway 02:..:01
  // Attacker 10.0.0.66 (MAC 02:..:66) talks IP, then claims the gateway address.
  auto ipf = tcp("10.0.0.66", "10.0.0.20", 40000, 80, 1, 0, 0x02);
  ipf[11] = 0x66;
  s.add(record(ipf, 2000000));
  s.add(record(arp_reply(0x66, gateway), 3000000));
  bool found = false;
  for (const auto& a : s.alerts()) found = found || a.finding.rule == "arp_ip_mac_change";
  ASSERT_TRUE(found);
  for (const auto& e : s.endpoints()) {
    if (e.address == "10.0.0.66") {
      EXPECT_GE(e.risk, 35U) << "attacker should carry the ARP finding";
    }
    if (e.address == "10.0.0.1") {
      EXPECT_EQ(e.risk, 0U) << "the impersonated gateway is the victim";
    }
  }
}

TEST(CaptureSession, KeepAliveIsNotADuplicateAck) {
  CaptureSession s;
  const char* C = "10.0.0.5";
  const char* S = "10.0.0.80";
  std::uint64_t t = 1000000;
  s.add(record(tcp(C, S, 50002, 443, 1000, 0, 0x02, 64240), t));
  s.add(record(tcp(S, C, 443, 50002, 5000, 1001, 0x12, 65160), t += 20000));
  s.add(record(tcp(C, S, 50002, 443, 1001, 5001, 0x10, 502), t += 20000));
  s.add(record(tcp(S, C, 443, 50002, 5001, 1001, 0x10, 509), t += 1000));          // 4 pure ACK
  s.add(record(tcp(S, C, 443, 50002, 5000, 1001, 0x10, 509), t += 900000));        // 5 keep-alive (seq = next - 1)
  ASSERT_EQ(s.size(), 5U);
  EXPECT_TRUE(s.entry(4).tcp.flags & TcpAnalysis::keep_alive);
  EXPECT_FALSE(s.entry(4).tcp.flags & TcpAnalysis::duplicate_ack) << s.entry(4).info;
}

TEST(CaptureSession, ReportsIncludeSessionFindings) {
  CaptureSession s;
  std::uint64_t t = 1000000;
  for (std::uint16_t port = 1; port <= 25; ++port) s.add(record(tcp("10.9.9.9", "10.0.0.1", 40000, port, 7, 0, 0x02), t += 1000));
  const auto stem = (std::filesystem::temp_directory_path() / ("netsentry-session-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))).string();
  s.write_json_report(stem + ".json", "unit-test");
  s.write_csv_report(stem + ".csv");
  std::ifstream jf(stem + ".json");
  const std::string json((std::istreambuf_iterator<char>(jf)), {});
  EXPECT_NE(json.find("tcp_port_sweep"), std::string::npos);
  EXPECT_NE(json.find("\"packets\":25"), std::string::npos);
  std::ifstream cf(stem + ".csv");
  std::string header;
  std::getline(cf, header);
  EXPECT_NE(header.find("source,destination"), std::string::npos);
  std::filesystem::remove(stem + ".json");
  std::filesystem::remove(stem + ".csv");
}

TEST(CaptureSession, ConcurrentReadersSeeConsistentFrames) {
  // The GUI reads frames while the capture thread appends: readers must only
  // ever observe fully published entries.
  CaptureSession s;
  constexpr int kPackets = 6000;
  std::atomic<bool> done{false};
  std::thread writer([&] {
    std::uint64_t t = 1000000;
    for (int i = 0; i < kPackets; ++i) {
      const auto port = static_cast<std::uint16_t>(1 + i % 2000);
      if (i % 3 == 0) s.add(record(udp("10.0.0.7", "10.0.0.53", 40000, 53, std::vector<std::uint8_t>(20, 0)), t += 100));
      else s.add(record(tcp("10.9.9.9", "10.0.0.1", static_cast<std::uint16_t>(40000 + i % 7), port, 7, 0, 0x02), t += 100));
    }
    done = true;
  });
  std::size_t checked = 0;
  std::string error;
  const auto filter = DisplayFilter::compile("tcp.flags.syn == 1 || udp", &error);
  while (!done.load() || checked < s.size()) {
    const auto n = s.size();
    for (std::size_t i = checked; i < n; ++i) {
      const auto& e = s.entry(i);
      ASSERT_NE(e.data, nullptr);
      ASSERT_GT(e.captured, 0U);
      ASSERT_FALSE(e.protocol.empty());
      ASSERT_TRUE(s.matches(i, filter));
    }
    checked = n;
    (void)s.alerts();
    (void)s.conversations();
    (void)s.io_buckets();
    std::this_thread::sleep_for(std::chrono::milliseconds(2));  // the GUI polls on a timer
  }
  writer.join();
  EXPECT_EQ(s.size(), static_cast<std::size_t>(kPackets));
  EXPECT_EQ(checked, static_cast<std::size_t>(kPackets));
}
