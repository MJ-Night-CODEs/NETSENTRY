#include "netsentry/dissect.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <mutex>
#include <unordered_map>

namespace netsentry {
namespace {

// ---------------------------------------------------------------------------
// Field registry
// ---------------------------------------------------------------------------
#define NS_FIELDS(X) \
  X(P_FRAME, "frame", bytes, "Frame") \
  X(FRAME_NUMBER, "frame.number", unsigned_int, "Frame number") \
  X(FRAME_LEN, "frame.len", unsigned_int, "Frame length on the wire") \
  X(FRAME_CAP_LEN, "frame.cap_len", unsigned_int, "Frame length captured") \
  X(FRAME_TIME_REL, "frame.time_relative", real, "Seconds since the first frame") \
  X(FRAME_TIME_DELTA, "frame.time_delta", real, "Seconds since the previous captured frame") \
  X(FRAME_TIME_EPOCH, "frame.time_epoch", real, "Arrival time as UNIX epoch seconds") \
  X(FRAME_MARKED, "frame.marked", boolean, "Frame is marked") \
  X(FRAME_PROTOCOLS, "frame.protocols", text, "Protocols in frame") \
  X(P_ETH, "eth", protocol, "Ethernet") \
  X(ETH_DST, "eth.dst", mac, "Destination MAC") \
  X(ETH_SRC, "eth.src", mac, "Source MAC") \
  X(ETH_ADDR, "eth.addr", mac, "Source or destination MAC") \
  X(ETH_TYPE, "eth.type", unsigned_int, "EtherType") \
  X(P_SLL, "sll", protocol, "Linux cooked capture") \
  X(SLL_PKTTYPE, "sll.pkttype", unsigned_int, "Linux cooked packet type") \
  X(P_NULL, "null", protocol, "BSD loopback") \
  X(P_VLAN, "vlan", protocol, "802.1Q VLAN") \
  X(VLAN_ID, "vlan.id", unsigned_int, "VLAN identifier") \
  X(VLAN_PRIORITY, "vlan.priority", unsigned_int, "VLAN priority") \
  X(P_ARP, "arp", protocol, "Address Resolution Protocol") \
  X(ARP_OPCODE, "arp.opcode", unsigned_int, "ARP opcode") \
  X(ARP_SRC_HW, "arp.src.hw_mac", mac, "Sender MAC address") \
  X(ARP_SRC_IP, "arp.src.proto_ipv4", ipv4, "Sender IP address") \
  X(ARP_DST_HW, "arp.dst.hw_mac", mac, "Target MAC address") \
  X(ARP_DST_IP, "arp.dst.proto_ipv4", ipv4, "Target IP address") \
  X(ARP_GRATUITOUS, "arp.isgratuitous", boolean, "Gratuitous ARP") \
  X(P_IP, "ip", protocol, "Internet Protocol version 4") \
  X(IP_VERSION, "ip.version", unsigned_int, "IP version") \
  X(IP_HDR_LEN, "ip.hdr_len", unsigned_int, "IPv4 header length") \
  X(IP_DSCP, "ip.dsfield.dscp", unsigned_int, "Differentiated services code point") \
  X(IP_ECN, "ip.dsfield.ecn", unsigned_int, "Explicit congestion notification") \
  X(IP_LEN, "ip.len", unsigned_int, "IPv4 total length") \
  X(IP_ID, "ip.id", unsigned_int, "IPv4 identification") \
  X(IP_FLAGS_DF, "ip.flags.df", boolean, "Don't fragment") \
  X(IP_FLAGS_MF, "ip.flags.mf", boolean, "More fragments") \
  X(IP_FRAG_OFFSET, "ip.frag_offset", unsigned_int, "Fragment offset (bytes)") \
  X(IP_TTL, "ip.ttl", unsigned_int, "Time to live") \
  X(IP_PROTO, "ip.proto", unsigned_int, "IPv4 payload protocol") \
  X(IP_CHECKSUM, "ip.checksum", unsigned_int, "IPv4 header checksum") \
  X(IP_CHECKSUM_STATUS, "ip.checksum.status", text, "good, bad or unverified") \
  X(IP_SRC, "ip.src", ipv4, "Source IPv4 address") \
  X(IP_DST, "ip.dst", ipv4, "Destination IPv4 address") \
  X(IP_ADDR, "ip.addr", ipv4, "Source or destination IPv4 address") \
  X(P_IPV6, "ipv6", protocol, "Internet Protocol version 6") \
  X(IPV6_TCLASS, "ipv6.tclass", unsigned_int, "Traffic class") \
  X(IPV6_FLOW, "ipv6.flow", unsigned_int, "Flow label") \
  X(IPV6_PLEN, "ipv6.plen", unsigned_int, "Payload length") \
  X(IPV6_NXT, "ipv6.nxt", unsigned_int, "Next header") \
  X(IPV6_HLIM, "ipv6.hlim", unsigned_int, "Hop limit") \
  X(IPV6_SRC, "ipv6.src", ipv6, "Source IPv6 address") \
  X(IPV6_DST, "ipv6.dst", ipv6, "Destination IPv6 address") \
  X(IPV6_ADDR, "ipv6.addr", ipv6, "Source or destination IPv6 address") \
  X(P_ICMP, "icmp", protocol, "Internet Control Message Protocol") \
  X(ICMP_TYPE, "icmp.type", unsigned_int, "ICMP type") \
  X(ICMP_CODE, "icmp.code", unsigned_int, "ICMP code") \
  X(ICMP_IDENT, "icmp.ident", unsigned_int, "Echo identifier") \
  X(ICMP_SEQ, "icmp.seq", unsigned_int, "Echo sequence number") \
  X(ICMP_CHECKSUM_STATUS, "icmp.checksum.status", text, "good, bad or unverified") \
  X(P_ICMPV6, "icmpv6", protocol, "ICMP for IPv6") \
  X(ICMPV6_TYPE, "icmpv6.type", unsigned_int, "ICMPv6 type") \
  X(ICMPV6_CODE, "icmpv6.code", unsigned_int, "ICMPv6 code") \
  X(ICMPV6_ND_TARGET, "icmpv6.nd.ns.target_address", ipv6, "Neighbor discovery target") \
  X(P_IGMP, "igmp", protocol, "Internet Group Management Protocol") \
  X(IGMP_TYPE, "igmp.type", unsigned_int, "IGMP type") \
  X(P_TCP, "tcp", protocol, "Transmission Control Protocol") \
  X(TCP_SRCPORT, "tcp.srcport", unsigned_int, "TCP source port") \
  X(TCP_DSTPORT, "tcp.dstport", unsigned_int, "TCP destination port") \
  X(TCP_PORT, "tcp.port", unsigned_int, "TCP source or destination port") \
  X(TCP_STREAM, "tcp.stream", unsigned_int, "TCP conversation index") \
  X(TCP_LEN, "tcp.len", unsigned_int, "TCP segment payload length") \
  X(TCP_SEQ, "tcp.seq", unsigned_int, "Relative sequence number") \
  X(TCP_SEQ_RAW, "tcp.seq_raw", unsigned_int, "Raw sequence number") \
  X(TCP_NXTSEQ, "tcp.nxtseq", unsigned_int, "Next relative sequence number") \
  X(TCP_ACK, "tcp.ack", unsigned_int, "Relative acknowledgment number") \
  X(TCP_ACK_RAW, "tcp.ack_raw", unsigned_int, "Raw acknowledgment number") \
  X(TCP_HDR_LEN, "tcp.hdr_len", unsigned_int, "TCP header length") \
  X(TCP_FLAGS, "tcp.flags", unsigned_int, "TCP flags byte") \
  X(TCP_FLAGS_CWR, "tcp.flags.cwr", boolean, "Congestion window reduced") \
  X(TCP_FLAGS_ECE, "tcp.flags.ece", boolean, "ECN echo") \
  X(TCP_FLAGS_URG, "tcp.flags.urg", boolean, "Urgent") \
  X(TCP_FLAGS_ACK, "tcp.flags.ack", boolean, "Acknowledgment") \
  X(TCP_FLAGS_PUSH, "tcp.flags.push", boolean, "Push") \
  X(TCP_FLAGS_RESET, "tcp.flags.reset", boolean, "Reset") \
  X(TCP_FLAGS_SYN, "tcp.flags.syn", boolean, "Syn") \
  X(TCP_FLAGS_FIN, "tcp.flags.fin", boolean, "Fin") \
  X(TCP_WINDOW_SIZE_VALUE, "tcp.window_size_value", unsigned_int, "Advertised window (unscaled)") \
  X(TCP_WINDOW_SIZE, "tcp.window_size", unsigned_int, "Calculated window size") \
  X(TCP_CHECKSUM_STATUS, "tcp.checksum.status", text, "good, bad or unverified") \
  X(TCP_OPTION_MSS, "tcp.options.mss_val", unsigned_int, "Maximum segment size") \
  X(TCP_OPTION_WSCALE, "tcp.options.wscale.shift", unsigned_int, "Window scale shift") \
  X(TCP_OPTION_SACK_PERM, "tcp.options.sack_perm", protocol, "SACK permitted") \
  X(TCP_PAYLOAD, "tcp.payload", bytes, "TCP payload") \
  X(TCP_ANALYSIS_FLAGS, "tcp.analysis.flags", protocol, "Any TCP analysis problem") \
  X(TCP_AN_RETRANSMISSION, "tcp.analysis.retransmission", protocol, "Retransmission") \
  X(TCP_AN_FAST_RETRANSMISSION, "tcp.analysis.fast_retransmission", protocol, "Fast retransmission") \
  X(TCP_AN_SPURIOUS, "tcp.analysis.spurious_retransmission", protocol, "Spurious retransmission") \
  X(TCP_AN_OUT_OF_ORDER, "tcp.analysis.out_of_order", protocol, "Out-of-order segment") \
  X(TCP_AN_LOST_SEGMENT, "tcp.analysis.lost_segment", protocol, "Previous segment not captured") \
  X(TCP_AN_ACK_LOST, "tcp.analysis.ack_lost_segment", protocol, "ACKed segment that wasn't captured") \
  X(TCP_AN_DUPLICATE_ACK, "tcp.analysis.duplicate_ack", protocol, "Duplicate ACK") \
  X(TCP_AN_DUPACK_NUM, "tcp.analysis.duplicate_ack_num", unsigned_int, "Duplicate ACK count") \
  X(TCP_AN_DUPACK_FRAME, "tcp.analysis.duplicate_ack_frame", unsigned_int, "Original ACK frame") \
  X(TCP_AN_ZERO_WINDOW, "tcp.analysis.zero_window", protocol, "Zero window") \
  X(TCP_AN_ZERO_WINDOW_PROBE, "tcp.analysis.zero_window_probe", protocol, "Zero window probe") \
  X(TCP_AN_KEEP_ALIVE, "tcp.analysis.keep_alive", protocol, "Keep-alive") \
  X(TCP_AN_KEEP_ALIVE_ACK, "tcp.analysis.keep_alive_ack", protocol, "Keep-alive ACK") \
  X(TCP_AN_WINDOW_UPDATE, "tcp.analysis.window_update", protocol, "Window update") \
  X(TCP_AN_WINDOW_FULL, "tcp.analysis.window_full", protocol, "Window full") \
  X(TCP_AN_REUSED_PORTS, "tcp.analysis.reused_ports", protocol, "Port numbers reused") \
  X(TCP_AN_ACK_RTT, "tcp.analysis.ack_rtt", real, "Round-trip time to ACK this segment (s)") \
  X(TCP_AN_INITIAL_RTT, "tcp.analysis.initial_rtt", real, "Handshake round-trip time (s)") \
  X(TCP_AN_ACKS_FRAME, "tcp.analysis.acks_frame", unsigned_int, "Frame acknowledged") \
  X(P_UDP, "udp", protocol, "User Datagram Protocol") \
  X(UDP_SRCPORT, "udp.srcport", unsigned_int, "UDP source port") \
  X(UDP_DSTPORT, "udp.dstport", unsigned_int, "UDP destination port") \
  X(UDP_PORT, "udp.port", unsigned_int, "UDP source or destination port") \
  X(UDP_LENGTH, "udp.length", unsigned_int, "UDP length") \
  X(UDP_STREAM, "udp.stream", unsigned_int, "UDP conversation index") \
  X(UDP_CHECKSUM_STATUS, "udp.checksum.status", text, "good, bad or unverified") \
  X(UDP_PAYLOAD, "udp.payload", bytes, "UDP payload") \
  X(P_DNS, "dns", protocol, "Domain Name System") \
  X(P_MDNS, "mdns", protocol, "Multicast DNS") \
  X(P_LLMNR, "llmnr", protocol, "Link-local Multicast Name Resolution") \
  X(DNS_ID, "dns.id", unsigned_int, "Transaction ID") \
  X(DNS_RESPONSE, "dns.flags.response", boolean, "Message is a response") \
  X(DNS_OPCODE, "dns.flags.opcode", unsigned_int, "Opcode") \
  X(DNS_RCODE, "dns.flags.rcode", unsigned_int, "Reply code") \
  X(DNS_COUNT_QUERIES, "dns.count.queries", unsigned_int, "Questions") \
  X(DNS_COUNT_ANSWERS, "dns.count.answers", unsigned_int, "Answer RRs") \
  X(DNS_QRY_NAME, "dns.qry.name", text, "Query name") \
  X(DNS_QRY_TYPE, "dns.qry.type", unsigned_int, "Query type") \
  X(DNS_RESP_NAME, "dns.resp.name", text, "Answer owner name") \
  X(DNS_RESP_TTL, "dns.resp.ttl", unsigned_int, "Answer TTL") \
  X(DNS_A, "dns.a", ipv4, "Answer address (A)") \
  X(DNS_AAAA, "dns.aaaa", ipv6, "Answer address (AAAA)") \
  X(DNS_CNAME, "dns.cname", text, "Canonical name") \
  X(DNS_PTR, "dns.ptr.domain_name", text, "Pointer domain name") \
  X(DNS_MX, "dns.mx.mail_exchange", text, "Mail exchange") \
  X(DNS_NS, "dns.ns", text, "Name server") \
  X(DNS_TXT, "dns.txt", text, "Text record") \
  X(P_DHCP, "dhcp", protocol, "Dynamic Host Configuration Protocol") \
  X(DHCP_TYPE, "dhcp.option.dhcp", unsigned_int, "DHCP message type") \
  X(DHCP_ID, "dhcp.id", unsigned_int, "Transaction ID") \
  X(DHCP_HW_MAC, "dhcp.hw.mac_addr", mac, "Client MAC address") \
  X(DHCP_IP_CLIENT, "dhcp.ip.client", ipv4, "Client IP address") \
  X(DHCP_IP_YOUR, "dhcp.ip.your", ipv4, "Your (client) IP address") \
  X(DHCP_REQUESTED_IP, "dhcp.option.requested_ip_address", ipv4, "Requested IP address") \
  X(DHCP_SERVER_ID, "dhcp.option.dhcp_server_id", ipv4, "DHCP server identifier") \
  X(DHCP_HOSTNAME, "dhcp.option.hostname", text, "Host name") \
  X(DHCP_VENDOR_CLASS, "dhcp.option.vendor_class_id", text, "Vendor class identifier") \
  X(DHCP_LEASE, "dhcp.option.ip_address_lease_time", unsigned_int, "Lease time (s)") \
  X(P_TLS, "tls", protocol, "Transport Layer Security") \
  X(TLS_RECORD_TYPE, "tls.record.content_type", unsigned_int, "Record content type") \
  X(TLS_RECORD_VERSION, "tls.record.version", unsigned_int, "Record version") \
  X(TLS_HS_TYPE, "tls.handshake.type", unsigned_int, "Handshake type") \
  X(TLS_HS_VERSION, "tls.handshake.version", unsigned_int, "Handshake version") \
  X(TLS_SNI, "tls.handshake.extensions_server_name", text, "Server Name Indication") \
  X(TLS_ALPN, "tls.handshake.extensions_alpn_str", text, "ALPN protocol") \
  X(TLS_SUPPORTED_VERSION, "tls.handshake.extensions.supported_version", unsigned_int, "Supported version") \
  X(TLS_CIPHERSUITE, "tls.handshake.ciphersuite", unsigned_int, "Selected cipher suite") \
  X(TLS_JA3, "tls.handshake.ja3", text, "JA3 client fingerprint (MD5)") \
  X(TLS_JA3_FULL, "tls.handshake.ja3_full", text, "JA3 client fingerprint string") \
  X(TLS_JA3S, "tls.handshake.ja3s", text, "JA3S server fingerprint (MD5)") \
  X(TLS_ALERT_DESC, "tls.alert_message.desc", unsigned_int, "Alert description") \
  X(P_HTTP, "http", protocol, "Hypertext Transfer Protocol") \
  X(HTTP_REQUEST, "http.request", protocol, "HTTP request") \
  X(HTTP_RESPONSE, "http.response", protocol, "HTTP response") \
  X(HTTP_METHOD, "http.request.method", text, "Request method") \
  X(HTTP_URI, "http.request.uri", text, "Request URI") \
  X(HTTP_VERSION, "http.request.version", text, "HTTP version") \
  X(HTTP_HOST, "http.host", text, "Host header") \
  X(HTTP_USER_AGENT, "http.user_agent", text, "User-Agent header") \
  X(HTTP_AUTHORIZATION, "http.authorization", text, "Authorization header") \
  X(HTTP_CODE, "http.response.code", unsigned_int, "Status code") \
  X(HTTP_PHRASE, "http.response.phrase", text, "Status phrase") \
  X(HTTP_CONTENT_TYPE, "http.content_type", text, "Content-Type header") \
  X(HTTP_SERVER, "http.server", text, "Server header") \
  X(P_SSDP, "ssdp", protocol, "Simple Service Discovery Protocol") \
  X(P_SSH, "ssh", protocol, "Secure Shell") \
  X(SSH_PROTOCOL, "ssh.protocol", text, "SSH identification banner") \
  X(P_QUIC, "quic", protocol, "QUIC") \
  X(QUIC_VERSION, "quic.version", unsigned_int, "QUIC version") \
  X(QUIC_LONG_TYPE, "quic.long.packet_type", unsigned_int, "Long header packet type") \
  X(P_NTP, "ntp", protocol, "Network Time Protocol") \
  X(NTP_MODE, "ntp.flags.mode", unsigned_int, "NTP mode") \
  X(NTP_STRATUM, "ntp.stratum", unsigned_int, "Stratum") \
  X(P_DATA, "data", protocol, "Undissected payload") \
  X(DATA_LEN, "data.len", unsigned_int, "Payload length") \
  X(P_NETSENTRY, "netsentry", protocol, "NetSentry annotations") \
  X(NS_ALERT, "netsentry.alert", protocol, "Frame triggered a NetSentry finding") \
  X(NS_ALERT_RULE, "netsentry.alert.rule", text, "Finding rule identifier") \
  X(NS_ALERT_SEVERITY, "netsentry.alert.severity", text, "Finding severity") \
  X(P_EXPERT, "_ws.expert", protocol, "Expert information present") \
  X(EXPERT_SEVERITY, "_ws.expert.severity", text, "Highest expert severity: chat, note, warn, error") \
  X(EXPERT_GROUP, "_ws.expert.group", text, "Expert group") \
  X(EXPERT_MESSAGE, "_ws.expert.message", text, "Expert message") \
  X(P_MALFORMED, "_ws.malformed", protocol, "Malformed packet")

enum F : std::uint16_t {
#define NS_ENUM(id, name, kind, desc) id,
  NS_FIELDS(NS_ENUM)
#undef NS_ENUM
  F_COUNT
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
#if defined(__GNUC__)
__attribute__((format(printf, 1, 2)))
#endif
std::string fmt(const char* format, ...) {
  char buffer[512];
  va_list args;
  va_start(args, format);
  const int n = std::vsnprintf(buffer, sizeof(buffer), format, args);
  va_end(args);
  if (n < 0) return {};
  return std::string(buffer, std::min<std::size_t>(static_cast<std::size_t>(n), sizeof(buffer) - 1));
}

std::string ipv4_text(std::uint32_t a) {
  return std::to_string((a >> 24U) & 255U) + "." + std::to_string((a >> 16U) & 255U) + "." +
         std::to_string((a >> 8U) & 255U) + "." + std::to_string(a & 255U);
}

std::string printable(const std::uint8_t* p, std::size_t n, std::size_t limit = 200) {
  std::string out;
  for (std::size_t i = 0; i < n && i < limit; ++i) {
    const char c = static_cast<char>(p[i]);
    out += (p[i] >= 0x20 && p[i] < 0x7f) ? c : '.';
  }
  if (n > limit) out += "...";
  return out;
}

std::uint32_t sum16(const std::uint8_t* p, std::size_t n, std::uint32_t sum = 0) {
  std::size_t i = 0;
  for (; i + 1 < n; i += 2) sum += (static_cast<std::uint32_t>(p[i]) << 8U) | p[i + 1];
  if (i < n) sum += static_cast<std::uint32_t>(p[i]) << 8U;
  return sum;
}
std::uint16_t fold(std::uint32_t sum) {
  while (sum >> 16U) sum = (sum & 0xffffU) + (sum >> 16U);
  return static_cast<std::uint16_t>(sum);
}

struct L3 {
  bool v6{false};
  const std::uint8_t* src{nullptr};
  const std::uint8_t* dst{nullptr};
  std::uint8_t proto{0};
};

std::uint32_t pseudo_sum(const L3& l3, std::size_t length) {
  std::uint32_t s = 0;
  if (l3.v6) {
    s = sum16(l3.src, 16, s);
    s = sum16(l3.dst, 16, s);
    s += static_cast<std::uint32_t>(length >> 16U) + static_cast<std::uint32_t>(length & 0xffffU);
    s += l3.proto;
  } else {
    s = sum16(l3.src, 4, s);
    s = sum16(l3.dst, 4, s);
    s += l3.proto;
    s += static_cast<std::uint32_t>(length & 0xffffU);
  }
  return s;
}

const char* tcp_flag_names[8] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};

std::string tcp_flag_text(std::uint8_t f) {
  std::string out;
  static const int order[] = {1, 0, 2, 3, 4, 5, 6, 7};  // SYN first, like Wireshark
  for (int idx : order) {
    if (f & (1U << static_cast<unsigned>(idx))) {
      if (!out.empty()) out += ", ";
      out += tcp_flag_names[idx];
    }
  }
  return out.empty() ? std::string("<None>") : out;
}

const char* ethertype_name(std::uint16_t t) {
  switch (t) {
    case 0x0800: return "IPv4";
    case 0x86dd: return "IPv6";
    case 0x0806: return "ARP";
    case 0x8100: return "802.1Q Virtual LAN";
    case 0x88a8: return "802.1ad Provider Bridging";
    case 0x88cc: return "LLDP";
    case 0x888e: return "802.1X Authentication";
    case 0x8847: return "MPLS";
    case 0x8863: return "PPPoE Discovery";
    case 0x8864: return "PPPoE Session";
    case 0x88e5: return "MACsec";
    default: return "Unknown";
  }
}

const char* ip_proto_name(std::uint8_t p) {
  switch (p) {
    case 1: return "ICMP";
    case 2: return "IGMP";
    case 6: return "TCP";
    case 17: return "UDP";
    case 41: return "IPv6";
    case 47: return "GRE";
    case 50: return "ESP";
    case 51: return "AH";
    case 58: return "ICMPv6";
    case 89: return "OSPF";
    case 132: return "SCTP";
    default: return "Unknown";
  }
}

const char* dns_type_name(std::uint16_t t) {
  switch (t) {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 41: return "OPT";
    case 43: return "DS";
    case 46: return "RRSIG";
    case 48: return "DNSKEY";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    case 255: return "ANY";
    default: return nullptr;
  }
}
std::string dns_type_text(std::uint16_t t) {
  const char* n = dns_type_name(t);
  return n ? n : "TYPE" + std::to_string(t);
}
const char* dns_rcode_name(unsigned r) {
  switch (r) {
    case 0: return "No error";
    case 1: return "Format error";
    case 2: return "Server failure";
    case 3: return "No such name";
    case 4: return "Not implemented";
    case 5: return "Refused";
    default: return "Error";
  }
}

const char* tls_version_name(std::uint16_t v) {
  switch (v) {
    case 0x0300: return "SSLv3";
    case 0x0301: return "TLSv1";
    case 0x0302: return "TLSv1.1";
    case 0x0303: return "TLSv1.2";
    case 0x0304: return "TLSv1.3";
    default: return nullptr;
  }
}
const char* tls_handshake_name(unsigned t) {
  switch (t) {
    case 0: return "Hello Request";
    case 1: return "Client Hello";
    case 2: return "Server Hello";
    case 4: return "New Session Ticket";
    case 8: return "Encrypted Extensions";
    case 11: return "Certificate";
    case 12: return "Server Key Exchange";
    case 13: return "Certificate Request";
    case 14: return "Server Hello Done";
    case 15: return "Certificate Verify";
    case 16: return "Client Key Exchange";
    case 20: return "Finished";
    default: return nullptr;
  }
}
const char* tls_alert_name(unsigned d) {
  switch (d) {
    case 0: return "Close Notify";
    case 10: return "Unexpected Message";
    case 20: return "Bad Record MAC";
    case 40: return "Handshake Failure";
    case 42: return "Bad Certificate";
    case 45: return "Certificate Expired";
    case 46: return "Certificate Unknown";
    case 48: return "Unknown CA";
    case 70: return "Protocol Version";
    case 80: return "Internal Error";
    case 112: return "Unrecognized Name";
    default: return "Alert";
  }
}
bool is_grease(std::uint16_t v) { return (v & 0x0f0fU) == 0x0a0aU && (v >> 8U) == (v & 0xffU); }

const char* icmp_type_name(unsigned t) {
  switch (t) {
    case 0: return "Echo (ping) reply";
    case 3: return "Destination unreachable";
    case 4: return "Source quench";
    case 5: return "Redirect";
    case 8: return "Echo (ping) request";
    case 9: return "Router advertisement";
    case 10: return "Router solicitation";
    case 11: return "Time-to-live exceeded";
    case 12: return "Parameter problem";
    case 13: return "Timestamp request";
    case 14: return "Timestamp reply";
    default: return "Unknown ICMP type";
  }
}
const char* icmp_unreach_name(unsigned c) {
  switch (c) {
    case 0: return "Network unreachable";
    case 1: return "Host unreachable";
    case 2: return "Protocol unreachable";
    case 3: return "Port unreachable";
    case 4: return "Fragmentation needed";
    case 9: case 10: case 13: return "Administratively prohibited";
    default: return "Unreachable";
  }
}
const char* icmpv6_type_name(unsigned t) {
  switch (t) {
    case 1: return "Destination Unreachable";
    case 2: return "Packet Too Big";
    case 3: return "Time Exceeded";
    case 4: return "Parameter Problem";
    case 128: return "Echo (ping) request";
    case 129: return "Echo (ping) reply";
    case 130: return "Multicast Listener Query";
    case 131: return "Multicast Listener Report";
    case 133: return "Router Solicitation";
    case 134: return "Router Advertisement";
    case 135: return "Neighbor Solicitation";
    case 136: return "Neighbor Advertisement";
    case 137: return "Redirect";
    case 143: return "Multicast Listener Report Message v2";
    default: return "Unknown ICMPv6 type";
  }
}
const char* dhcp_type_name(unsigned t) {
  switch (t) {
    case 1: return "Discover";
    case 2: return "Offer";
    case 3: return "Request";
    case 4: return "Decline";
    case 5: return "ACK";
    case 6: return "NAK";
    case 7: return "Release";
    case 8: return "Inform";
    default: return "Unknown";
  }
}

std::string local_time_text(std::uint64_t us) {
  const std::time_t secs = static_cast<std::time_t>(us / 1000000ULL);
  std::tm tm{};
  localtime_r(&secs, &tm);
  char buf[64];
  std::strftime(buf, sizeof(buf), "%b %d, %Y %H:%M:%S", &tm);
  return fmt("%s.%06u", buf, static_cast<unsigned>(us % 1000000ULL));
}

// ---------------------------------------------------------------------------
// Dissection state
// ---------------------------------------------------------------------------
struct Dissector {
  const std::uint8_t* d;
  std::size_t n;            // captured bytes
  std::uint32_t wire_len;
  bool tree;
  bool checksums;
  bool truncated;           // capture shorter than the frame on the wire
  Dissection& o;
  std::vector<std::string> layers;
  std::string sni, http_host;

  std::uint8_t u8(std::size_t p) const { return d[p]; }
  std::uint16_t u16(std::size_t p) const { return static_cast<std::uint16_t>((static_cast<unsigned>(d[p]) << 8U) | d[p + 1]); }
  std::uint32_t u24(std::size_t p) const { return (static_cast<std::uint32_t>(d[p]) << 16U) | (static_cast<std::uint32_t>(d[p + 1]) << 8U) | d[p + 2]; }
  std::uint32_t u32(std::size_t p) const { return (static_cast<std::uint32_t>(d[p]) << 24U) | (static_cast<std::uint32_t>(d[p + 1]) << 16U) | (static_cast<std::uint32_t>(d[p + 2]) << 8U) | d[p + 3]; }
  bool has(std::size_t p, std::size_t len, std::size_t end) const { return p <= end && len <= end - p && end <= n; }

  ProtoNode* top(const std::string& label, std::size_t off, std::size_t len, const std::string& filter) {
    if (!tree) return nullptr;
    o.tree.push_back(ProtoNode{label, filter, static_cast<std::uint32_t>(off), static_cast<std::uint32_t>(len), Severity::none, {}});
    return &o.tree.back();
  }
  ProtoNode* add(ProtoNode* parent, const std::string& label, std::size_t off, std::size_t len, const std::string& filter = {}) {
    if (!tree || !parent) return nullptr;
    parent->children.push_back(ProtoNode{label, filter, static_cast<std::uint32_t>(off), static_cast<std::uint32_t>(len), Severity::none, {}});
    return &parent->children.back();
  }
  void expert(ProtoNode* at, Severity sev, const char* group, const std::string& message, std::size_t off = 0, std::size_t len = 0) {
    o.expert.push_back(ExpertItem{sev, group, message});
    if (sev > o.max_expert) o.max_expert = sev;
    if (tree && at) {
      at->children.push_back(ProtoNode{"[Expert Info (" + std::string(severity_name(sev)) + "/" + group + "): " + message + "]",
                                       std::string("_ws.expert.message == \"") + message + "\"",
                                       static_cast<std::uint32_t>(off), static_cast<std::uint32_t>(len), sev, {}});
      if (sev > at->expert) at->expert = sev;
    }
  }
  void malformed(ProtoNode* at, const std::string& message, std::size_t off = 0, std::size_t len = 0) {
    o.malformed = true;
    expert(at, Severity::error, "Malformed", message, off, len);
    field(P_MALFORMED);
    if (o.protocol.empty()) o.protocol = "Malformed";
  }

  void field(F id) { o.fields.push_back(FieldValue{id, 0, 0.0, {}}); }
  void field(F id, std::uint64_t v) { o.fields.push_back(FieldValue{id, v, 0.0, {}}); }
  void field_real(F id, double v) { o.fields.push_back(FieldValue{id, 0, v, {}}); }
  void field_text(F id, std::string v) { o.fields.push_back(FieldValue{id, 0, 0.0, std::move(v)}); }
  void field_bytes(F id, std::size_t off, std::size_t len) {
    o.fields.push_back(FieldValue{id, (static_cast<std::uint64_t>(off) << 32U) | (len & 0xffffffffULL), 0.0, {}});
  }
  void field_mac(F id, std::size_t p) { o.fields.push_back(FieldValue{id, 0, 0.0, std::string(reinterpret_cast<const char*>(d + p), 6)}); }
  void field_v6(F id, std::size_t p) { o.fields.push_back(FieldValue{id, 0, 0.0, std::string(reinterpret_cast<const char*>(d + p), 16)}); }

  void set_summary(const char* proto, std::string info) {
    o.protocol = proto;
    o.info = std::move(info);
  }

  std::string mac_label(std::size_t p) const {
    const auto text = format_mac(d + p);
    if (!tree) return text;
    if (std::memcmp(d + p, "\xff\xff\xff\xff\xff\xff", 6) == 0) return "Broadcast (" + text + ")";
    const auto vendor = mac_vendor(text);
    return vendor.empty() ? text : text + " (" + vendor + ")";
  }

  // ---- link layers --------------------------------------------------------
  void run(std::uint32_t link) {
    o.fields.push_back(FieldValue{P_FRAME, static_cast<std::uint64_t>(n & 0xffffffffULL), 0.0, {}});
    field(FRAME_LEN, wire_len);
    field(FRAME_CAP_LEN, n);
    layers.push_back("frame");
    top(fmt("Frame: %u bytes on wire (%u bits), %zu bytes captured (%zu bits)", wire_len, wire_len * 8U, n, n * 8U), 0, n, "frame");
    if (truncated && tree) expert(&o.tree.back(), Severity::warn, "Capture", fmt("Frame truncated by snapshot length (%zu of %u bytes captured)", n, wire_len));
    switch (link) {
      case 1: ethernet(); break;
      case 113: sll(); break;
      case 276: sll2(); break;
      case 0: case 108: null_loopback(); break;
      case 12: case 14: case 101: raw_ip(0); break;
      case 228: ipv4(0, nullptr); break;
      case 229: ipv6(0); break;
      default:
        set_summary("Unknown", fmt("Unsupported link type %u", link));
        data(0, n, nullptr);
    }
  }

  void ethernet() {
    if (!has(0, 14, n)) { top("Ethernet II [truncated]", 0, n, "eth"); malformed(tree ? &o.tree.back() : nullptr, "Truncated Ethernet header"); return; }
    layers.push_back("eth");
    field(P_ETH);
    field_mac(ETH_DST, 0); field_mac(ETH_ADDR, 0);
    field_mac(ETH_SRC, 6); field_mac(ETH_ADDR, 6);
    o.src = format_mac(d + 6);
    o.dst = std::memcmp(d, "\xff\xff\xff\xff\xff\xff", 6) == 0 ? "Broadcast" : format_mac(d);
    std::uint16_t type = u16(12);
    field(ETH_TYPE, type);
    if (tree) {
      auto* eth = top("Ethernet II, Src: " + mac_label(6) + ", Dst: " + mac_label(0), 0, 14, "eth");
      add(eth, "Destination: " + mac_label(0), 0, 6, "eth.dst == " + format_mac(d));
      add(eth, "Source: " + mac_label(6), 6, 6, "eth.src == " + format_mac(d + 6));
      if (type >= 0x0600) add(eth, fmt("Type: %s (0x%04x)", ethertype_name(type), type), 12, 2, fmt("eth.type == 0x%04x", type));
      else add(eth, fmt("Length: %u (IEEE 802.3)", type), 12, 2);
    }
    if (type < 0x0600) {
      set_summary("LLC", fmt("IEEE 802.3 frame, length %u", type));
      data(14, n, nullptr);
      return;
    }
    ethertype(14, type);
  }

  void sll() {
    if (!has(0, 16, n)) { top("Linux cooked capture v1 [truncated]", 0, n, "sll"); malformed(tree ? &o.tree.back() : nullptr, "Truncated Linux cooked header"); return; }
    layers.push_back("sll");
    field(P_SLL);
    const auto pkttype = u16(0);
    field(SLL_PKTTYPE, pkttype);
    const auto alen = std::min<unsigned>(u16(4), 8U);
    if (alen == 6) o.src = format_mac(d + 6);
    const auto type = u16(14);
    if (tree) {
      auto* node = top("Linux cooked capture v1", 0, 16, "sll");
      static const char* types[] = {"Unicast to us", "Broadcast", "Multicast", "Unicast to another host", "Sent by us"};
      add(node, fmt("Packet type: %s (%u)", pkttype < 5 ? types[pkttype] : "Unknown", pkttype), 0, 2, fmt("sll.pkttype == %u", pkttype));
      if (alen == 6) add(node, "Source: " + mac_label(6), 6, 6);
      add(node, fmt("Protocol: %s (0x%04x)", ethertype_name(type), type), 14, 2);
    }
    ethertype(16, type);
  }

  void sll2() {
    if (!has(0, 20, n)) { top("Linux cooked capture v2 [truncated]", 0, n, "sll"); malformed(tree ? &o.tree.back() : nullptr, "Truncated Linux cooked v2 header"); return; }
    layers.push_back("sll");
    field(P_SLL);
    const auto type = u16(0);
    const auto ifindex = u32(4);
    const auto pkttype = u8(10);
    field(SLL_PKTTYPE, pkttype);
    if (u8(11) == 6) o.src = format_mac(d + 12);
    if (tree) {
      auto* node = top(fmt("Linux cooked capture v2, interface index %u", ifindex), 0, 20, "sll");
      add(node, fmt("Protocol: %s (0x%04x)", ethertype_name(type), type), 0, 2);
      add(node, fmt("Interface index: %u", ifindex), 4, 4);
      add(node, fmt("Packet type: %u", pkttype), 10, 1, fmt("sll.pkttype == %u", pkttype));
      if (u8(11) == 6) add(node, "Source: " + mac_label(12), 12, 6);
    }
    ethertype(20, type);
  }

  void null_loopback() {
    if (!has(0, 4, n)) { top("Null/Loopback [truncated]", 0, n, "null"); malformed(tree ? &o.tree.back() : nullptr, "Truncated loopback header"); return; }
    layers.push_back("null");
    field(P_NULL);
    std::uint32_t family = static_cast<std::uint32_t>(d[0]) | (static_cast<std::uint32_t>(d[1]) << 8U) | (static_cast<std::uint32_t>(d[2]) << 16U) | (static_cast<std::uint32_t>(d[3]) << 24U);
    if (family > 0xffff) family = u32(0);
    if (tree) { auto* node = top("Null/Loopback", 0, 4, "null"); add(node, fmt("Family: %u", family), 0, 4); }
    if (family == 2) ipv4(4, nullptr);
    else if (family == 24 || family == 28 || family == 30 || family == 10) ipv6(4);
    else { set_summary("Loopback", fmt("Unknown address family %u", family)); data(4, n, nullptr); }
  }

  void raw_ip(std::size_t p) {
    if (!has(p, 1, n)) { set_summary("Raw", "Empty raw IP frame"); return; }
    const unsigned version = u8(p) >> 4U;
    if (version == 4) ipv4(p, nullptr);
    else if (version == 6) ipv6(p);
    else { set_summary("Raw", fmt("Unknown IP version %u", version)); data(p, n, nullptr); }
  }

  void ethertype(std::size_t p, std::uint16_t type) {
    unsigned depth = 0;
    while ((type == 0x8100 || type == 0x88a8 || type == 0x9100) && depth < 4) {
      if (!has(p, 4, n)) { top("802.1Q Virtual LAN [truncated]", p, n - std::min(p, n), "vlan"); malformed(tree ? &o.tree.back() : nullptr, "Truncated VLAN header"); return; }
      layers.push_back("vlan");
      field(P_VLAN);
      const auto tci = u16(p);
      const unsigned vid = tci & 0x0fffU, pcp = tci >> 13U;
      field(VLAN_ID, vid);
      field(VLAN_PRIORITY, pcp);
      type = u16(p + 2);
      if (tree) {
        auto* node = top(fmt("802.1Q Virtual LAN, PRI: %u, DEI: %u, ID: %u", pcp, (tci >> 12U) & 1U, vid), p, 4, "vlan");
        add(node, fmt("Priority: %u", pcp), p, 2, fmt("vlan.priority == %u", pcp));
        add(node, fmt("ID: %u", vid), p, 2, fmt("vlan.id == %u", vid));
        add(node, fmt("Type: %s (0x%04x)", ethertype_name(type), type), p + 2, 2);
      }
      p += 4;
      ++depth;
    }
    switch (type) {
      case 0x0800: ipv4(p, nullptr); break;
      case 0x86dd: ipv6(p); break;
      case 0x0806: arp(p); break;
      default:
        set_summary(ethertype_name(type)[0] == 'U' ? "Ethernet" : ethertype_name(type), fmt("EtherType 0x%04x (%s)", type, ethertype_name(type)));
        data(p, n, nullptr);
    }
  }

  void arp(std::size_t p) {
    layers.push_back("arp");
    field(P_ARP);
    if (!has(p, 8, n)) { top("Address Resolution Protocol [truncated]", p, n - std::min(p, n), "arp"); malformed(tree ? &o.tree.back() : nullptr, "Truncated ARP header"); return; }
    const auto htype = u16(p), ptype = u16(p + 2);
    const auto hlen = u8(p + 4), plen = u8(p + 5);
    const auto op = u16(p + 6);
    field(ARP_OPCODE, op);
    const char* opname = op == 1 ? "request" : op == 2 ? "reply" : op == 3 ? "RARP request" : op == 4 ? "RARP reply" : "unknown";
    if (htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4) {
      top(fmt("Address Resolution Protocol (%s, hardware %u, protocol 0x%04x)", opname, htype, ptype), p, 8, "arp");
      set_summary("ARP", fmt("ARP %s (non-Ethernet/IPv4)", opname));
      return;
    }
    if (!has(p, 28, n)) { top("Address Resolution Protocol [truncated]", p, n - p, "arp"); malformed(tree ? &o.tree.back() : nullptr, "Truncated ARP Ethernet/IPv4 body"); return; }
    const auto sha = p + 8, spa = p + 14, tha = p + 18, tpa = p + 24;
    const auto sip = u32(spa), tip = u32(tpa);
    const bool gratuitous = sip == tip;
    field_mac(ARP_SRC_HW, sha); field(ARP_SRC_IP, sip);
    field_mac(ARP_DST_HW, tha); field(ARP_DST_IP, tip);
    field(ARP_GRATUITOUS, gratuitous ? 1 : 0);
    if (tree) {
      auto* node = top(fmt("Address Resolution Protocol (%s%s)", opname, gratuitous ? "/gratuitous ARP" : ""), p, 28, "arp");
      add(node, "Hardware type: Ethernet (1)", p, 2);
      add(node, "Protocol type: IPv4 (0x0800)", p + 2, 2);
      add(node, fmt("Opcode: %s (%u)", opname, op), p + 6, 2, fmt("arp.opcode == %u", op));
      add(node, "Sender MAC address: " + mac_label(sha), sha, 6, "arp.src.hw_mac == " + format_mac(d + sha));
      add(node, "Sender IP address: " + ipv4_text(sip), spa, 4, "arp.src.proto_ipv4 == " + ipv4_text(sip));
      add(node, "Target MAC address: " + mac_label(tha), tha, 6, "arp.dst.hw_mac == " + format_mac(d + tha));
      add(node, "Target IP address: " + ipv4_text(tip), tpa, 4, "arp.dst.proto_ipv4 == " + ipv4_text(tip));
    }
    if (op == 1) set_summary("ARP", gratuitous ? "Gratuitous ARP for " + ipv4_text(sip) + " (Request)" : "Who has " + ipv4_text(tip) + "? Tell " + ipv4_text(sip));
    else if (op == 2) set_summary("ARP", ipv4_text(sip) + " is at " + format_mac(d + sha) + (gratuitous ? " (gratuitous)" : ""));
    else set_summary("ARP", std::string("ARP ") + opname);
    o.insight = op == 1 ? (gratuitous ? ipv4_text(sip) + " is announcing (gratuitously) that it owns this address."
                                       : ipv4_text(sip) + " wants to know which device on the local network owns " + ipv4_text(tip) + ".")
                        : ipv4_text(sip) + " answers that it can be reached at hardware address " + format_mac(d + sha) + ".";
  }

  // ---- network layers -----------------------------------------------------
  void ipv4(std::size_t p, ProtoNode*) {
    layers.push_back("ip");
    field(P_IP);
    if (!has(p, 20, n)) { top("Internet Protocol Version 4 [truncated]", p, n - std::min(p, n), "ip"); malformed(tree ? &o.tree.back() : nullptr, "Truncated IPv4 header"); return; }
    const unsigned version = u8(p) >> 4U, ihl = (u8(p) & 15U) * 4U;
    if (version != 4 || ihl < 20 || !has(p, ihl, n)) { top("Internet Protocol Version 4 [invalid]", p, 20, "ip"); malformed(tree ? &o.tree.back() : nullptr, "Invalid IPv4 version or header length"); return; }
    const unsigned tos = u8(p + 1);
    const std::size_t total = u16(p + 2);
    const auto id = u16(p + 4), frag = u16(p + 6);
    const bool df = (frag & 0x4000U) != 0, mf = (frag & 0x2000U) != 0;
    const unsigned offset = (frag & 0x1fffU) * 8U;
    const auto ttl = u8(p + 8), proto = u8(p + 9);
    const auto checksum = u16(p + 10);
    const auto src = u32(p + 12), dst = u32(p + 16);
    o.src = ipv4_text(src); o.dst = ipv4_text(dst);
    o.meta.ip = true; o.meta.net_src = o.src; o.meta.net_dst = o.dst; o.meta.l4 = proto;
    field(IP_VERSION, 4); field(IP_HDR_LEN, ihl); field(IP_DSCP, tos >> 2U); field(IP_ECN, tos & 3U);
    field(IP_LEN, total); field(IP_ID, id); field(IP_FLAGS_DF, df); field(IP_FLAGS_MF, mf);
    field(IP_FRAG_OFFSET, offset); field(IP_TTL, ttl); field(IP_PROTO, proto); field(IP_CHECKSUM, checksum);
    field(IP_SRC, src); field(IP_ADDR, src); field(IP_DST, dst); field(IP_ADDR, dst);
    ProtoNode* node = top("Internet Protocol Version 4, Src: " + o.src + ", Dst: " + o.dst, p, ihl, "ip");
    if (tree) {
      add(node, "0100 .... = Version: 4", p, 1, "ip.version == 4");
      add(node, fmt(".... %u%u%u%u = Header Length: %u bytes (%u)", (ihl / 4U >> 3U) & 1U, (ihl / 4U >> 2U) & 1U, (ihl / 4U >> 1U) & 1U, (ihl / 4U) & 1U, ihl, ihl / 4U), p, 1, fmt("ip.hdr_len == %u", ihl));
      add(node, fmt("Differentiated Services Field: 0x%02x (DSCP: %u, ECN: %u)", tos, tos >> 2U, tos & 3U), p + 1, 1, fmt("ip.dsfield.dscp == %u", tos >> 2U));
      add(node, fmt("Total Length: %zu", total), p + 2, 2, fmt("ip.len == %zu", total));
      add(node, fmt("Identification: 0x%04x (%u)", id, id), p + 4, 2, fmt("ip.id == 0x%04x", id));
      auto* flags = add(node, fmt("Flags: 0x%x%s%s", frag >> 13U, df ? ", Don't fragment" : "", mf ? ", More fragments" : ""), p + 6, 1);
      add(flags, fmt(".%u.. .... = Don't fragment: %s", df ? 1 : 0, df ? "Set" : "Not set"), p + 6, 1, fmt("ip.flags.df == %u", df ? 1 : 0));
      add(flags, fmt("..%u. .... = More fragments: %s", mf ? 1 : 0, mf ? "Set" : "Not set"), p + 6, 1, fmt("ip.flags.mf == %u", mf ? 1 : 0));
      add(node, fmt("Fragment Offset: %u", offset), p + 6, 2, fmt("ip.frag_offset == %u", offset));
      add(node, fmt("Time to Live: %u", ttl), p + 8, 1, fmt("ip.ttl == %u", ttl));
      add(node, fmt("Protocol: %s (%u)", ip_proto_name(proto), proto), p + 9, 1, fmt("ip.proto == %u", proto));
    }
    // Header checksum
    if (truncated && !has(p, ihl, n)) {
      field_text(IP_CHECKSUM_STATUS, "unverified");
    } else if (checksums) {
      const auto computed = static_cast<std::uint16_t>(~fold(sum16(d + p, ihl)) & 0xffffU);
      if (computed == 0) {
        field_text(IP_CHECKSUM_STATUS, "good");
        add(node, fmt("Header Checksum: 0x%04x [correct]", checksum), p + 10, 2, fmt("ip.checksum == 0x%04x", checksum));
      } else {
        o.meta.bad_checksum = true;
        field_text(IP_CHECKSUM_STATUS, "bad");
        const auto expected = static_cast<std::uint16_t>(~fold(sum16(d + p, ihl) - checksum) & 0xffffU);
        auto* c = add(node, fmt("Header Checksum: 0x%04x incorrect, should be 0x%04x", checksum, expected), p + 10, 2, "ip.checksum.status == \"bad\"");
        expert(c ? c : node, Severity::error, "Checksum", "Bad IPv4 header checksum", p + 10, 2);
      }
    } else {
      field_text(IP_CHECKSUM_STATUS, "unverified");
      add(node, fmt("Header Checksum: 0x%04x [validation disabled]", checksum), p + 10, 2);
    }
    if (tree) {
      add(node, "Source Address: " + o.src, p + 12, 4, "ip.src == " + o.src);
      add(node, "Destination Address: " + o.dst, p + 16, 4, "ip.dst == " + o.dst);
      if (ihl > 20) add(node, fmt("Options: (%u bytes)", ihl - 20U), p + 20, ihl - 20U);
    }
    if (ttl <= 1 && proto != 2 && !(dst >= 0xe0000000U && dst <= 0xefffffffU)) expert(node, Severity::note, "Sequence", fmt("Time To Live is %u", ttl), p + 8, 1);
    std::size_t end = n;
    if (total < ihl) { malformed(node, "IPv4 total length smaller than header", p + 2, 2); return; }
    if (total > n - p) {
      if (!truncated) { malformed(node, fmt("IPv4 total length %zu exceeds captured data (%zu)", total, n - p), p + 2, 2); return; }
    } else {
      end = p + total;
    }
    if (offset > 0) {
      set_summary("IPv4", fmt("Fragmented IP protocol (proto=%s %u, off=%u, ID=%04x)", ip_proto_name(proto), proto, offset, id));
      expert(node, Severity::note, "Reassemble", "Non-initial IPv4 fragment (reassembly is not performed)");
      data(p + ihl, end, nullptr);
      return;
    }
    if (mf) expert(node, Severity::note, "Reassemble", "First IPv4 fragment; payload continues in later fragments");
    L3 l3{false, d + p + 12, d + p + 16, proto};
    transport(proto, p + ihl, end, l3, mf);
  }

  void ipv6(std::size_t p) {
    layers.push_back("ipv6");
    field(P_IPV6);
    if (!has(p, 40, n) || (u8(p) >> 4U) != 6) { top("Internet Protocol Version 6 [truncated]", p, n - std::min(p, n), "ipv6"); malformed(tree ? &o.tree.back() : nullptr, "Truncated or invalid IPv6 header"); return; }
    const auto first = u32(p);
    const unsigned tclass = (first >> 20U) & 0xffU, flow = first & 0xfffffU;
    const std::size_t plen = u16(p + 4);
    std::uint8_t next = u8(p + 6);
    const auto hlim = u8(p + 7);
    o.src = format_ipv6(d + p + 8); o.dst = format_ipv6(d + p + 24);
    o.meta.ipv6 = true; o.meta.net_src = o.src; o.meta.net_dst = o.dst;
    field(IPV6_TCLASS, tclass); field(IPV6_FLOW, flow); field(IPV6_PLEN, plen); field(IPV6_NXT, next); field(IPV6_HLIM, hlim);
    field_v6(IPV6_SRC, p + 8); field_v6(IPV6_ADDR, p + 8); field_v6(IPV6_DST, p + 24); field_v6(IPV6_ADDR, p + 24);
    ProtoNode* node = top("Internet Protocol Version 6, Src: " + o.src + ", Dst: " + o.dst, p, 40, "ipv6");
    if (tree) {
      add(node, "0110 .... = Version: 6", p, 1);
      add(node, fmt("Traffic Class: 0x%02x", tclass), p, 2, fmt("ipv6.tclass == 0x%02x", tclass));
      add(node, fmt("Flow Label: 0x%05x", flow), p + 1, 3, fmt("ipv6.flow == 0x%05x", flow));
      add(node, fmt("Payload Length: %zu", plen), p + 4, 2, fmt("ipv6.plen == %zu", plen));
      add(node, fmt("Next Header: %s (%u)", ip_proto_name(next), next), p + 6, 1, fmt("ipv6.nxt == %u", next));
      add(node, fmt("Hop Limit: %u", hlim), p + 7, 1, fmt("ipv6.hlim == %u", hlim));
      add(node, "Source Address: " + o.src, p + 8, 16, "ipv6.src == " + o.src);
      add(node, "Destination Address: " + o.dst, p + 24, 16, "ipv6.dst == " + o.dst);
    }
    std::size_t end = n;
    if (plen > n - (p + 40)) {
      if (!truncated) { malformed(node, "IPv6 payload length exceeds captured data", p + 4, 2); return; }
    } else {
      end = p + 40 + plen;
    }
    L3 l3{true, d + p + 8, d + p + 24, 0};
    std::size_t q = p + 40;
    bool fragmented = false;
    for (unsigned ext = 0; ext < 8 && (next == 0 || next == 43 || next == 44 || next == 60 || next == 51); ++ext) {
      if (!has(q, 8, end)) { malformed(node, "Truncated IPv6 extension header", q, end - std::min(q, end)); return; }
      const auto cur = next;
      next = u8(q);
      std::size_t len = cur == 44 ? 8 : cur == 51 ? (static_cast<std::size_t>(u8(q + 1)) + 2) * 4 : (static_cast<std::size_t>(u8(q + 1)) + 1) * 8;
      if (!has(q, len, end)) { malformed(node, "Invalid IPv6 extension header length", q, 2); return; }
      const char* name = cur == 0 ? "Hop-by-Hop Options" : cur == 43 ? "Routing Header" : cur == 44 ? "Fragment Header" : cur == 60 ? "Destination Options" : "Authentication Header";
      add(node, fmt("%s, Next Header: %s (%u), Length: %zu", name, ip_proto_name(next), next, len), q, len);
      if (cur == 44) {
        const auto off = (u16(q + 2) & 0xfff8U);
        fragmented = (u16(q + 2) & 1U) != 0;
        if (off != 0) {
          set_summary("IPv6", fmt("IPv6 fragment (off=%u, nxt=%u)", static_cast<unsigned>(off), next));
          expert(node, Severity::note, "Reassemble", "Non-initial IPv6 fragment (reassembly is not performed)");
          data(q + 8, end, nullptr);
          return;
        }
      }
      q += len;
    }
    if (next == 59) { set_summary("IPv6", "IPv6 no next header"); return; }
    l3.proto = next;
    o.meta.l4 = next;
    transport(next, q, end, l3, fragmented);
  }

  void transport(std::uint8_t proto, std::size_t p, std::size_t end, const L3& l3, bool fragmented) {
    switch (proto) {
      case 6: tcp(p, end, l3, fragmented); break;
      case 17: udp(p, end, l3, fragmented); break;
      case 1: icmp(p, end); break;
      case 58: icmpv6(p, end, l3); break;
      case 2: igmp(p, end); break;
      default:
        set_summary(l3.v6 ? "IPv6" : "IPv4", fmt("%s (%u) payload, %zu bytes", ip_proto_name(proto), proto, end - std::min(p, end)));
        data(p, end, nullptr);
    }
  }

  // ---- checksum for TCP/UDP/ICMPv6 ----------------------------------------
  // Returns 0 good, 1 bad, 2 unverified (truncated or offloaded).
  int l4_checksum(const L3& l3, std::size_t p, std::size_t end, std::size_t field_off, std::uint16_t stored, std::uint16_t& expected, bool udp_zero_allowed) {
    if (!checksums || truncated || end > n) return 2;
    if (udp_zero_allowed && stored == 0) return 2;
    const std::size_t len = end - p;
    const std::uint32_t pseudo = pseudo_sum(l3, len);
    std::uint32_t s = sum16(d + p, len, pseudo);
    s -= stored;  // remove checksum field
    // the subtraction happens on a 32-bit accumulator that always holds at least `stored`
    std::uint16_t value = static_cast<std::uint16_t>(~fold(s) & 0xffffU);
    if (udp_zero_allowed && value == 0) value = 0xffff;
    expected = value;
    (void)field_off;
    if (value == stored) return 0;
    // Checksum offload: Linux stores the folded pseudo-header sum for locally sent packets.
    if (stored == fold(pseudo) || stored == 0) return 2;
    return 1;
  }

  void tcp(std::size_t p, std::size_t end, const L3& l3, bool fragmented) {
    layers.push_back("tcp");
    field(P_TCP);
    o.meta.tcp = true;
    if (!has(p, 20, std::min(end, n))) { top("Transmission Control Protocol [truncated]", p, n - std::min(p, n), "tcp"); malformed(tree ? &o.tree.back() : nullptr, "Truncated TCP header"); return; }
    const auto sport = u16(p), dport = u16(p + 2);
    const auto seq = u32(p + 4), ack = u32(p + 8);
    const std::size_t hl = (u8(p + 12) >> 4U) * 4U;
    const auto flags = u8(p + 13);
    const auto win = u16(p + 14), checksum = u16(p + 16), urg = u16(p + 18);
    o.meta.sport = sport; o.meta.dport = dport; o.meta.seq = seq; o.meta.ack = ack; o.meta.window = win; o.meta.tcp_flags = flags;
    field(TCP_SRCPORT, sport); field(TCP_PORT, sport); field(TCP_DSTPORT, dport); field(TCP_PORT, dport);
    field(TCP_SEQ_RAW, seq); field(TCP_ACK_RAW, ack); field(TCP_HDR_LEN, hl); field(TCP_FLAGS, flags);
    for (unsigned bit = 0; bit < 8; ++bit) {
      static const F ids[8] = {TCP_FLAGS_FIN, TCP_FLAGS_SYN, TCP_FLAGS_RESET, TCP_FLAGS_PUSH, TCP_FLAGS_ACK, TCP_FLAGS_URG, TCP_FLAGS_ECE, TCP_FLAGS_CWR};
      field(ids[bit], (flags >> bit) & 1U);
    }
    field(TCP_WINDOW_SIZE_VALUE, win);
    if (hl < 20 || !has(p, hl, std::min(end, n))) { top("Transmission Control Protocol [bad header length]", p, 20, "tcp"); malformed(tree ? &o.tree.back() : nullptr, fmt("Bogus TCP header length (%zu, must be at least 20)", hl), p + 12, 1); return; }
    const std::size_t payload_off = p + hl;
    const std::size_t payload_len = end > payload_off ? end - payload_off : 0;
    const std::size_t captured_payload = std::min(end, n) > payload_off ? std::min(end, n) - payload_off : 0;
    o.meta.payload_offset = static_cast<std::uint32_t>(payload_off);
    o.meta.payload_length = static_cast<std::uint32_t>(captured_payload);
    field(TCP_LEN, payload_len);
    const std::string svc = well_known_service(std::min(sport, dport), true);
    ProtoNode* node = top(fmt("Transmission Control Protocol, Src Port: %u, Dst Port: %u, Seq: %u, Ack: %u, Len: %zu", sport, dport, seq, ack, payload_len), p, hl, "tcp");
    if (tree) {
      add(node, fmt("Source Port: %u%s", sport, port_suffix(sport, true).c_str()), p, 2, fmt("tcp.srcport == %u", sport));
      add(node, fmt("Destination Port: %u%s", dport, port_suffix(dport, true).c_str()), p + 2, 2, fmt("tcp.dstport == %u", dport));
      add(node, fmt("[TCP Segment Len: %zu]", payload_len), p + 12, 1, fmt("tcp.len == %zu", payload_len));
      add(node, fmt("Sequence Number (raw): %u", seq), p + 4, 4, fmt("tcp.seq_raw == %u", seq));
      add(node, fmt("Acknowledgment Number (raw): %u", ack), p + 8, 4, fmt("tcp.ack_raw == %u", ack));
      add(node, fmt("%u%u%u%u .... = Header Length: %zu bytes (%zu)", static_cast<unsigned>((hl / 4) >> 3U) & 1U, static_cast<unsigned>((hl / 4) >> 2U) & 1U, static_cast<unsigned>((hl / 4) >> 1U) & 1U, static_cast<unsigned>(hl / 4) & 1U, hl, hl / 4), p + 12, 1, fmt("tcp.hdr_len == %zu", hl));
      auto* fl = add(node, fmt("Flags: 0x%03x (%s)", flags, tcp_flag_text(flags).c_str()), p + 12, 2, fmt("tcp.flags == 0x%03x", flags));
      static const char* fnames[8] = {"Fin", "Syn", "Reset", "Push", "Acknowledgment", "Urgent", "ECN-Echo", "Congestion Window Reduced"};
      static const char* ffilter[8] = {"fin", "syn", "reset", "push", "ack", "urg", "ece", "cwr"};
      for (int bit = 7; bit >= 0; --bit) {
        const unsigned set = (flags >> static_cast<unsigned>(bit)) & 1U;
        std::string mask = "........";
        mask[static_cast<std::size_t>(7 - bit)] = set ? '1' : '0';
        add(fl, fmt("%s %s = %s: %s", mask.substr(0, 4).c_str(), mask.substr(4).c_str(), fnames[bit], set ? "Set" : "Not set"), p + 13, 1, fmt("tcp.flags.%s == %u", ffilter[bit], set));
      }
      add(node, fmt("Window: %u", win), p + 14, 2, fmt("tcp.window_size_value == %u", win));
    }
    std::uint16_t expected = 0;
    const int status = fragmented ? 2 : l4_checksum(l3, p, end, p + 16, checksum, expected, false);
    if (status == 0) {
      field_text(TCP_CHECKSUM_STATUS, "good");
      add(node, fmt("Checksum: 0x%04x [correct]", checksum), p + 16, 2, "tcp.checksum.status == \"good\"");
    } else if (status == 1) {
      field_text(TCP_CHECKSUM_STATUS, "bad");
      o.meta.bad_checksum = true;
      auto* c = add(node, fmt("Checksum: 0x%04x incorrect, should be 0x%04x", checksum, expected), p + 16, 2, "tcp.checksum.status == \"bad\"");
      expert(c ? c : node, Severity::error, "Checksum", "Bad TCP checksum", p + 16, 2);
    } else {
      field_text(TCP_CHECKSUM_STATUS, "unverified");
      add(node, fmt("Checksum: 0x%04x [unverified%s]", checksum, truncated ? ", truncated" : checksums ? ", likely offloaded" : ""), p + 16, 2, "tcp.checksum.status == \"unverified\"");
    }
    if (tree) add(node, fmt("Urgent Pointer: %u", urg), p + 18, 2);
    // Options
    std::string opt_info;
    if (hl > 20) {
      auto* opts = add(node, fmt("Options: (%zu bytes)", hl - 20), p + 20, hl - 20);
      std::size_t q = p + 20;
      const std::size_t oend = p + hl;
      while (q < oend) {
        const auto kind = u8(q);
        if (kind == 0) { add(opts, "End of Option List (EOL)", q, 1); break; }
        if (kind == 1) { add(opts, "No-Operation (NOP)", q, 1); ++q; continue; }
        if (q + 1 >= oend) { malformed(node, "Truncated TCP option", q, 1); break; }
        const std::size_t olen = u8(q + 1);
        if (olen < 2 || q + olen > oend) { malformed(node, fmt("Bad TCP option length %zu", olen), q, 2); break; }
        if (kind == 2 && olen == 4) {
          const auto mss = u16(q + 2);
          field(TCP_OPTION_MSS, mss);
          add(opts, fmt("Maximum segment size: %u bytes", mss), q, olen, fmt("tcp.options.mss_val == %u", mss));
          opt_info += fmt(" MSS=%u", mss);
        } else if (kind == 3 && olen == 3) {
          const auto shift = u8(q + 2);
          field(TCP_OPTION_WSCALE, shift);
          o.meta.window_scale = shift;
          add(opts, fmt("Window scale: %u (multiply by %u)", shift, 1U << std::min<unsigned>(shift, 14U)), q, olen, fmt("tcp.options.wscale.shift == %u", shift));
          opt_info += fmt(" WS=%u", 1U << std::min<unsigned>(shift, 14U));
        } else if (kind == 4) {
          field(TCP_OPTION_SACK_PERM);
          add(opts, "SACK permitted", q, olen, "tcp.options.sack_perm");
          opt_info += " SACK_PERM";
        } else if (kind == 5) {
          std::string blocks;
          for (std::size_t b = q + 2; b + 8 <= q + olen; b += 8) blocks += fmt(" %u-%u", u32(b), u32(b + 4));
          add(opts, "SACK:" + blocks, q, olen);
          opt_info += " SLE/SRE";
        } else if (kind == 8 && olen == 10) {
          add(opts, fmt("Timestamps: TSval %u, TSecr %u", u32(q + 2), u32(q + 6)), q, olen);
          opt_info += fmt(" TSval=%u TSecr=%u", u32(q + 2), u32(q + 6));
        } else {
          add(opts, fmt("Option kind %u, length %zu", kind, olen), q, olen);
        }
        q += olen;
      }
    }
    if ((flags & 0x02U) && (flags & 0x01U)) expert(node, Severity::warn, "Protocol", "SYN and FIN flags both set", p + 13, 1);
    if ((flags & 0x02U) && (flags & 0x04U)) expert(node, Severity::warn, "Protocol", "SYN and RST flags both set", p + 13, 1);
    if ((flags & 0x02U) && (flags & 0x10U) == 0 && payload_len) expert(node, Severity::note, "Protocol", "SYN with data", p + 13, 1);
    if (flags == 0) expert(node, Severity::warn, "Protocol", "TCP segment with no flags set (NULL scan pattern)", p + 13, 1);
    if (flags == 0x29) expert(node, Severity::warn, "Protocol", "FIN/PSH/URG set (Xmas scan pattern)", p + 13, 1);
    if (flags & 0x04U) expert(node, Severity::warn, "Sequence", "Connection reset (RST)", p + 13, 1);
    else if (flags & 0x02U) expert(node, Severity::chat, "Sequence", (flags & 0x10U) ? "Connection establish acknowledge (SYN+ACK)" : "Connection establish request (SYN)", p + 13, 1);
    else if (flags & 0x01U) expert(node, Severity::chat, "Sequence", "Connection finish (FIN)", p + 13, 1);

    o.info = fmt("%u → %u [%s] Seq=%u", sport, dport, tcp_flag_text(flags).c_str(), seq);
    if (flags & 0x10U) o.info += fmt(" Ack=%u", ack);
    o.info += fmt(" Win=%u Len=%zu", win, payload_len) + opt_info;
    o.protocol = "TCP";
    if (flags & 0x04U) o.insight = o.src + " abruptly reset the TCP connection with " + o.dst + ". This usually means a closed port, a refused session, or an aborted transfer.";
    else if ((flags & 0x12U) == 0x02U) o.insight = o.src + " is opening a TCP connection to " + o.dst + " on port " + std::to_string(dport) + (svc.empty() ? "" : " (" + svc + ")") + " — step 1 of the 3-way handshake.";
    else if ((flags & 0x12U) == 0x12U) o.insight = o.src + " accepted the connection from " + o.dst + " — step 2 of the 3-way handshake.";
    else if (flags & 0x01U) o.insight = o.src + " is gracefully closing its side of the connection to " + o.dst + ".";
    else if (payload_len == 0) o.insight = o.src + " acknowledges data received from " + o.dst + " (pure ACK, no payload).";
    else o.insight = fmt("%zu bytes of ", payload_len) + (svc.empty() ? std::string("TCP") : svc) + " data sent from " + o.src + ":" + std::to_string(sport) + " to " + o.dst + ":" + std::to_string(dport) + ".";

    if (captured_payload > 0) {
      field_bytes(TCP_PAYLOAD, payload_off, captured_payload);
      tcp_application(payload_off, payload_off + captured_payload, sport, dport);
    }
  }

  void tcp_application(std::size_t p, std::size_t end, std::uint16_t sport, std::uint16_t dport) {
    const std::size_t len = end - p;
    // TLS heuristic: content type 20..23 followed by version 3.x
    if (len >= 5 && u8(p) >= 20 && u8(p) <= 24 && u8(p + 1) == 3 && u8(p + 2) <= 4) { tls(p, end); return; }
    if (len >= 4 && (std::memcmp(d + p, "SSH-", 4) == 0)) { ssh_banner(p, end, sport < dport); return; }
    if (is_http(p, end)) { http(p, end, "http", "HTTP"); return; }
    if ((sport == 53 || dport == 53) && len > 2) {
      const std::size_t msg = u16(p);
      if (msg + 2 <= len) { dns(p + 2, p + 2 + msg, P_DNS, "DNS"); return; }
    }
    if (sport == 22 || dport == 22) {
      layers.push_back("ssh");
      field(P_SSH);
      top(fmt("SSH Protocol, Encrypted packet (len=%zu)", len), p, len, "ssh");
      set_summary("SSHv2", fmt("%s: Encrypted packet (len=%zu)", sport == 22 ? "Server" : "Client", len));
      o.insight = "Encrypted SSH session data between " + o.src + " and " + o.dst + ".";
      return;
    }
    if (sport == 443 || dport == 443) {
      layers.push_back("tls");
      field(P_TLS);
      top(fmt("Transport Layer Security (continuation data, %zu bytes)", len), p, len, "tls");
      set_summary("TLS", fmt("Continuation Data (%zu bytes)", len));
      o.insight = "Encrypted data continuing a TLS record between " + o.src + " and " + o.dst + ".";
      return;
    }
    data(p, end, nullptr);
  }

  void udp(std::size_t p, std::size_t end, const L3& l3, bool fragmented) {
    layers.push_back("udp");
    field(P_UDP);
    o.meta.udp = true;
    if (!has(p, 8, std::min(end, n))) { top("User Datagram Protocol [truncated]", p, n - std::min(p, n), "udp"); malformed(tree ? &o.tree.back() : nullptr, "Truncated UDP header"); return; }
    const auto sport = u16(p), dport = u16(p + 2);
    const std::size_t ulen = u16(p + 4);
    const auto checksum = u16(p + 6);
    o.meta.sport = sport; o.meta.dport = dport;
    field(UDP_SRCPORT, sport); field(UDP_PORT, sport); field(UDP_DSTPORT, dport); field(UDP_PORT, dport); field(UDP_LENGTH, ulen);
    ProtoNode* node = top(fmt("User Datagram Protocol, Src Port: %u, Dst Port: %u", sport, dport), p, 8, "udp");
    if (tree) {
      add(node, fmt("Source Port: %u%s", sport, port_suffix(sport, false).c_str()), p, 2, fmt("udp.srcport == %u", sport));
      add(node, fmt("Destination Port: %u%s", dport, port_suffix(dport, false).c_str()), p + 2, 2, fmt("udp.dstport == %u", dport));
      add(node, fmt("Length: %zu", ulen), p + 4, 2, fmt("udp.length == %zu", ulen));
    }
    std::size_t uend = end;
    if (ulen < 8) { malformed(node, fmt("Bad UDP length %zu (< 8)", ulen), p + 4, 2); return; }
    if (!fragmented) {
      if (ulen > end - p) {
        if (!truncated) { malformed(node, fmt("UDP length %zu exceeds IP payload length %zu", ulen, end - p), p + 4, 2); return; }
      } else {
        uend = p + ulen;
      }
    }
    std::uint16_t expected = 0;
    const int status = fragmented ? 2 : l4_checksum(l3, p, uend, p + 6, checksum, expected, !l3.v6);
    if (status == 0) { field_text(UDP_CHECKSUM_STATUS, "good"); add(node, fmt("Checksum: 0x%04x [correct]", checksum), p + 6, 2, "udp.checksum.status == \"good\""); }
    else if (status == 1) {
      field_text(UDP_CHECKSUM_STATUS, "bad");
      o.meta.bad_checksum = true;
      auto* c = add(node, fmt("Checksum: 0x%04x incorrect, should be 0x%04x", checksum, expected), p + 6, 2, "udp.checksum.status == \"bad\"");
      expert(c ? c : node, Severity::error, "Checksum", "Bad UDP checksum", p + 6, 2);
    } else {
      field_text(UDP_CHECKSUM_STATUS, "unverified");
      add(node, checksum == 0 && !l3.v6 ? std::string("Checksum: 0x0000 [zero-value ignored]") : fmt("Checksum: 0x%04x [unverified]", checksum), p + 6, 2);
    }
    const std::size_t payload_off = p + 8;
    const std::size_t cap_end = std::min(uend, n);
    const std::size_t payload_len = cap_end > payload_off ? cap_end - payload_off : 0;
    o.meta.payload_offset = static_cast<std::uint32_t>(payload_off);
    o.meta.payload_length = static_cast<std::uint32_t>(payload_len);
    if (tree) add(node, fmt("UDP payload (%zu bytes)", ulen - 8), payload_off, payload_len);
    o.protocol = "UDP";
    o.info = fmt("%u → %u Len=%zu", sport, dport, ulen - 8);
    const std::string svc = well_known_service(std::min(sport, dport), false);
    o.insight = fmt("%zu bytes of ", ulen - 8) + (svc.empty() ? std::string("UDP") : svc) + " data from " + o.src + ":" + std::to_string(sport) + " to " + o.dst + ":" + std::to_string(dport) + ".";
    if (payload_len) field_bytes(UDP_PAYLOAD, payload_off, payload_len);
    if (!payload_len) return;
    const auto pe = payload_off + payload_len;
    if (sport == 53 || dport == 53) dns(payload_off, pe, P_DNS, "DNS");
    else if (sport == 5353 || dport == 5353) dns(payload_off, pe, P_MDNS, "MDNS");
    else if (sport == 5355 || dport == 5355) dns(payload_off, pe, P_LLMNR, "LLMNR");
    else if (sport == 67 || sport == 68 || dport == 67 || dport == 68) dhcp(payload_off, pe);
    else if (sport == 123 || dport == 123) ntp(payload_off, pe);
    else if (sport == 1900 || dport == 1900) http(payload_off, pe, "ssdp", "SSDP");
    else if (quic_candidate(payload_off, pe, sport, dport)) quic(payload_off, pe);
    else data(payload_off, pe, nullptr);
  }

  void icmp(std::size_t p, std::size_t end) {
    layers.push_back("icmp");
    field(P_ICMP);
    if (!has(p, 4, std::min(end, n))) { top("Internet Control Message Protocol [truncated]", p, n - std::min(p, n), "icmp"); malformed(tree ? &o.tree.back() : nullptr, "Truncated ICMP header"); return; }
    const auto type = u8(p), code = u8(p + 1);
    const auto checksum = u16(p + 2);
    field(ICMP_TYPE, type); field(ICMP_CODE, code);
    std::string label = icmp_type_name(type);
    if (type == 3) label += std::string(" (") + icmp_unreach_name(code) + ")";
    ProtoNode* node = top("Internet Control Message Protocol", p, std::min(end, n) - p, "icmp");
    add(node, fmt("Type: %u (%s)", type, icmp_type_name(type)), p, 1, fmt("icmp.type == %u", type));
    add(node, fmt("Code: %u%s", code, type == 3 ? (std::string(" (") + icmp_unreach_name(code) + ")").c_str() : ""), p + 1, 1, fmt("icmp.code == %u", code));
    if (!truncated && checksums && end <= n) {
      const bool good = fold(sum16(d + p, end - p)) == 0xffff;
      field_text(ICMP_CHECKSUM_STATUS, good ? "good" : "bad");
      auto* c = add(node, fmt("Checksum: 0x%04x [%s]", checksum, good ? "correct" : "incorrect"), p + 2, 2, fmt("icmp.checksum.status == \"%s\"", good ? "good" : "bad"));
      if (!good) { o.meta.bad_checksum = true; expert(c ? c : node, Severity::error, "Checksum", "Bad ICMP checksum", p + 2, 2); }
    } else {
      field_text(ICMP_CHECKSUM_STATUS, "unverified");
    }
    o.protocol = "ICMP";
    o.info = label;
    if ((type == 0 || type == 8) && has(p, 8, std::min(end, n))) {
      const auto ident = u16(p + 4), seqn = u16(p + 6);
      field(ICMP_IDENT, ident); field(ICMP_SEQ, seqn);
      add(node, fmt("Identifier (BE): %u (0x%04x)", ident, ident), p + 4, 2, fmt("icmp.ident == %u", ident));
      add(node, fmt("Sequence Number (BE): %u (0x%04x)", seqn, seqn), p + 6, 2, fmt("icmp.seq == %u", seqn));
      if (end > p + 8 && tree) add(node, fmt("Data (%zu bytes)", std::min(end, n) - (p + 8)), p + 8, std::min(end, n) - (p + 8));
      o.info += fmt("  id=0x%04x, seq=%u/%u", ident, seqn, static_cast<unsigned>(((seqn & 0xffU) << 8U) | (seqn >> 8U)));
      o.insight = type == 8 ? o.src + " is pinging " + o.dst + " to test whether it is reachable." : o.src + " answered a ping from " + o.dst + " — the host is reachable.";
    } else if ((type == 3 || type == 11) && has(p + 8, 20, std::min(end, n)) && (u8(p + 8) >> 4U) == 4) {
      const auto inner = p + 8;
      const auto iproto = u8(inner + 9);
      std::string orig = ipv4_text(u32(inner + 12)) + " → " + ipv4_text(u32(inner + 16)) + " (" + ip_proto_name(iproto) + ")";
      const std::size_t ihl = (u8(inner) & 15U) * 4U;
      if ((iproto == 6 || iproto == 17) && has(inner + ihl, 4, std::min(end, n))) orig += fmt(" ports %u → %u", u16(inner + ihl), u16(inner + ihl + 2));
      add(node, "Original datagram: " + orig, inner, std::min(end, n) - inner);
      o.info += " — " + orig;
      expert(node, Severity::warn, "Response", label);
      o.insight = o.src + " reports that a packet (" + orig + ") could not be delivered: " + label + ".";
    } else {
      o.insight = o.src + " sent an ICMP " + label + " message to " + o.dst + ".";
    }
  }

  void icmpv6(std::size_t p, std::size_t end, const L3& l3) {
    layers.push_back("icmpv6");
    field(P_ICMPV6);
    if (!has(p, 4, std::min(end, n))) { top("Internet Control Message Protocol v6 [truncated]", p, n - std::min(p, n), "icmpv6"); malformed(tree ? &o.tree.back() : nullptr, "Truncated ICMPv6 header"); return; }
    const auto type = u8(p), code = u8(p + 1);
    field(ICMPV6_TYPE, type); field(ICMPV6_CODE, code);
    ProtoNode* node = top("Internet Control Message Protocol v6", p, std::min(end, n) - p, "icmpv6");
    add(node, fmt("Type: %s (%u)", icmpv6_type_name(type), type), p, 1, fmt("icmpv6.type == %u", type));
    add(node, fmt("Code: %u", code), p + 1, 1, fmt("icmpv6.code == %u", code));
    std::uint16_t expected = 0;
    const int status = l4_checksum(l3, p, end, p + 2, u16(p + 2), expected, false);
    if (status == 1) { o.meta.bad_checksum = true; expert(node, Severity::error, "Checksum", "Bad ICMPv6 checksum", p + 2, 2); }
    add(node, fmt("Checksum: 0x%04x [%s]", u16(p + 2), status == 0 ? "correct" : status == 1 ? "incorrect" : "unverified"), p + 2, 2);
    o.protocol = "ICMPv6";
    o.info = icmpv6_type_name(type);
    if ((type == 135 || type == 136) && has(p + 8, 16, std::min(end, n))) {
      field_v6(ICMPV6_ND_TARGET, p + 8);
      const auto target = format_ipv6(d + p + 8);
      add(node, "Target Address: " + target, p + 8, 16, "icmpv6.nd.ns.target_address == " + target);
      o.info += (type == 135 ? " for " : " ") + target;
      o.insight = type == 135 ? o.src + " asks which device owns " + target + " (IPv6 neighbor discovery, like ARP)." : o.src + " announces that it owns " + target + ".";
    } else if ((type == 128 || type == 129) && has(p, 8, std::min(end, n))) {
      o.info += fmt(" id=0x%04x, seq=%u", u16(p + 4), u16(p + 6));
      o.insight = type == 128 ? o.src + " is pinging " + o.dst + " over IPv6." : o.src + " answered an IPv6 ping.";
    } else {
      o.insight = o.src + " sent an ICMPv6 " + icmpv6_type_name(type) + " message.";
    }
  }

  void igmp(std::size_t p, std::size_t end) {
    layers.push_back("igmp");
    field(P_IGMP);
    if (!has(p, 1, std::min(end, n))) { malformed(nullptr, "Truncated IGMP"); return; }
    const auto type = u8(p);
    field(IGMP_TYPE, type);
    const char* name = type == 0x11 ? "Membership Query" : type == 0x16 ? "Membership Report v2" : type == 0x17 ? "Leave Group" : type == 0x22 ? "Membership Report v3" : type == 0x12 ? "Membership Report v1" : "IGMP message";
    auto* node = top(std::string("Internet Group Management Protocol, ") + name, p, std::min(end, n) - p, "igmp");
    add(node, fmt("Type: %s (0x%02x)", name, type), p, 1, fmt("igmp.type == 0x%02x", type));
    if (has(p, 8, std::min(end, n)) && type != 0x22) { o.info = std::string(name) + " " + ipv4_text(u32(p + 4)); add(node, "Group Address: " + ipv4_text(u32(p + 4)), p + 4, 4); }
    else o.info = name;
    o.protocol = "IGMP";
    o.insight = o.src + " manages multicast group membership (" + name + ").";
  }

  // ---- application protocols ----------------------------------------------
  bool dns_name(std::size_t msg, std::size_t end, std::size_t start, std::size_t& next, std::string& name) const {
    std::size_t cursor = start;
    bool jumped = false;
    unsigned jumps = 0;
    name.clear();
    for (unsigned steps = 0; steps < 128; ++steps) {
      if (cursor >= end) return false;
      const auto label = u8(cursor);
      if ((label & 0xc0U) == 0xc0U) {
        if (cursor + 1 >= end) return false;
        const std::size_t target = msg + ((static_cast<std::size_t>(label & 0x3fU) << 8U) | u8(cursor + 1));
        if (target >= cursor || target >= end) return false;
        if (!jumped) next = cursor + 2;
        if (++jumps > 16) return false;
        cursor = target;
        jumped = true;
        continue;
      }
      if (label & 0xc0U) return false;
      ++cursor;
      if (label == 0) {
        if (!jumped) next = cursor;
        if (name.empty()) name = "<Root>";
        return true;
      }
      if (cursor + label > end || name.size() + label > 254) return false;
      if (!name.empty()) name += '.';
      for (std::size_t i = 0; i < label; ++i) {
        const auto c = u8(cursor + i);
        name += (c >= 0x20 && c < 0x7f) ? static_cast<char>(c) : '?';
      }
      cursor += label;
    }
    return false;
  }

  void dns(std::size_t p, std::size_t end, F proto_id, const char* proto_name) {
    const std::string lname = proto_id == P_DNS ? "dns" : proto_id == P_MDNS ? "mdns" : "llmnr";
    layers.push_back(lname);
    field(proto_id);
    if (proto_id != P_DNS) field(P_DNS);
    ProtoNode* node = top(proto_id == P_DNS ? "Domain Name System" : proto_id == P_MDNS ? "Multicast Domain Name System" : "Link-local Multicast Name Resolution", p, end - p, lname);
    if (end - p < 12) { malformed(node, "Truncated DNS header", p, end - p); o.protocol = proto_name; return; }
    const auto id = u16(p), flags = u16(p + 2);
    const auto qd = u16(p + 4), an = u16(p + 6), ns = u16(p + 8), ar = u16(p + 10);
    const bool response = (flags & 0x8000U) != 0;
    const unsigned opcode = (flags >> 11U) & 15U, rcode = flags & 15U;
    field(DNS_ID, id); field(DNS_RESPONSE, response); field(DNS_OPCODE, opcode); field(DNS_RCODE, rcode);
    field(DNS_COUNT_QUERIES, qd); field(DNS_COUNT_ANSWERS, an);
    add(node, fmt("Transaction ID: 0x%04x", id), p, 2, fmt("dns.id == 0x%04x", id));
    auto* fl = add(node, fmt("Flags: 0x%04x %s%s", flags, opcode == 0 ? "Standard query" : "Query", response ? (std::string(" response, ") + dns_rcode_name(rcode)).c_str() : ""), p + 2, 2);
    add(fl, fmt("Response: Message is a %s", response ? "response" : "query"), p + 2, 2, fmt("dns.flags.response == %u", response ? 1 : 0));
    if (response) add(fl, fmt("Reply code: %s (%u)", dns_rcode_name(rcode), rcode), p + 2, 2, fmt("dns.flags.rcode == %u", rcode));
    add(node, fmt("Questions: %u", qd), p + 4, 2);
    add(node, fmt("Answer RRs: %u", an), p + 6, 2);
    add(node, fmt("Authority RRs: %u", ns), p + 8, 2);
    add(node, fmt("Additional RRs: %u", ar), p + 10, 2);
    std::size_t q = p + 12;
    std::string qname;
    std::uint16_t qtype = 0;
    auto* queries = qd ? add(node, "Queries", q, 0) : nullptr;
    for (unsigned i = 0; i < qd && i < 16; ++i) {
      std::string name;
      std::size_t next = q;
      if (!dns_name(p, end, q, next, name) || next + 4 > end) { malformed(node, "Malformed DNS question", q, end - q); finish_dns(response, rcode, id, qname, qtype, {}, proto_name); return; }
      const auto type = u16(next), cls = u16(next + 2);
      if (i == 0) { qname = name; qtype = type; }
      field_text(DNS_QRY_NAME, name); field(DNS_QRY_TYPE, type);
      add(queries, fmt("%s: type %s, class %s", name.c_str(), dns_type_text(type).c_str(), (cls & 0x7fffU) == 1 ? "IN" : "other"), q, next + 4 - q, "dns.qry.name == \"" + name + "\"");
      q = next + 4;
    }
    if (queries) queries->length = static_cast<std::uint32_t>(q - queries->offset);
    std::vector<std::string> answer_summaries;
    const unsigned total_rr = std::min<unsigned>(static_cast<unsigned>(an) + ns + ar, 64U);
    ProtoNode* section = nullptr;
    for (unsigned i = 0; i < total_rr; ++i) {
      const bool is_answer = i < an;
      if (i == 0 && an) section = add(node, "Answers", q, 0);
      else if (i == an && ns) section = add(node, "Authoritative nameservers", q, 0);
      else if (i == static_cast<unsigned>(an) + ns && ar) section = add(node, "Additional records", q, 0);
      std::string name;
      std::size_t next = q;
      if (!dns_name(p, end, q, next, name) || next + 10 > end) { malformed(node, "Malformed DNS resource record", q, end - std::min(q, end)); break; }
      const auto type = u16(next), cls = u16(next + 2);
      const auto ttl = u32(next + 4);
      const std::size_t rdlen = u16(next + 8);
      const std::size_t rdata = next + 10;
      if (rdata + rdlen > end) { malformed(node, "DNS resource record data exceeds message", next + 8, 2); break; }
      std::string value;
      if (type == 1 && rdlen == 4) {
        value = ipv4_text(u32(rdata));
        if (is_answer) { field(DNS_A, u32(rdata)); o.meta.learned_names.emplace_back(value, qname.empty() ? name : qname); }
      } else if (type == 28 && rdlen == 16) {
        value = format_ipv6(d + rdata);
        if (is_answer) { field_v6(DNS_AAAA, rdata); o.meta.learned_names.emplace_back(value, qname.empty() ? name : qname); }
      } else if (type == 5 || type == 12 || type == 2) {
        std::size_t dummy = rdata;
        if (dns_name(p, end, rdata, dummy, value) && is_answer) field_text(type == 5 ? DNS_CNAME : type == 12 ? DNS_PTR : DNS_NS, value);
      } else if (type == 15 && rdlen > 2) {
        std::size_t dummy = rdata + 2;
        if (dns_name(p, end, rdata + 2, dummy, value) && is_answer) field_text(DNS_MX, value);
      } else if (type == 16 && rdlen > 0) {
        const std::size_t tl = std::min<std::size_t>(u8(rdata), rdlen - 1);
        value = printable(d + rdata + 1, tl, 120);
        if (is_answer) field_text(DNS_TXT, value);
      } else if (type == 41) {
        value = fmt("UDP payload size %u", cls);
      }
      if (is_answer) { field_text(DNS_RESP_NAME, name); field(DNS_RESP_TTL, ttl); answer_summaries.push_back(dns_type_text(type) + (value.empty() ? "" : " " + value)); }
      if (type == 41) add(section, "<Root>: type OPT, " + value, q, rdata + rdlen - q);
      else add(section, fmt("%s: type %s, class IN, ttl %u", name.c_str(), dns_type_text(type).c_str(), ttl) + (value.empty() ? std::string() : ", " + value), q, rdata + rdlen - q,
               type == 1 && rdlen == 4 ? "dns.a == " + value : type == 28 && rdlen == 16 ? "dns.aaaa == " + value : "dns.resp.name == \"" + name + "\"");
      if (section) section->length = static_cast<std::uint32_t>(rdata + rdlen - section->offset);
      q = rdata + rdlen;
    }
    finish_dns(response, rcode, id, qname, qtype, answer_summaries, proto_name);
  }

  void finish_dns(bool response, unsigned rcode, std::uint16_t id, const std::string& qname, std::uint16_t qtype, const std::vector<std::string>& answers, const char* proto_name) {
    o.protocol = proto_name;
    o.meta.dns_query = qname;
    std::string info = response ? "Standard query response" : "Standard query";
    info += fmt(" 0x%04x", id);
    if (response && rcode) info += std::string(" ") + dns_rcode_name(rcode);
    if (!qname.empty()) info += " " + dns_type_text(qtype) + " " + qname;
    for (std::size_t i = 0; i < answers.size() && i < 6; ++i) info += " " + answers[i];
    if (answers.size() > 6) info += " ...";
    o.info = info;
    if (!response) o.insight = o.src + " asks " + o.dst + " for the " + dns_type_text(qtype) + " record of " + (qname.empty() ? "(no name)" : qname) + ".";
    else if (rcode == 3) o.insight = "The DNS server says " + qname + " does not exist (NXDOMAIN).";
    else if (rcode) o.insight = std::string("The DNS lookup for ") + qname + " failed: " + dns_rcode_name(rcode) + ".";
    else if (answers.empty()) o.insight = "The DNS server answered the query for " + qname + " with no records.";
    else o.insight = "DNS answer: " + qname + " → " + answers.front() + (answers.size() > 1 ? fmt(" (+%zu more)", answers.size() - 1) : std::string()) + ".";
  }

  void dhcp(std::size_t p, std::size_t end) {
    layers.push_back("dhcp");
    field(P_DHCP);
    ProtoNode* node = top("Dynamic Host Configuration Protocol", p, end - p, "dhcp");
    if (end - p < 240) { malformed(node, "Truncated BOOTP/DHCP message", p, end - p); o.protocol = "DHCP"; return; }
    const auto op = u8(p);
    const auto xid = u32(p + 4);
    const auto ciaddr = u32(p + 12), yiaddr = u32(p + 16), siaddr = u32(p + 20);
    field(DHCP_ID, xid);
    field_mac(DHCP_HW_MAC, p + 28);
    field(DHCP_IP_CLIENT, ciaddr); field(DHCP_IP_YOUR, yiaddr);
    const auto client_mac = format_mac(d + p + 28);
    add(node, fmt("Message type: Boot %s (%u)", op == 1 ? "Request" : "Reply", op), p, 1);
    add(node, fmt("Transaction ID: 0x%08x", xid), p + 4, 4, fmt("dhcp.id == 0x%08x", xid));
    add(node, "Client IP address: " + ipv4_text(ciaddr), p + 12, 4);
    add(node, "Your (client) IP address: " + ipv4_text(yiaddr), p + 16, 4, "dhcp.ip.your == " + ipv4_text(yiaddr));
    add(node, "Next server IP address: " + ipv4_text(siaddr), p + 20, 4);
    add(node, "Client MAC address: " + mac_label(p + 28), p + 28, 6, "dhcp.hw.mac_addr == " + client_mac);
    unsigned type = 0;
    std::string hostname;
    std::uint32_t requested = 0, server = 0;
    if (u32(p + 236) == 0x63825363U) {
      add(node, "Magic cookie: DHCP", p + 236, 4);
      std::size_t q = p + 240;
      for (unsigned count = 0; q < end && count < 128; ++count) {
        const auto code = u8(q);
        if (code == 0) { ++q; continue; }
        if (code == 255) { add(node, "Option: (255) End", q, 1); break; }
        if (q + 1 >= end) { malformed(node, "Truncated DHCP option", q, 1); break; }
        const std::size_t len = u8(q + 1);
        if (q + 2 + len > end) { malformed(node, fmt("DHCP option %u exceeds message", code), q, 2); break; }
        const auto v = q + 2;
        std::string label = fmt("Option: (%u) ", code);
        if (code == 53 && len >= 1) { type = u8(v); field(DHCP_TYPE, type); label += fmt("DHCP Message Type (%s)", dhcp_type_name(type)); }
        else if (code == 50 && len == 4) { requested = u32(v); field(DHCP_REQUESTED_IP, requested); label += "Requested IP Address (" + ipv4_text(requested) + ")"; }
        else if (code == 54 && len == 4) { server = u32(v); field(DHCP_SERVER_ID, server); label += "DHCP Server Identifier (" + ipv4_text(server) + ")"; }
        else if (code == 51 && len == 4) { field(DHCP_LEASE, u32(v)); label += fmt("IP Address Lease Time (%u s)", u32(v)); }
        else if (code == 1 && len == 4) label += "Subnet Mask (" + ipv4_text(u32(v)) + ")";
        else if (code == 3 && len >= 4) label += "Router (" + ipv4_text(u32(v)) + ")";
        else if (code == 6 && len >= 4) { label += "Domain Name Server ("; for (std::size_t i = 0; i + 4 <= len; i += 4) label += (i ? ", " : "") + ipv4_text(u32(v + i)); label += ")"; }
        else if (code == 12) { hostname = printable(d + v, len, 64); field_text(DHCP_HOSTNAME, hostname); label += "Host Name (" + hostname + ")"; }
        else if (code == 60) { const auto vc = printable(d + v, len, 64); field_text(DHCP_VENDOR_CLASS, vc); label += "Vendor class identifier (" + vc + ")"; }
        else if (code == 55) label += fmt("Parameter Request List (%zu items)", len);
        else if (code == 61) label += "Client identifier";
        else if (code == 15) label += "Domain Name (" + printable(d + v, len, 64) + ")";
        else label += fmt("length %zu", len);
        add(node, label, q, len + 2);
        q += 2 + len;
      }
    }
    const char* tname = type ? dhcp_type_name(type) : (op == 1 ? "BOOTP Request" : "BOOTP Reply");
    o.protocol = "DHCP";
    o.info = fmt("DHCP %s - Transaction ID 0x%08x", tname, xid);
    if (!hostname.empty()) {
      o.info += " (" + hostname + ")";
      const auto addr = requested ? requested : ciaddr;
      if (addr) o.meta.learned_names.emplace_back(ipv4_text(addr), hostname);
    }
    switch (type) {
      case 1: o.insight = "Device " + client_mac + (hostname.empty() ? "" : " (" + hostname + ")") + " is looking for a DHCP server to get an IP address."; break;
      case 2: o.insight = "DHCP server " + (server ? ipv4_text(server) : o.src) + " offers address " + ipv4_text(yiaddr) + " to " + client_mac + "."; break;
      case 3: o.insight = "Device " + client_mac + " requests address " + (requested ? ipv4_text(requested) : ipv4_text(ciaddr)) + " from the DHCP server."; break;
      case 5: o.insight = "DHCP server confirmed: " + client_mac + " may now use " + ipv4_text(yiaddr) + "."; break;
      case 6: o.insight = "DHCP server refused the address request from " + client_mac + "."; break;
      default: o.insight = std::string("DHCP ") + tname + " message for " + client_mac + ".";
    }
  }

  void ntp(std::size_t p, std::size_t end) {
    layers.push_back("ntp");
    field(P_NTP);
    ProtoNode* node = top("Network Time Protocol", p, end - p, "ntp");
    o.protocol = "NTP";
    if (end - p < 48) { malformed(node, "Truncated NTP message", p, end - p); return; }
    const unsigned li = u8(p) >> 6U, vn = (u8(p) >> 3U) & 7U, mode = u8(p) & 7U;
    const auto stratum = u8(p + 1);
    field(NTP_MODE, mode); field(NTP_STRATUM, stratum);
    static const char* modes[] = {"reserved", "symmetric active", "symmetric passive", "client", "server", "broadcast", "control", "private"};
    add(node, fmt("Flags: Leap %u, Version %u, Mode %s (%u)", li, vn, modes[mode], mode), p, 1, fmt("ntp.flags.mode == %u", mode));
    add(node, fmt("Peer Clock Stratum: %u", stratum), p + 1, 1, fmt("ntp.stratum == %u", stratum));
    const auto tx = u32(p + 40);
    if (tx > 2208988800U) {
      const std::uint64_t unix_s = tx - 2208988800ULL;
      add(node, "Transmit Timestamp: " + local_time_text(unix_s * 1000000ULL), p + 40, 8);
    }
    o.info = fmt("NTP Version %u, %s", vn, modes[mode]);
    o.insight = "Clock synchronisation (NTP " + std::string(modes[mode]) + ") between " + o.src + " and " + o.dst + ".";
  }

  bool quic_candidate(std::size_t p, std::size_t end, std::uint16_t sport, std::uint16_t dport) const {
    if (end - p < 6) return false;
    const auto first = u8(p);
    if ((first & 0x40U) == 0) return false;
    if (first & 0x80U) {
      const auto version = u32(p + 1);
      if (version == 1 || version == 0x6b3343cfU || (version & 0xffffff00U) == 0xff000000U || version == 0) return true;
    }
    return sport == 443 || dport == 443;
  }

  void quic(std::size_t p, std::size_t end) {
    layers.push_back("quic");
    field(P_QUIC);
    ProtoNode* node = top("QUIC IETF", p, end - p, "quic");
    o.protocol = "QUIC";
    const auto first = u8(p);
    if (first & 0x80U) {
      const auto version = u32(p + 1);
      const unsigned type = (first >> 4U) & 3U;
      field(QUIC_VERSION, version);
      field(QUIC_LONG_TYPE, type);
      static const char* types[] = {"Initial", "0-RTT", "Handshake", "Retry"};
      add(node, fmt("Header Form: Long Header, Packet Type: %s", version == 0 ? "Version Negotiation" : types[type]), p, 1, fmt("quic.long.packet_type == %u", type));
      add(node, fmt("Version: %s (0x%08x)", version == 1 ? "1" : version == 0x6b3343cfU ? "2" : "other", version), p + 1, 4, fmt("quic.version == 0x%08x", version));
      std::size_t q = p + 5;
      if (q < end) {
        const std::size_t dcil = u8(q);
        if (q + 1 + dcil <= end) {
          std::string cid;
          for (std::size_t i = 0; i < dcil; ++i) cid += fmt("%02x", u8(q + 1 + i));
          add(node, "Destination Connection ID: " + cid, q + 1, dcil);
          o.info = std::string(version == 0 ? "Version Negotiation" : types[type]) + ", DCID=" + cid;
        }
      }
      if (o.info.empty()) o.info = types[type];
      o.insight = "QUIC handshake packet (" + std::string(version == 0 ? "Version Negotiation" : types[type]) + "). QUIC carries HTTP/3 and is encrypted end to end.";
    } else {
      add(node, "Header Form: Short Header (1-RTT protected payload)", p, 1);
      o.info = "Protected Payload (KP0)";
      o.insight = "Encrypted QUIC (likely HTTP/3) traffic between " + o.src + " and " + o.dst + ".";
    }
  }

  void ssh_banner(std::size_t p, std::size_t end, bool from_server) {
    layers.push_back("ssh");
    field(P_SSH);
    std::size_t e = p;
    while (e < end && d[e] != '\r' && d[e] != '\n' && e - p < 255) ++e;
    const std::string banner(reinterpret_cast<const char*>(d + p), e - p);
    field_text(SSH_PROTOCOL, banner);
    auto* node = top("SSH Protocol", p, end - p, "ssh");
    add(node, "Protocol: " + banner, p, e - p, "ssh.protocol == \"" + banner + "\"");
    o.protocol = "SSH";
    o.info = std::string(from_server ? "Server" : "Client") + ": Protocol (" + banner + ")";
    o.insight = std::string(from_server ? "The SSH server" : "The SSH client") + " announces its software version: " + banner + ".";
  }

  bool is_http(std::size_t p, std::size_t end) const {
    static const char* starts[] = {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "HTTP/1.", "NOTIFY ", "M-SEARCH "};
    for (const char* s : starts) {
      const auto len = std::strlen(s);
      if (end - p >= len && std::memcmp(d + p, s, len) == 0) return true;
    }
    return false;
  }

  void http(std::size_t p, std::size_t end, const char* lname, const char* proto) {
    layers.push_back(lname);
    if (std::strcmp(lname, "http") == 0) field(P_HTTP); else field(P_SSDP);
    ProtoNode* node = top(std::strcmp(lname, "http") == 0 ? "Hypertext Transfer Protocol" : "Simple Service Discovery Protocol", p, end - p, lname);
    o.protocol = proto;
    std::size_t line_start = p;
    std::string first;
    std::string content_type, host, ua;
    bool response = false;
    bool body_found = false;
    for (unsigned lines = 0; line_start < end && lines < 100; ++lines) {
      std::size_t e = line_start;
      while (e < end && d[e] != '\n') ++e;
      std::size_t text_end = e;
      if (text_end > line_start && d[text_end - 1] == '\r') --text_end;
      const std::string line(reinterpret_cast<const char*>(d + line_start), text_end - line_start);
      if (lines == 0) {
        first = line;
        response = line.compare(0, 5, "HTTP/") == 0;
        if (response) {
          field(HTTP_RESPONSE);
          const auto sp = line.find(' ');
          if (sp != std::string::npos) {
            unsigned code = 0;
            for (std::size_t i = sp + 1; i < line.size() && i < sp + 4 && line[i] >= '0' && line[i] <= '9'; ++i) code = code * 10U + static_cast<unsigned>(line[i] - '0');
            field(HTTP_CODE, code);
            if (sp + 5 <= line.size()) field_text(HTTP_PHRASE, line.substr(sp + 5));
            if (code >= 400) expert(node, Severity::warn, "Response", fmt("HTTP error status %u", code));
          }
        } else {
          field(HTTP_REQUEST);
          const auto a = line.find(' ');
          const auto b = line.rfind(' ');
          if (a != std::string::npos) {
            field_text(HTTP_METHOD, line.substr(0, a));
            if (b != std::string::npos && b > a) { field_text(HTTP_URI, line.substr(a + 1, b - a - 1)); field_text(HTTP_VERSION, line.substr(b + 1)); }
          }
        }
        add(node, line + "\\r\\n", line_start, e - line_start + 1, response ? "http.response" : "http.request");
      } else if (line.empty()) {
        body_found = true;
        line_start = e + 1;
        break;
      } else {
        const auto colon = line.find(':');
        std::string key = colon == std::string::npos ? line : line.substr(0, colon);
        std::string value = colon == std::string::npos ? std::string() : line.substr(colon + 1);
        while (!value.empty() && value.front() == ' ') value.erase(value.begin());
        std::string lower = key;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        std::string filter;
        if (lower == "host") { host = value; field_text(HTTP_HOST, value); filter = "http.host == \"" + value + "\""; }
        else if (lower == "user-agent") { ua = value; field_text(HTTP_USER_AGENT, value); filter = "http.user_agent == \"" + value + "\""; }
        else if (lower == "content-type") { content_type = value; field_text(HTTP_CONTENT_TYPE, value); }
        else if (lower == "server") field_text(HTTP_SERVER, value);
        else if (lower == "authorization") {
          field_text(HTTP_AUTHORIZATION, value);
          expert(node, Severity::warn, "Security", value.compare(0, 6, "Basic ") == 0 ? "Credentials sent in clear text (HTTP Basic authentication)" : "Authorization header sent over unencrypted HTTP", line_start, text_end - line_start);
        }
        add(node, line + "\\r\\n", line_start, e - line_start + 1, filter);
      }
      line_start = e + 1;
    }
    if (body_found && line_start < end && tree) add(node, fmt("Body: %zu bytes", end - line_start), line_start, end - line_start);
    if (!host.empty() && std::strcmp(lname, "http") == 0) {
      std::string bare = host;
      const auto colon = bare.find(':');
      if (colon != std::string::npos && bare.find(':', colon + 1) == std::string::npos) bare.resize(colon);
      o.meta.http_host = bare;
      if (!response) o.meta.learned_names.emplace_back(o.dst, bare);
    }
    o.info = first + (response && !content_type.empty() ? "  (" + content_type + ")" : "");
    if (std::strcmp(lname, "ssdp") == 0) o.insight = o.src + " uses SSDP (UPnP discovery) to find or announce devices on the local network.";
    else if (response) o.insight = o.src + " responded: " + first + ". This exchange is unencrypted HTTP.";
    else {
      const auto a = first.find(' ');
      const auto b = first.rfind(' ');
      const std::string uri = (a != std::string::npos && b > a) ? first.substr(a + 1, b - a - 1) : std::string();
      o.insight = o.src + " requested " + (host.empty() ? o.dst : host) + uri + " over unencrypted HTTP — anyone on the path can read or modify it.";
    }
    if (!response && std::strcmp(lname, "http") == 0) expert(node, Severity::chat, "Sequence", first);
  }

  void tls(std::size_t p, std::size_t end) {
    layers.push_back("tls");
    field(P_TLS);
    std::vector<std::string> parts;
    std::uint16_t shown_version = 0;
    std::size_t q = p;
    for (unsigned records = 0; q + 5 <= end && records < 32; ++records) {
      const auto ctype = u8(q);
      const auto version = u16(q + 1);
      const std::size_t rlen = u16(q + 3);
      if (ctype < 20 || ctype > 24 || (version >> 8U) != 3) {
        if (records == 0) break;
        top(fmt("Transport Layer Security (continuation, %zu bytes)", end - q), q, end - q, "tls");
        break;
      }
      field(TLS_RECORD_TYPE, ctype);
      field(TLS_RECORD_VERSION, version);
      if (!shown_version) shown_version = version;
      const std::size_t avail = std::min(rlen, end - (q + 5));
      const char* vname = tls_version_name(version);
      const char* tname = ctype == 20 ? "Change Cipher Spec" : ctype == 21 ? "Alert" : ctype == 22 ? "Handshake" : ctype == 23 ? "Application Data" : "Heartbeat";
      ProtoNode* node = top(fmt("Transport Layer Security, %s Record Layer: %s", vname ? vname : "TLS", tname), q, 5 + avail, "tls");
      add(node, fmt("Content Type: %s (%u)", tname, ctype), q, 1, fmt("tls.record.content_type == %u", ctype));
      add(node, fmt("Version: %s (0x%04x)", vname ? vname : "unknown", version), q + 1, 2, fmt("tls.record.version == 0x%04x", version));
      add(node, fmt("Length: %zu", rlen), q + 3, 2);
      if (avail < rlen) add(node, fmt("[Record continues in a later segment: %zu of %zu bytes present]", avail, rlen), q + 5, avail);
      const std::size_t body = q + 5;
      if (ctype == 22 && avail >= 4) {
        const auto htype = u8(body);
        const std::size_t hlen = u24(body + 1);
        field(TLS_HS_TYPE, htype);
        const char* hname = tls_handshake_name(htype);
        if (!hname || hlen > 0x100000) { parts.push_back("Encrypted Handshake Message"); add(node, "Encrypted Handshake Message", body, avail); }
        else {
          parts.push_back(hname);
          auto* hs = add(node, fmt("Handshake Protocol: %s", hname), body, std::min(hlen + 4, avail), fmt("tls.handshake.type == %u", htype));
          add(hs, fmt("Handshake Type: %s (%u)", hname, htype), body, 1);
          add(hs, fmt("Length: %zu", hlen), body + 1, 3);
          const std::size_t hend = std::min(body + 4 + hlen, body + avail);
          if (htype == 1) client_hello(hs, body + 4, hend, shown_version);
          else if (htype == 2) server_hello(hs, body + 4, hend, shown_version);
        }
      } else if (ctype == 21) {
        if (rlen == 2 && avail == 2) {
          const auto level = u8(body), desc = u8(body + 1);
          field(TLS_ALERT_DESC, desc);
          add(node, fmt("Alert Message: Level %s (%u), Description: %s (%u)", level == 2 ? "Fatal" : "Warning", level, tls_alert_name(desc), desc), body, 2, fmt("tls.alert_message.desc == %u", desc));
          parts.push_back(fmt("Alert (Level: %s, Description: %s)", level == 2 ? "Fatal" : "Warning", tls_alert_name(desc)));
          if (level == 2) expert(node, Severity::warn, "Security", std::string("TLS fatal alert: ") + tls_alert_name(desc));
        } else {
          parts.push_back("Encrypted Alert");
        }
      } else if (ctype == 20) {
        parts.push_back("Change Cipher Spec");
      } else if (ctype == 23) {
        parts.push_back("Application Data");
        add(node, fmt("Encrypted Application Data: %zu bytes", avail), body, avail);
      } else {
        parts.push_back(tname);
      }
      q += 5 + rlen;
    }
    std::uint16_t v = shown_version;
    for (const auto& f : o.fields)
      if ((f.id == TLS_SUPPORTED_VERSION || f.id == TLS_HS_VERSION) && f.number > v && f.number <= 0x0304) v = static_cast<std::uint16_t>(f.number);
    const char* vname = tls_version_name(v);
    o.protocol = vname ? vname : "TLS";
    std::string info;
    for (std::size_t i = 0; i < parts.size(); ++i) {
      if (i && parts[i] == parts[i - 1]) continue;
      if (!info.empty()) info += ", ";
      info += parts[i];
    }
    if (!sni.empty()) info += " (SNI=" + sni + ")";
    o.info = info.empty() ? "Continuation Data" : info;
    if (!sni.empty()) o.insight = o.src + " starts an encrypted TLS session with " + sni + ". The server name travels in clear text; everything after the handshake is encrypted.";
    else if (std::find(parts.begin(), parts.end(), "Server Hello") != parts.end()) o.insight = o.src + " agreed to the TLS session; keys are being negotiated.";
    else o.insight = "Encrypted TLS traffic between " + o.src + " and " + o.dst + "; the content is not visible without the session keys.";
  }

  void client_hello(ProtoNode* hs, std::size_t p, std::size_t end, std::uint16_t& version_out) {
    if (end - p < 38) return;
    const auto version = u16(p);
    field(TLS_HS_VERSION, version);
    if (version > version_out && version <= 0x0304) version_out = version;
    add(hs, fmt("Version: %s (0x%04x)", tls_version_name(version) ? tls_version_name(version) : "unknown", version), p, 2);
    std::size_t q = p + 34;
    const std::size_t sid = u8(q);
    q += 1 + sid;
    if (q + 2 > end) return;
    const std::size_t cslen = u16(q);
    std::vector<std::uint16_t> ciphers;
    for (std::size_t i = q + 2; i + 1 < q + 2 + cslen && i + 1 < end; i += 2) if (!is_grease(u16(i))) ciphers.push_back(u16(i));
    add(hs, fmt("Cipher Suites (%zu suites)", cslen / 2), q, 2 + cslen);
    q += 2 + cslen;
    if (q >= end) return;
    const std::size_t comp = u8(q);
    q += 1 + comp;
    std::vector<std::uint16_t> exts, groups;
    std::vector<std::uint8_t> formats;
    if (q + 2 <= end) {
      const std::size_t elen = u16(q);
      std::size_t e = q + 2;
      const std::size_t eend = std::min(end, e + elen);
      while (e + 4 <= eend) {
        const auto type = u16(e);
        const std::size_t len = u16(e + 2);
        const std::size_t v = e + 4;
        if (v + len > eend) break;
        if (!is_grease(type)) exts.push_back(type);
        if (type == 0 && len >= 5) {
          const std::size_t nl = u16(v + 3);
          if (v + 5 + nl <= v + len) {
            sni = std::string(reinterpret_cast<const char*>(d + v + 5), nl);
            field_text(TLS_SNI, sni);
            o.meta.tls_sni = sni;
            o.meta.learned_names.emplace_back(o.dst, sni);
            add(hs, "Extension: server_name (SNI=" + sni + ")", e, len + 4, "tls.handshake.extensions_server_name == \"" + sni + "\"");
          }
        } else if (type == 10 && len >= 2) {
          for (std::size_t i = v + 2; i + 1 < v + len; i += 2) if (!is_grease(u16(i))) groups.push_back(u16(i));
          add(hs, fmt("Extension: supported_groups (%zu groups)", groups.size()), e, len + 4);
        } else if (type == 11 && len >= 1) {
          for (std::size_t i = v + 1; i < v + len && i < v + 1 + u8(v); ++i) formats.push_back(u8(i));
          add(hs, "Extension: ec_point_formats", e, len + 4);
        } else if (type == 16 && len >= 2) {
          std::string alpn;
          for (std::size_t i = v + 2; i < v + len;) {
            const std::size_t l = u8(i);
            if (i + 1 + l > v + len) break;
            const std::string proto(reinterpret_cast<const char*>(d + i + 1), l);
            field_text(TLS_ALPN, proto);
            alpn += (alpn.empty() ? "" : ",") + proto;
            i += 1 + l;
          }
          add(hs, "Extension: application_layer_protocol_negotiation (" + alpn + ")", e, len + 4, "tls.handshake.extensions_alpn_str");
        } else if (type == 43 && len >= 1) {
          std::string list;
          for (std::size_t i = v + 1; i + 1 < v + len; i += 2) {
            const auto sv = u16(i);
            if (is_grease(sv)) continue;
            field(TLS_SUPPORTED_VERSION, sv);
            if (sv > version_out && sv <= 0x0304) version_out = sv;
            list += std::string(list.empty() ? "" : ", ") + (tls_version_name(sv) ? tls_version_name(sv) : "?");
          }
          add(hs, "Extension: supported_versions (" + list + ")", e, len + 4);
        } else {
          add(hs, fmt("Extension: type %u (len=%zu)", type, len), e, len + 4);
        }
        e = v + len;
      }
    }
    auto join = [](const auto& values) {
      std::string s;
      for (std::size_t i = 0; i < values.size(); ++i) { if (i) s += '-'; s += std::to_string(values[i]); }
      return s;
    };
    const std::string ja3 = std::to_string(version) + "," + join(ciphers) + "," + join(exts) + "," + join(groups) + "," + join(formats);
    const std::string hash = md5_hex(ja3);
    field_text(TLS_JA3_FULL, ja3);
    field_text(TLS_JA3, hash);
    o.meta.ja3 = hash;
    add(hs, "[JA3 Fullstring: " + ja3 + "]", p, end - p, "tls.handshake.ja3_full == \"" + ja3 + "\"");
    add(hs, "[JA3: " + hash + "]", p, end - p, "tls.handshake.ja3 == \"" + hash + "\"");
  }

  void server_hello(ProtoNode* hs, std::size_t p, std::size_t end, std::uint16_t& version_out) {
    if (end - p < 38) return;
    const auto version = u16(p);
    field(TLS_HS_VERSION, version);
    std::size_t q = p + 34;
    const std::size_t sid = u8(q);
    q += 1 + sid;
    if (q + 3 > end) return;
    const auto cipher = u16(q);
    field(TLS_CIPHERSUITE, cipher);
    add(hs, fmt("Cipher Suite: 0x%04x", cipher), q, 2, fmt("tls.handshake.ciphersuite == 0x%04x", cipher));
    q += 3;
    std::vector<std::uint16_t> exts;
    std::uint16_t selected = version;
    if (q + 2 <= end) {
      const std::size_t elen = u16(q);
      std::size_t e = q + 2;
      const std::size_t eend = std::min(end, e + elen);
      while (e + 4 <= eend) {
        const auto type = u16(e);
        const std::size_t len = u16(e + 2);
        if (e + 4 + len > eend) break;
        exts.push_back(type);
        if (type == 43 && len == 2) { selected = u16(e + 4); field(TLS_SUPPORTED_VERSION, selected); }
        e += 4 + len;
      }
    }
    o.meta.tls_server_version = selected;
    if (selected > version_out) version_out = selected;
    add(hs, fmt("Negotiated version: %s", tls_version_name(selected) ? tls_version_name(selected) : "unknown"), p, 2, fmt("tls.handshake.extensions.supported_version == 0x%04x", selected));
    std::string ja3s = std::to_string(version) + "," + std::to_string(cipher) + ",";
    for (std::size_t i = 0; i < exts.size(); ++i) ja3s += (i ? "-" : "") + std::to_string(exts[i]);
    const auto hash = md5_hex(ja3s);
    field_text(TLS_JA3S, hash);
    add(hs, "[JA3S: " + hash + "]", p, end - p, "tls.handshake.ja3s == \"" + hash + "\"");
  }

  void data(std::size_t p, std::size_t end, ProtoNode*) {
    end = std::min(end, n);
    if (p >= end) return;
    layers.push_back("data");
    field(P_DATA);
    field(DATA_LEN, end - p);
    auto* node = top(fmt("Data (%zu bytes)", end - p), p, end - p, "data");
    if (tree) {
      std::string hex;
      for (std::size_t i = p; i < end && i < p + 24; ++i) hex += fmt("%02x", d[i]);
      add(node, "Data: " + hex + (end - p > 24 ? "..." : ""), p, end - p);
      add(node, fmt("[Length: %zu]", end - p), p, end - p, fmt("data.len == %zu", end - p));
    }
  }

  std::string port_suffix(std::uint16_t port, bool is_tcp) const {
    const auto s = well_known_service(port, is_tcp);
    return s.empty() ? std::string() : " (" + s + ")";
  }
};

// MD5 (RFC 1321) for JA3 fingerprints.
struct Md5 {
  std::uint32_t a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  static std::uint32_t rotl(std::uint32_t x, unsigned c) { return (x << c) | (x >> (32U - c)); }
  void block(const std::uint8_t* chunk) {
    static const std::uint32_t K[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};
    static const unsigned S[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                                   5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
                                   4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                                   6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    std::uint32_t M[16];
    for (unsigned i = 0; i < 16; ++i)
      M[i] = static_cast<std::uint32_t>(chunk[i * 4]) | (static_cast<std::uint32_t>(chunk[i * 4 + 1]) << 8U) |
             (static_cast<std::uint32_t>(chunk[i * 4 + 2]) << 16U) | (static_cast<std::uint32_t>(chunk[i * 4 + 3]) << 24U);
    std::uint32_t A = a0, B = b0, C = c0, D = d0;
    for (unsigned i = 0; i < 64; ++i) {
      std::uint32_t Fv;
      unsigned g;
      if (i < 16) { Fv = (B & C) | (~B & D); g = i; }
      else if (i < 32) { Fv = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { Fv = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { Fv = C ^ (B | ~D); g = (7 * i) % 16; }
      Fv = Fv + A + K[i] + M[g];
      A = D; D = C; C = B;
      B = B + rotl(Fv, S[i]);
    }
    a0 += A; b0 += B; c0 += C; d0 += D;
  }
};

}  // namespace

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
const std::vector<FieldDef>& field_registry() {
  static const std::vector<FieldDef> registry = {
#define NS_DEF(id, name, kind, desc) FieldDef{name, FieldKind::kind, desc},
      NS_FIELDS(NS_DEF)
#undef NS_DEF
  };
  return registry;
}

int field_index(const std::string& name) {
  static const std::unordered_map<std::string, int> index = [] {
    std::unordered_map<std::string, int> m;
    const auto& r = field_registry();
    for (std::size_t i = 0; i < r.size(); ++i) m.emplace(r[i].name, static_cast<int>(i));
    // Friendly aliases
    m.emplace("ip.host", m["ip.addr"]);
    m.emplace("ipv6.host", m["ipv6.addr"]);
    m.emplace("ssl", m["tls"]);
    m.emplace("bootp", m["dhcp"]);
    m.emplace("tls.sni", m["tls.handshake.extensions_server_name"]);
    m.emplace("tcp.flags.rst", m["tcp.flags.reset"]);
    m.emplace("tcp.flags.psh", m["tcp.flags.push"]);
    return m;
  }();
  const auto it = index.find(name);
  return it == index.end() ? -1 : it->second;
}

const char* severity_name(Severity s) noexcept {
  switch (s) {
    case Severity::chat: return "Chat";
    case Severity::note: return "Note";
    case Severity::warn: return "Warning";
    case Severity::error: return "Error";
    default: return "None";
  }
}

bool Dissection::has(std::uint16_t id) const noexcept {
  for (const auto& f : fields) if (f.id == id) return true;
  return false;
}

const char* tcp_analysis_label(std::uint32_t flag) noexcept {
  switch (flag) {
    case TcpAnalysis::retransmission: return "TCP Retransmission";
    case TcpAnalysis::fast_retransmission: return "TCP Fast Retransmission";
    case TcpAnalysis::spurious_retransmission: return "TCP Spurious Retransmission";
    case TcpAnalysis::out_of_order: return "TCP Out-Of-Order";
    case TcpAnalysis::lost_segment: return "TCP Previous segment not captured";
    case TcpAnalysis::ack_lost_segment: return "TCP ACKed unseen segment";
    case TcpAnalysis::duplicate_ack: return "TCP Dup ACK";
    case TcpAnalysis::zero_window: return "TCP ZeroWindow";
    case TcpAnalysis::zero_window_probe: return "TCP ZeroWindowProbe";
    case TcpAnalysis::keep_alive: return "TCP Keep-Alive";
    case TcpAnalysis::keep_alive_ack: return "TCP Keep-Alive ACK";
    case TcpAnalysis::window_update: return "TCP Window Update";
    case TcpAnalysis::window_full: return "TCP Window Full";
    case TcpAnalysis::reused_ports: return "TCP Port numbers reused";
    default: return "TCP Analysis";
  }
}

Severity tcp_analysis_severity(std::uint32_t flag) noexcept {
  switch (flag) {
    case TcpAnalysis::window_update: case TcpAnalysis::keep_alive: case TcpAnalysis::keep_alive_ack: return Severity::chat;
    case TcpAnalysis::retransmission: case TcpAnalysis::fast_retransmission: case TcpAnalysis::spurious_retransmission:
    case TcpAnalysis::duplicate_ack: case TcpAnalysis::reused_ports: return Severity::note;
    default: return Severity::warn;
  }
}

bool tcp_analysis_is_problem(std::uint32_t flags) noexcept {
  return (flags & ~static_cast<std::uint32_t>(TcpAnalysis::window_update)) != 0;
}

std::string format_mac(const std::uint8_t* b) {
  return fmt("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]);
}

std::string format_ipv6(const std::uint8_t* b) {
  std::uint16_t w[8];
  for (unsigned i = 0; i < 8; ++i) w[i] = static_cast<std::uint16_t>((static_cast<unsigned>(b[i * 2]) << 8U) | b[i * 2 + 1]);
  int best = -1, best_len = 0;
  for (int i = 0; i < 8;) {
    if (w[i] != 0) { ++i; continue; }
    int j = i;
    while (j < 8 && w[j] == 0) ++j;
    if (j - i > best_len && j - i >= 2) { best = i; best_len = j - i; }
    i = j;
  }
  // IPv4-mapped
  if (best == 0 && best_len == 5 && w[5] == 0xffff)
    return "::ffff:" + ipv4_text((static_cast<std::uint32_t>(w[6]) << 16U) | w[7]);
  std::string out;
  for (int i = 0; i < 8; ++i) {
    if (i == best) { out += "::"; i += best_len - 1; continue; }
    if (!out.empty() && out.back() != ':') out += ':';
    out += fmt("%x", w[i]);
  }
  return out;
}

std::string md5_hex(const std::string& input) {
  Md5 md;
  std::vector<std::uint8_t> msg(input.begin(), input.end());
  const std::uint64_t bits = static_cast<std::uint64_t>(msg.size()) * 8ULL;
  msg.push_back(0x80);
  while (msg.size() % 64 != 56) msg.push_back(0);
  for (unsigned i = 0; i < 8; ++i) msg.push_back(static_cast<std::uint8_t>(bits >> (8U * i)));
  for (std::size_t i = 0; i < msg.size(); i += 64) md.block(msg.data() + i);
  std::string out;
  for (std::uint32_t v : {md.a0, md.b0, md.c0, md.d0})
    for (unsigned i = 0; i < 4; ++i) out += fmt("%02x", (v >> (8U * i)) & 0xffU);
  return out;
}

std::string well_known_service(std::uint16_t port, bool tcp) {
  switch (port) {
    case 20: case 21: return "ftp";
    case 22: return "ssh";
    case 23: return "telnet";
    case 25: return "smtp";
    case 53: return "dns";
    case 67: case 68: return tcp ? "" : "dhcp";
    case 69: return tcp ? "" : "tftp";
    case 80: return "http";
    case 88: return "kerberos";
    case 110: return "pop3";
    case 123: return tcp ? "" : "ntp";
    case 135: return "msrpc";
    case 137: case 138: return "netbios";
    case 139: return "netbios-ssn";
    case 143: return "imap";
    case 161: case 162: return tcp ? "" : "snmp";
    case 389: return "ldap";
    case 443: return tcp ? "https" : "quic";
    case 445: return "smb";
    case 465: return "smtps";
    case 514: return tcp ? "" : "syslog";
    case 587: return "submission";
    case 636: return "ldaps";
    case 853: return "dns-over-tls";
    case 993: return "imaps";
    case 995: return "pop3s";
    case 1194: return "openvpn";
    case 1433: return "mssql";
    case 1883: return "mqtt";
    case 1900: return tcp ? "" : "ssdp";
    case 3306: return "mysql";
    case 3389: return "rdp";
    case 5060: return "sip";
    case 5353: return tcp ? "" : "mdns";
    case 5355: return "llmnr";
    case 5432: return "postgresql";
    case 5900: return "vnc";
    case 6379: return "redis";
    case 8080: return "http-alt";
    case 8443: return "https-alt";
    case 9200: return "elasticsearch";
    case 27017: return "mongodb";
    case 51820: return tcp ? "" : "wireguard";
    default: return {};
  }
}

std::string mac_vendor(const std::string& mac) {
  static std::once_flag once;
  static std::unordered_map<std::uint32_t, std::string> vendors;
  std::call_once(once, [] {
    for (const char* path : {"/usr/share/ieee-data/oui.txt", "/usr/share/misc/oui.txt", "/usr/share/hwdata/oui.txt"}) {
      std::ifstream in(path);
      if (!in) continue;
      std::string line;
      while (std::getline(in, line)) {
        const auto pos = line.find("(hex)");
        if (pos == std::string::npos || line.size() < 8 || line[2] != '-' || line[5] != '-') continue;
        unsigned a = 0, b = 0, c = 0;
        if (std::sscanf(line.c_str(), "%2x-%2x-%2x", &a, &b, &c) != 3) continue;
        std::string name = line.substr(pos + 5);
        const auto s = name.find_first_not_of(" \t");
        if (s == std::string::npos) continue;
        name = name.substr(s);
        while (!name.empty() && (name.back() == '\r' || name.back() == ' ')) name.pop_back();
        vendors.emplace((a << 16U) | (b << 8U) | c, name);
      }
      break;
    }
  });
  unsigned a = 0, b = 0, c = 0;
  if (std::sscanf(mac.c_str(), "%2x:%2x:%2x", &a, &b, &c) != 3) return {};
  if (a & 0x01U) return mac.compare(0, 8, "01:00:5e") == 0 ? "IPv4 multicast" : mac.compare(0, 5, "33:33") == 0 ? "IPv6 multicast" : "";
  const auto it = vendors.find((a << 16U) | (b << 8U) | c);
  if (it != vendors.end()) return it->second;
  if (a & 0x02U) return "locally administered";
  return {};
}

void apply_context(Dissection& o, const FrameContext& c) {
  const bool tree = !o.tree.empty();
  o.fields.push_back(FieldValue{FRAME_NUMBER, c.number, 0.0, {}});
  o.fields.push_back(FieldValue{FRAME_TIME_REL, 0, c.time_relative, {}});
  o.fields.push_back(FieldValue{FRAME_TIME_DELTA, 0, c.time_delta, {}});
  o.fields.push_back(FieldValue{FRAME_TIME_EPOCH, 0, static_cast<double>(c.absolute_us) / 1e6, {}});
  o.fields.push_back(FieldValue{FRAME_MARKED, c.marked ? 1U : 0U, 0.0, {}});
  if (tree) {
    auto& frame = o.tree.front();
    frame.label = fmt("Frame %llu: ", static_cast<unsigned long long>(c.number)) + frame.label.substr(frame.label.find(':') + 2);
    std::vector<ProtoNode> items;
    items.push_back(ProtoNode{"Arrival Time: " + local_time_text(c.absolute_us), {}, 0, 0, Severity::none, {}});
    items.push_back(ProtoNode{fmt("Epoch Arrival Time: %.6f seconds", static_cast<double>(c.absolute_us) / 1e6), {}, 0, 0, Severity::none, {}});
    items.push_back(ProtoNode{fmt("[Time delta from previous captured frame: %.6f seconds]", c.time_delta), fmt("frame.time_delta >= %.6f", c.time_delta), 0, 0, Severity::none, {}});
    items.push_back(ProtoNode{fmt("[Time since reference or first frame: %.6f seconds]", c.time_relative), fmt("frame.time_relative >= %.6f", c.time_relative), 0, 0, Severity::none, {}});
    items.push_back(ProtoNode{fmt("Frame Number: %llu", static_cast<unsigned long long>(c.number)), fmt("frame.number == %llu", static_cast<unsigned long long>(c.number)), 0, 0, Severity::none, {}});
    items.push_back(ProtoNode{fmt("[Frame is marked: %s]", c.marked ? "True" : "False"), fmt("frame.marked == %u", c.marked ? 1 : 0), 0, 0, Severity::none, {}});
    frame.children.insert(frame.children.begin(), items.begin(), items.end());
  }
  if (c.alert != Severity::none) {
    o.fields.push_back(FieldValue{P_NETSENTRY, 0, 0.0, {}});
    o.fields.push_back(FieldValue{NS_ALERT, 0, 0.0, {}});
    o.fields.push_back(FieldValue{NS_ALERT_RULE, 0, 0.0, c.alert_rule});
    const char* sev = c.alert == Severity::error ? "high" : c.alert == Severity::warn ? "medium" : "low";
    o.fields.push_back(FieldValue{NS_ALERT_SEVERITY, 0, 0.0, sev});
    if (tree) {
      ProtoNode node{"NetSentry Threat Detection: " + c.alert_rule, "netsentry.alert.rule == \"" + c.alert_rule + "\"", 0, 0, c.alert, {}};
      node.children.push_back(ProtoNode{std::string("Severity: ") + sev, std::string("netsentry.alert.severity == \"") + sev + "\"", 0, 0, c.alert, {}});
      node.children.push_back(ProtoNode{"Evidence: " + c.alert_text, {}, 0, 0, Severity::none, {}});
      o.tree.insert(o.tree.begin() + 1, std::move(node));
    }
    o.expert.push_back(ExpertItem{c.alert, "Security", c.alert_rule + ": " + c.alert_text});
    if (c.alert > o.max_expert) o.max_expert = c.alert;
    o.insight = "Threat indicator — " + c.alert_rule + ": " + c.alert_text + " " + o.insight;
  }
  if (c.udp_stream != UINT32_MAX) o.fields.push_back(FieldValue{UDP_STREAM, c.udp_stream, 0.0, {}});
  if (c.tcp && c.tcp->stream != UINT32_MAX) {
    const auto& t = *c.tcp;
    o.fields.push_back(FieldValue{TCP_STREAM, t.stream, 0.0, {}});
    if (t.relative) {
      o.fields.push_back(FieldValue{TCP_SEQ, t.rel_seq, 0.0, {}});
      o.fields.push_back(FieldValue{TCP_ACK, t.rel_ack, 0.0, {}});
      o.fields.push_back(FieldValue{TCP_NXTSEQ, t.next_rel_seq, 0.0, {}});
    }
    if (t.calculated_window >= 0) o.fields.push_back(FieldValue{TCP_WINDOW_SIZE, static_cast<std::uint64_t>(t.calculated_window), 0.0, {}});
    if (t.ack_rtt_us >= 0) o.fields.push_back(FieldValue{TCP_AN_ACK_RTT, 0, static_cast<double>(t.ack_rtt_us) / 1e6, {}});
    if (t.initial_rtt_us >= 0) o.fields.push_back(FieldValue{TCP_AN_INITIAL_RTT, 0, static_cast<double>(t.initial_rtt_us) / 1e6, {}});
    if (t.acked_frame) o.fields.push_back(FieldValue{TCP_AN_ACKS_FRAME, t.acked_frame, 0.0, {}});
    static const std::pair<std::uint32_t, F> map[] = {
        {TcpAnalysis::retransmission, TCP_AN_RETRANSMISSION}, {TcpAnalysis::fast_retransmission, TCP_AN_FAST_RETRANSMISSION},
        {TcpAnalysis::spurious_retransmission, TCP_AN_SPURIOUS}, {TcpAnalysis::out_of_order, TCP_AN_OUT_OF_ORDER},
        {TcpAnalysis::lost_segment, TCP_AN_LOST_SEGMENT}, {TcpAnalysis::ack_lost_segment, TCP_AN_ACK_LOST},
        {TcpAnalysis::duplicate_ack, TCP_AN_DUPLICATE_ACK}, {TcpAnalysis::zero_window, TCP_AN_ZERO_WINDOW},
        {TcpAnalysis::zero_window_probe, TCP_AN_ZERO_WINDOW_PROBE}, {TcpAnalysis::keep_alive, TCP_AN_KEEP_ALIVE},
        {TcpAnalysis::keep_alive_ack, TCP_AN_KEEP_ALIVE_ACK}, {TcpAnalysis::window_update, TCP_AN_WINDOW_UPDATE},
        {TcpAnalysis::window_full, TCP_AN_WINDOW_FULL}, {TcpAnalysis::reused_ports, TCP_AN_REUSED_PORTS}};
    if (t.flags) o.fields.push_back(FieldValue{TCP_ANALYSIS_FLAGS, 0, 0.0, {}});
    if (t.flags & TcpAnalysis::duplicate_ack) {
      o.fields.push_back(FieldValue{TCP_AN_DUPACK_NUM, t.dup_ack_num, 0.0, {}});
      o.fields.push_back(FieldValue{TCP_AN_DUPACK_FRAME, t.dup_ack_of, 0.0, {}});
    }
    std::string tags;
    ProtoNode analysis{"[SEQ/ACK analysis]", "tcp.analysis.flags", 0, 0, Severity::none, {}};
    for (const auto& [flag, id] : map) {
      if (!(t.flags & flag)) continue;
      o.fields.push_back(FieldValue{id, 0, 0.0, {}});
      const auto sev = tcp_analysis_severity(flag);
      std::string label = tcp_analysis_label(flag);
      std::string message;
      switch (flag) {
        case TcpAnalysis::retransmission: message = "This frame is a (suspected) retransmission"; break;
        case TcpAnalysis::fast_retransmission: message = "This frame is a (suspected) fast retransmission"; break;
        case TcpAnalysis::spurious_retransmission: message = "This frame is a (suspected) spurious retransmission"; break;
        case TcpAnalysis::out_of_order: message = "This frame is a (suspected) out-of-order segment"; break;
        case TcpAnalysis::lost_segment: message = "Previous segment(s) not captured (common at capture start)"; break;
        case TcpAnalysis::ack_lost_segment: message = "ACKed segment that wasn't captured (common at capture start)"; break;
        case TcpAnalysis::duplicate_ack: message = fmt("Duplicate ACK (#%u)", t.dup_ack_num); label = fmt("TCP Dup ACK %u#%u", t.dup_ack_of, t.dup_ack_num); break;
        case TcpAnalysis::zero_window: message = "TCP Zero Window segment"; break;
        case TcpAnalysis::zero_window_probe: message = "TCP Zero Window Probe"; break;
        case TcpAnalysis::keep_alive: message = "TCP keep-alive segment"; break;
        case TcpAnalysis::keep_alive_ack: message = "ACK to a TCP keep-alive segment"; break;
        case TcpAnalysis::window_update: message = "TCP window update"; break;
        case TcpAnalysis::window_full: message = "TCP window specified by the receiver is now completely full"; break;
        case TcpAnalysis::reused_ports: message = "A new tcp session is started with the same ports as an earlier session"; break;
        default: break;
      }
      tags += "[" + label + "] ";
      o.expert.push_back(ExpertItem{sev, "Sequence", message});
      if (sev > o.max_expert) o.max_expert = sev;
      static const std::unordered_map<std::uint32_t, const char*> filters = {
          {TcpAnalysis::retransmission, "tcp.analysis.retransmission"}, {TcpAnalysis::fast_retransmission, "tcp.analysis.fast_retransmission"},
          {TcpAnalysis::spurious_retransmission, "tcp.analysis.spurious_retransmission"}, {TcpAnalysis::out_of_order, "tcp.analysis.out_of_order"},
          {TcpAnalysis::lost_segment, "tcp.analysis.lost_segment"}, {TcpAnalysis::ack_lost_segment, "tcp.analysis.ack_lost_segment"},
          {TcpAnalysis::duplicate_ack, "tcp.analysis.duplicate_ack"}, {TcpAnalysis::zero_window, "tcp.analysis.zero_window"},
          {TcpAnalysis::zero_window_probe, "tcp.analysis.zero_window_probe"}, {TcpAnalysis::keep_alive, "tcp.analysis.keep_alive"},
          {TcpAnalysis::keep_alive_ack, "tcp.analysis.keep_alive_ack"}, {TcpAnalysis::window_update, "tcp.analysis.window_update"},
          {TcpAnalysis::window_full, "tcp.analysis.window_full"}, {TcpAnalysis::reused_ports, "tcp.analysis.reused_ports"}};
      analysis.children.push_back(ProtoNode{"[Expert Info (" + std::string(severity_name(sev)) + "/Sequence): " + message + "]", filters.at(flag), 0, 0, sev, {}});
      if (sev > analysis.expert) analysis.expert = sev;
    }
    if (t.acked_frame) analysis.children.push_back(ProtoNode{fmt("[This is an ACK to the segment in frame: %llu]", static_cast<unsigned long long>(t.acked_frame)), fmt("frame.number == %llu", static_cast<unsigned long long>(t.acked_frame)), 0, 0, Severity::none, {}});
    if (t.ack_rtt_us >= 0) analysis.children.push_back(ProtoNode{fmt("[The RTT to ACK the segment was: %.6f seconds]", static_cast<double>(t.ack_rtt_us) / 1e6), fmt("tcp.analysis.ack_rtt >= %.6f", static_cast<double>(t.ack_rtt_us) / 1e6), 0, 0, Severity::none, {}});
    if (t.initial_rtt_us >= 0) analysis.children.push_back(ProtoNode{fmt("[iRTT: %.6f seconds]", static_cast<double>(t.initial_rtt_us) / 1e6), "tcp.analysis.initial_rtt", 0, 0, Severity::none, {}});
    if (tree) {
      for (auto& node : o.tree) {
        if (node.filter != "tcp") continue;
        std::vector<ProtoNode> head;
        head.push_back(ProtoNode{fmt("[Stream index: %u]", t.stream), fmt("tcp.stream == %u", t.stream), 0, 0, Severity::none, {}});
        if (t.relative) {
          head.push_back(ProtoNode{fmt("Sequence Number: %u    (relative sequence number)", t.rel_seq), fmt("tcp.seq == %u", t.rel_seq), node.offset + 4, 4, Severity::none, {}});
          head.push_back(ProtoNode{fmt("[Next Sequence Number: %u    (relative sequence number)]", t.next_rel_seq), fmt("tcp.nxtseq == %u", t.next_rel_seq), 0, 0, Severity::none, {}});
          head.push_back(ProtoNode{fmt("Acknowledgment Number: %u    (relative ack number)", t.rel_ack), fmt("tcp.ack == %u", t.rel_ack), node.offset + 8, 4, Severity::none, {}});
        }
        if (t.calculated_window >= 0) head.push_back(ProtoNode{fmt("[Calculated window size: %lld]", static_cast<long long>(t.calculated_window)), fmt("tcp.window_size == %lld", static_cast<long long>(t.calculated_window)), node.offset + 14, 2, Severity::none, {}});
        node.children.insert(node.children.begin() + std::min<std::ptrdiff_t>(2, static_cast<std::ptrdiff_t>(node.children.size())), head.begin(), head.end());
        if (!analysis.children.empty()) {
          node.children.push_back(std::move(analysis));
          if (node.children.back().expert > node.expert) node.expert = node.children.back().expert;
        }
        node.label = fmt("Transmission Control Protocol, Src Port: %u, Dst Port: %u, Seq: %u, Ack: %u, Len: %u", o.meta.sport, o.meta.dport, t.relative ? t.rel_seq : o.meta.seq, t.relative ? t.rel_ack : o.meta.ack, t.payload);
        break;
      }
    }
    // Rebuild the TCP summary with relative numbers when TCP is the top protocol.
    const bool retrans = (t.flags & (TcpAnalysis::retransmission | TcpAnalysis::fast_retransmission | TcpAnalysis::spurious_retransmission)) != 0;
    if (o.protocol == "TCP" || retrans) {
      std::string info = fmt("%u → %u [%s] Seq=%u", o.meta.sport, o.meta.dport, tcp_flag_text(o.meta.tcp_flags).c_str(), t.relative ? t.rel_seq : o.meta.seq);
      if (o.meta.tcp_flags & 0x10U) info += fmt(" Ack=%u", t.relative ? t.rel_ack : o.meta.ack);
      info += fmt(" Win=%lld Len=%u", static_cast<long long>(t.calculated_window >= 0 ? t.calculated_window : o.meta.window), t.payload);
      const auto ws = o.info.find(" MSS=");
      const auto sp = o.info.find(" SACK_PERM");
      const auto ts = o.info.find(" TSval=");
      const auto cut = std::min({ws, sp, ts});
      if (cut != std::string::npos) info += o.info.substr(cut);
      o.info = info;
      if (retrans) o.protocol = "TCP";
    }
    if (t.tls_version == 0x0304 && o.protocol == "TLSv1.2") o.protocol = "TLSv1.3";
    if (!tags.empty()) o.info = tags + o.info;
    if (t.flags & TcpAnalysis::fast_retransmission)
      o.insight = "Fast retransmission: the sender re-sent this segment right after duplicate ACKs reported it missing — packet loss was detected and repaired quickly. " + o.insight;
    else if (t.flags & TcpAnalysis::spurious_retransmission)
      o.insight = "Spurious retransmission: this data had already been acknowledged, so the resend was unnecessary (often a too-short retransmission timer or a lost ACK). " + o.insight;
    else if (t.flags & TcpAnalysis::retransmission)
      o.insight = "This segment was sent again because the original was not acknowledged in time — a sign of packet loss or congestion. " + o.insight;
    else if (t.flags & TcpAnalysis::zero_window_probe)
      o.insight = "Zero-window probe: the sender is testing whether the receiver has freed buffer space. " + o.insight;
    else if (t.flags & TcpAnalysis::keep_alive)
      o.insight = "Keep-alive: " + o.src + " is checking that the idle connection to " + o.dst + " is still open. No new data is sent.";
    else if (t.flags & TcpAnalysis::keep_alive_ack)
      o.insight = o.src + " answered a keep-alive, confirming the connection is still open.";
    else if (t.flags & TcpAnalysis::ack_lost_segment)
      o.insight = "This acknowledges data that is not in the capture — the capture missed packets (common with capture drops or asymmetric routing), not necessarily the network. " + o.insight;
    else if (t.flags & TcpAnalysis::duplicate_ack)
      o.insight = "Duplicate ACK: the receiver keeps asking for the same data, which usually means a segment was lost. " + o.insight;
    else if (t.flags & TcpAnalysis::zero_window)
      o.insight = "Zero window: the receiver's buffer is full and the sender must pause. The application is not reading data fast enough. " + o.insight;
    else if (t.flags & TcpAnalysis::lost_segment)
      o.insight = "A gap in the sequence numbers: earlier data was lost or not captured. " + o.insight;
    else if (t.flags & TcpAnalysis::out_of_order)
      o.insight = "This segment arrived out of order. " + o.insight;
    else if (t.flags & TcpAnalysis::window_full)
      o.insight = "Window full: this segment fills the receiver's advertised buffer, so the sender must wait for an ACK before sending more. " + o.insight;
    else if (t.flags & TcpAnalysis::window_update)
      o.insight = o.src + " freed buffer space and advertised a larger receive window; the sender may continue.";
    else if (t.flags & TcpAnalysis::reused_ports)
      o.insight = "A new connection reuses the address and ports of an earlier one in this capture. " + o.insight;
  }
  // Expert summary fields (after everything has been added)
  if (!o.expert.empty()) {
    o.fields.push_back(FieldValue{P_EXPERT, 0, 0.0, {}});
    std::string sev;
    switch (o.max_expert) {
      case Severity::chat: sev = "chat"; break;
      case Severity::note: sev = "note"; break;
      case Severity::warn: sev = "warn"; break;
      case Severity::error: sev = "error"; break;
      default: sev = "none";
    }
    o.fields.push_back(FieldValue{EXPERT_SEVERITY, 0, 0.0, sev});
    for (const auto& e : o.expert) {
      o.fields.push_back(FieldValue{EXPERT_GROUP, 0, 0.0, e.group});
      o.fields.push_back(FieldValue{EXPERT_MESSAGE, 0, 0.0, e.message});
    }
  }
}

Dissection dissect(const std::uint8_t* data, std::size_t captured, std::uint32_t original_length, std::uint32_t link_type,
                   std::uint64_t timestamp_us, bool want_tree, const FrameContext* context, bool validate_checksums) {
  (void)timestamp_us;
  Dissection out;
  out.fields.reserve(64);
  Dissector ds{data, captured, original_length ? original_length : static_cast<std::uint32_t>(captured), want_tree,
               validate_checksums, original_length > captured, out, {}, {}, {}};
  ds.run(link_type);
  std::string layers;
  for (const auto& l : ds.layers) { if (!layers.empty()) layers += ':'; layers += l; }
  out.layers = layers;
  out.fields.push_back(FieldValue{FRAME_PROTOCOLS, 0, 0.0, layers});
  if (want_tree && !out.tree.empty()) out.tree.front().children.push_back(ProtoNode{"[Protocols in frame: " + layers + "]", "frame.protocols contains \"" + (ds.layers.empty() ? std::string() : ds.layers.back()) + "\"", 0, 0, Severity::none, {}});
  if (out.protocol.empty()) out.protocol = "Unknown";
  if (out.insight.empty()) out.insight = "A " + out.protocol + " frame from " + (out.src.empty() ? std::string("an unknown sender") : out.src) + ".";
  // Expert summary fields are appended by apply_context(), which the capture
  // session always calls; callers without a session get them via a default context.
  if (context) apply_context(out, *context);
  return out;
}

}  // namespace netsentry
