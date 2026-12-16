#include "help_text.h"
#include <QHash>
#include <QObject>

namespace help {
namespace {

QString tr(const char* text) { return QObject::tr(text); }

const QHash<QString, QString>& fields() {
  static const QHash<QString, QString> map = [] {
    QHash<QString, QString> m;
    // Protocols (top-level nodes)
    m["frame"] = tr("Frame: the packet as it was recorded — its size, arrival time and position in the capture.");
    m["eth"] = tr("Ethernet: the local-network layer. It carries the hardware (MAC) addresses of the two network cards on this link, not the final sender and receiver.");
    m["sll"] = tr("Linux cooked capture: a stand-in for the link layer, used when capturing on the special \"any\" interface.");
    m["vlan"] = tr("VLAN tag: marks which virtual network (VLAN) this packet belongs to on a shared switch.");
    m["arp"] = tr("ARP (Address Resolution Protocol): how a device asks \"who has this IP address?\" on the local network to learn the matching hardware address. Forged ARP replies are a classic way to intercept traffic.");
    m["ip"] = tr("IPv4 (Internet Protocol): the addressing layer. It says which device sent the packet and which device it is for, across networks.");
    m["ipv6"] = tr("IPv6: the newer version of the Internet Protocol, with much longer addresses.");
    m["icmp"] = tr("ICMP: control and error messages between devices — ping requests and replies, \"destination unreachable\", \"time exceeded\".");
    m["icmpv6"] = tr("ICMPv6: control messages for IPv6, including ping and neighbour discovery (IPv6's version of ARP).");
    m["igmp"] = tr("IGMP: devices announcing which multicast groups (shared streams) they want to receive.");
    m["tcp"] = tr("TCP (Transmission Control Protocol): reliable, ordered delivery. It numbers every byte, waits for acknowledgements and re-sends anything lost. Web, email and most apps use it.");
    m["udp"] = tr("UDP (User Datagram Protocol): quick, connectionless delivery with no guarantee of arrival. Used by DNS, video calls, games and streaming.");
    m["dns"] = tr("DNS (Domain Name System): the internet's phone book. Turns names like example.com into IP addresses.");
    m["mdns"] = tr("Multicast DNS: devices on the local network announcing and finding each other by name (printers, TVs, speakers) without a DNS server.");
    m["llmnr"] = tr("LLMNR: Windows' local name lookup. Can be abused by attackers on the same network to capture credentials.");
    m["dhcp"] = tr("DHCP: how a device gets its IP address, gateway and DNS server automatically when it joins a network.");
    m["tls"] = tr("TLS: the encryption behind HTTPS and many other secure connections. The content is unreadable, but the handshake reveals which site is being contacted (SNI).");
    m["http"] = tr("HTTP: unencrypted web traffic. Everything in it — pages, cookies, passwords — can be read by anyone on the path.");
    m["ssdp"] = tr("SSDP: devices such as smart TVs and routers advertising their services on the local network (UPnP).");
    m["ssh"] = tr("SSH: encrypted remote login and file transfer.");
    m["quic"] = tr("QUIC: modern encrypted transport over UDP, used by HTTP/3 (for example by Google and YouTube).");
    m["ntp"] = tr("NTP: clock synchronisation between computers.");
    m["data"] = tr("Data: payload bytes NetSentry does not decode further.");
    m["netsentry"] = tr("NetSentry threat detection: why NetSentry flagged this packet, with its evidence and how serious it is.");
    m["netsentry.alert"] = m["netsentry"];
    m["_ws.expert"] = tr("Expert info: something unusual noticed while decoding — an error, a warning, or just a note worth knowing.");
    m["_ws.malformed"] = tr("Malformed: the packet does not follow the protocol's rules or is cut short. Can be a capture problem, a buggy device, or a deliberate attack.");

    // Frame
    m["frame.number"] = tr("Position of this packet in the capture, starting at 1.");
    m["frame.len"] = tr("Size of the packet on the wire, in bytes.");
    m["frame.cap_len"] = tr("How many bytes were actually recorded. Smaller than the wire size when the capture was limited (snapshot length).");
    m["frame.time_relative"] = tr("Seconds since the first packet in the capture.");
    m["frame.time_delta"] = tr("Seconds since the previous packet. Large gaps can point to delays.");
    m["frame.time_epoch"] = tr("Absolute arrival time.");
    m["frame.protocols"] = tr("All the protocol layers found in this packet, from the outside in.");

    // Ethernet
    m["eth.src"] = tr("Hardware (MAC) address of the network card that put this packet on the local link. The first half identifies the manufacturer.");
    m["eth.dst"] = tr("Hardware (MAC) address of the next device on this link. ff:ff:ff:ff:ff:ff means \"everyone on the local network\" (broadcast).");
    m["eth.addr"] = tr("Either Ethernet address — use it to find all packets to or from a device.");
    m["eth.type"] = tr("Which protocol comes next inside this Ethernet frame (for example IPv4, IPv6 or ARP).");

    // ARP
    m["arp.opcode"] = tr("1 = request (\"who has this IP?\"), 2 = reply (\"it's me, here is my MAC\").");
    m["arp.src.hw_mac"] = tr("MAC address of the device sending this ARP message.");
    m["arp.src.proto_ipv4"] = tr("IP address the sender claims. If a different MAC suddenly claims the same IP, someone may be impersonating it.");
    m["arp.dst.proto_ipv4"] = tr("IP address being asked about or replied to.");
    m["arp.isgratuitous"] = tr("A device announcing its own address unprompted — normal at startup, suspicious if repeated by an unexpected device.");

    // IPv4
    m["ip.src"] = tr("IP address of the device that sent this packet.");
    m["ip.dst"] = tr("IP address the packet is going to.");
    m["ip.addr"] = tr("Either IP address — the easiest way to see all traffic for one device, e.g. ip.addr == 192.168.1.20.");
    m["ip.ttl"] = tr("Time to live: how many more routers the packet may pass through. Starts around 64 (Linux, macOS) or 128 (Windows), so it hints at the sender's system and distance.");
    m["ip.proto"] = tr("Which protocol is carried inside: 6 = TCP, 17 = UDP, 1 = ICMP.");
    m["ip.len"] = tr("Total size of the IP packet including its header.");
    m["ip.id"] = tr("Identification number used to reassemble fragments.");
    m["ip.flags.df"] = tr("Don't fragment: routers must drop the packet rather than split it.");
    m["ip.flags.mf"] = tr("More fragments: this packet was split and more pieces follow.");
    m["ip.frag_offset"] = tr("Where this fragment's data belongs in the original packet.");
    m["ip.checksum"] = tr("Error-detection value for the IP header.");
    m["ip.checksum.status"] = tr("Whether the header checksum is correct. \"Unverified\" usually means the capturing computer's network card calculates checksums later (offloading) — not a problem.");
    m["ip.dsfield.dscp"] = tr("Priority class requested for this packet (Quality of Service).");
    m["ip.dsfield.ecn"] = tr("Explicit congestion notification: routers can signal congestion without dropping packets.");
    m["ip.hdr_len"] = tr("Length of the IP header in bytes (normally 20).");
    m["ip.version"] = tr("IP version: 4 or 6.");

    // IPv6
    m["ipv6.src"] = tr("IPv6 address of the sender.");
    m["ipv6.dst"] = tr("IPv6 address of the destination.");
    m["ipv6.addr"] = tr("Either IPv6 address.");
    m["ipv6.hlim"] = tr("Hop limit: IPv6's version of TTL.");
    m["ipv6.nxt"] = tr("Which header or protocol comes next.");

    // ICMP
    m["icmp.type"] = tr("Kind of ICMP message: 8 = ping request, 0 = ping reply, 3 = destination unreachable, 11 = time exceeded (used by traceroute).");
    m["icmp.code"] = tr("Detail for the ICMP type — for \"unreachable\", 3 means the port is closed and 1 means the host could not be reached.");

    // TCP
    m["tcp.srcport"] = tr("Port the sender uses. For a client this is usually a random high number.");
    m["tcp.dstport"] = tr("Port on the receiving side. Well-known ports identify the service: 80 web, 443 secure web, 22 SSH, 25 email.");
    m["tcp.port"] = tr("Either port — tcp.port == 443 finds all secure web traffic.");
    m["tcp.stream"] = tr("Conversation number NetSentry gave this TCP connection. Filter on it (or use Follow TCP Stream) to see the whole conversation.");
    m["tcp.len"] = tr("How many bytes of application data this segment carries. 0 means it only carries flags or an acknowledgement.");
    m["tcp.seq"] = tr("Sequence number (relative): the position of this segment's first byte in the sender's data stream, counted from 0 at the start of the connection.");
    m["tcp.seq_raw"] = tr("The actual sequence number on the wire (connections start at a random value).");
    m["tcp.nxtseq"] = tr("Sequence number the sender will use next — this one plus its length.");
    m["tcp.ack"] = tr("Acknowledgement number (relative): \"I have received everything before this byte\".");
    m["tcp.ack_raw"] = tr("The actual acknowledgement number on the wire.");
    m["tcp.hdr_len"] = tr("Size of the TCP header including options.");
    m["tcp.flags"] = tr("Control flags describing what this segment does — open, acknowledge, push data, close or reset the connection.");
    m["tcp.flags.syn"] = tr("SYN: asks to open a connection. Step 1 (SYN) and step 2 (SYN+ACK) of the three-way handshake. Many SYNs to different ports from one host suggest a port scan.");
    m["tcp.flags.ack"] = tr("ACK: the acknowledgement number is valid. Set on almost every packet after the first. Test for it being unset with tcp.flags.ack == 0.");
    m["tcp.flags.fin"] = tr("FIN: the sender has finished sending — a polite close.");
    m["tcp.flags.reset"] = tr("RST: abruptly ends the connection. Common when a port is closed or an application gives up.");
    m["tcp.flags.push"] = tr("PSH: deliver this data to the application right away.");
    m["tcp.flags.urg"] = tr("URG: urgent data (rarely used).");
    m["tcp.flags.ece"] = tr("ECE: congestion was experienced on the path.");
    m["tcp.flags.cwr"] = tr("CWR: the sender has slowed down in response to congestion.");
    m["tcp.window_size_value"] = tr("Receive window as written in the packet, before scaling.");
    m["tcp.window_size"] = tr("How many more bytes the sender of this packet is ready to receive. 0 means its buffer is full and the other side must wait.");
    m["tcp.checksum.status"] = tr("Whether the TCP checksum is correct. \"Unverified\" on the capturing computer's own packets is normal (checksum offloading).");
    m["tcp.options.mss_val"] = tr("Maximum segment size: the largest chunk of data the sender can receive in one packet.");
    m["tcp.options.wscale.shift"] = tr("Window scale: multiplies the window size so fast connections can have large buffers.");
    m["tcp.options.sack_perm"] = tr("SACK permitted: the sender can acknowledge non-contiguous blocks, which speeds up recovery from loss.");
    m["tcp.payload"] = tr("The application data carried by this segment.");
    m["tcp.analysis.flags"] = tr("NetSentry found a TCP problem here (loss, retransmission, a full buffer…). tcp.analysis.flags shows every such packet.");
    m["tcp.analysis.retransmission"] = tr("Retransmission: data sent again because it was not acknowledged in time. A few are normal; many mean packet loss or congestion.");
    m["tcp.analysis.fast_retransmission"] = tr("Fast retransmission: re-sent immediately after duplicate ACKs reported a gap — loss was detected and repaired quickly.");
    m["tcp.analysis.spurious_retransmission"] = tr("Spurious retransmission: re-sent data the receiver already had. The retransmit timer may be too aggressive.");
    m["tcp.analysis.out_of_order"] = tr("Out of order: arrived later than data sent after it. Usually harmless reordering on the path.");
    m["tcp.analysis.lost_segment"] = tr("Previous segment not captured: there is a gap before this data. Either the network lost a packet or the capture missed it.");
    m["tcp.analysis.ack_lost_segment"] = tr("ACKed unseen segment: acknowledges data that is not in the capture — the capture missed packets.");
    m["tcp.analysis.duplicate_ack"] = tr("Duplicate ACK: the receiver repeats the same acknowledgement because something is missing. Three in a row trigger a fast retransmission.");
    m["tcp.analysis.duplicate_ack_num"] = tr("Which repeat of the same acknowledgement this is.");
    m["tcp.analysis.duplicate_ack_frame"] = tr("The packet holding the original acknowledgement being repeated.");
    m["tcp.analysis.zero_window"] = tr("Zero window: the receiver's buffer is full, so the sender must stop. Usually the receiving application is too slow.");
    m["tcp.analysis.zero_window_probe"] = tr("Zero-window probe: the sender checking whether the receiver has room again.");
    m["tcp.analysis.keep_alive"] = tr("Keep-alive: checks that an idle connection is still open. Normal.");
    m["tcp.analysis.keep_alive_ack"] = tr("Reply to a keep-alive: the connection is still open.");
    m["tcp.analysis.window_update"] = tr("Window update: the receiver has room again and tells the sender to continue.");
    m["tcp.analysis.window_full"] = tr("Window full: the sender has filled the receiver's buffer and must wait.");
    m["tcp.analysis.reused_ports"] = tr("A new connection reusing the same addresses and ports as an earlier one.");
    m["tcp.analysis.ack_rtt"] = tr("Round-trip time: seconds between sending data and getting it acknowledged. Higher means a slower or more distant path.");
    m["tcp.analysis.initial_rtt"] = tr("Round-trip time measured during the connection handshake — a good estimate of network delay between the two hosts.");
    m["tcp.analysis.acks_frame"] = tr("The packet whose data this acknowledgement confirms.");

    // UDP
    m["udp.srcport"] = tr("Port the sender uses.");
    m["udp.dstport"] = tr("Port on the receiving side; identifies the service (53 DNS, 123 NTP, 443 QUIC).");
    m["udp.port"] = tr("Either UDP port.");
    m["udp.length"] = tr("Size of the UDP header plus its data.");
    m["udp.stream"] = tr("Conversation number NetSentry gave this UDP exchange.");
    m["udp.checksum.status"] = tr("Whether the UDP checksum is correct (\"unverified\" is normal for the capturing computer's own packets).");

    // DNS
    m["dns.id"] = tr("Transaction ID matching a question with its answer.");
    m["dns.flags.response"] = tr("0 = question, 1 = answer.");
    m["dns.flags.rcode"] = tr("Answer status: 0 = OK, 3 = NXDOMAIN (name does not exist), 2 = server failure. Many NXDOMAINs can mean malware or a misconfiguration.");
    m["dns.qry.name"] = tr("The name being looked up. Shows which sites and services a device is trying to reach.");
    m["dns.qry.type"] = tr("What kind of record is asked for: A = IPv4 address, AAAA = IPv6 address, MX = mail server, TXT = text (sometimes abused to smuggle data).");
    m["dns.resp.name"] = tr("Name this answer record belongs to.");
    m["dns.resp.ttl"] = tr("How many seconds the answer may be cached.");
    m["dns.a"] = tr("IPv4 address returned for the name.");
    m["dns.aaaa"] = tr("IPv6 address returned for the name.");
    m["dns.cname"] = tr("Alias: the name is really another name (common with CDNs).");
    m["dns.count.answers"] = tr("How many answer records were returned.");
    m["dns.txt"] = tr("Text record content.");

    // DHCP
    m["dhcp.option.dhcp"] = tr("DHCP step: Discover → Offer → Request → ACK.");
    m["dhcp.hw.mac_addr"] = tr("Hardware address of the device asking for an IP address.");
    m["dhcp.ip.your"] = tr("IP address the DHCP server is giving the device.");
    m["dhcp.option.hostname"] = tr("Name the device calls itself — handy for identifying it.");
    m["dhcp.option.dhcp_server_id"] = tr("Which DHCP server answered. More than one can mean a rogue server.");
    m["dhcp.option.requested_ip_address"] = tr("Address the device would like to get.");
    m["dhcp.option.ip_address_lease_time"] = tr("How long the device may keep the address.");
    m["dhcp.option.vendor_class_id"] = tr("Identifies the device's software or manufacturer.");

    // TLS
    m["tls.record.content_type"] = tr("Kind of TLS record: handshake, application data (encrypted content), alert or change cipher spec.");
    m["tls.record.version"] = tr("TLS version written on the record (may say 1.2 even for TLS 1.3, for compatibility).");
    m["tls.handshake.type"] = tr("Handshake step: 1 = Client Hello (client starts), 2 = Server Hello (server answers), 11 = certificate.");
    m["tls.handshake.extensions_server_name"] = tr("SNI: the website name the client asked for. Visible even though the connection is encrypted.");
    m["tls.handshake.extensions_alpn_str"] = tr("Application protocol the client wants inside TLS, such as h2 (HTTP/2) or http/1.1.");
    m["tls.handshake.extensions.supported_version"] = tr("TLS versions the client supports. 0x0304 is TLS 1.3, the most secure.");
    m["tls.handshake.ciphersuite"] = tr("Encryption method offered or chosen.");
    m["tls.handshake.ja3"] = tr("JA3 fingerprint of the client's TLS software. The same value means the same kind of client (browser, app or malware family).");
    m["tls.handshake.ja3_full"] = tr("The raw values JA3 is calculated from.");
    m["tls.handshake.ja3s"] = tr("JA3S fingerprint of the server's TLS response.");
    m["tls.alert_message.desc"] = tr("Why a TLS connection failed or was closed.");

    // HTTP
    m["http.request"] = tr("An HTTP request from a client.");
    m["http.response"] = tr("An HTTP response from a server.");
    m["http.request.method"] = tr("What the client wants: GET = fetch, POST = send data, PUT/DELETE = change or remove.");
    m["http.request.uri"] = tr("The path of the page or resource requested.");
    m["http.host"] = tr("The website name the request is for.");
    m["http.user_agent"] = tr("The browser or program making the request.");
    m["http.authorization"] = tr("Login credentials. Over plain HTTP anyone on the path can read them — the site should use HTTPS.");
    m["http.response.code"] = tr("Result: 200 OK, 301/302 redirect, 404 not found, 401/403 not allowed, 500 server error.");
    m["http.content_type"] = tr("Kind of content returned (web page, image, JSON…).");
    m["http.server"] = tr("Software the web server says it runs.");

    // Misc
    m["ssh.protocol"] = tr("SSH version and software announced by this side.");
    m["quic.version"] = tr("QUIC protocol version.");
    m["ntp.stratum"] = tr("Distance from a reference clock: 1 is directly attached to one, higher is further away.");
    m["ntp.flags.mode"] = tr("NTP role: 3 = client asking for the time, 4 = server answering.");
    m["netsentry.alert.rule"] = tr("Which NetSentry detection rule fired. Open the Threats tab for an explanation.");
    m["netsentry.alert.severity"] = tr("How serious NetSentry rates this finding: high, medium or low.");
    m["_ws.expert.message"] = tr("The expert message text.");
    m["_ws.expert.severity"] = tr("Expert level: error (something is broken), warn (likely a problem), note (worth knowing), chat (normal step).");
    m["_ws.expert.group"] = tr("Category of the expert message: Sequence (TCP), Security, Malformed, Protocol, Checksum…");
    return m;
  }();
  return map;
}

}  // namespace

QString fieldOfFilter(const QString& filter) {
  const auto t = filter.trimmed();
  int end = 0;
  while (end < t.size() && (t[end].isLetterOrNumber() || t[end] == '.' || t[end] == '_')) ++end;
  return t.left(end);
}

QString field(const QString& name) {
  const auto& m = fields();
  auto it = m.find(name);
  if (it != m.end()) return *it;
  if (name.startsWith("tcp.analysis.")) return m.value("tcp.analysis.flags");
  if (name.startsWith("netsentry.")) return m.value("netsentry");
  if (name.startsWith("_ws.expert")) return m.value("_ws.expert");
  return {};
}

Rule rule(const QString& id) {
  static const QHash<QString, Rule> rules = {
      {"tcp_port_sweep", {tr("Port scan"), tr("One device tried to connect to many different ports on another device in a short time. That is how attackers (and security scanners) look for services to break into."), tr("Check whether the scanning device is yours and whether a scan was planned. If not, find out what that device is.")}},
      {"udp_port_sweep", {tr("UDP port scan"), tr("One device sent UDP packets to many different ports, looking for services that answer."), tr("Identify the sending device and whether this scan was authorised.")}},
      {"horizontal_scan", {tr("Network sweep"), tr("One device contacted many different devices in a short time — mapping which hosts are alive. Worms and attackers do this; so do inventory tools."), tr("Identify the sending device and whether it should be discovering the network.")}},
      {"tcp_syn_imbalance", {tr("Unanswered connection attempts"), tr("A device received many connection requests that were mostly not answered. This can be a SYN flood (a denial-of-service attack) or a service that is down."), tr("Check whether the targeted service is healthy and where the requests come from.")}},
      {"tcp_reset_storm", {tr("Many refused connections"), tr("A device sent a large number of connection resets — often a sign of a scan being refused or an application failing."), tr("Look at which ports are being reset and which devices are connecting.")}},
      {"tcp_invalid_flag_combo", {tr("Impossible TCP flags"), tr("A packet combined TCP flags that never appear together in normal traffic. Scanning tools craft such packets to probe firewalls."), tr("Find the sending device; normal software does not produce these.")}},
      {"arp_ip_mac_change", {tr("Possible ARP spoofing"), tr("An IP address (often the router) suddenly answered from a different network card. An attacker may be impersonating it to read or alter everyone's traffic (man-in-the-middle)."), tr("Compare the new hardware address with the real device. If it is unknown, disconnect that device and check its owner.")}},
      {"dhcp_multiple_servers", {tr("More than one DHCP server"), tr("Several devices are handing out IP addresses. A rogue DHCP server can redirect users to a malicious gateway or DNS server."), tr("Confirm which DHCP servers are authorised and track down any others.")}},
      {"dhcp_conflicting_offer", {tr("Conflicting DHCP answers"), tr("Different DHCP answers were given for the same request — a sign of two competing servers."), tr("Check for an unauthorised DHCP server on the network.")}},
      {"dns_long_query", {tr("Unusually long DNS name"), tr("A device looked up an extremely long name. Malware sometimes hides data inside DNS names."), tr("See which device made the lookup and what the name looks like.")}},
      {"dns_query_rate", {tr("Very many DNS lookups"), tr("A device made an unusually large number of DNS lookups in a short time."), tr("Check which program on that device is responsible.")}},
      {"dns_nxdomain_burst", {tr("Many failed DNS lookups"), tr("Lots of lookups were for names that do not exist. Malware that searches for its control server, or that hides data in DNS, often causes this; so can typos and misconfiguration."), tr("Filter on dns.flags.rcode == 3 to see the names and the device asking for them.")}},
      {"dns_large_response", {tr("Large DNS answer"), tr("A DNS answer was unusually big. This can be normal (security signatures) but is also used in amplification attacks."), tr("Check whether the device asked for it and how often this happens.")}},
      {"dns_tunnel_heuristic", {tr("Possible DNS tunnelling"), tr("A device looked up many unique, random-looking names. Malware can smuggle data out of a network hidden in DNS lookups like these."), tr("Look at the names being queried and which program on the device sends them.")}},
      {"malformed_packet", {tr("Malformed packet"), tr("A packet broke its protocol's rules or was cut short. Usually a capture or device problem, occasionally a crafted attack."), tr("Check whether it repeats and which device sends it.")}},
      {"packet_size_anomaly", {tr("Unusual packet size"), tr("A packet was much smaller or larger than normal for this network."), tr("Usually harmless (jumbo frames, capture settings); check if it repeats.")}},
  };
  auto it = rules.find(id);
  if (it != rules.end()) return *it;
  QString t = id;
  t.replace('_', ' ');
  if (!t.isEmpty()) t[0] = t[0].toUpper();
  return {t, QString(), QString()};
}

QString column(int column) {
  switch (column) {
    case 0: return tr("Packet number in the capture. A coloured mark means NetSentry flagged this packet.");
    case 1: return tr("When the packet arrived (seconds since the start by default — change it in View › Time Display Format).");
    case 2: return tr("Who sent the packet (IP address, or hardware address for local-only traffic).");
    case 3: return tr("Who the packet is for.");
    case 4: return tr("The highest protocol NetSentry recognised in the packet.");
    case 5: return tr("Packet size in bytes.");
    case 6: return tr("A one-line summary. Text in [brackets] is NetSentry's analysis, such as [TCP Retransmission].");
    default: return {};
  }
}

const QVector<Term>& glossary() {
  static const QVector<Term> terms = {
      {tr("Packet"), tr("A small chunk of data travelling over the network. Everything you do online is split into packets.")},
      {tr("Capture"), tr("A recording of packets seen by a network interface, saved as a PCAP or PCAPNG file.")},
      {tr("Network interface"), tr("A network connection on this computer: Wi-Fi (often wlan0 or wlp…), wired Ethernet (eth0, enp…), or the loopback lo for traffic inside the computer.")},
      {tr("IP address"), tr("A device's address on a network, like 192.168.1.20. Addresses starting 192.168., 10. or 172.16–31. are private home or office addresses.")},
      {tr("MAC address"), tr("The hardware address of a network card, like 3c:22:fb:11:22:33. It only matters on the local network; the first half identifies the manufacturer.")},
      {tr("Port"), tr("A number that identifies a service on a device: 443 is secure web, 80 is plain web, 53 is DNS, 22 is SSH. A connection uses one port on each side.")},
      {tr("Protocol"), tr("A set of rules for communicating. Packets carry several, stacked: Ethernet → IP → TCP → HTTP.")},
      {tr("TCP"), tr("Reliable delivery: numbers every byte, confirms receipt and re-sends anything lost.")},
      {tr("UDP"), tr("Fast delivery with no confirmation. Used by DNS, voice and video.")},
      {tr("Three-way handshake"), tr("How a TCP connection starts: the client sends SYN, the server answers SYN+ACK, the client replies ACK.")},
      {tr("Retransmission"), tr("Data sent again because it was lost or not confirmed in time. Many of them make connections slow.")},
      {tr("Duplicate ACK"), tr("A receiver repeating its last confirmation because a piece of data is missing.")},
      {tr("Zero window"), tr("The receiver's buffer is full and the sender has to pause — usually an overloaded application.")},
      {tr("Round-trip time (RTT)"), tr("How long a message takes to get to the other side and back. Higher means a slower or more distant connection.")},
      {tr("DNS"), tr("Turns names (example.com) into IP addresses. DNS lookups reveal which sites a device visits.")},
      {tr("NXDOMAIN"), tr("A DNS answer meaning \"this name does not exist\".")},
      {tr("TLS / HTTPS"), tr("Encryption for web and app traffic. You can see who talks to whom and the site name (SNI), but not the content.")},
      {tr("SNI"), tr("Server Name Indication: the website name sent at the start of a TLS connection, before encryption begins.")},
      {tr("HTTP"), tr("Unencrypted web traffic. Its content, including passwords, is readable in the capture.")},
      {tr("ARP"), tr("How devices on a local network find each other's hardware addresses. Forged ARP replies let an attacker intercept traffic (ARP spoofing).")},
      {tr("DHCP"), tr("Hands out IP addresses automatically when a device joins a network.")},
      {tr("Broadcast"), tr("A packet sent to every device on the local network.")},
      {tr("Port scan"), tr("Trying many ports on a device to find which services are running. The first step of many attacks.")},
      {tr("Man-in-the-middle"), tr("An attacker secretly relaying traffic between two devices so they can read or change it.")},
      {tr("Display filter"), tr("An expression that hides every packet except the ones you want, e.g. ip.addr == 192.168.1.20 or dns. It never deletes anything.")},
      {tr("Capture filter"), tr("A filter applied while capturing (BPF syntax, e.g. tcp port 443). Packets it excludes are never recorded.")},
      {tr("Stream / conversation"), tr("All packets of one connection between two devices. Follow Stream shows its content in order.")},
      {tr("Expert info"), tr("Problems and notable events NetSentry noticed while decoding, graded error, warning, note or chat.")},
      {tr("Checksum"), tr("A value used to detect corrupted packets. \"Unverified\" checksums on your own computer's packets are normal (offloading).")},
      {tr("JA3 fingerprint"), tr("A short ID of the software that started a TLS connection. Useful for spotting the same app or malware across hosts.")},
      {tr("Finding"), tr("Something NetSentry's detection rules flagged as worth investigating. It is a lead, not proof of an attack.")},
  };
  return terms;
}

}  // namespace help
