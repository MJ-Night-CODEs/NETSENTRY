# NetSentry user guide

This guide is for people opening NetSentry for the first time, including people who have never looked at network traffic before. You'll learn how to:

- open a capture,
- understand what NetSentry is telling you,
- answer the most common questions about a network in a few minutes.

> **Use NetSentry only on networks you own or have permission to monitor.** Network traffic can contain passwords, messages and personal data.

**Contents**

1. [Start NetSentry](#1-start-netsentry)
2. [Your first five minutes](#2-your-first-five-minutes)
3. [The main window](#3-the-main-window)
4. [Reading a packet](#4-reading-a-packet)
5. [Finding what matters: filters and quick views](#5-finding-what-matters-filters-and-quick-views)
6. [Common tasks, step by step](#6-common-tasks-step-by-step)
7. [Threat findings explained](#7-threat-findings-explained)
8. [Capturing live traffic](#8-capturing-live-traffic)
9. [Saving and sharing results](#9-saving-and-sharing-results)
10. [Keyboard shortcuts](#10-keyboard-shortcuts)
11. [Troubleshooting](#11-troubleshooting)
12. [Words you will meet](#12-words-you-will-meet)

---

## 1. Start NetSentry

If NetSentry is not built yet, follow [Build in the README](../README.md#build). Then start it from the project folder:

```sh
build/gui/netsentry-gui                     # start page
build/gui/netsentry-gui mycapture.pcapng    # open a file straight away
```

The path depends on where you built it. In a development build it is `build/dev/gui/netsentry-gui`.

NetSentry opens **capture files** in the PCAP or PCAPNG format, the same files Wireshark and tcpdump write. It can also **capture live** from a network interface (see [section 8](#8-capturing-live-traffic)).

## 2. Your first five minutes

The fastest way to learn is the practice capture: a made-up recording of a small office network with a few problems planted in it.

1. On the start page, find the **New to packet analysis?** card and click **Open the practice capture**. You can also use **Help › Open Practice Capture** from any screen.
2. The **guided tour** starts by itself the first time. It highlights one area at a time:
   - click **Next**, or use the arrow keys, to move on;
   - press **Esc** to leave.
   You can replay it from **Help › Getting Started Tour**.
3. Read the **Summary** on the right. It explains what happened in plain words.
4. Under **Look at these first**, click **Show these packets** for the first item. The packet list now shows only the packets behind that finding.
5. Click one of those packets. The coloured line above the details explains it in one sentence.
6. Click a few lines in the details. A note under them explains what each field means.
7. Press **Esc** in the filter bar to see all packets again.

The practice capture hides six things to find:

- a port scan;
- an impersonated router (ARP spoofing);
- a password sent without encryption;
- a web page that suffered packet loss;
- a stalled download (zero window);
- suspicious DNS lookups.

Try to find them all from the Summary.

![The Summary tab beside the packet list](images/guide-summary.png)

> **No practice capture?** It is created when NetSentry is built with Python 3 available. To make it yourself, run `python3 samples/generate_demo.py`, then open `samples/demo.pcapng`.

## 3. The main window

From top to bottom:

| Area | What it is for |
|---|---|
| **Toolbar** | Open and save files, start and stop capturing, move between packets. **Summary** opens the plain-language report. On the right, **N threat findings** shows how many security findings there are; click it to see them. |
| **Display filter bar** | Type an expression to show only matching packets ([section 5](#5-finding-what-matters-filters-and-quick-views)). |
| **Quick views** | One-click answers to common questions. Buttons that don't fit go under **More**. |
| **Traffic pulse** | A timeline of the whole capture. Peaks are busy moments. Red and amber marks are threats and problems. Click anywhere to jump there. |
| **Packet list** | One row per packet, in the order recorded. Hover over a column title to see what it means. |
| **Explanation line** | One sentence explaining the selected packet. It turns amber or red when something is wrong. |
| **Packet details** | The packet's layers, from the network card up to the application. Click the arrows to open a layer. |
| **Field note** | Shows under the details when you select a line, and explains that field. Turn it on or off with **View › Explain Selected Field**. |
| **Bytes** | The raw packet in hexadecimal (left) and as text (right). The selected field is highlighted. |
| **Summary and threats panel** | On the right, with three tabs: **Summary**, **Threats** and **Expert info**. Show or hide it from the **View** menu. |
| **Status bar** | The file name, packet counts, and a coloured dot for the most serious expert message. Click the dot to open Expert info. |

### What the row colours mean

Colours follow Wireshark's conventions; the first rule that matches a packet wins.

| Row looks like | Meaning |
|---|---|
| White text on red | NetSentry threat finding |
| Red text on black | TCP trouble (lost or repeated data, duplicate ACKs, full buffers) or a bad checksum |
| Yellow text on black | Malformed packet |
| Yellow text on dark red | Connection reset (RST) |
| Green text on black | ICMP error such as "destination unreachable" |
| Grey | Connection opening or closing (SYN, FIN) |
| Green | Web (HTTP) traffic |
| Beige / brown | ARP (local address discovery) |
| Pink / purple | ICMP (ping) |
| Lavender | Other TCP traffic |
| Light blue | Other UDP traffic, such as DNS |

Turn colouring off and on with the colouring button in the toolbar.

## 4. Reading a packet

Click any row in the packet list. Three things happen.

1. **The explanation line** summarises the packet. For example:

   > *192.168.1.20 requested printer.lan/admin/settings over unencrypted HTTP — anyone on the path can read or modify it.*

2. **The details** show the packet's layers, outermost first:
   - **Frame:** the packet as recorded (size, time).
   - **Ethernet:** the local network card addresses (MAC addresses).
   - **Internet Protocol:** the sending and receiving IP addresses.
   - **TCP or UDP:** the ports, which identify the service (443 = secure web, 53 = DNS…). TCP also shows NetSentry's analysis, such as "[TCP Retransmission]".
   - **Application:** HTTP, DNS, TLS and so on: the actual conversation.

   Lines with a coloured dot are **expert messages**: things NetSentry noticed, graded *error*, *warning*, *note* or *chat*. Branches containing warnings open automatically.

3. **The bytes** show the raw data. Select a field in the details and its bytes light up. Click a byte to select the field it belongs to.

**Unknown word in a field?** Select the line and read the note under the details, or hover over it. About 170 fields have plain-language explanations.

**See the whole conversation:** double-click a TCP packet, or use **Analyze › Follow › TCP Stream**. You'll see what each side sent, in order:

- the client's data in red;
- the server's data in blue.

## 5. Finding what matters: filters and quick views

A capture can contain thousands of packets. Filters hide everything except what you want. **They never delete anything**: clear the filter and every packet is back.

### Quick views (no typing)

| Button | Shows |
|---|---|
| All packets | Everything (clears the filter) |
| Problems | Threat findings, lost or repeated data, damaged packets. **Start here when something is broken or suspicious.** |
| Threats | Packets that triggered a NetSentry security rule |
| Slow or lost data | Retransmissions, missing data, duplicate acknowledgements, full receive buffers |
| Websites | The start of each web connection, including the site name for HTTPS, and unencrypted page requests |
| Name lookups | DNS questions: which names devices tried to reach |
| New connections | The first packet of every TCP connection |
| Unencrypted logins | Passwords or tokens sent over plain HTTP |
| Device discovery | ARP, mDNS, SSDP and DHCP: devices finding each other and getting addresses |
| Selected host | All traffic to or from the sender of the selected packet |

Hover over a button to see the filter it uses. That is the easiest way to learn the filter language.

### Typing a filter

Click the filter bar (or press **Ctrl+/**), type, and press **Enter**.

![The guided tour explaining the display filter bar](images/guide-tour.png)

The bar tells you whether your filter is right:

- **green:** valid;
- **red:** a mistake. The status bar says what is wrong.
- **amber:** valid, but probably not what you meant.

As you type, it suggests field names. Press **Esc** to clear the filter. The bookmark button on the left keeps your favourite filters.

### Filter cheat sheet

| I want to see… | Filter |
|---|---|
| Everything to or from one device | `ip.addr == 192.168.1.20` |
| Only what one device sent | `ip.src == 192.168.1.20` |
| A whole subnet | `ip.addr == 192.168.1.0/24` |
| One service (port) | `tcp.port == 443` (secure web), `udp.port == 53` (DNS) |
| Several ports | `tcp.port in {80 443 8080}` |
| One protocol | `dns`, `http`, `tls`, `arp`, `icmp`, `dhcp` |
| Lookups for a name | `dns.qry.name contains "example"` |
| Lookups for names that don't exist | `dns.flags.rcode == 3` |
| Visits to a secure website | `tls.handshake.extensions_server_name contains "example"` |
| Web page requests | `http.request` |
| Form submissions and uploads | `http.request.method == "POST"` |
| Web errors and redirects | `http.response.code >= 300` |
| Connection attempts | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| Refused or aborted connections | `tcp.flags.reset == 1` |
| Any TCP problem | `tcp.analysis.flags` |
| A receiver that could not keep up | `tcp.analysis.zero_window` |
| Slow responses (over 100 ms) | `tcp.analysis.ack_rtt > 0.1` |
| One conversation | `tcp.stream == 3` |
| Big packets | `frame.len > 1000` |
| Threat findings / only high severity | `netsentry.alert` / `netsentry.alert.severity == "high"` |
| Everything except the noise | `!(arp \|\| dns)` |

Combine filters with:

- `&&` (and);
- `||` (or);
- `!` (not);
- brackets.

For example: `ip.dst == 192.168.1.20 && tcp.port == 80`.

**Two shortcuts that save typing:**

- Right-click any line in the details and choose **Apply as Filter** to filter on that exact value.
- Right-click a packet and choose **Follow** to see its whole conversation.

**Help › Display Filter Reference** (F1) lists every field NetSentry understands.

> **Common mistake:** `!tcp.flags.ack` does *not* mean "the ACK flag is off". It means "packets with no TCP ACK field at all", that is, non-TCP packets. Write `tcp.flags.ack == 0` instead. The filter bar turns amber to warn you about this.

## 6. Common tasks, step by step

### "Is anything suspicious on this network?"

1. Open the **Summary**: the toolbar button, or **Ctrl+Shift+Y**.
2. Look at **Health check › Security**.
3. Work through **Look at these first** from the top. Each item explains what it means and what to check. **Show these packets** filters to the evidence.
4. For more detail, open the **Threats** tab. Select a finding to read its evidence, then use **Go to packet**, **Filter source** or **Filter finding**.
5. Press **F8** to jump from one threat packet to the next.

Findings are **leads, not proof**. A port scan from your own IT team's scanner looks exactly like one from an attacker. Always check who owns the device.

### "Why is the network (or this app) slow?"

1. Look at **Health check › Connections** in the Summary. It shows what share of TCP traffic had trouble.
2. Click **Slow or lost data** in the quick views.
   - Many **retransmissions** and **duplicate ACKs** mean packets are being lost on the way: Wi-Fi interference, a congested link or a faulty cable.
   - **Zero window** means the *receiving application* can't keep up. The network is fine; the computer or program is the bottleneck.
3. Filter `tcp.analysis.ack_rtt > 0.1` to find slow responses. A high round-trip time on every connection points to the network; on one server only, to that server.
4. **Statistics › I/O Graph** shows when the problems happened and whether they match traffic peaks.

### "Which websites and services were used?"

- The Summary's **Sites and services contacted** lists names learned from DNS, HTTPS (SNI) and HTTP. Click a name to see its packets.
- The **Websites** and **Name lookups** quick views show each visit and lookup in order.
- Encrypted (HTTPS) traffic shows *which site* was visited, but not *what* was viewed.

### "What is this device doing?"

1. Click any packet from the device, then **Selected host** in the quick views, or type `ip.addr == <its address>`.
2. **Statistics › Endpoints and Risk** lists every device with its traffic, learned name, manufacturer (from the MAC address) and a **risk score** (0–100) based on the findings it caused.
3. **Statistics › Conversations** shows who talked to whom, how much, and for how long. Double-click a row to filter on it.

### "Were any passwords exposed?"

- Click **Unencrypted logins**. Each packet is a login sent over plain HTTP that anyone on the path could read.
- The Summary lists them under **Passwords sent without encryption**.
- Move that service to HTTPS and change the exposed passwords.

### "When did something happen?"

- Click the **traffic pulse** at the moment you care about.
- Or use **Go › Go to Packet** (Ctrl+G).
- To change how times are shown, use **View › Time Display Format**. You can show seconds since the start, time of day, or UTC.

## 7. Threat findings explained

| Finding | What it means | What to do first |
|---|---|---|
| **Port scan** | One device tried many ports on another, looking for services to attack. Security scanners do this too. | Check whether the scanning device is yours and whether a scan was planned. |
| **UDP port scan** | The same, using UDP. | Identify the sender and whether the scan was authorised. |
| **Network sweep** | One device contacted many devices quickly to find which are alive. | Identify the sender; worms and attackers do this, so do inventory tools. |
| **Unanswered connection attempts** | Many connection requests to one device went mostly unanswered: a SYN flood or a service that is down. | Check the service's health and where the requests come from. |
| **Many refused connections** | A device sent many resets, often a refused scan or a failing application. | See which ports are reset and who is connecting. |
| **Impossible TCP flags** | A packet combined flags that normal software never sends. Scanning tools craft these. | Find the sending device. |
| **Possible ARP spoofing** | An address (often the router) suddenly answered from a different network card. Someone may be intercepting traffic. | Compare the new MAC address with the real device. If unknown, disconnect it and find its owner. |
| **More than one DHCP server** / **Conflicting DHCP answers** | Several devices hand out addresses. A rogue one can redirect users. | Confirm which DHCP servers are authorised. |
| **Possible DNS tunnelling** | Many unique, random-looking lookups. Malware can smuggle data out this way. | Look at the names and find the program sending them. |
| **Many failed DNS lookups** | Many lookups for names that don't exist: malware searching for its server, or a misconfiguration. | Filter `dns.flags.rcode == 3` and see which device asks. |
| **Unusually long DNS name** / **Very many DNS lookups** / **Large DNS answer** | Unusual DNS behaviour that is sometimes used to hide data or to attack. | Find the device and program responsible. |
| **Malformed packet** / **Unusual packet size** | A packet breaks its protocol's rules or has an odd size. Usually a capture or device problem. | Check whether it repeats and which device sends it. |

Severity: **High** (red) needs attention now. **Medium** (amber) deserves a look. **Low** is informational.

Detection thresholds can be tuned in a configuration file (**Edit › Preferences**). See [DETECTION_RULES.md](DETECTION_RULES.md) for how each rule works.

## 8. Capturing live traffic

### One-time setup: permission to capture

Reading network traffic needs special permission. Grant it once to NetSentry instead of running it as administrator:

```sh
scripts/enable_capture.sh      # asks for your password (sudo); re-run after each rebuild
```

If the permission is missing, NetSentry says so and shows the exact command. Opening saved files never needs it.

### Capturing

1. On the start page, pick an interface:
   - **Wi-Fi** is usually named `wl…` (for example `wlan0` or `wlp2s0`);
   - a **cable** connection is `en…` or `eth…`;
   - **any** captures on all interfaces;
   - **lo** is traffic inside this computer.
   The **Traffic** column shows live activity: pick the busy one.
2. Optional: type a **capture filter** to record only some traffic. For example `tcp port 443` or `host 192.168.1.20`. Capture filters use a different, simpler syntax (BPF) from display filters, and packets they exclude are never recorded. Leave it empty to record everything; you can always filter afterwards.
3. Double-click the interface or click **Start capture**. Packets appear as they arrive, and threat findings appear live.
4. Click **Stop** (Ctrl+E) when you're done. Remember to save (next section). NetSentry asks before discarding unsaved packets.

**Capture › Options** (Ctrl+K) offers more settings: promiscuous mode, snapshot length, kernel buffer size, and stopping automatically after a number of packets, seconds or megabytes.

## 9. Saving and sharing results

| To… | Use |
|---|---|
| Save the capture to open later (in NetSentry or Wireshark) | **File › Save As** (Ctrl+Shift+S): PCAPNG or PCAP |
| Save only the packets you are looking at | **File › Export Specified Packets** › *Displayed packets* |
| Keep a few packets for a report | Mark them with **Ctrl+M**, then **Export Specified Packets** › *Marked packets* |
| Share findings with someone who doesn't use NetSentry | **File › Export Threat Report (JSON)** or **Export Flows (CSV)**. The CSV opens in any spreadsheet. |
| Paste the details of one packet into a ticket | **File › Export Packet Dissections as Text**, or right-click › Copy |

> Saved captures and exports can contain passwords, names and internal addresses. Store them securely and delete them when no longer needed.

## 10. Keyboard shortcuts

| Keys | Action |
|---|---|
| Ctrl+O / Ctrl+W | Open a file / close it |
| Ctrl+Shift+S | Save as |
| Ctrl+E | Start or stop capturing |
| Ctrl+K | Capture options |
| Ctrl+/ | Go to the display filter bar |
| Esc (in the filter bar) | Clear the filter |
| Ctrl+Shift+Y | Capture summary |
| Ctrl+Shift+E | Threat findings |
| F8 / Shift+F8 | Next / previous threat packet |
| Ctrl+G | Go to packet number |
| Ctrl+F | Find a packet (by filter, text or bytes) |
| Ctrl+Up / Ctrl+Down | Previous / next packet |
| Ctrl+, / Ctrl+. | Previous / next packet in the same conversation |
| Ctrl+M | Mark or unmark a packet |
| Ctrl+Shift+A | Filter on the selected field |
| Ctrl+Alt+Shift+T | Follow TCP stream |
| Ctrl+Right / Ctrl+Left | Expand / collapse all details |
| Ctrl+Plus / Ctrl+Minus / Ctrl+0 | Bigger / smaller / normal text |
| Ctrl+Shift+T | Switch between dark and light theme |
| Ctrl+Alt+1 … 7 | Time display formats |
| F1 | Display filter reference |

## 11. Troubleshooting

| Problem | What to do |
|---|---|
| "Live capture needs packet-capture permission" | Run `scripts/enable_capture.sh` once (and again after rebuilding). |
| The interface list is empty, or **Start capture** is greyed out | Click **Refresh interfaces** (F5). If NetSentry was built without libpcap, only file analysis is available. |
| Capturing, but no packets appear | Check you picked the interface in use (the busy one in the **Traffic** column) and that your capture filter isn't too narrow. |
| "No packets match this display filter" | The filter is valid but nothing matches. Press **Esc** in the filter bar to see all packets. |
| The filter bar is red | There's a typing mistake; the status bar says where. Field names are case-sensitive and use dots (`ip.addr`, not `ip_addr`). |
| A packet says checksum *unverified* | Normal for packets sent by the capturing computer: its network card fills in checksums later ("offloading"). Only *bad* checksums from other devices matter. |
| "Previous segment not captured" / "ACKed unseen segment" | The capture missed packets. Either the network lost them, or the capture started mid-conversation or couldn't keep up. |
| The Summary or Threats panel is gone | **View › Summary and threats**, or the **Summary** button in the toolbar. |
| The quick views bar or field notes are gone | **View › Quick Views Bar** / **View › Explain Selected Field**. |
| The window looks too small or text is hard to read | Ctrl+Plus enlarges the packet text; **Edit › Preferences** sets the font size and theme. |

## 12. Words you will meet

**Help › Networking Terms Explained** has a searchable glossary inside NetSentry. The essentials:

- **Packet:** a small piece of data travelling over the network.
- **IP address:** a device's address, like `192.168.1.20`. Addresses starting with `192.168.`, `10.` or `172.16`–`172.31` are private (home or office).
- **MAC address:** the hardware address of a network card; only meaningful on the local network.
- **Port:** a number identifying a service: 443 secure web, 80 plain web, 53 DNS, 22 SSH.
- **TCP / UDP:** reliable, checked delivery (web, email) versus fast, unchecked delivery (DNS, calls, video).
- **DNS:** turns names like `example.com` into IP addresses.
- **TLS / HTTPS:** encryption. You can see who talks to whom and the site name, but not the content.
- **Retransmission:** data sent again because it was lost. Many of them make things slow.
- **Display filter / capture filter:** hides packets on screen / limits what is recorded.
- **Finding:** something NetSentry's rules flagged for you to investigate.

---

More reference material: [protocol support](PROTOCOL_SUPPORT.md) · [detection rules](DETECTION_RULES.md) · [security and privacy](SECURITY.md) · [architecture](ARCHITECTURE.md).
