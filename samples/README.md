# Synthetic captures

Run `python3 samples/generate_samples.py` to create deterministic classic PCAP and PCAPNG files containing a TCP SYN sweep pattern, a DNS A query, a DHCP discover, an ARP request and IPv6 UDP traffic. `--count` scales the record count and `--sources` varies source addresses. Generation is local and does not send packets. Default files are fixtures; scaled files are still synthetic and are not representative production captures.
