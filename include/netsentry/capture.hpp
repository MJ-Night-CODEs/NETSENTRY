#pragma once
#include "netsentry/core.hpp"
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace netsentry {
class CaptureReader {
 public:
  explicit CaptureReader(const std::string& path);
  ~CaptureReader();
  CaptureReader(const CaptureReader&) = delete;
  CaptureReader& operator=(const CaptureReader&) = delete;
  bool next(PacketRecord& record);
  const std::string& error() const;
  const std::string& format() const;
 private:
  struct Impl; std::unique_ptr<Impl> impl_;
};
bool live_capture_available() noexcept;

struct LiveCaptureOptions {
  std::string interface;
  std::string filter;
  int snapshot_length{65535};
  int buffer_size{4*1024*1024};
  int timeout_ms{250};
  bool promiscuous{false};
  bool immediate{false};  // deliver packets as soon as they arrive (interactive use)
};
enum class LiveReadResult { packet, timeout, end, error };
class CaptureFailure : public std::runtime_error { public: using std::runtime_error::runtime_error; };
struct LiveCaptureStats { std::uint64_t received{0},dropped{0},interface_dropped{0}; };
struct InterfaceInfo {
  std::string name, description;
  std::vector<std::string> addresses;
  bool up{false}, running{false}, loopback{false}, wireless{false};
};
// Lists capture interfaces (libpcap build) or, without libpcap, interfaces from /sys/class/net.
std::vector<InterfaceInfo> list_interfaces(std::string* error = nullptr);
// Validates a BPF capture filter; returns an empty string when it compiles.
std::string validate_capture_filter(const std::string& filter, std::uint32_t link_type = 1);

// Writes PCAPNG (one interface block per link type).
class PcapngWriter {
 public:
  explicit PcapngWriter(const std::string& path, const std::string& application = "NetSentry");
  ~PcapngWriter();
  PcapngWriter(const PcapngWriter&) = delete;
  PcapngWriter& operator=(const PcapngWriter&) = delete;
  bool ok() const noexcept;
  const std::string& error() const noexcept;
  bool write(const std::uint8_t* data, std::uint32_t captured, std::uint32_t original, std::uint32_t link_type, std::uint64_t timestamp_us);
  bool close();
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
// Writes classic little-endian PCAP with microsecond timestamps (single link type).
class PcapWriter {
 public:
  PcapWriter(const std::string& path, std::uint32_t link_type, std::uint32_t snaplen = 262144);
  ~PcapWriter();
  PcapWriter(const PcapWriter&) = delete;
  PcapWriter& operator=(const PcapWriter&) = delete;
  bool ok() const noexcept;
  bool write(const std::uint8_t* data, std::uint32_t captured, std::uint32_t original, std::uint64_t timestamp_us);
  bool close();
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class LiveCapture {
 public:
  explicit LiveCapture(const LiveCaptureOptions& options);
  ~LiveCapture();
  LiveCapture(const LiveCapture&) = delete;
  LiveCapture& operator=(const LiveCapture&) = delete;
  LiveReadResult next(PacketRecord& record);
  const std::string& error() const;
  const std::string& interface() const;
  std::uint32_t link_type() const noexcept;
  LiveCaptureStats stats() const noexcept;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
}
