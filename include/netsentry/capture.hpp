#pragma once
#include "netsentry/core.hpp"
#include <memory>
#include <stdexcept>
#include <string>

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
};
enum class LiveReadResult { packet, timeout, end, error };
class CaptureFailure : public std::runtime_error { public: using std::runtime_error::runtime_error; };
struct LiveCaptureStats { std::uint64_t received{0},dropped{0},interface_dropped{0}; };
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
