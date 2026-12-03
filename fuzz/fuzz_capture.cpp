#include "netsentry/capture.hpp"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <string>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size > 65536U) return 0;
  char path[] = "/tmp/netsentry-fuzz-XXXXXX";
  const int fd = mkstemp(path);
  if (fd < 0) return 0;
  std::size_t written = 0;
  while (written < size) {
    const auto n = write(fd, data + written, size - written);
    if (n <= 0) break;
    written += static_cast<std::size_t>(n);
  }
  (void)close(fd);
  if (written == size) {
    try {
      netsentry::CaptureReader reader(path);
      netsentry::PacketRecord packet;
      while (reader.next(packet)) {}
      (void)reader.error();
    } catch (...) {
    }
  }
  (void)std::remove(path);
  return 0;
}
