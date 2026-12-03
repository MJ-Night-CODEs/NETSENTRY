#include "netsentry/parsers.hpp"
#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size > 65536U) return 0;
  const std::vector<std::uint8_t> bytes = size == 0 ? std::vector<std::uint8_t>{} : std::vector<std::uint8_t>(data, data + size);
  netsentry::DhcpMetadata output;
  std::string error;
  (void)netsentry::decode_dhcp(bytes, 0, bytes.size(), output, error);
  return 0;
}
