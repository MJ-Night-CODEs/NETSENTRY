#include "netsentry/core.hpp"
#include <cstddef>
#include <cstdint>
#include <algorithm>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size > 65536U) return 0;
  netsentry::PacketRecord record;
  if (size != 0) record.bytes.assign(data, data + size);
  record.original_length = static_cast<std::uint32_t>(size);
  record.link_type = 1;
  (void)netsentry::parse_packet(record);
  return 0;
}
