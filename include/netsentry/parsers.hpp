#pragma once
#include "netsentry/core.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace netsentry {
bool decode_dns(const std::vector<std::uint8_t>& bytes, std::size_t start,
                std::size_t length, DnsMetadata& output, std::string& error);
bool decode_dhcp(const std::vector<std::uint8_t>& bytes, std::size_t start,
                 std::size_t length, DhcpMetadata& output, std::string& error);
bool decode_arp(const std::vector<std::uint8_t>& bytes, std::size_t start,
                std::size_t length, ArpMetadata& output, std::string& error);
}
