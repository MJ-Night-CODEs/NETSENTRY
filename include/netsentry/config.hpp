#pragma once
#include "netsentry/core.hpp"
#include <string>

namespace netsentry {
struct AppConfig {
  std::size_t max_flows{100000};
  std::uint64_t flow_idle_timeout_us{300000000};
  DetectionConfig detection;
};
AppConfig parse_config(const std::string& json);
AppConfig load_config(const std::string& path);
}
