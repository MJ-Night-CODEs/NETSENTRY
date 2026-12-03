#pragma once
#include "netsentry/core.hpp"
#include <string>
namespace netsentry {
void write_json_report(const std::string& path, const Stats& stats,
                       const std::vector<FlowSummary>& flows,
                       const std::vector<Finding>& findings,
                       const std::string& input, std::uint64_t elapsed_ms,
                       std::size_t threads, std::size_t queue_high_water);
void write_csv_report(const std::string& path, const std::vector<FlowSummary>& flows);
std::string csv_escape(const std::string& value);
}
