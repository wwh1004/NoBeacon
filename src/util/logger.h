// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_LOGGER_H_
#define NOBEACON_UTIL_LOGGER_H_

#include <spdlog/spdlog.h>

#include <memory>
#include <string>

namespace nobeacon {
namespace util {

// Initializes the global logger with console and file sinks.
// Console: colored output with [HH:MM:SS] [level] [file:line] message
// File: ISO 8601 timestamp with [timestamp] [level] [thread] [file:line]
// [function] message
void InitializeLogger(
    const std::string& log_file_path = "NoBeacon.log",
    const std::string& telemetry_log_file_path = "telemetry.log");

// Gets the default logger instance.
std::shared_ptr<spdlog::logger> GetLogger();

// Gets the telemetry logger instance (writes to telemetry.log only).
std::shared_ptr<spdlog::logger> GetTelemetryLogger();

}  // namespace util
}  // namespace nobeacon

// Convenience macros for logging
#define LOG_TRACE(...) \
  SPDLOG_LOGGER_TRACE(nobeacon::util::GetLogger(), __VA_ARGS__)
#define LOG_DEBUG(...) \
  SPDLOG_LOGGER_DEBUG(nobeacon::util::GetLogger(), __VA_ARGS__)
#define LOG_INFO(...) \
  SPDLOG_LOGGER_INFO(nobeacon::util::GetLogger(), __VA_ARGS__)
#define LOG_WARN(...) \
  SPDLOG_LOGGER_WARN(nobeacon::util::GetLogger(), __VA_ARGS__)
#define LOG_ERROR(...) \
  SPDLOG_LOGGER_ERROR(nobeacon::util::GetLogger(), __VA_ARGS__)
#define LOG_CRITICAL(...) \
  SPDLOG_LOGGER_CRITICAL(nobeacon::util::GetLogger(), __VA_ARGS__)

// Telemetry logging macro (writes to telemetry.log only)
#define LOG_TELEMETRY(...) \
  SPDLOG_LOGGER_INFO(nobeacon::util::GetTelemetryLogger(), __VA_ARGS__)

#endif  // NOBEACON_UTIL_LOGGER_H_
