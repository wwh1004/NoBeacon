// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/util/logger.h"

#include <spdlog/async.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

#include <memory>
#include <vector>

namespace nobeacon {
namespace util {

namespace {
std::shared_ptr<spdlog::logger> g_logger;
std::shared_ptr<spdlog::logger> g_telemetry_logger;
}  // namespace

void InitializeLogger(const std::string& log_file_path,
                      const std::string& telemetry_log_file_path) {
  try {
    std::vector<spdlog::sink_ptr> sinks;

    // Console sink: colored output with time, level, source location
    // Format: [HH:MM:SS] [level] [file:line] message
    auto console_sink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
    console_sink->set_pattern("[%H:%M:%S] [%^%l%$] [%s:%#] %v");
    console_sink->set_level(spdlog::level::trace);
    sinks.push_back(console_sink);

    // File sink: ISO 8601 timestamp with thread ID, source location, function
    // Format: [2025-11-24T12:51:23.3017250+08:00] [level] [thread 12345]
    // [file:line] [function] message
    auto file_sink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
        log_file_path, 1024 * 1024 * 10, 3);  // 10MB per file, 3 files max
    file_sink->set_pattern(
        "[%Y-%m-%dT%H:%M:%S.%e%z] [%l] [thread %t] [%s:%#] [%!] %v");
    file_sink->set_level(spdlog::level::trace);
    sinks.push_back(file_sink);

    // Create logger with both sinks
    g_logger = std::make_shared<spdlog::logger>("nobeacon", sinks.begin(),
                                                sinks.end());
    g_logger->set_level(spdlog::level::trace);
    g_logger->flush_on(spdlog::level::info);

    // Register as default logger
    spdlog::register_logger(g_logger);
    spdlog::set_default_logger(g_logger);

    // Create telemetry logger (async file only, no console)
    // Thread pool: 1 thread, queue size: 8192
    spdlog::init_thread_pool(8192, 1);
    auto telemetry_file_sink =
        std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
            telemetry_log_file_path, 1024 * 1024 * 50, 50,
            true);  // 50MB per file, 50 files max, rotate on open
    telemetry_file_sink->set_pattern("[%Y-%m-%dT%H:%M:%S.%e%z] %v");
    telemetry_file_sink->set_level(spdlog::level::info);

    g_telemetry_logger = std::make_shared<spdlog::async_logger>(
        "telemetry", telemetry_file_sink, spdlog::thread_pool(),
        spdlog::async_overflow_policy::block);
    g_telemetry_logger->set_level(spdlog::level::info);

    spdlog::register_logger(g_telemetry_logger);

  } catch (const spdlog::spdlog_ex& ex) {
    // Fallback to stderr if logger initialization fails
    fprintf(stderr, "Logger initialization failed: %s\n", ex.what());
  }
}

std::shared_ptr<spdlog::logger> GetLogger() { return g_logger; }

std::shared_ptr<spdlog::logger> GetTelemetryLogger() {
  return g_telemetry_logger;
}

}  // namespace util
}  // namespace nobeacon
