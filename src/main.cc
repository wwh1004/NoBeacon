// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include <fstream>
#include <iostream>
#include <memory>

#include "src/detection/callstack_detector.h"
#include "src/detection/detection_service.h"
#include "src/detection/execvm_detector.h"
#include "src/detection/memory_pe_detector.h"
#include "src/detection/network_traffic_detector.h"
#include "src/process/process_service.h"
#include "src/telemetry/dns_client_source.h"
#include "src/telemetry/etw/etw_session.h"
#include "src/telemetry/etwti_source.h"
#include "src/telemetry/image_load_source.h"
#include "src/telemetry/network_tcpip_source.h"
#include "src/telemetry/pagefault_source.h"
#include "src/telemetry/process_source.h"
#include "src/telemetry/profile_source.h"
#include "src/telemetry/telemetry_service.h"
#include "src/telemetry/telemetry_statistics.h"
#include "src/telemetry/thread_source.h"
#include "src/util/logger.h"
#include "src/util/process_utils.h"

int main() {
  try {
    // Step 0: Initialize logger
    nobeacon::util::InitializeLogger("NoBeacon.log");

    LOG_INFO("NoBeacon - Behavioral Beacon Detection System");
    LOG_INFO("Starting initialization...");

    // Step 1: Check PPL capabilities
    bool is_ppl = nobeacon::util::ProcessUtils::IsProtectedProcess();
    bool can_enable_ppl =
        !is_ppl && nobeacon::util::ProcessUtils::CanEnableProtectedProcess();

    if (is_ppl) {
      LOG_INFO("Process is already running as PPL");
    } else if (can_enable_ppl) {
      LOG_INFO("PPL can be enabled dynamically (ppl.bat found)");
#ifdef _DEBUG
      if (IsDebuggerPresent()) {
        assert(false &&
               "Please run without debugger then re-attach after ETW sessions "
               "are started");
      }
#endif
    } else {
      LOG_INFO("PPL not available");
    }

    // Step 2: Enable SeSystemProfilePrivilege for CPU sampling
    LOG_INFO("Enabling system privileges...");
    if (!nobeacon::util::ProcessUtils::EnablePrivilege(
            SE_SYSTEM_PROFILE_NAME)) {
      LOG_WARN("Failed to enable SeSystemProfilePrivilege");
      LOG_WARN("CPU profiling may require elevated permissions");
      LOG_WARN("Please run as Administrator for full functionality");
    }

    // Step 3: Create ETW sessions
    LOG_INFO("Creating ETW sessions...");
    auto kernel_session =
        std::make_shared<nobeacon::telemetry::etw::KernelEtwSession>(
            L"NoBeaconKernelSession");
    auto user_session =
        std::make_shared<nobeacon::telemetry::etw::UserEtwSession>(
            L"NoBeaconUserSession");

    // Step 4: Create TelemetryService
    LOG_INFO("Creating TelemetryService...");
    auto telemetry_service =
        std::make_shared<nobeacon::telemetry::TelemetryService>();

    // Step 5: Add all telemetry sources
    LOG_INFO("Registering telemetry sources...");

    // Kernel sources
    if (!is_ppl && !can_enable_ppl) {
      telemetry_service->Register(
          std::make_unique<nobeacon::telemetry::PageFaultSource>(
              kernel_session));
      LOG_INFO("Registered PageFaultSource (non-PPL process)");
    }
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::ProfileSource>(kernel_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::ThreadSource>(kernel_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::ImageLoadSource>(kernel_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::ProcessSource>(kernel_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::NetworkTcpIpSource>(
            kernel_session));

    // User sources
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::DnsClientSource>(user_session));
    if (is_ppl || can_enable_ppl) {
      telemetry_service->Register(
          std::make_unique<nobeacon::telemetry::EtwTiSource>(user_session));
      LOG_INFO("Registered EtwTiSource (PPL available)");
    }

#ifdef _DEBUG
    // Step 6: Create TelemetryStatistics (debug only)
    LOG_INFO("Creating TelemetryStatistics (debug mode)...");
    auto telemetry_statistics =
        std::make_shared<nobeacon::telemetry::TelemetryStatistics>(
            telemetry_service);
#endif

    // Step 7: Create ProcessService
    LOG_INFO("Creating ProcessService...");
    auto process_service =
        std::make_shared<nobeacon::process::ProcessService>(telemetry_service);

    // Inject ProcessService into ProfileSource for thread-to-process ID cache
    for (const auto& source : telemetry_service->sources()) {
      if (strcmp(source->name(), "ProfileSource") == 0) {
        static_cast<nobeacon::telemetry::ProfileSource*>(source.get())
            ->SetProcessService(process_service.get());
        LOG_DEBUG("Injected ProcessService into ProfileSource");
        break;
      }
    }

    // Step 8: Create DetectionService
    LOG_INFO("Creating DetectionService...");
    auto detection_service =
        std::make_shared<nobeacon::detection::DetectionService>(
            telemetry_service, process_service);

    // Create and register all detectors
    LOG_INFO("Registering detectors...");
    detection_service->Register(
        std::make_unique<nobeacon::detection::ExecVmDetector>(),
        process_service);
    detection_service->Register(
        std::make_unique<nobeacon::detection::CallStackDetector>(),
        process_service);
    detection_service->Register(
        std::make_unique<nobeacon::detection::MemoryPeDetector>(),
        process_service);
    detection_service->Register(
        std::make_unique<nobeacon::detection::NetworkTrafficDetector>(),
        process_service);

    // Step 9: Start ProcessService (must be before DetectionService)
    LOG_INFO("Starting ProcessService...");
    if (!process_service->Start()) {
      LOG_ERROR("Failed to start ProcessService");
      return 1;
    }

    // Step 10: Start DetectionService
    LOG_INFO("Starting DetectionService...");
    if (!detection_service->Start()) {
      LOG_ERROR("Failed to start DetectionService");
      return 1;
    }

    // Step 11: Start TelemetryService (this starts all sources)
    LOG_INFO("Starting TelemetryService...");

    // Start telemetry service
    if (can_enable_ppl) {
      LOG_INFO("Enabling PPL for telemetry collection...");
      if (!nobeacon::util::ProcessUtils::EnableProtectedProcess(true)) {
        LOG_CRITICAL("Failed to enable PPL - terminating immediately");
        std::terminate();
      }
      LOG_INFO("PPL enabled successfully");
    }
    kernel_session->trace().open();
    user_session->trace().open();
    if (can_enable_ppl) {
      LOG_INFO("Disabling PPL after ETW session open...");
      if (!nobeacon::util::ProcessUtils::EnableProtectedProcess(false)) {
        LOG_CRITICAL("Failed to disable PPL - terminating immediately");
        std::terminate();
      }
      LOG_INFO("PPL disabled successfully");
    }
#ifdef _DEBUG
    if (can_enable_ppl) {
      while (!IsDebuggerPresent()) {
        Sleep(1000);
      }
      __debugbreak();
    }
#endif
    bool telemetry_started = telemetry_service->Start();
    if (!telemetry_started) {
      LOG_ERROR("Failed to start TelemetryService");
      return 1;
    }

    LOG_INFO("NoBeacon is running. Press Enter to stop...");

    std::cin.get();

    // Cleanup: Clear ProcessService from ProfileSource
    for (const auto& source : telemetry_service->sources()) {
      if (strcmp(source->name(), "ProfileSource") == 0) {
        static_cast<nobeacon::telemetry::ProfileSource*>(source.get())
            ->SetProcessService(nullptr);
        LOG_DEBUG("Cleared ProcessService from ProfileSource");
        break;
      }
    }

    // Cleanup: Stop services
    LOG_INFO("Stopping services...");
    telemetry_service->Stop();
    detection_service->Stop();
    process_service->Stop();

    LOG_INFO("NoBeacon stopped successfully");

    // Print telemetry statistics
    LOG_INFO("=== Telemetry Statistics Begin ===");

    // Print ETW session stats
    auto kernel_stats = kernel_session->stats();
    if (kernel_stats.has_value()) {
      LOG_INFO("Kernel ETW Session: handled={}, lost={}",
               kernel_stats->eventsHandled, kernel_stats->eventsLost);
    }

    auto user_stats = user_session->stats();
    if (user_stats.has_value()) {
      LOG_INFO("User ETW Session: handled={}, lost={}",
               user_stats->eventsHandled, user_stats->eventsLost);
    }

    // Print per-source statistics
    for (const auto& source : telemetry_service->sources()) {
      LOG_INFO("{}: handled={}, produced={}", source->name(),
               source->raw_events_processed(),
               source->telemetry_events_produced());
    }

    LOG_INFO("=== Telemetry Statistics End ===");

    // Save TraceGraph to DOT file
    LOG_INFO("Saving TraceGraph to graph.dot...");
    {
      std::string dot_content = process_service->GetGraph().ToDot();
      std::ofstream dot_file("graph.dot");
      if (dot_file.is_open()) {
        dot_file << dot_content;
        dot_file.close();
        LOG_INFO("TraceGraph saved to graph.dot");
      } else {
        LOG_ERROR("Failed to open graph.dot for writing");
      }
    }

    return 0;

  } catch (const std::exception& e) {
    LOG_CRITICAL("Fatal error: {}", e.what());
    return 1;
  }
}
