// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include <iostream>
#include <memory>

#include "src/detection/callstack_detector.h"
#include "src/detection/detection_service.h"
#include "src/detection/execvm_detector.h"
#include "src/detection/injection_detector.h"
#include "src/detection/memory_pe_detector.h"
#include "src/detection/network_traffic_detector.h"
#include "src/process/process_service.h"
#include "src/telemetry/dns_client_source.h"
#include "src/telemetry/etw/etw_session.h"
#include "src/telemetry/etwti_source.h"
#include "src/telemetry/image_load_source.h"
#include "src/telemetry/network_tcpip_source.h"
#include "src/telemetry/process_source.h"
#include "src/telemetry/profile_source.h"
#include "src/telemetry/telemetry_service.h"
#include "src/telemetry/thread_source.h"
#include "src/util/windows_privilege.h"

int main() {
  try {
    std::cout << "NoBeacon - Behavioral Beacon Detection System\n";
    std::cout << "Starting initialization...\n";

    // Step 0: Enable SeSystemProfilePrivilege for CPU sampling
    std::cout << "Enabling system privileges...\n";
    if (!nobeacon::util::EnablePrivilege(SE_SYSTEM_PROFILE_NAME)) {
      std::cerr << "Warning: Failed to enable SeSystemProfilePrivilege.\n";
      std::cerr << "CPU profiling may require elevated permissions.\n";
      std::cerr << "Please run as Administrator for full functionality.\n";
    }

    // Step 1: Create ETW sessions
    std::cout << "Creating ETW sessions...\n";
    auto kernel_session = std::make_shared<nobeacon::telemetry::etw::KernelEtwSession>(
        L"NoBeaconKernelSession");
    auto user_session = std::make_shared<nobeacon::telemetry::etw::UserEtwSession>(
        L"NoBeaconUserSession");

    // Step 2: Create TelemetryService
    std::cout << "Creating TelemetryService...\n";
    auto telemetry_service =
        std::make_shared<nobeacon::telemetry::TelemetryService>();

    // Step 3: Add all telemetry sources
    std::cout << "Registering telemetry sources...\n";
    
    // Kernel sources
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::ProfileSource>(kernel_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::ThreadSource>(kernel_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::ImageLoadSource>(kernel_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::ProcessSource>(kernel_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::NetworkTcpIpSource>(kernel_session));

    // User sources
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::EtwTiSource>(user_session));
    telemetry_service->Register(
        std::make_unique<nobeacon::telemetry::DnsClientSource>(user_session));

    // Step 4: Create ProcessService
    std::cout << "Creating ProcessService...\n";
    auto process_service =
        std::make_shared<nobeacon::process::ProcessService>(telemetry_service);

    // Step 5: Create DetectionService
    std::cout << "Creating DetectionService...\n";
    auto detection_service =
        std::make_shared<nobeacon::detection::DetectionService>(telemetry_service);

    // Create and register all detectors
    std::cout << "Registering detectors...\n";
    detection_service->Register(
        std::make_unique<nobeacon::detection::ExecVmDetector>(
            detection_service, process_service));
    detection_service->Register(
        std::make_unique<nobeacon::detection::InjectionDetector>(
            detection_service, process_service));
    detection_service->Register(
        std::make_unique<nobeacon::detection::CallStackDetector>(
            detection_service, process_service));
    detection_service->Register(
        std::make_unique<nobeacon::detection::MemoryPeDetector>(
            detection_service, process_service));
    detection_service->Register(
        std::make_unique<nobeacon::detection::NetworkTrafficDetector>(
            detection_service, process_service));

    // Step 6: Start DetectionService
    std::cout << "Starting DetectionService...\n";
    if (!detection_service->Start()) {
      std::cerr << "Failed to start DetectionService\n";
      return 1;
    }

    // Step 7: Start TelemetryService (this starts all sources)
    std::cout << "Starting TelemetryService...\n";
    if (!telemetry_service->Start()) {
      std::cerr << "Failed to start TelemetryService\n";
      return 1;
    }

    std::cout << "NoBeacon is running. Press Enter to stop...\n";
    std::cin.get();

    // Cleanup: Stop services
    std::cout << "Stopping services...\n";
    telemetry_service->Stop();
    detection_service->Stop();

    std::cout << "NoBeacon stopped successfully.\n";
    return 0;

  } catch (const std::exception& e) {
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
  }
}
