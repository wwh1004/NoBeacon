#include "src/detection/injection_detector.h"

namespace nobeacon {
namespace detection {

InjectionDetector::InjectionDetector(
    std::shared_ptr<DetectionService> detection_service,
    std::shared_ptr<process::ProcessService> process_service)
    : Detector(detection_service, process_service) {}

InjectionDetector::~InjectionDetector() {}

bool InjectionDetector::Start() {
  // TODO: Implement start logic
  return true;
}

bool InjectionDetector::Stop() {
  // TODO: Implement stop logic
  return true;
}

void InjectionDetector::HandleEvent(telemetry::TelemetryEvent* event) {
  // TODO: Handle AllocExecVm, ProtectExecVm, MapExecVm events
}

}  // namespace detection
}  // namespace nobeacon
