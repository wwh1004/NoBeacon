#include "src/detection/callstack_detector.h"

namespace nobeacon {
namespace detection {

CallStackDetector::CallStackDetector(
    std::shared_ptr<DetectionService> detection_service,
    std::shared_ptr<process::ProcessService> process_service)
    : Detector(detection_service, process_service) {}

CallStackDetector::~CallStackDetector() {}

bool CallStackDetector::Start() {
  // TODO: Implement start logic
  return true;
}

bool CallStackDetector::Stop() {
  // TODO: Implement stop logic
  return true;
}

void CallStackDetector::HandleEvent(telemetry::TelemetryEvent* event) {
  // TODO: Handle CallStack events and detect spoofed/unbacked stacks
}

}  // namespace detection
}  // namespace nobeacon
