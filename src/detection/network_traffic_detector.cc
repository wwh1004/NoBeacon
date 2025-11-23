#include "src/detection/network_traffic_detector.h"

namespace nobeacon {
namespace detection {

NetworkTrafficDetector::NetworkTrafficDetector(
    std::shared_ptr<DetectionService> detection_service,
    std::shared_ptr<process::ProcessService> process_service)
    : Detector(detection_service, process_service) {}

NetworkTrafficDetector::~NetworkTrafficDetector() {}

bool NetworkTrafficDetector::Start() {
  // TODO: Implement start logic
  return true;
}

bool NetworkTrafficDetector::Stop() {
  // TODO: Implement stop logic
  return true;
}

void NetworkTrafficDetector::HandleEvent(telemetry::TelemetryEvent* event) {
  // TODO: Handle ConnectTcp4 and QueryDNS events
}

}  // namespace detection
}  // namespace nobeacon
