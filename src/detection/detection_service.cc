#include "src/detection/detection_service.h"

#include "src/detection/detector.h"

namespace nobeacon {
namespace detection {

DetectionService::DetectionService(
    std::shared_ptr<telemetry::TelemetryService> telemetry_service)
    : telemetry_service_(telemetry_service) {}

DetectionService::~DetectionService() {}

void DetectionService::Register(
    std::unique_ptr<Detector> detector,
    std::shared_ptr<process::ProcessService> process_service) {
  if (!detector) {
    return;
  }

  // Register the service with the detector before transferring ownership.
  detector->OnRegister(weak_from_this(), process_service);

  // Transfer ownership to the service.
  detectors_.push_back(std::move(detector));
}

bool DetectionService::Start() {
  for (auto& detector : detectors_) {
    if (!detector->Start()) {
      return false;
    }
  }
  return true;
}

bool DetectionService::Stop() {
  bool all_stopped = true;
  for (auto& detector : detectors_) {
    if (!detector->Stop()) {
      all_stopped = false;
    }
  }
  return all_stopped;
}

void DetectionService::Report(process::ProcessState& process,
                              process::DetectionReason reason) {
  // TODO: Implement detection reporting logic
  // Mark the detection in the process state
  process.detections[static_cast<size_t>(reason)] = true;
}

}  // namespace detection
}  // namespace nobeacon
