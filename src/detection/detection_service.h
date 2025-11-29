#ifndef NOBEACON_DETECTION_DETECTION_SERVICE_H_
#define NOBEACON_DETECTION_DETECTION_SERVICE_H_

#include <memory>
#include <vector>

#include "src/detection/detection_reason.h"
#include "src/process/process_service.h"
#include "src/process/process_state.h"
#include "src/telemetry/telemetry_service.h"

namespace nobeacon {
namespace detection {

class Detector;

class DetectionService : public std::enable_shared_from_this<DetectionService> {
 public:
  explicit DetectionService(
      std::shared_ptr<telemetry::TelemetryService> telemetry_service,
      std::shared_ptr<process::ProcessService> process_service);

  // Disable copy and move operations
  DetectionService(const DetectionService&) = delete;
  DetectionService& operator=(const DetectionService&) = delete;
  DetectionService(DetectionService&&) = delete;
  DetectionService& operator=(DetectionService&&) = delete;

  // Registers a detector with the service.
  // Takes ownership of the detector.
  void Register(std::unique_ptr<Detector> detector,
                std::shared_ptr<process::ProcessService> process_service);

  // Starts all registered detectors
  bool Start();

  // Stops all registered detectors
  bool Stop();

 private:
  friend class Detector;

  // Handles telemetry events and dispatches to all detectors
  void HandleEvent(telemetry::TelemetryEvent* event);

  // Reports a detection for the given process
  void Report(std::shared_ptr<process::ProcessState> process,
              DetectionReason reason);

  std::shared_ptr<telemetry::TelemetryService> telemetry_service_;
  std::shared_ptr<process::ProcessService> process_service_;
  std::vector<std::unique_ptr<Detector>> detectors_;
  telemetry::TelemetryService::CallbackHandle callback_handle_;
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_DETECTION_SERVICE_H_
