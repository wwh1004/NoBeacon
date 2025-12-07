#ifndef NOBEACON_DETECTION_DETECTOR_H_
#define NOBEACON_DETECTION_DETECTOR_H_

#include <memory>

#include "src/process/process_service.h"
#include "src/telemetry/telemetry_event.h"

namespace nobeacon {
namespace detection {

// Forward declarations
class DetectionService;

class Detector {
 public:
  virtual ~Detector() = default;

  // Disable copy and move operations.
  Detector(const Detector&) = delete;
  Detector& operator=(const Detector&) = delete;
  Detector(Detector&&) = delete;
  Detector& operator=(Detector&&) = delete;

 protected:
  Detector() = default;

  // Handles telemetry events.
  virtual void HandleEvent(telemetry::TelemetryEvent* event) = 0;

  // Called when the detector is registered with a service.
  // Returns true if registration is successful.
  virtual bool OnRegister(
      std::weak_ptr<DetectionService> detection_service,
      std::shared_ptr<process::ProcessService> process_service);

  // Starts the detector.
  // Returns true if successful, false otherwise.
  virtual bool Start();

  // Stops the detector.
  // Returns true if successful, false otherwise.
  virtual bool Stop();

  // Reports a detection for the given process.
  // Helper method for derived classes to access DetectionService::Report.
  // address can be 0 (unknown) or a specific address that was detected
  void Report(std::shared_ptr<process::ProcessState> process, uint64_t address,
              DetectionReason reason);

  std::weak_ptr<DetectionService> detection_service_;
  std::shared_ptr<process::ProcessService> process_service_;

 private:
  friend class DetectionService;
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_DETECTOR_H_
