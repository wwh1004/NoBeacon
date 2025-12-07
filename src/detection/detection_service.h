#ifndef NOBEACON_DETECTION_DETECTION_SERVICE_H_
#define NOBEACON_DETECTION_DETECTION_SERVICE_H_

#include <memory>
#include <thread>
#include <vector>

#include "src/detection/detection_reason.h"
#include "src/process/process_service.h"
#include "src/process/process_state.h"
#include "src/telemetry/telemetry_service.h"
#include "src/util/delayed_blocking_queue.h"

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
  // address can be 0 (unknown) or a specific address that was detected
  void Report(std::shared_ptr<process::ProcessState> process, uint64_t address,
              DetectionReason reason);

  // Try to find and mark MemoryInfo as threat
  // Returns true if found and marked, false otherwise
  bool TryMarkMemoryAsThreat(std::shared_ptr<process::ProcessState> process,
                             uint64_t address);

  // Worker thread for processing delayed memory marking
  void DelayedMarkWorker();

  std::shared_ptr<telemetry::TelemetryService> telemetry_service_;
  std::shared_ptr<process::ProcessService> process_service_;
  std::vector<std::unique_ptr<Detector>> detectors_;
  telemetry::TelemetryService::CallbackHandle callback_handle_;

  // Delayed queue for memory marking that failed initially
  using DelayedMarkItem =
      std::pair<std::shared_ptr<process::ProcessState>, uint64_t>;
  util::DelayedBlockingQueue<DelayedMarkItem> delayed_mark_queue_;
  std::thread delayed_mark_thread_;
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_DETECTION_SERVICE_H_
