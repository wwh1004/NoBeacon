#ifndef NOBEACON_DETECTION_MEMORY_PE_DETECTOR_H_
#define NOBEACON_DETECTION_MEMORY_PE_DETECTOR_H_

#include <cstdint>
#include <memory>
#include <thread>

#include "src/detection/detector.h"
#include "src/process/process_state.h"
#include "src/util/delayed_blocking_queue.h"

namespace nobeacon {
namespace detection {

// Detects PE images loaded directly into memory (reflective loading)
// Telemetry: AllocExecVm, ProtectExecVm, MapExecVm
class MemoryPeDetector : public Detector {
 public:
  using QueueItem = std::pair<uint32_t, process::MemoryRange>;  // (pid, range)

  MemoryPeDetector(std::shared_ptr<DetectionService> detection_service,
                   std::shared_ptr<process::ProcessService> process_service);
  ~MemoryPeDetector() override;

  bool Start() override;
  bool Stop() override;

 protected:
  void HandleEvent(telemetry::TelemetryEvent* event) override;

 private:
  // Worker thread that processes queued memory ranges
  void Worker();

  // Checks if memory contains a valid PE image
  bool IsPeImage(uint32_t pid, uint64_t address);

  // Quick check for possible PE image (MZ header)
  bool IsPossiblePeImage(uint32_t pid, uint64_t address);

  util::DelayedBlockingQueue<QueueItem> queue_;
  std::thread worker_;
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_MEMORY_PE_DETECTOR_H_
