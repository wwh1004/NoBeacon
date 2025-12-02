#ifndef NOBEACON_DETECTION_EXECVM_DETECTOR_H_
#define NOBEACON_DETECTION_EXECVM_DETECTOR_H_

#include <cstdint>
#include <memory>
#include <optional>
#include <thread>
#include <utility>

#include "src/detection/detector.h"
#include "src/util/delayed_blocking_queue.h"

namespace nobeacon {
namespace detection {

// Detects encrypted executable memory through CPU sampling and entropy analysis
// Telemetry: CpuSampling.IP, CreateThread.StartAddrWin32, *CallStack
class ExecVmDetector : public Detector {
 public:
  using QueueItem = std::pair<std::shared_ptr<process::ProcessState>,
                              uint64_t>;  // (state, ip)

  bool Start() override;
  bool Stop() override;

 protected:
  void HandleEvent(telemetry::TelemetryEvent* event) override;

 private:
  // Worker thread that processes queued IPs
  void Worker();

  // Detects executable VM anomalies (non-executable or encrypted memory)
  // Returns nullopt if check fails, otherwise returns detection results
  // Sets cache_expired to false if cache is still valid (within 30 seconds)
  std::optional<uint8_t> DetectMemory(
      std::shared_ptr<process::ProcessState> state, uint64_t address,
      bool first_detect, bool& cache_expired);

  // Checks if memory address is backed by a loaded image
  bool IsMemoryBacked(process::ProcessState& state, uint64_t address) const;

  // Reads memory and calculates entropy
  // Returns true if entropy >= 7.0 (encrypted), false otherwise
  std::optional<bool> CalculateMemoryEntropy(uint32_t process_id,
                                             uint64_t page_base) const;

  util::DelayedBlockingQueue<QueueItem> queue_;
  std::thread worker_;
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_EXECVM_DETECTOR_H_
