#ifndef NOBEACON_DETECTION_EXECVM_DETECTOR_H_
#define NOBEACON_DETECTION_EXECVM_DETECTOR_H_

#include <cstdint>
#include <memory>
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
  using QueueItem = std::pair<uint32_t, uint64_t>;  // (pid, ip)

  ExecVmDetector(std::shared_ptr<DetectionService> detection_service,
                 std::shared_ptr<process::ProcessService> process_service);
  ~ExecVmDetector() override;

  bool Start() override;
  bool Stop() override;

 protected:
  void HandleEvent(telemetry::TelemetryEvent* event) override;

 private:
  // Worker thread that processes queued IPs
  void Worker();

  // Checks if memory at given address has high entropy (>= 7.0)
  bool IsEncryptedMemory(uint32_t pid, uint64_t address);

  util::DelayedBlockingQueue<QueueItem> queue_;
  std::thread worker_;
};

}  // namespace detection
}  // namespace nobeacon

#endif  // NOBEACON_DETECTION_EXECVM_DETECTOR_H_
