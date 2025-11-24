#include "src/detection/memory_pe_detector.h"

namespace nobeacon {
namespace detection {

MemoryPeDetector::MemoryPeDetector(
    std::shared_ptr<DetectionService> detection_service,
    std::shared_ptr<process::ProcessService> process_service)
    : Detector(detection_service, process_service) {}

MemoryPeDetector::~MemoryPeDetector() { Stop(); }

bool MemoryPeDetector::Start() {
  // Start worker thread
  worker_ = std::thread(&MemoryPeDetector::Worker, this);
  return true;
}

bool MemoryPeDetector::Stop() {
  queue_.stop();
  if (worker_.joinable()) {
    worker_.join();
  }
  return true;
}

void MemoryPeDetector::HandleEvent(telemetry::TelemetryEvent* event) {
  // TODO: Parse AllocExecVm, ProtectExecVm, MapExecVm events and enqueue memory
  // ranges
}

void MemoryPeDetector::Worker() {
  // TODO: Process queued memory ranges and check for PE images
}

bool MemoryPeDetector::IsPeImage(uint32_t pid, uint64_t address) {
  // TODO: Validate full PE structure
  return false;
}

bool MemoryPeDetector::IsPossiblePeImage(uint32_t pid, uint64_t address) {
  // TODO: Quick check for MZ header
  return false;
}

}  // namespace detection
}  // namespace nobeacon
