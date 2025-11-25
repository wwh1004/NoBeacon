#include "src/detection/execvm_detector.h"

#include <windows.h>

#include <ctime>
#include <optional>
#include <vector>

#include "src/detection/detection_service.h"
#include "src/process/detection_reason.h"
#include "src/util/entropy.h"
#include "src/util/logger.h"

namespace nobeacon {
namespace detection {

namespace {
constexpr size_t kPageSize = 0x1000;
constexpr double kHighEntropyThreshold = 7.0;
constexpr std::time_t kCacheValidityPeriod = 30;  // seconds

#if defined(_WIN64) || defined(__x86_64__) || defined(__aarch64__)
constexpr uint64_t kKernelBase = 0xFFFF000000000000ULL;
#else
constexpr uint64_t kKernelBase = 0x80000000u;
#endif
}  // namespace

bool ExecVmDetector::Start() {
  // Start worker thread
  worker_ = std::thread(&ExecVmDetector::Worker, this);
  return true;
}

bool ExecVmDetector::Stop() {
  queue_.stop();
  if (worker_.joinable()) {
    worker_.join();
  }
  return true;
}

// Detects encrypted executable memory by monitoring CPU sampling and thread
// creation events:
// - Filters out kernel space addresses
// - First detection: checks if memory is unbacked and high entropy
//   - If encrypted: reports immediately
//   - If not encrypted: enqueues for delayed re-check (1 second)
// - Second detection (Worker): re-checks queued addresses for encryption
// - Caches results in execvm_detect_cache to avoid redundant checks
void ExecVmDetector::HandleEvent(telemetry::TelemetryEvent* event) {
  uint32_t process_id = event->source_process_id;
  uint64_t ip = 0;

  // Extract instruction pointer based on event type
  if (event->type == telemetry::TelemetryType::kCpuSampling) {
    auto* e = static_cast<telemetry::CpuSamplingEvent*>(event);
    ip = e->ip;
  } else if (event->type == telemetry::TelemetryType::kCreateThread) {
    auto* e = static_cast<telemetry::CreateThreadEvent*>(event);
    ip = e->start_address;
    process_id = e->target_process_id;
  } else {
    return;
  }

  // Ignore kernel space addresses
  if (ip >= kKernelBase || ip == 0) {
    return;
  }

  auto target_state = process_service_->TryGet(process_id);
  if (!target_state) {
    return;
  }

  // Check if encrypted memory (first detection)
  bool cache_expired = false;
  auto result = IsEncryptedMemory(target_state, ip, true, cache_expired);
  if (!result.has_value() || !cache_expired) {
    // Check failed, or cache still valid
    return;
  }

  if (result.value()) {
    // Encrypted memory detected, report immediately
    Report(*target_state, process::DetectionReason::kEncryptedExecVm);

    LOG_INFO("Encrypted executable memory detected: PID {}, IP 0x{:X}",
             process_id, ip);
  } else {
    // Not encrypted on first check, enqueue for delayed re-check
    queue_.push({target_state, ip}, std::chrono::seconds(1));
  }
}

void ExecVmDetector::Worker() {
  QueueItem item;
  while (queue_.pop(item)) {
    auto state = item.first;
    uint64_t ip = item.second;

    // Second detection (delayed)
    bool cache_expired = false;
    auto result = IsEncryptedMemory(state, ip, false, cache_expired);
    if (result.has_value() && result.value()) {
      // Encrypted memory detected on second check
      Report(*state, process::DetectionReason::kEncryptedExecVm);

      LOG_INFO(
          "Encrypted executable memory detected (delayed): PID {}, IP 0x{:X}",
          state->id, ip);
    }
  }
}

std::optional<bool> ExecVmDetector::IsEncryptedMemory(
    std::shared_ptr<process::ProcessState> state, uint64_t address,
    bool first_detect, bool& cache_expired) {
  if (!state) {
    return std::nullopt;
  }

  // Align to page boundary
  uint64_t page_base = address & ~(static_cast<uint64_t>(kPageSize) - 1);

  std::lock_guard<std::mutex> lock(state->state_mu);

  std::time_t current_time = std::time(nullptr);

  // Check cache first to avoid redundant calculations
  auto cache_it = state->execvm_detect_cache.find(page_base);
  if (cache_it != state->execvm_detect_cache.end()) {
    auto& info = cache_it->second;
    if (first_detect) {
      // Check cache expiration (30 seconds from first detection)
      std::time_t time_elapsed = current_time - info.first_detect_time;
      cache_expired = (time_elapsed >= kCacheValidityPeriod);
      if (!cache_expired) {
        // Cache still valid
        return info.is_encrypted;
      }
    } else {
      assert((current_time - info.first_detect_time) >= kCacheValidityPeriod &&
             "Second_detect should occur after cache expiration");
      cache_expired = false;  // Ignore cache expiration on second_detect
    }
  } else {
    assert(first_detect && "Cache miss should only occur on first_detect");
    cache_expired = true;
  }

  // Cache expired or second detection, proceed with checks

  // Check if address is in loaded_images (backed memory)
  // NOTE: CpuSampling event may occur before the LoadImage event.
  bool is_unbacked = !IsMemoryBacked(*state, address);

  if (first_detect) {
    // First detect: set first_detect_time and complete if backed
    process::ExecVmDetectInfo info;
    info.first_detect_time = current_time;
    info.second_detect_time = is_unbacked ? 0 : current_time;
    info.is_encrypted = false;
    state->execvm_detect_cache[page_base] = info;
    return false;
  }

  assert(cache_it != state->execvm_detect_cache.end() &&
         "Cache entry must exist on second_detect");

  auto& info = cache_it->second;

  // Second detect (from worker thread)
  if (!is_unbacked) {
    // No longer unbacked, update cache and return false
    info.second_detect_time = current_time;
    info.is_encrypted = false;
    return false;
  }

  // Unbacked on second check, read memory and calculate entropy
  auto entropy_result = CalculateMemoryEntropy(state->id, page_base);
  if (!entropy_result.has_value()) {
    return std::nullopt;
  }

  bool is_encrypted = entropy_result.value();

  // Update cache
  info.second_detect_time = current_time;
  info.is_encrypted = is_encrypted;

  return is_encrypted;
}

bool ExecVmDetector::IsMemoryBacked(process::ProcessState& state,
                                    uint64_t address) const {
  auto it = state.loaded_images.upper_bound(address);
  if (it != state.loaded_images.begin()) {
    --it;
    const auto& range = it->second;
    if (address >= range.start && address < range.end) {
      return true;
    }
  }
  return false;
}

std::optional<bool> ExecVmDetector::CalculateMemoryEntropy(
    uint32_t process_id, uint64_t page_base) const {
  std::vector<uint8_t> buffer(kPageSize);
  SIZE_T bytes_read = 0;

  HANDLE process_handle = ::OpenProcess(
      PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, process_id);
  if (!process_handle) {
    return std::nullopt;
  }

  bool read_ok =
      ::ReadProcessMemory(process_handle, reinterpret_cast<LPCVOID>(page_base),
                          buffer.data(), kPageSize, &bytes_read);
  ::CloseHandle(process_handle);

  if (!read_ok || bytes_read == 0) {
    return std::nullopt;
  }

  // Calculate entropy
  double entropy = util::Entropy::CalculateEntropy(buffer.data(), bytes_read);
  return (entropy >= kHighEntropyThreshold);
}

}  // namespace detection
}  // namespace nobeacon
