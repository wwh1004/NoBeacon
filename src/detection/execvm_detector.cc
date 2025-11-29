#include "src/detection/execvm_detector.h"

#include <windows.h>

#include <chrono>
#include <optional>
#include <vector>

#include "src/detection/detection_reason.h"
#include "src/detection/detection_service.h"
#include "src/util/entropy.h"
#include "src/util/logger.h"
#include "src/util/process_utils.h"

namespace nobeacon {
namespace detection {

namespace {
constexpr size_t kPageSize = 0x1000;
constexpr double kHighEntropyThreshold = 7.0;
constexpr auto kCacheValidityPeriod = std::chrono::seconds(30);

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

  // Detect memory (first detection)
  bool cache_expired = false;
  auto result = DetectMemory(target_state, ip, true, cache_expired);
  if (!result.has_value() || !cache_expired) {
    // Check failed, or cache still valid
    return;
  }

  auto detect_results = result.value();
  if (detect_results == process::ExecVmDetectResults::kExecVmNone) {
    // Not detected on first check, enqueue for delayed re-check
    queue_.push({target_state, ip}, std::chrono::seconds(1));
    return;
  }

  if ((detect_results & process::ExecVmDetectResults::kExecVmNoExec) != 0) {
    // Non-executable memory detected, report immediately
    Report(*target_state, DetectionReason::kNoExecVm);

    LOG_INFO("Non-executable memory execution detected: PID {}, IP 0x{:X}",
             process_id, ip);
  }

  if ((detect_results & process::ExecVmDetectResults::kExecVmEncrypted) != 0) {
    // Encrypted memory detected, report immediately
    Report(*target_state, DetectionReason::kEncryptedExecVm);

    LOG_INFO("Encrypted executable memory detected: PID {}, IP 0x{:X}",
             process_id, ip);
  }
}

void ExecVmDetector::Worker() {
  QueueItem item;
  while (queue_.pop(item)) {
    auto state = item.first;
    uint64_t ip = item.second;

    // Second detection (delayed)
    bool cache_expired = false;
    auto result = DetectMemory(state, ip, false, cache_expired);
    if (!result.has_value()) {
      continue;
    }

    auto detect_results = result.value();
    if (detect_results == process::ExecVmDetectResults::kExecVmNone) {
      // Not detected on second check
      continue;
    }

    if ((detect_results & process::ExecVmDetectResults::kExecVmNoExec) != 0) {
      // Non-executable memory detected
      Report(*state, DetectionReason::kNoExecVm);

      LOG_INFO(
          "Non-executable memory execution detected (delayed): PID {}, IP "
          "0x{:X}",
          state->id, ip);
    }

    if ((detect_results & process::ExecVmDetectResults::kExecVmEncrypted) !=
        0) {
      // Encrypted memory detected on second check
      Report(*state, DetectionReason::kEncryptedExecVm);

      LOG_INFO(
          "Encrypted executable memory detected (delayed): PID {}, IP 0x{:X}",
          state->id, ip);
    }
  }
}

std::optional<uint8_t> ExecVmDetector::DetectMemory(
    std::shared_ptr<process::ProcessState> state, uint64_t address,
    bool first_detect, bool& cache_expired) {
  if (!state) {
    return std::nullopt;
  }

  // Align to page boundary
  uint64_t page_base = address & ~(static_cast<uint64_t>(kPageSize) - 1);

  std::lock_guard<std::mutex> lock(state->state_mu);

  auto current_time = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch());

  // Check cache first to avoid redundant calculations
  auto cache_it = state->execvm_detect_cache.find(page_base);
  if (cache_it != state->execvm_detect_cache.end()) {
    auto& info = cache_it->second;
    if (first_detect) {
      // Check cache expiration (30 seconds from first detection)
      auto time_elapsed = current_time - info.first_detect_time;
      cache_expired = (time_elapsed >= kCacheValidityPeriod);
      if (!cache_expired) {
        // Cache still valid
        return info.results;
      }
    } else {
      assert((current_time - info.first_detect_time) <= kCacheValidityPeriod &&
             "Second_detect should occur before cache expiration");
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
    // First detect: set first_detect_time and and complete if is backed memory
    process::ExecVmDetectInfo info;
    info.first_detect_time = current_time;
    info.second_detect_time =
        is_unbacked ? std::chrono::milliseconds(0) : current_time;
    info.results = process::ExecVmDetectResults::kExecVmNone;
    state->execvm_detect_cache[page_base] = info;
    return process::ExecVmDetectResults::kExecVmNone;
  }

  assert(cache_it != state->execvm_detect_cache.end() &&
         "Cache entry must exist on second_detect");

  auto& info = cache_it->second;

  // Second detect (from worker thread)
  if (!is_unbacked) {
    // Memory is backed, no issue detected
    info.second_detect_time = current_time;
    assert(info.results == process::ExecVmDetectResults::kExecVmNone &&
           "Results should be none for backed memory");
    return process::ExecVmDetectResults::kExecVmNone;
  }

  // Check if CPU execution is from non-executable memory
  auto is_exec = util::ProcessUtils::IsExecutableMemory(state->id, address);
  if (!is_exec.has_value()) {
    return std::nullopt;
  } else if (!is_exec.value()) {
    info.results |= process::ExecVmDetectResults::kExecVmNoExec;
  }

  // Check if CPU execution is from high-entropy (encrypted) memory
  auto entropy_result = CalculateMemoryEntropy(state->id, page_base);
  if (!entropy_result.has_value()) {
    return std::nullopt;
  } else if (entropy_result.value()) {
    info.results |= process::ExecVmDetectResults::kExecVmEncrypted;
  }

  // Update cache
  info.second_detect_time = current_time;

  return info.results;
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
