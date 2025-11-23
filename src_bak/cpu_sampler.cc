#include "cpu_sampler.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <optional>
#include <shared_mutex>
#include <vector>

#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif

#include "entropy.h"
#include "memory_backing_cache.h"

// Shared constants used by Dump and Check
namespace {
constexpr size_t kPageSize = 0x1000;
constexpr size_t kRegion = 0x100;              // total bytes to examine
constexpr size_t kHalf = 0x80;                 // used when in middle of page
constexpr double kHighEntropyThreshold = 7.0;  // flag very high entropy

// Compute whether an address is interesting: unbacked and high entropy.
// Returns:
//   - true  => unbacked == true AND entropy >= threshold
//   - false => otherwise
//   - nullopt => API error (IsUnbackedMemory nullopt,
//   OpenProcess/ReadProcessMemory fail)
std::optional<bool> Check(uint32_t processId, uint64_t ip) {
  // First check backing info; propagate API error as nullopt
  auto unbackedOpt = MemoryBackingCache::IsUnbackedMemory(processId, ip);
  if (!unbackedOpt.has_value()) {
    return std::nullopt;
  }
  if (!unbackedOpt.value()) {
    return false;
  }

  // Prepare read window around the target IP
  uint64_t page_base = ip & ~(static_cast<uint64_t>(kPageSize) - 1);
  size_t offset_in_page = static_cast<size_t>(ip - page_base);

  uint64_t read_start = page_base;
  size_t read_len = kRegion;

  if (offset_in_page < kRegion) {
    read_start = page_base;
    read_len = kRegion;
  } else if (offset_in_page >= kPageSize - kRegion) {
    read_start = page_base + (kPageSize - kRegion);
    read_len = kRegion;
  } else {
    size_t before = std::min(kHalf, offset_in_page);
    size_t after = std::min(kHalf, kPageSize - offset_in_page);
    if (before + after < kRegion) {
      size_t need = kRegion - (before + after);
      size_t grow_before = std::min(need, offset_in_page - before);
      before += grow_before;
      need -= grow_before;
      size_t grow_after = std::min(need, (kPageSize - offset_in_page) - after);
      after += grow_after;
    }
    read_start = ip - before;
    read_len = before + after;
  }

  // Read process memory to measure entropy
  std::vector<uint8_t> buffer;
  bool read_ok = false;
  HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                                FALSE, processId);
  if (!hProcess) {
    return std::nullopt;
  }
  buffer.resize(read_len);
  SIZE_T bytesRead = 0;
  if (ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(read_start),
                        buffer.data(), read_len, &bytesRead) &&
      bytesRead > 0) {
    if (bytesRead < read_len) buffer.resize(bytesRead);
    read_ok = true;
  }
  CloseHandle(hProcess);

  if (!read_ok || buffer.empty()) {
    return std::nullopt;
  }

  double h = Entropy::CalculateEntropy(buffer.data(), buffer.size());
  return h >= kHighEntropyThreshold;
}
}  // namespace

CPUSampler::CPUSampler() : stripes_(kStripes) {}

CPUSampler::~CPUSampler() { Stop(); }

CPUSampler &CPUSampler::Instance() {
  static CPUSampler instance;
  return instance;
}

void CPUSampler::Add(uint32_t pid, uint64_t ip) noexcept {
  // Ignore null instruction pointers
  if (ip == 0) {
    return;
  }

#if defined(_WIN64) || defined(__x86_64__) || defined(__aarch64__)
  // Typical x64 kernel space is at or above0xFFFF'0000'0000'0000
  constexpr uint64_t kKernelBase = 0xFFFF000000000000ULL;
  if (ip >= kKernelBase) {
    // kernel addresses are not interesting for user-mode sampling
    return;
  }
#else
  // On32-bit systems, kernel space commonly starts at0x80000000
  constexpr uint64_t kKernelBase32 = 0x80000000u;
  if (ip >= kKernelBase32) {
    return;
  }
#endif

  // simple striping based on pid ^ ip to spread contention
  uint64_t key = (static_cast<uint64_t>(pid) << 32) ^ ip;
  size_t idx = (key * 11400714819323198485ull) & (kStripes - 1);
  std::lock_guard<std::mutex> lg(stripes_[idx]);
  auto &proc = data_[pid];
  proc[ip]++;
}

void CPUSampler::Dump(std::ostream &os) const {
  // lock all stripes in order to snapshot; simple approach favored for now
  // Note: acquiring std::lock_guard on mutex requires mutable; we cast away
  // const
  std::vector<std::unique_lock<std::mutex>> locks;
  locks.reserve(kStripes);
  for (size_t i = 0; i < kStripes; ++i) {
    locks.emplace_back(const_cast<std::mutex &>(std::as_const(stripes_)[i]));
  }

  // Local toggle for output behavior:
  //  - false: print all unbacked addresses
  //  - true:  only print when Check(pid, ip) == true (unbacked + high entropy)
  constexpr bool kOnlyPrintHighEntropy = true;

  for (const auto &p : data_) {
    bool printed_pid = false;
    for (const auto &e : p.second) {
      if (kOnlyPrintHighEntropy) {
        auto decision = Check(p.first, e.first);
        if (!decision.has_value() || !decision.value()) {
          continue;  // API error or not interesting under strict mode
        }

        if (!printed_pid) {
          os << "PID: " << p.first << "\n";
          printed_pid = true;
        }

        // default print prefix
        os << "0x" << std::hex << e.first << std::dec << " => " << e.second;
        // In strict mode, Check==true implies high entropy; mark it.
        os << " ***\n";
        continue;  // strict mode handled
      }

      // Default behavior (not strict): print all unbacked addresses
      auto unbackedOpt = MemoryBackingCache::IsUnbackedMemory(p.first, e.first);
      if (!unbackedOpt.value_or(false)) {
        continue;
      }

      if (!printed_pid) {
        os << "PID: " << p.first << "\n";
        printed_pid = true;
      }

      // default print prefix
      os << "0x" << std::hex << e.first << std::dec << " => " << e.second;

      // Use Check only to annotate high entropy or memfail, avoiding duplicated
      // logic
      auto decision = Check(p.first, e.first);
      if (!decision.has_value()) {
        os << " (memfail)";
      } else if (decision.value()) {
        os << " ***";
      }

      os << "\n";
    }
  }
}

// Hardcoded profile schema used as fallback
static uint8_t kHardcodedSampledProfileSchema[] = {
    0xad, 0x4a, 0x81, 0x9e, 0x04, 0x32, 0xd2, 0x11, 0x9a, 0x82, 0x00, 0x60,
    0x08, 0xa8, 0x69, 0x39, 0xb4, 0xbf, 0x1d, 0xce, 0x7e, 0x13, 0xa6, 0x4d,
    0x87, 0xb0, 0x3f, 0x59, 0xaa, 0x10, 0x2c, 0xbc, 0x00, 0x00, 0x02, 0x00,
    0x00, 0x2e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf2, 0x00, 0x00, 0x00, 0x04,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x01, 0x00, 0x00,
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x52, 0x01, 0x00, 0x00,
    0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5e, 0x01, 0x00, 0x00,
    0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x4d, 0x00, 0x53, 0x00, 0x4e, 0x00, 0x54, 0x00,
    0x5f, 0x00, 0x53, 0x00, 0x79, 0x00, 0x73, 0x00, 0x74, 0x00, 0x65, 0x00,
    0x6d, 0x00, 0x54, 0x00, 0x72, 0x00, 0x61, 0x00, 0x63, 0x00, 0x65, 0x00,
    0x00, 0x00, 0x50, 0x00, 0x65, 0x00, 0x72, 0x00, 0x66, 0x00, 0x49, 0x00,
    0x6e, 0x00, 0x66, 0x00, 0x6f, 0x00, 0x00, 0x00, 0x53, 0x00, 0x61, 0x00,
    0x6d, 0x00, 0x70, 0x00, 0x6c, 0x00, 0x65, 0x00, 0x50, 0x00, 0x72, 0x00,
    0x6f, 0x00, 0x66, 0x00, 0x00, 0x00, 0x49, 0x00, 0x6e, 0x00, 0x73, 0x00,
    0x74, 0x00, 0x72, 0x00, 0x75, 0x00, 0x63, 0x00, 0x74, 0x00, 0x69, 0x00,
    0x6f, 0x00, 0x6e, 0x00, 0x50, 0x00, 0x6f, 0x00, 0x69, 0x00, 0x6e, 0x00,
    0x74, 0x00, 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x54, 0x00, 0x68, 0x00,
    0x72, 0x00, 0x65, 0x00, 0x61, 0x00, 0x64, 0x00, 0x49, 0x00, 0x64, 0x00,
    0x00, 0x00, 0x43, 0x00, 0x6f, 0x00, 0x75, 0x00, 0x6e, 0x00, 0x74, 0x00,
    0x00, 0x00, 0x52, 0x00, 0x65, 0x00, 0x73, 0x00, 0x65, 0x00, 0x72, 0x00,
    0x76, 0x00, 0x65, 0x00, 0x64, 0x00, 0x00, 0x00,
};

int count3 = 0;

static void setup_profile_provider(krabs::kernel::profile_provider &provider) {
  provider.add_on_event_callback([](const EVENT_RECORD &record,
                                    const krabs::trace_context &trace_context) {
    if (record.EventHeader.EventDescriptor.Opcode != 46 /* SampledProfile */) {
      return;  // not a profile sample event
    }

    count3++;

    // On Windows1024H2 the TdhGetEventInformation fails for SampledProfile:
    // https://github.com/microsoft/krabsetw/issues/249
    TDHSTATUS status = ERROR_SUCCESS;
    auto buffer =
        trace_context.schema_locator.get_event_schema_no_throw(record, status);
    if (buffer == nullptr) {
      buffer = (PTRACE_EVENT_INFO)kHardcodedSampledProfileSchema;
    }
    krabs::schema schema(record, buffer);
    krabs::parser parser(schema);

    // Fetch peformance data from the event.
    uint64_t ip = parser.parse<krabs::pointer>(L"InstructionPointer").address;
    uint32_t threadId = parser.parse<uint32_t>(L"ThreadId");

    if (threadId != record.EventHeader.ThreadId && threadId!=0 &&
        record.EventHeader.ThreadId != (ULONG)-1) {
        printf("ThreadId parsed from event data: %u, "
               "EventHeader.ThreadId: %u\n",
          threadId, record.EventHeader.ThreadId);
      MessageBox(NULL,
                 L"ThreadId parsed from event data does not match "
                 L"EventHeader.ThreadId!",
                 L"NoBeacon", MB_OK);
        exit(1);
    }

    // Convert thread ID to process ID.
    uint32_t processId = 0;
    if (threadId) {
      HANDLE hThread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE,
                                  static_cast<DWORD>(threadId));
      if (hThread) {
        processId = GetProcessIdOfThread(hThread);
        CloseHandle(hThread);
      }
    }

    if (processId) {
      CPUSampler::Instance().Add(processId, ip);
    }
  });
}

std::unique_ptr<krabs::kernel::context_switch_provider> cswitch_provider_;
std::unique_ptr<krabs::kernel::virtual_alloc_provider> valloc_provider_;
int count_ = 0;
int count2_ = 0;
int count4_ = 0;
#include <unordered_map>
std::unordered_map<uint32_t, uint32_t> old_thread_id_count_;

void CPUSampler::Start() {
  std::lock_guard<std::mutex> lg(start_stop_mutex_);
  if (running_.load()) {
    return;
  }

  // create kernel trace and provider
  kernel_trace_ = std::make_unique<krabs::kernel_trace>(L"NoBeacon");
  profile_provider_ = std::make_unique<krabs::kernel::profile_provider>();
  setup_profile_provider(*profile_provider_);
  kernel_trace_->enable(*profile_provider_);

  {
    cswitch_provider_ =
        std::make_unique<krabs::kernel::context_switch_provider>();
    cswitch_provider_->add_on_event_callback(
        [](const EVENT_RECORD &record,
           const krabs::trace_context &trace_context) {
          if (record.EventHeader.EventDescriptor.Opcode != 36) {
            return;
          }
          count_++;


          krabs::schema schema(record, trace_context.schema_locator);
          krabs::parser parser(schema);

          uint32_t newThreadId = parser.parse<uint32_t>(L"NewThreadId");
          uint32_t oldThreadId = parser.parse<uint32_t>(L"OldThreadId");
          uint8_t previousCState = parser.parse<uint8_t>(L"PreviousCState");
          int8_t spareByte = parser.parse<int8_t>(L"SpareByte");
          int8_t oldThreadWaitReason =
              parser.parse<int8_t>(L"OldThreadWaitReason");
          int8_t threadFlags = parser.parse<int8_t>(L"ThreadFlags");
          int8_t oleThreadState = parser.parse<int8_t>(L"OldThreadState");

          if (oldThreadWaitReason == 6) {
            count2_++;
          } else {
            return;
          }

          old_thread_id_count_[oldThreadId]++;

          //std::cout << "CSwitch: NewTID=" << newThreadId
          //          << " OldTID=" << oldThreadId
          //          << " PrevCState=" << static_cast<int>(previousCState)
          //          << " SpareByte=" << static_cast<int>(spareByte)
          //          << " OldWaitReason=" << static_cast<int>(oldThreadWaitReason)
          //          << " ThreadFlags=" << static_cast<int>(threadFlags)
          //          << " OldThreadState=" << static_cast<int>(oleThreadState)
          //          << "\n";
    
        });
    kernel_trace_->enable(*cswitch_provider_);
    valloc_provider_ =
        std::make_unique<krabs::kernel::virtual_alloc_provider>();
    valloc_provider_->add_on_event_callback(
        [](const EVENT_RECORD &record,
           const krabs::trace_context &trace_context) {
          if (record.EventHeader.EventDescriptor.Opcode != 98) {
            return;
          }
          count4_++;
        });
    kernel_trace_->enable(*valloc_provider_);
  }

  // set sampling frequency for ETW trace. (wpr -pmcsources)
  TRACE_PROFILE_INTERVAL interval = {0, 1221};
  ULONG status =
      TraceSetInformation(/*SessionHandle=*/0, TraceSampledProfileIntervalInfo,
                          (void *)&interval, sizeof(TRACE_PROFILE_INTERVAL));
  if (status != ERROR_SUCCESS) {
    __debugbreak();
  }

  // start trace thread
  kernel_thread_ = std::thread([this]() { kernel_trace_->start(); });
  running_.store(true);
}

void CPUSampler::Stop() {
  std::lock_guard<std::mutex> lg(start_stop_mutex_);
  if (!running_.load()) {
    return;
  }

  {
    std::cout << "Profile sample events handled: " << count3 << "\n";
    std::cout << "Context switch events handled: " << count_ << "\n";
    std::cout << "Context switch events with wait reason 32: " << count2_
              << "\n";
    std::cout << "VirtualAlloc events handled: " << count4_ << "\n";
    //for (const auto &p : old_thread_id_count_) {
    //  std::cout << "OldTID=" << p.first << " Count=" << p.second << "\n";
    //}
  }

  if (kernel_trace_) {
    kernel_trace_->stop();
  }
  if (kernel_thread_.joinable()) {
    kernel_thread_.join();
  }

  profile_provider_.reset();
  kernel_trace_.reset();
  running_.store(false);
}
