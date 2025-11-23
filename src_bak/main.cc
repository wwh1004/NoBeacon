#include <condition_variable>
#include <iostream>
#include <thread>

#include "cpu_sampler.h"
#include "memory_backing_cache.h"
#include "delayed_blocking_queue.h"

// Enable the named privilege for the current process token.
// Returns true on success (privilege enabled), false otherwise.
static bool EnablePrivilege(LPCWSTR privilege_name) noexcept {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(),
                        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
    return false;
  }

  TOKEN_PRIVILEGES tp;
  LUID luid;
  if (!LookupPrivilegeValueW(nullptr, privilege_name, &luid)) {
    CloseHandle(token);
    return false;
  }

  tp.PrivilegeCount = 1;
  tp.Privileges[0].Luid = luid;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

  AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
  bool ok = (GetLastError() == ERROR_SUCCESS);
  CloseHandle(token);
  return ok;
}

DelayedBlockingQueue<int> dq;

void worker() {
  int x;
  while (dq.pop(x)) {
    std::cout << "run task: " << x << " at " << time(NULL) << std::endl;
  }
  std::cout << "worker exit" << std::endl;
}
template <class T, class... Ts>
constexpr std::size_t index_of(const std::tuple<Ts...>& tup) {
  std::variant<Ts...> var{T{}};
  return var.index();
}

template <typename T, typename... Ts>
constexpr T& get_by_type(std::tuple<Ts...>& tup) {
  constexpr std::size_t index = std::variant<Ts...>{T{}}.index();
  return std::get<index>(tup);
}

int main(void) {
  // Try to enable SeSystemProfilePrivilege so profile sampling can be started
  // without failing due to insufficient privileges.
  if (!EnablePrivilege(SE_SYSTEM_PROFILE_NAME)) {
    std::cerr
        << "Warning: failed to enable privilege SeSystemProfilePrivilege; "
           "profile tracing may require elevated permissions.\n";
  }

  std::cout << "starting traces..." << std::endl;
  CPUSampler::Instance().Start();
  Sleep(5 * 1000);
  std::cout << "stopping traces..." << std::endl;
  CPUSampler::Instance().Stop();

  CPUSampler::Instance().Dump(std::cout);
}
