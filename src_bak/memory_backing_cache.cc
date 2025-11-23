#include "memory_backing_cache.h"

#include <utility>

MemoryBackingCache& MemoryBackingCache::Instance() {
  static MemoryBackingCache instance;
  return instance;
}

std::optional<bool> MemoryBackingCache::IsUnbackedMemory(uint32_t pid,
                                                         uint64_t address) {
  return Instance().Query(pid, address);
}

std::optional<bool> MemoryBackingCache::Query(uint32_t pid, uint64_t address) {
  // Step1: Shared read lock, check cache first.
  {
    std::shared_lock<std::shared_mutex> read_lock(mutex_);
    auto it = pid_map_.find(pid);
    if (it != pid_map_.end()) {
      Region* hit = FindRegion(it->second, address);
      if (hit != nullptr) {
        return hit->is_unbacked;
      }
    }
  }

  // Step2: Upgrade to unique lock to modify cache.
  std::unique_lock<std::shared_mutex> write_lock(mutex_);
  ProcessCache* process_cache = GetOrCreateProcess(pid);
  if (!process_cache) {
    // Failed to acquire or open process -> indicate failure.
    return std::nullopt;
  }
  Region* hit = FindRegion(*process_cache, address);
  if (hit != nullptr) {
    return hit->is_unbacked;
  }

  MEMORY_BASIC_INFORMATION mbi{};
  SIZE_T ret =
      VirtualQueryEx(process_cache->handle, reinterpret_cast<LPCVOID>(address),
                     &mbi, sizeof(mbi));
  if (ret == 0) {
    // Failed to query -> return empty to indicate failure.
    return std::nullopt;
  }

  uint64_t start = reinterpret_cast<uint64_t>(mbi.BaseAddress);
  uint64_t end = start + mbi.RegionSize;
  bool is_unbacked = ClassifyRegion(mbi);

  process_cache->regions.emplace(start, Region{start, end, is_unbacked});
  return is_unbacked;
}

bool MemoryBackingCache::ClassifyRegion(const MEMORY_BASIC_INFORMATION& mbi) {
  if (mbi.State != MEM_COMMIT) {
    // Uncommitted pages are not file-backed.
    return true;
  }
  switch (mbi.Type) {
    case MEM_PRIVATE: {
      return true;
    }
    case MEM_IMAGE:
    case MEM_MAPPED: {
      return false;
    }
    default: {
      return true;
    }
  }
}

MemoryBackingCache::ProcessCache* MemoryBackingCache::GetOrCreateProcess(
    uint32_t pid) {
  auto it = pid_map_.find(pid);
  if (it != pid_map_.end()) {
    return &it->second;
  }

  HANDLE handle =
      OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (!handle) {
    handle = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
  }

  if (!handle) {
    // Could not open process with any requested rights.
    return nullptr;
  }

  ProcessCache pc;
  pc.handle = handle;
  auto [inserted, _] = pid_map_.emplace(pid, std::move(pc));
  return &inserted->second;
}

MemoryBackingCache::Region* MemoryBackingCache::FindRegion(
    ProcessCache& process_cache, uint64_t address) {
  auto it = process_cache.regions.upper_bound(address);
  if (it == process_cache.regions.begin()) {
    return nullptr;
  }
  --it;
  if (it->second.start <= address && address < it->second.end) {
    return &it->second;
  }
  return nullptr;
}
