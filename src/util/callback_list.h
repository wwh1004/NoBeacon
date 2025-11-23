// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_CALLBACK_LIST_H_
#define NOBEACON_UTIL_CALLBACK_LIST_H_

#include <algorithm>
#include <memory>
#include <type_traits>
#include <vector>

namespace nobeacon {
namespace util {

// CallbackList manages a list of callbacks with add/remove/invoke operations.
// Template parameter T must be an invocable type (e.g., std::function).
template <typename T>
class CallbackList {
 public:
  using Handle = T*;

  CallbackList() = default;
  ~CallbackList() = default;

  // Disable copy and move operations.
  CallbackList(const CallbackList&) = delete;
  CallbackList& operator=(const CallbackList&) = delete;
  CallbackList(CallbackList&&) = delete;
  CallbackList& operator=(CallbackList&&) = delete;

  // Adds a callback to the list.
  // Returns a handle that can be used to remove the callback.
  Handle Add(T callback);

  // Removes a callback by handle.
  // Returns true if successful, false if handle not found.
  bool Remove(Handle handle);

  // Invokes all callbacks with the given arguments.
  template <typename... Args>
  void Invoke(Args&&... args);

 private:
  std::vector<std::unique_ptr<T>> list_;
};

// Template implementation

template <typename T>
typename CallbackList<T>::Handle CallbackList<T>::Add(T callback) {
  auto callback_ptr = std::make_unique<T>(std::move(callback));
  Handle handle = callback_ptr.get();
  list_.push_back(std::move(callback_ptr));
  return handle;
}

template <typename T>
bool CallbackList<T>::Remove(Handle handle) {
  auto it = std::find_if(list_.begin(), list_.end(),
                         [handle](const std::unique_ptr<T>& ptr) {
                           return ptr.get() == handle;
                         });

  if (it != list_.end()) {
    list_.erase(it);
    return true;
  }

  return false;
}

template <typename T>
template <typename... Args>
void CallbackList<T>::Invoke(Args&&... args) {
  for (const auto& callback : list_) {
    if (callback) {
      (*callback)(std::forward<Args>(args)...);
    }
  }
}

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_CALLBACK_LIST_H_
