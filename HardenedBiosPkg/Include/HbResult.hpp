/** @file
  Результат операции без исключений: значение либо код отказа.

  Контракт: Value() допустим только при IsOk(); потребитель обязан проверить
  результат до чтения значения. Исключения и RTTI в изделии отключены, поэтому
  ошибка не выбрасывается, а возвращается. T должен быть default-constructible
  и присваиваемым: результат хранит значение непосредственно.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include <cstddef>
#include <utility>

#include "HbErrors.hpp"

namespace hb {

template <typename T>
class HbResult final {
 public:
  HbResult() = default;

  template <typename U>
  static HbResult Ok(U&& value)
  {
    HbResult result;
    result.error_ = HbError::None;
    result.value_ = std::forward<U>(value);
    return result;
  }

  /// Предусловие: error != HbError::None.
  static HbResult Fail(HbError error)
  {
    HbResult result;
    result.error_ = error;
    return result;
  }

  bool IsOk() const { return error_ == HbError::None; }
  explicit operator bool() const { return IsOk(); }

  HbError Error() const { return error_; }

  /// Предусловие: IsOk().
  const T& Value() const { return value_; }
  T& Value() { return value_; }

  const T& ValueOr(const T& fallback) const { return IsOk() ? value_ : fallback; }

 private:
  HbError error_ = HbError::None;
  T value_{};
};

template <>
class HbResult<void> final {
 public:
  HbResult() = default;

  static HbResult Ok()
  {
    return HbResult {};
  }

  /// Предусловие: error != HbError::None.
  static HbResult Fail(HbError error)
  {
    HbResult result;
    result.error_ = error;
    return result;
  }

  bool IsOk() const { return error_ == HbError::None; }
  explicit operator bool() const { return IsOk(); }
  HbError Error() const { return error_; }

 private:
  HbError error_ = HbError::None;
};

} // namespace hb
