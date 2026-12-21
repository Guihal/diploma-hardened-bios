// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "HbJournalCore.hpp"

namespace hb {
namespace {
inline void CopyJournalBytes(std::uint8_t* target, const std::uint8_t* source, std::size_t size)
{
  for (std::size_t i = 0; i < size; ++i) {
    target[i] = source[i];
  }
}

inline bool EqualJournalBytes(const std::uint8_t* left, const std::uint8_t* right, std::size_t size)
{
  std::uint8_t difference = 0;
  for (std::size_t i = 0; i < size; ++i) {
    difference |= static_cast<std::uint8_t>(left[i] ^ right[i]);
  }
  return difference == 0;
}

inline bool SnapshotEqual(const JournalSnapshot& left, const JournalSnapshot& right)
{
  return EqualJournalBytes(left.epoch, right.epoch, kJournalEpochSize) && left.seq == right.seq &&
         left.wb == right.wb && EqualJournalBytes(left.head, right.head, kJournalHeadSize) &&
         EqualJournalBytes(left.lastSlot, right.lastSlot, kJournalSlotSize) && left.flags == right.flags;
}
} // namespace

} // namespace hb
