// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "HbStreebogInternal.hpp"

namespace hb {
namespace detail {
namespace {

#include "HbStreebogConstants.inc"

constexpr std::size_t kBlockSize = 64;

void Xor (std::uint8_t* target, const std::uint8_t* value)
{
  for (std::size_t i = 0; i < kBlockSize; ++i) {
    target[i] ^= value[i];
  }
}

void Substitute (std::uint8_t* state)
{
  for (std::size_t i = 0; i < kBlockSize; ++i) {
    state[i] = kPi[state[i]];
  }
}

void Permute (std::uint8_t* state)
{
  std::uint8_t result[kBlockSize];
  for (std::size_t i = 0; i < kBlockSize; ++i) {
    result[i] = state[kTau[i]];
  }
  std::memcpy(state, result, kBlockSize);
}

std::uint64_t LoadLittleEndian (const std::uint8_t* bytes)
{
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
  }
  return value;
}

void StoreLittleEndian (std::uint8_t* bytes, std::uint64_t value)
{
  for (std::size_t i = 0; i < 8; ++i) {
    bytes[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
}

/// Умножение 64-битного вектора на матрицу A над GF(2) (RFC 6986 §6.4).
std::uint64_t MultiplyByA (std::uint64_t vector)
{
  std::uint64_t result = 0;
  for (std::size_t bit = 0; bit < 64; ++bit) {
    if (((vector >> bit) & 1u) != 0) {
      result ^= kA[63 - bit];
    }
  }
  return result;
}

void Linear (std::uint8_t* state)
{
  for (std::size_t word = 0; word < 8; ++word) {
    std::uint8_t* bytes = state + 8 * word;
    StoreLittleEndian(bytes, MultiplyByA(LoadLittleEndian(bytes)));
  }
}

void Lps (std::uint8_t* state)
{
  Substitute(state);
  Permute(state);
  Linear(state);
}

/// E(K, m): 12 раундов LPS(X[K_i]) и финальный X[K_13] (RFC 6986 §8).
void Encrypt (const std::uint8_t* key, std::uint8_t* block)
{
  std::uint8_t roundKey[kBlockSize];
  std::memcpy(roundKey, key, kBlockSize);
  for (std::size_t round = 0; round < 12; ++round) {
    Xor(block, roundKey);
    Lps(block);
    Xor(roundKey, kC[round]);
    Lps(roundKey);
  }
  Xor(block, roundKey);
}

/// g_N(h, m) = E(LPS(h xor N), m) xor h xor m.
void Compress (std::uint8_t* state, const std::uint8_t* counter, const std::uint8_t* block)
{
  std::uint8_t key[kBlockSize];
  for (std::size_t i = 0; i < kBlockSize; ++i) {
    key[i] = state[i] ^ counter[i];
  }
  Lps(key);

  std::uint8_t encrypted[kBlockSize];
  std::memcpy(encrypted, block, kBlockSize);
  Encrypt(key, encrypted);

  for (std::size_t i = 0; i < kBlockSize; ++i) {
    state[i] ^= encrypted[i] ^ block[i];
  }
}

} // namespace
} // namespace detail
} // namespace hb
