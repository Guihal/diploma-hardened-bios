/** @file
  ГОСТ Р 34.11-2012 (Стрибог), RFC 6986.

  Чистое ядро без зависимостей от EDK II: состояние 512 бит хранится как
  64 байта в порядке вектора a_0..a_511 (a_0 = первый байт сообщения). Все
  константы (Pi, Tau, матрица A, итерационные C) взяты из RFC 6986 и записаны
  генератором из текста RFC, а не набраны вручную.

  Один проход: полные 64-байтовые блоки в естественном порядке, затем блок
  дополнения 0^(511-|M|) || 1 || M, финализация g_0(h, N), g_0(h, EPSILON).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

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

/// Прибавление 512-битного числа, записанного младшим байтом вперёд.
void AddBlock (std::uint8_t* accumulator, const std::uint8_t* value)
{
  unsigned carry = 0;
  for (std::size_t i = 0; i < kBlockSize; ++i) {
    unsigned sum = static_cast<unsigned>(accumulator[i]) + value[i] + carry;
    accumulator[i] = static_cast<std::uint8_t>(sum);
    carry = sum >> 8;
  }
}

/// Прибавление небольшого числа (длина в битах) к 512-битному счётчику.
void AddSmall (std::uint8_t* accumulator, std::uint64_t value)
{
  std::uint64_t carry = value;
  for (std::size_t i = 0; i < kBlockSize && carry != 0; ++i) {
    std::uint64_t sum = static_cast<std::uint64_t>(accumulator[i]) + (carry & 0xFFu);
    accumulator[i] = static_cast<std::uint8_t>(sum);
    carry = (carry >> 8) + (sum >> 8);
  }
}

} // namespace

void StreebogDigest (const void* data, std::size_t size, StreebogOutput output, std::uint8_t* digest)
{
  const std::uint8_t* message = static_cast<const std::uint8_t*>(data);

  std::uint8_t state[kBlockSize];
  std::uint8_t counter[kBlockSize] = {};
  std::uint8_t checksum[kBlockSize] = {};
  const std::uint8_t zero[kBlockSize] = {};
  std::uint8_t block[kBlockSize];

  // IV 256-битной функции — (00000001)^64, 512-битной — нули (RFC 6986 §6.1).
  std::memset(state, output == StreebogOutput::Bits256 ? 0x01 : 0x00, kBlockSize);

  std::size_t offset = 0;
  while (size - offset >= kBlockSize) {
    std::memcpy(block, message + offset, kBlockSize);
    Compress(state, counter, block);
    AddSmall(counter, 512);
    AddBlock(checksum, block);
    offset += kBlockSize;
  }

  const std::size_t remainder = size - offset;
  std::memset(block, 0, kBlockSize);
  if (remainder != 0) {
    std::memcpy(block, message + offset, remainder);
  }
  block[remainder] = 0x01;

  Compress(state, counter, block);
  AddSmall(counter, static_cast<std::uint64_t>(remainder) * 8);
  AddBlock(checksum, block);

  Compress(state, zero, counter);
  Compress(state, zero, checksum);

  if (output == StreebogOutput::Bits256) {
    // MSB_256(h) = a_511..a_256; в обычном порядке байтов дайджеста это a_256..a_511.
    std::memcpy(digest, state + 32, 32);
  } else {
    for (std::size_t i = 0; i < kBlockSize; ++i) {
      digest[i] = state[kBlockSize - 1 - i];
    }
  }
}

} // namespace detail
} // namespace hb
