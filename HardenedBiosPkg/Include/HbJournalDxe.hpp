// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
extern "C" {
#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
}

#include <HbEventCatalog.hpp>
#include <HbJournalCore.hpp>
#include <HbTcg.hpp>
#include "../Library/HbSecManifestCheck/PlatformManifest.hpp"

namespace hb::audit {

inline IJournal* Locate()
{
  EFI_GUID guid;
  CopyMem(&guid, kJournalProtocolGuid.bytes, sizeof(guid));
  JournalProtocol* protocol = nullptr;
  if (EFI_ERROR(gBS->LocateProtocol(&guid, nullptr, reinterpret_cast<VOID**>(&protocol))) ||
      !protocol || protocol->Signature != kJournalProtocolSignature) {
    return nullptr;
  }
  return protocol->Journal;
}

[[noreturn]] inline void Stop(HbError error)
{
  const auto post = error == HbError::TpmEventLogIncomplete ? HB_POST_TPM_EVENTLOG : 0x86;
  HbTcgHalt(post, HbErrorCode(error), "journal");
  for (;;) {
    CpuDeadLoop();
  }
}

inline JournalEvent Event(HbEventCode code)
{
  JournalEvent event;
  event.code = static_cast<std::uint16_t>(code);
  EFI_TIME time {};
  static_assert(sizeof(time) == sizeof(event.time));
  if (!EFI_ERROR(gRT->GetTime(&time, nullptr))) {
    CopyMem(&event.time, &time, sizeof(time));
  }
  event.timeValid = JournalTimeIsValid(event.time);
  return event;
}

inline void Field(JournalEvent& event, JournalFieldTag tag, const void* value, UINTN size)
{
  if (size > UINT8_MAX || !AddJournalField(event, tag, value, static_cast<UINT8>(size))) {
    Stop(HbError::JournalCorrupt);
  }
}

inline void Byte(JournalEvent& event, JournalFieldTag tag, UINT8 value)
{
  Field(event, tag, &value, 1);
}

inline void Record(const JournalEvent& event)
{
  auto* journal = Locate();
  if (!journal) {
    Stop(HbError::JournalCorrupt);
  }
  const auto recorded = journal->Append(event);
  if (!recorded) {
    Stop(recorded.Error());
  }
  DEBUG((DEBUG_INFO, "M7: journal event=0x%04x PCR6 TCG-OK\n", static_cast<UINT32>(event.code)));
}

inline void BootFields(JournalEvent& event, UINT8 stage, bool failed)
{
  ManifestReader manifest;
  if (!OpenPlatformManifest(manifest)) {
    Stop(HbError::SecManifestInvalid);
  }
  const auto inventory = manifest.Inventory();
  // В профиле выпуска единственный диск. Для ранних событий, включая
  // откат SetupMode, фиксируется носитель выпуска до запуска M9.
  if (inventory.diskCount != 1) {
    Stop(HbError::HardwareDiskMismatch);
  }
  const auto& disk = inventory.disks[0];
  UINT8 identifier[20];
  CopyMem(identifier, disk.diskGuid.bytes, sizeof(disk.diskGuid.bytes));
  WriteUnaligned16(reinterpret_cast<UINT16*>(identifier + 16), disk.vendorId);
  WriteUnaligned16(reinterpret_cast<UINT16*>(identifier + 18), disk.deviceId);
  Byte(event, JournalFieldTag::Stage, stage);
  Byte(event, JournalFieldTag::Result, failed);
  Byte(event, JournalFieldTag::MediaType, static_cast<UINT8>(disk.busKind));
  Field(event, JournalFieldTag::MediaId, identifier, sizeof(identifier));
}

inline void Boot(HbEventCode code, HbError error = HbError::None)
{
  auto event = Event(code);
  const bool uki = code == HbEventCode::BootUkiDenied || code == HbEventCode::BootUkiAllowed;
  BootFields(event, uki ? 5 : static_cast<UINT8>(event.code), error != HbError::None);
  if (error != HbError::None) {
    Field(event, JournalFieldTag::ResourceName, HbErrorCode(error), AsciiStrLen(HbErrorCode(error)));
  }
  Record(event);
}

inline void Failure(HbEventCode code, HbError error)
{
  auto event = Event(code);
  Byte(event, JournalFieldTag::ObjectType, static_cast<UINT8>(code));
  Byte(event, JournalFieldTag::Reaction, 1);
  Field(event, JournalFieldTag::ResourceName, HbErrorCode(error), AsciiStrLen(HbErrorCode(error)));
  Field(event, JournalFieldTag::Method, "compare", 7);
  Record(event);
}

// Раздельные записи позволяют сохранить оба SHA-512 целиком в одном слоте.
inline void Mismatch(HbEventCode code, const char* path, const DigestTriple& expected, const DigestTriple& actual)
{
  struct Pair {
    HashAlgorithm algorithm;
    const UINT8* reference;
    const UINT8* observed;
  };
  const Pair digests[] = {
    { HashAlgorithm::Sha256, expected.sha256.bytes, actual.sha256.bytes },
    { HashAlgorithm::Sha512, expected.sha512.bytes, actual.sha512.bytes },
    { HashAlgorithm::Streebog256, expected.streebog256.bytes, actual.streebog256.bytes }
  };
  for (const auto& pair : digests) {
    const auto size = HashDigestSize(pair.algorithm);
    if (!CompareMem(pair.reference, pair.observed, size)) {
      continue;
    }
    auto event = Event(code);
    Byte(event, JournalFieldTag::ObjectType, static_cast<UINT8>(code));
    Byte(event, JournalFieldTag::Reaction, 1);
    Byte(event, JournalFieldTag::Algorithm, static_cast<UINT8>(pair.algorithm));
    Field(event, JournalFieldTag::ExpectedDigest, pair.reference, size);
    Field(event, JournalFieldTag::ActualDigest, pair.observed, size);
    const UINTN length = AsciiStrLen(path);
    // При двух SHA-512 алгоритм однозначно задаёт метод контроля.
    // Сохраняем путь выпуска целиком вместо дублирования метода.
    if (event.payloadSize + 6 + 2 + length <= kJournalPayloadMax) {
      Field(event, JournalFieldTag::Method, "hash", 4);
    }
    const UINTN capacity = kJournalPayloadMax - event.payloadSize - 2;
    Field(event, JournalFieldTag::ResourceName, path, length < capacity ? length : capacity);
    Record(event);
  }
}

} // namespace hb::audit
