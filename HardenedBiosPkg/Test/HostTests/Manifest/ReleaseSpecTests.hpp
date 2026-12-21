// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <HbReleaseSpec.hpp>
#include <string>

namespace {

// Минимальная полная спецификация выпуска: все обязательные разделы, один
// диапазон DXE и одна запись ESP. Порядок ключей намеренно не алфавитный.
constexpr char kReleaseSpec[] = R"json({
 "productVersion": "1.0.0",
 "uki": {"path": "/EFI/Linux/hb-linux.efi", "digest": null},
 "productName": "Hardened BIOS",
 "releaseSecret": {"salt": "000102030405060708090a0b0c0d0e0f",
                   "verifier": "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"},
 "policy": {"passwordMinLength": 15, "passwordMaxLength": 64, "pbkdf2Iterations": 600000,
            "saltSize": 16, "verifierSize": 32, "lockoutBaseDelaySeconds": 30,
            "lockoutDelayCapSeconds": 3600, "lockoutUserBlockCount": 12,
            "journalSlotCount": 128, "journalSlotSize": 256, "espMaxEntries": 32,
            "dxeMaxRanges": 128},
 "keys": {"pk": "0102", "kek": "0304", "db": "0506", "dbt": "0708", "dbx": ""},
 "disk": {"sector0": null, "gpt": null,
          "esp": [{"kind": "file", "path": "/EFI/Linux/hb-linux.efi", "attributes": 0, "digest": null}]},
 "inventory": {"pci": [{"vendorId": 32902, "deviceId": 10688, "subsystemVendorId": 6900,
                        "subsystemDeviceId": 4352, "classCode": [6, 0, 0], "revisionId": 0}],
               "disks": [{"busKind": 4, "vendorId": 6900, "deviceId": 4097,
                          "subsystemVendorId": 6900, "subsystemDeviceId": 1, "diskGuid": "00000000000000000000000000000000"}]},
 "dxeRanges": [{"offset": 0, "length": 4096,
                "digest": {"sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                           "sha512": "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                           "streebog256": "0000000000000000000000000000000000000000000000000000000000000000"}}]
})json";

STATIC
UNIT_TEST_STATUS
EFIAPI
ReleaseSpecBuildsManifest(
  IN UNIT_TEST_CONTEXT Context
  )
{
  const HbResult<Manifest> built = BuildReleaseManifest(kReleaseSpec, sizeof(kReleaseSpec) - 1, true);
  UT_ASSERT_TRUE(built.IsOk());
  const Manifest& manifest = built.Value();
  UT_ASSERT_EQUAL(std::strcmp(manifest.header.productName, "Hardened BIOS"), 0);
  UT_ASSERT_EQUAL(std::strcmp(manifest.header.productVersion, "1.0.0"), 0);
  UT_ASSERT_EQUAL(manifest.body.releaseSecret.salt[0], 0x00);
  UT_ASSERT_EQUAL(manifest.body.releaseSecret.verifier[0], 0x10);
  UT_ASSERT_EQUAL(manifest.body.policy.journalSlotCount, 128u);
  UT_ASSERT_EQUAL(manifest.body.policy.journalSlotSize, 256u);
  UT_ASSERT_EQUAL(manifest.body.keys.pk.size, 2u);
  UT_ASSERT_EQUAL(manifest.body.keys.dbx.size, 0u);
  UT_ASSERT_EQUAL(manifest.body.dxeRangeCount, 1u);
  UT_ASSERT_EQUAL(manifest.body.dxeRanges[0].length, 4096u);
  UT_ASSERT_EQUAL(manifest.body.espEntryCount, 1u);
  UT_ASSERT_EQUAL(manifest.body.inventory.diskCount, 1u);
  UT_ASSERT_EQUAL(static_cast<int>(manifest.body.inventory.disks[0].busKind), 4);
  // Полная семантика проверяется тем же писателем, что у прошивки.
  std::uint8_t buffer[sizeof(Manifest)];
  UT_ASSERT_TRUE(WriteManifest(manifest, buffer, sizeof(buffer)).IsOk());
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ReleaseSpecRejectsMalformed(
  IN UNIT_TEST_CONTEXT Context
  )
{
  // Усечённый JSON.
  UT_ASSERT_EQUAL(BuildReleaseManifest(kReleaseSpec, sizeof(kReleaseSpec) / 2).Error(),
                  HbError::InvalidArgument);
  // Неизвестное поле.
  constexpr char kUnknown[] = R"json({"productName": "x", "unknown": 1})json";
  UT_ASSERT_EQUAL(BuildReleaseManifest(kUnknown, sizeof(kUnknown) - 1).Error(), HbError::InvalidArgument);
  // Ключ больше kMaxKeyBlob (2048 байт): Hex обязан отказать, а не усечь.
  std::string oversized = kReleaseSpec;
  const std::size_t position = oversized.find("\"pk\": \"0102\"");
  UT_ASSERT_TRUE(position != std::string::npos);
  oversized.replace(position, 12, "\"pk\": \"" + std::string(2 * 2049, '0') + "\"");
  UT_ASSERT_EQUAL(BuildReleaseManifest(oversized.data(), oversized.size()).Error(), HbError::InvalidArgument);
  // Неверная длина дайджеста.
  std::string shortDigest = kReleaseSpec;
  const std::size_t digestPosition = shortDigest.find("\"sha256\": \"00");
  UT_ASSERT_TRUE(digestPosition != std::string::npos);
  shortDigest.replace(digestPosition + 12, 62, "");
  UT_ASSERT_EQUAL(BuildReleaseManifest(shortDigest.data(), shortDigest.size()).Error(), HbError::InvalidArgument);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ReleaseSpecRejectsIncomplete(
  IN UNIT_TEST_CONTEXT Context
  )
{
  // Точка A (нулевые UKI/диск) без явного разрешения не выпускается.
  const HbResult<Manifest> incomplete = BuildReleaseManifest(kReleaseSpec, sizeof(kReleaseSpec) - 1);
  UT_ASSERT_FALSE(incomplete.IsOk());
  UT_ASSERT_EQUAL(Code(incomplete.Error()), Code(HbError::ManifestIncomplete));
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ReleaseSpecRejectsNonCanonicalNumber(
  IN UNIT_TEST_CONTEXT Context
  )
{
  // Одно значение — одно представление: ведущий ноль отвергается.
  std::string padded = kReleaseSpec;
  const std::size_t position = padded.find("\"passwordMinLength\": 15");
  UT_ASSERT_TRUE(position != std::string::npos);
  padded.replace(position, std::strlen("\"passwordMinLength\": 15"), "\"passwordMinLength\": 015");
  UT_ASSERT_EQUAL(BuildReleaseManifest(padded.data(), padded.size(), true).Error(), HbError::InvalidArgument);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
ReleaseSpecRejectsFirmwarePolicy(
  IN UNIT_TEST_CONTEXT Context
  )
{
  // Границы те же, что применяет M3 ValidateAuthPolicy: манифест не должен
  // собраться с политикой, которую прошивка отклонит.
  struct Mutation {
    const char* from;
    const char* to;
  };
  const Mutation mutations[] = {
    { "\"passwordMaxLength\": 64", "\"passwordMaxLength\": 65" },
    { "\"lockoutUserBlockCount\": 12", "\"lockoutUserBlockCount\": 5" },
  };
  for (const Mutation& mutation : mutations) {
    std::string mutated = kReleaseSpec;
    const std::size_t position = mutated.find(mutation.from);
    UT_ASSERT_TRUE(position != std::string::npos);
    mutated.replace(position, std::strlen(mutation.from), mutation.to);
    const HbResult<Manifest> built = BuildReleaseManifest(mutated.data(), mutated.size(), true);
    UT_ASSERT_TRUE(built.IsOk());
    std::uint8_t buffer[sizeof(Manifest)];
    UT_ASSERT_EQUAL(Code(WriteManifest(built.Value(), buffer, sizeof(buffer)).Error()),
                    Code(HbError::ManifestPolicyInvalid));
  }
  return UNIT_TEST_PASSED;
}

} // namespace
