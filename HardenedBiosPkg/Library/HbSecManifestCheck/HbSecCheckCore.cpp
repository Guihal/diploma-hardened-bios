/** @file
  Ядро M1 PlatformSec: структурный разбор SEC FV и FVMAIN_COMPACT.

  Разбор идёт по байтам с проверкой каждого перехода:
  FV -> FFS-файлы -> секции -> GUIDED-заголовок. Любая длина проверяется против
  оставшегося места до сложения, поэтому переполнение UINTN невозможно.
  Дайджест секции считается от первого байта её заголовка на длину
  SECTION_SIZE либо SECTION2_SIZE (docs/architecture.md#modules, M1).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "HbSecCheckCore.hpp"

namespace hb {

// --- Полная проверка -------------------------------------------------------

HbResult<SecFvMainReport>
VerifyFvMainCompact (
  const SecFvMainCheck& input
  )
{
  const HbResult<SecGuidedSectionLocation> section =
    LocateFvMainSection (input.fvMain, input.fvMainSize);
  if (!section) {
    return HbResult<SecFvMainReport>::Fail (section.Error ());
  }

  const HbResult<SecManifestLocation> manifest = LocateSecManifest (input.secFv, input.secFvSize);
  if (!manifest) {
    return HbResult<SecFvMainReport>::Fail (manifest.Error ());
  }

  const HbResult<ManifestReader> reader = ManifestReader::Open (manifest.Value ().data, manifest.Value ().size);
  if (!reader) {
    return HbResult<SecFvMainReport>::Fail (HbError::SecManifestInvalid);
  }

  const DigestTriple expected = reader.Value ().SecFvMainCompact ();

  DigestTriple actual {};
  const HbResult<void> sha256 = Hash (
                                   HashAlgorithm::Sha256,
                                   section.Value ().data,
                                   section.Value ().size,
                                   actual.sha256.bytes,
                                   sizeof (actual.sha256.bytes)
                                   );
  const HbResult<void> sha512 = Hash (
                                   HashAlgorithm::Sha512,
                                   section.Value ().data,
                                   section.Value ().size,
                                   actual.sha512.bytes,
                                   sizeof (actual.sha512.bytes)
                                   );
  const HbResult<void> streebog = Hash (
                                    HashAlgorithm::Streebog256,
                                    section.Value ().data,
                                    section.Value ().size,
                                    actual.streebog256.bytes,
                                    sizeof (actual.streebog256.bytes)
                                    );
  if (!sha256 || !sha512 || !streebog) {
    return HbResult<SecFvMainReport>::Fail (HbError::SecDigestMismatch);
  }

  // Все три сравнения выполняются всегда: без короткого замыкания.
  const bool sha256Ok = ConstTimeEqual (
                          expected.sha256.bytes,
                          actual.sha256.bytes,
                          sizeof (actual.sha256.bytes)
                          );
  const bool sha512Ok = ConstTimeEqual (
                          expected.sha512.bytes,
                          actual.sha512.bytes,
                          sizeof (actual.sha512.bytes)
                          );
  const bool streebogOk = ConstTimeEqual (
                            expected.streebog256.bytes,
                            actual.streebog256.bytes,
                            sizeof (actual.streebog256.bytes)
                            );
  if (!(sha256Ok & sha512Ok & streebogOk)) {
    return HbResult<SecFvMainReport>::Fail (HbError::SecDigestMismatch);
  }

  SecFvMainReport report {};
  report.manifest = manifest.Value ();
  report.section = section.Value ();
  report.actual = actual;
  return HbResult<SecFvMainReport>::Ok (report);
}

} // namespace hb
