// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "M6ImageGateCore.hpp"

#include <HbDigestTriple.hpp>

namespace hb::m6 {

GateAction Decide(ImageOrigin origin, bool hasBuffer, const DigestTriple& expected,
                  const DigestTriple& actual)
{
  if (!hasBuffer || origin == ImageOrigin::FirmwareVolume) {
    return GateAction::Allow;
  }
  if (IsZero(expected)) {
    return GateAction::DenyManifest;
  }
  return DigestTripleMatches(expected, actual) ? GateAction::Allow : GateAction::DenyUkiDigest;
}

} // namespace hb::m6
