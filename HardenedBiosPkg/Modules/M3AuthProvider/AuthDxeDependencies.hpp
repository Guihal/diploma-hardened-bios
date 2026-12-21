// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
extern "C" {
#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/PcdLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/SimpleTextIn.h>
#include <Protocol/SimpleTextOut.h>
}
#include <new>

#include <HbAuthProvider.hpp>
#include "../../Library/HbSecManifestCheck/HbSecCheckCore.hpp"
#include <HbCrypto.hpp>
#include <HbJournalCore.hpp>
#include <HbSecureStore.hpp>

#include "AuthInternal.hpp"
