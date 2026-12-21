// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
extern "C" {
#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/Tcg2Protocol.h>
}
#include <new>

#include <HbEventCatalog.hpp>
#include <HbJournalCore.hpp>
#include <HbSecureStore.hpp>
#include <HbTcg.hpp>

using namespace hb;

