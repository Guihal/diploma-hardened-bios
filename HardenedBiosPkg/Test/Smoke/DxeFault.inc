// SPDX-License-Identifier: BSD-2-Clause-Patent
// Только для fault_acceptance.py. В ABI 3 диапазоны 1 и 3 заканчиваются
// заголовками первых двух обычных FFS эталонной сборки, 2 содержит тело.
  if (dxe.rangeCount >= 4 && ranges[1].length == 24 && ranges[2].length > 0 &&
      ranges[3].length >= 24 && ranges[3].length <= 31 &&
      ranges[3].length <= dxe.fvSize && ranges[3].offset <= dxe.fvSize - ranges[3].length &&
      ranges[1].offset < ranges[2].offset && ranges[2].offset < ranges[3].offset &&
      ranges[2].offset - ranges[1].offset == 24) {
    auto* fv = const_cast<std::uint8_t*>(dxe.fv);
    auto* first = fv + ranges[1].offset;
    auto* second = fv + ranges[3].offset + ranges[3].length - 24;
    if (HbTcgFaultActive("dxe-body")) {
      fv[ranges[2].offset] ^= 1;
      DEBUG((DEBUG_INFO, "M2-TEST dxe-body\n"));
    } else if (HbTcgFaultActive("dxe-guid") || HbTcgFaultActive("dxe-duplicate")) {
      // Сохранить сумму заголовка, чтобы отказ не объяснялся битой контрольной суммой.
      bool duplicate = HbTcgFaultActive("dxe-duplicate");
      for (UINTN i = 0; i < 16; ++i) {
        UINT8 next = duplicate ? second[i] : static_cast<UINT8>(first[i] ^ 1);
        first[16] = static_cast<UINT8>(first[16] + first[i] - next);
        first[i] = next;
      }
      DEBUG((DEBUG_INFO, "M2-TEST %a\n", duplicate ? "dxe-duplicate" : "dxe-guid"));
    }
  }
