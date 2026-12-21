/** @file
  Спецификация выпуска: разбор spec.json инструментария выпуска в Manifest.

  Единственный писатель двоичного формата остаётся WriteManifest; этот модуль
  только заполняет структуру из текстовой спецификации. Формат спецификации
  задаёт tools/hb/release.py: плоский JSON с ASCII-строками, шестнадцатеричными
  блоками и тройными дайджестами. Целостность и полнота полей проверяются
  обычными правилами манифеста (ValidateManifest) при записи.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#pragma once

#include "HbManifest.hpp"

namespace hb {

/// Разобрать спецификацию выпуска и собрать манифест (без проверки полной
/// семантики: её выполняет WriteManifest перед сериализацией).
/// Отказ — InvalidArgument (синтаксис/неизвестное поле) или Manifest* из
/// разбора значений (длина, границы, текст).
/// allowIncomplete=false (по умолчанию): нулевые дайджесты UKI/sector0/gpt
/// отвергаются как ManifestIncomplete — это точка A, не выпуск.
HbResult<Manifest> BuildReleaseManifest(const char* json, std::size_t size, bool allowIncomplete = false);

/// Полный ли манифест выпуска: UKI и дайджесты sector0/gpt заданы (не нули).
bool IsCompleteReleaseManifest(const Manifest& manifest);

} // namespace hb
