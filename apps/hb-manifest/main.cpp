/** @file
  hb-manifest: сборка, разбор и просмотр манифеста выпуска.

  usage:
    hb-manifest selftest                          собрать фикстуру, сериализовать, разобрать и проверить отказы
    hb-manifest create <file>                     записать фикстурный манифест в файл
    hb-manifest diag <file> <inputs>              лабораторный манифест: дайджест SEC и верификатор из файла
    hb-manifest dump <file>                       разобрать манифест и напечатать разделы
    hb-manifest dxe-map <file>                    вывести карту DXE в формате JSON
    hb-manifest events                           напечатать каталог событий
    hb-manifest release <spec.json> <file> [--allow-incomplete]
                                                 собрать образ выпуска из спецификации
    hb-manifest stage <initial> <forbidden> <file>
                                                 проверить манифест первого прохода перед упаковкой
    hb-manifest bind <initial> <digests> <file>   второй проход: подставить дайджесты сжатого тома

  Инструмент использует тот же HbManifestLib и HbReleaseSpecLib, что и прошивка:
  второго парсера нет.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <HbErrors.hpp>
#include <HbEventCatalog.hpp>
#include <HbManifest.hpp>
#include <HbReleaseSpec.hpp>
#include <HbResult.hpp>

// Заголовки инструмента написаны в пространстве имён hb (как прошивка).
using namespace hb;

#include "ManifestFiles.hpp"
#include "ManifestFixture.hpp"
#include "ManifestOutput.hpp"
#include "ManifestCommands.hpp"

namespace {

int Usage()
{
  std::printf("usage: hb-manifest {selftest | create <file> | diag <file> <inputs> | dump <file> | dxe-map <file> | "
              "events | release <spec> <file> [--allow-incomplete] | stage <initial> <forbidden> "
              "<file> | bind <initial> <digests> <file>}\n");
  return 2;
}

} // namespace

int main(int argc, char** argv)
{
  if (argc < 2) {
    return Usage();
  }
  const std::string command = argv[1];
  if (command == "selftest") {
    return Selftest();
  }
  if (command == "create" && argc == 3) {
    return Create(argv[2]);
  }
  if (command == "diag" && argc == 4) {
    return Create(argv[2], argv[3]);
  }
  if (command == "dxe-map" && argc == 3) {
    return DxeMap(argv[2]);
  }
  if (command == "dump" && argc == 3) {
    return Dump(argv[2]);
  }
  if (command == "events" && argc == 2) {
    return Events();
  }
  if (command == "release" && (argc == 4 || (argc == 5 && std::strcmp(argv[4], "--allow-incomplete") == 0))) {
    return Release(argv[2], argv[3], argc == 5);
  }
  if (command == "stage" && argc == 5) {
    return Stage(argv[2], argv[3], argv[4]);
  }
  if (command == "bind" && argc == 5) {
    return Bind(argv[2], argv[3], argv[4]);
  }
  return Usage();
}
