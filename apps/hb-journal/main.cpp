// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "Terminal.hpp"
#include <chrono>
#include "EventFields.hpp"
#include <iomanip>
#include <iostream>
#include <mbedtls/sha256.h>
#include <sstream>

namespace hb {
HbResult<void> Hash(HashAlgorithm algorithm, const void *bytes, size_t length, uint8_t *digest, size_t size) {
  if (algorithm != HashAlgorithm::Sha256 || size != kSha256DigestSize ||
      mbedtls_sha256(static_cast<const uint8_t *>(bytes), length, digest, 0))
    return HbResult<void>::Fail(HbError::InvalidArgument);
  return HbResult<void>::Ok();
}
} // namespace hb

namespace reader {
using namespace hb;
std::string hex(Bytes bytes) {
  std::ostringstream s;
  for (auto b : bytes)
    s << std::hex << std::setw(2) << std::setfill('0') << unsigned(b);
  return s.str();
}

EventSeverity fields(std::ostream &out, const DecodedJournalSlot &slot, const EventInfo &info) {
  static const char *labels[] = {"",       "результат", "этап",     "права",     "носитель", "алгоритм",
                                 "объект", "реакция",   "действие", "ожидалось", "получено", "ресурс",
                                 "id",     "компонент", "изделие",  "метод"};
  EventFields seen;
  static_assert(std::size(labels) == std::size(seen.values));
  size_t expected = 0, actual = 0, digest = 0;
  uint16_t pos = 0;
  while (pos < slot.payloadSize) {
    JournalFieldView f{};
    require(NextJournalField(slot.payload, slot.payloadSize, pos, f).ValueOr(false), "Повреждено поле");
    unsigned tag = unsigned(f.tag);
    require(tag > 0 && tag < std::size(labels) && f.size && (tag > 8 || f.size == 1),
            "Неверный тип или длина поля");
    require(seen[f.tag].empty(), "Дублируется поле события");
    seen[f.tag] = {f.data, f.size};
    if (f.tag == JournalFieldTag::Result || f.tag == JournalFieldTag::AdminRights)
      require(*f.data <= 1, "Неверное значение признака");
    if (f.tag == JournalFieldTag::Algorithm) {
      auto algorithm = static_cast<HashAlgorithm>(*f.data);
      require(algorithm == HashAlgorithm::Sha256 || algorithm == HashAlgorithm::Sha512 ||
                  algorithm == HashAlgorithm::Streebog256, "Неизвестный алгоритм");
      digest = HashDigestSize(algorithm);
    }
    if (f.tag == JournalFieldTag::ExpectedDigest) expected = f.size;
    if (f.tag == JournalFieldTag::ActualDigest) actual = f.size;
    out << " " << labels[tag] << "=";
    if (tag <= 8)
      out << unsigned(*f.data);
    else if (tag == 11 || tag >= 13) {
      std::string_view text(reinterpret_cast<const char *>(f.data), f.size);
      validateText(text);
      require(text.find_first_not_of(' ') != text.npos, "Пустое текстовое поле");
      out << text;
    } else
      out << hex({f.data, f.size});
  }
  require(expected == digest && actual == digest, "Неверная длина дайджеста");
  seen.check(slot, info);
  if (digest && seen.implicitHash(slot)) out << " метод=hash";
  const auto id = seen[MediaId];
  if (id.size() == 16)
    out << " (старый формат без VID/DID)";
  if (id.size() == 20)
    out << " VID=" << std::hex << std::setw(4) << number(id, 16, 2)
        << " DID=" << std::setw(4) << number(id, 18, 2) << std::dec;
  // До появления отдельных кодов 010A–010D только поле результата различало отказ.
  if (info.code == AuthPasswordChanged && seen.byte(Result)) return EventSeverity::High;
  return info.severity;
}

void event(std::ostream &out, const DecodedJournalSlot &slot) {
  auto info = LookupEvent(slot.code);
  require(info.IsOk(), "Неизвестный код события");
  const auto &e = info.Value();
  std::ostringstream details;
  const auto severity = fields(details, slot, e);
  const auto &t = slot.time;
  out << slot.seq << " ";
  if (slot.timeValid) {
    using namespace std::chrono;
    require(JournalTimeIsValid(t) && (year(t.year) / t.month / t.day).ok(),
            "Некорректное время");
    constexpr int unspecified = 0x07ff;
    require((t.timeZone == unspecified || std::abs(t.timeZone) <= 1440) && t.daylight <= 3,
            "Некорректный часовой пояс");
    char stamp[32];
    snprintf(stamp, sizeof stamp, "%04u-%02u-%02uT%02u:%02u:%02u", t.year, t.month, t.day, t.hour, t.minute,
             t.second);
    out << stamp;
    if (t.timeZone == unspecified) {
      out << " (часовой пояс не задан)";
    } else {
      // UEFI §8.3.1: Localtime = UTC - TimeZone.
      const int offset = std::abs(t.timeZone);
      out << (t.timeZone > 0 ? '-' : '+') << std::setfill('0') << std::setw(2) << offset / 60
          << ':' << std::setw(2) << offset % 60;
    }
  } else
    out << "—";
  out << " 0x" << std::hex << std::setw(4) << std::setfill('0') << slot.code << std::dec << " " << e.name
      << " | " << GostTableName(e.table) << " | " << SeverityName(severity)
      << " субъект=" << unsigned(slot.subject);
  out << details.str();
  out << "\n";
}

std::string report(Bytes ring) {
  require(ring.size() == kJournalRingSize && ValidateJournalRing(ring.data()), "Повреждено кольцо");
  std::vector<DecodedJournalSlot> entries;
  auto raw = [ring](size_t i) { return ring.data() + kJournalRingHeaderSize + i * kJournalSlotSize; };
  for (size_t i = 0; i < kJournalSlotCount; ++i) {
    if (JournalSlotErased(raw(i)))
      continue;
    auto &d = entries.emplace_back();
    require(DecodeJournalSlot(raw(i), d) && d.seq % kJournalSlotCount == i, "Повреждён слот");
    auto padding = Bytes(raw(i), kJournalSlotSize).subspan(kSlotPayloadOffset + d.payloadSize);
    require(!d.time.pad1 && !d.time.pad2 && std::ranges::all_of(padding, [](auto b) { return b == 0; }),
            "Повреждены резервные байты слота");
  }
  require(!entries.empty(), "Нет событий");
  std::ranges::sort(entries, {}, &DecodedJournalSlot::seq);
  const auto &first = entries.front();
  require(!first.seq || entries.size() == kJournalSlotCount, "Неполное окно журнала");
  std::ostringstream out;
  out << "Эпоха " << hex(first.epoch) << ". Без якоря TPM подлинность не подтверждается.\n";
  uint8_t head[kJournalHeadSize] = {};
  for (size_t i = 0; i < entries.size(); ++i) {
    const auto &d = entries[i];
    require(d.seq == first.seq + i && !memcmp(first.epoch, d.epoch, sizeof d.epoch), "Разрыв журнала");
    if (i || !first.seq)
      require(!memcmp(d.prevHead, head, sizeof head), "Нарушена цепочка");
    require(ComputeJournalHead(d.prevHead, d.seq, raw(d.seq % kJournalSlotCount), head).IsOk(),
            "Ошибка SHA-256");
    event(out, d);
  }
  out << "Голова " << hex(head) << "\n";
  return out.str();
}
} // namespace reader

int main(int argc, char **argv) try {
  using namespace reader;
  bool offline = argc == 3 && std::string_view(argv[1]) == "--varstore";
  require(argc == 1 || offline || (argc == 3 && std::string_view(argv[1]) == "--efivarfs"),
          "hb-journal [--varstore HB_VARS.fd | --efivarfs каталог]");
  std::string path =
      offline ? argv[2] : std::string(argc == 1 ? "/sys/firmware/efi/efivars" : argv[2]) + "/" + exportName();
  auto bytes = readFile(path, offline ? 16 * 1024 * 1024 : kJournalRingSize + 4);
  if (!offline)
    require(number(bytes, 0) == 6, "Копия не относится к текущему запуску");
  auto text = report(offline ? original(bytes) : Bytes(bytes).subspan(4));
  display((offline ? "Оригинал NVRAM\n" : "Справочная копия efivarfs\n") + text);
  return std::cout ? 0 : 1;
} catch (const std::exception &e) {
  std::cerr << "hb-journal: " << e.what() << "\n";
  return 1;
}
