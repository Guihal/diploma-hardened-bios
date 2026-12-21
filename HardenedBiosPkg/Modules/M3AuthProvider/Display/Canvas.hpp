// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "../AuthDxeDependencies.hpp"
extern "C" {
#include <Protocol/GraphicsOutput.h>
}

namespace hb::display {
using Pixel = EFI_GRAPHICS_OUTPUT_BLT_PIXEL;
constexpr Pixel paper{30, 26, 22, 0}, ink{242, 245, 246, 0}, muted{190, 182, 170, 0};
constexpr Pixel focus{188, 224, 118, 0}, divider{70, 63, 54, 0}, warning{119, 180, 255, 0};
struct Glyph {
  UINT16 code;
  INT8 left, top;
  UINT8 width, height, advance;
  UINT32 offset;
};
#include "Fira.inc"

inline UINT8 Blend(UINT8 base, UINT8 color, UINT8 alpha)
{
  return (base * (255 - alpha) + color * alpha + 127) / 255;
}

class Canvas {
 public:
  Canvas() = default;
  Canvas(const Canvas&) = delete;
  ~Canvas() { if (data_) FreePool(data_); }

  bool Open()
  {
    if (EFI_ERROR(gBS->LocateProtocol(&gEfiGraphicsOutputProtocolGuid, nullptr, (VOID**)&gop_)) ||
        !gop_ || !gop_->Mode || !gop_->Mode->Info) return false;
    width = gop_->Mode->Info->HorizontalResolution;
    height = gop_->Mode->Info->VerticalResolution;
    if (width < 640 || height < 480 || width > 4096 || height > 2160) return false;
    data_ = static_cast<Pixel*>(AllocatePool(width * height * sizeof(Pixel)));
    if (!data_) return false;
    Rect(0, 0, width, height, paper);
    return true;
  }

  void Rect(UINTN x, UINTN y, UINTN w, UINTN h, Pixel color)
  {
    if (x > width || y > height || w > width - x || h > height - y) {
      valid_ = false;
      return;
    }
    for (UINTN row = y; row < y + h; ++row)
      for (UINTN col = x; col < x + w; ++col) data_[row * width + col] = color;
  }

  void Text(UINTN x, UINTN y, const char16_t* text, Pixel color, bool large = false)
  {
    const auto* glyphs = large ? titleGlyphs : bodyGlyphs;
    const auto* alpha = large ? titleAlpha : bodyAlpha;
    static_assert(sizeof(titleGlyphs) == sizeof(bodyGlyphs));
    while (*text) {
      UINTN i = 0;
      while (i < ARRAY_SIZE(bodyGlyphs) && glyphs[i].code != *text) ++i;
      if (i == ARRAY_SIZE(bodyGlyphs)) {
        valid_ = false;
        return;
      }
      const auto& g = glyphs[i];
      Paint(x + g.left, y + g.top, g, alpha + g.offset, color);
      x += g.advance;
      ++text;
    }
  }

  bool Present()
  {
    return valid_ && !EFI_ERROR(gop_->Blt(gop_, data_, EfiBltBufferToVideo, 0, 0, 0, 0, width, height, 0));
  }
  UINTN width = 0, height = 0;

 private:
  void Paint(UINTN x, UINTN y, const Glyph& g, const UINT8* alpha, Pixel color)
  {
    if (x > width || y > height || g.width > width - x || g.height > height - y) {
      valid_ = false;
      return;
    }
    for (UINTN row = 0; row < g.height; ++row) {
      Pixel* target = data_ + (y + row) * width + x;
      for (UINTN col = 0; col < g.width; ++col) {
        auto& p = target[col];
        p.Red = Blend(p.Red, color.Red, *alpha);
        p.Green = Blend(p.Green, color.Green, *alpha);
        p.Blue = Blend(p.Blue, color.Blue, *alpha++);
      }
    }
  }
  bool valid_ = true;
  EFI_GRAPHICS_OUTPUT_PROTOCOL* gop_ = nullptr;
  Pixel* data_ = nullptr;
};
} // namespace hb::display
