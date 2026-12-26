#pragma once
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <unistd.h>

namespace hb {
inline void screen(std::string_view text) {
    int fd = open("/dev/tty1", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return; // Стенд без видеокарты сохраняет диагностику на serial.
    while (!text.empty()) {
        auto n = write(fd, text.data(), text.size());
        if (n <= 0) break;
        text.remove_prefix(n);
    }
    close(fd);
}

[[noreturn]] inline void stop(const char *step, int code = errno) {
    dprintf(2, "HB-OS-HALT step=%s errno=%d\n", step, code);
    screen(std::string("\033[2J\033[H\n   HB-OS-HALT   ") + step +
           "\n\n   Запуск остановлен. Проверьте комплект выпуска на хосте.\n");
    for (;;) pause();
}

inline std::string readFile(const char *path, size_t limit = 65536) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) stop(path);
    char block[4096];
    std::string result;
    for (;;) {
        auto n = read(fd, block, sizeof block);
        if (n < 0) stop(path);
        if (!n) break;
        if (result.size() + n > limit) stop(path, EFBIG);
        result.append(block, n);
    }
    close(fd);
    if (result.empty()) stop(path, ENODATA);
    return result;
}

inline constexpr char pcr[] = "/sys/class/tpm/tpm0/pcr-sha256/10";
}
