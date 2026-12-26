// Это уже подписанный /sbin/init на ext4. Маркер готовности относится только к нему.
#include "common.hpp"
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>

namespace {
using namespace hb;

void journal() {
    auto child = fork();
    if (child == 0) {
        execl("/bin/hb-journal", "hb-journal", nullptr);
        _exit(127);
    }
    int status;
    if (child > 0 && waitpid(child, &status, 0) == child && status == 0) return;
    puts("Журнал недоступен. Проверьте оригинал NVRAM на хосте.");
    puts("\nНажмите Enter для возврата.");
    while (getchar() != '\n') if (feof(stdin) || ferror(stdin)) stop("tty");
}

void menu() {
    int tty = open("/dev/tty1", O_RDWR | O_CLOEXEC);
    if (tty < 0) stop("tty1");
    for (int i = 0; i < 3; i++)
        if (dup2(tty, i) < 0) stop("tty1");
    close(tty);
    for (;;) {
        puts("\033[2J\033[H\n   \033[1;36mHardened Linux\033[0m\n\n"
             "   Система загружена. Проверка целостности активна.\n"
             "   Lockdown   integrity     IMA   SHA-256     TPM   PCR 10\n\n"
             "   1   Журнал безопасности\n"
             "   2   Перезагрузка\n"
             "   3   Выключение\n\n"
             "   Введите номер и нажмите Enter.");
        char line[16];
        if (!fgets(line, sizeof line, stdin)) stop("tty1");
        if (!strcmp(line, "1\n")) journal();
        if (!strcmp(line, "2\n")) reboot(RB_AUTOBOOT);
        if (!strcmp(line, "3\n")) reboot(RB_POWER_OFF);
    }
}
}

int main(int argc, char **argv) {
    if (getpid() != 1 || argc != 2) return 1;
    auto after = readFile(pcr);
    auto events = readFile("/sys/kernel/security/ima/ascii_runtime_measurements_sha256");
    auto end = events.find(" /sbin/init\n");
    if (after == argv[1] || end == std::string::npos ||
        events.substr(events.rfind('\n', end) + 1, end).find(" ima-ng sha256:") == std::string::npos)
        stop("IMA PCR 10", EIO);
    if (mount("efivarfs", "/sys/firmware/efi/efivars", "efivarfs",
              MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOEXEC, nullptr))
        dprintf(2, "HB-OS-WARN efivarfs errno=%d\n", errno);
    dprintf(2, "HB-PCR6 sha256=%s", readFile("/sys/class/tpm/tpm0/pcr-sha256/6").c_str());
    dprintf(2, "HB-INIT-READY rootfs=ext4 lockdown=integrity ima=enforce pcr10=%s", after.c_str());
    menu();
}
