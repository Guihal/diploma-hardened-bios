// PID 1 подписанного UKI. До exec допускается только код из initramfs.
#include "common.hpp"
#include <linux/kd.h>
#include <linux/keyctl.h>
#include <mbedtls/sha256.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/wait.h>

namespace {
using namespace hb;
constexpr char policy[] = "/sys/kernel/security/ima/policy";
// FILE_CHECK ограничен ext4. Чтение sysfs, procfs, efivarfs и securityfs остаётся доступным.
// Формат и порядок полей соответствуют security/integrity/ima/ima_policy.c Linux 6.18.
constexpr const char *rules[] = {
    "measure func=BPRM_CHECK pcr=10",
    "appraise func=BPRM_CHECK appraise_type=imasig",
    "measure func=MMAP_CHECK mask=MAY_EXEC pcr=10",
    "appraise func=MMAP_CHECK mask=MAY_EXEC appraise_type=imasig",
    "measure func=FILE_CHECK mask=^MAY_READ fsmagic=0xef53 pcr=10",
    "appraise func=FILE_CHECK mask=^MAY_READ fsmagic=0xef53 appraise_type=imasig",
};

void mountFs(const char *name, const char *path, unsigned long flags = 0) {
    if (mount(name, path, name, flags | MS_NOSUID | MS_NOEXEC, nullptr)) stop(path);
}

void consoleFont() {
    int fd = open("/dev/tty1", O_RDWR | O_CLOEXEC);
    if (fd < 0) return;
    auto glyphs = readFile("/font");
    auto table = readFile("/unimap");
    if (glyphs.size() != 256 * 32 || table.size() % sizeof(unipair)) stop("font", EINVAL);
    console_font_op op{KD_FONT_OP_SET, 0, 8, 16, 256, reinterpret_cast<unsigned char *>(glyphs.data())};
    unimapdesc map{static_cast<unsigned short>(table.size() / sizeof(unipair)),
                   reinterpret_cast<unipair *>(table.data())};
    if (ioctl(fd, KDFONTOP, &op) || ioctl(fd, PIO_UNIMAP, &map))
        dprintf(2, "HB-OS-WARN console-font errno=%d\n", errno);
    close(fd);
}

void loadCertificate() {
    auto der = readFile("/ima.der");
    unsigned char hash[32];
    if (mbedtls_sha256(reinterpret_cast<const unsigned char *>(der.data()), der.size(), hash, 0) ||
        std::string_view(reinterpret_cast<char *>(hash), sizeof hash) != readFile("/ima.sha256"))
        stop("IMA fingerprint", EKEYREJECTED);
    auto keys = readFile("/proc/keys");
    auto pos = keys.find("keyring   .ima:");
    if (pos == std::string::npos) stop("IMA keyring", ENOKEY);
    auto id = strtol(keys.c_str() + (keys.rfind('\n', pos) + 1), nullptr, 16);
    if (syscall(SYS_add_key, "asymmetric", nullptr, der.data(), der.size(), id) < 0)
        stop("IMA certificate");
}

void installPolicy() {
    int fd = open(policy, O_WRONLY | O_CLOEXEC);
    if (fd < 0) stop(policy);
    std::string expected;
    for (auto rule : rules) {
        std::string line = std::string(rule) + "\n";
        if (write(fd, line.data(), line.size()) != static_cast<ssize_t>(line.size())) stop(rule);
        expected += std::string(rule) + " \n";
    }
    if (close(fd)) stop(policy);
    auto active = readFile(policy);
    if (active != expected) {
        dprintf(2, "HB-OS-POLICY %s", active.c_str());
        stop("IMA policy", EINVAL);
    }
}

// /init сам не несёт xattr. В режиме log повторный exec прошёл бы.
void checkEnforcement() {
    auto pid = fork();
    if (pid < 0) stop("fork");
    if (!pid) {
        execl("/init", "init", nullptr);
        _exit(errno == EACCES ? 0 : 1);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || status != 0) stop("IMA enforce", EACCES);
}

void startRoot() {
    if (mount("/dev/vda2", "/root", "ext4", MS_RDONLY | MS_NODEV | MS_NOSUID, "noload"))
        stop("rootfs");
    for (const char *path : {"/root/etc/os-release", "/root/etc/hostname"}) readFile(path);
    auto before = readFile(pcr);
    for (auto source : {"/dev", "/sys", "/proc"}) {
        auto target = std::string("/root") + source;
        if (mount(source, target.c_str(), nullptr, MS_MOVE, nullptr)) stop(source);
    }
    if (chdir("/root") || mount(".", "/", nullptr, MS_MOVE, nullptr) || chroot(".") || chdir("/"))
        stop("switch root");
    execl("/sbin/init", "init", before.c_str(), nullptr);
    stop("/sbin/init");
}
}

int main() {
    if (getpid() != 1) return 2;
    mountFs("devtmpfs", "/dev");
    mountFs("sysfs", "/sys");
    mountFs("proc", "/proc");
    mountFs("securityfs", "/sys/kernel/security");
    consoleFont();
    if (readFile("/sys/kernel/security/lockdown").find("[integrity]") == std::string::npos)
        stop("Lockdown", EPERM);
    loadCertificate();
    installPolicy();
    checkEnforcement();
    dprintf(2, "HB-IMA-OK lockdown=integrity enforce=1 unsigned-exec=denied\n");
    startRoot();
}
