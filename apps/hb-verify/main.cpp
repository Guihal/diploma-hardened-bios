// Проверка подписанного комплекта на хосте. См. docs/architecture.md#toolkit.
#include <jansson.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <array>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
namespace fs = std::filesystem;
constexpr size_t MiB = 1 << 20;
using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

void require(bool ok, const std::string& message) {
    if (!ok) throw std::runtime_error(message);
}

// Не читаем путь из подписанных данных. Ограничиваем чтение открытого файла,
// включая случай, когда размер меняется во время проверки.
template<class Consume>
void readFile(const fs::path& path, size_t limit, Consume consume) {
    const auto name = path.filename().string();
    struct File {
        int fd;
        ~File() { if (fd >= 0) close(fd); }
    } file{open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat info{};
    require(file.fd >= 0 && fstat(file.fd, &info) == 0 && S_ISREG(info.st_mode) &&
            info.st_size > 0 && static_cast<size_t>(info.st_size) <= limit,
            name + ": отсутствует, недопустимый тип или размер файла");
    std::array<char, 65536> buffer;
    auto remaining = info.st_size;
    while (true) {
        const auto n = read(file.fd, buffer.data(), buffer.size());
        require(n >= 0 && n <= remaining, name + ": ошибка чтения или файл изменён");
        if (!n) break;
        consume(std::string_view(buffer.data(), n));
        remaining -= n;
    }
    require(!remaining, name + ": файл усечён");
}

std::string smallFile(const fs::path& path) {
    std::string bytes;
    readFile(path, MiB, [&](auto part) { bytes.append(part); });
    return bytes;
}

class Sha256 {
    Context ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
public:
    Sha256() {
        require(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "Ошибка SHA-256");
    }
    void add(std::string_view bytes) {
        require(EVP_DigestUpdate(ctx.get(), bytes.data(), bytes.size()) == 1, "Ошибка SHA-256");
    }
    std::string hex() {
        unsigned char digest[32];
        unsigned int size = 0;
        require(EVP_DigestFinal_ex(ctx.get(), digest, &size) == 1 && size == sizeof digest, "Ошибка SHA-256");
        constexpr char hex[] = "0123456789abcdef";
        std::string result;
        for (auto byte : digest) {
            result += hex[byte >> 4];
            result += hex[byte & 15];
        }
        return result;
    }
};

void authenticate(const fs::path& trusted, const std::string& description, const std::string& signature) {
    std::unique_ptr<BIO, decltype(&BIO_free)> pem(BIO_new_file(trusted.c_str(), "rb"), BIO_free);
    require(pem != nullptr, "Не удалось открыть доверенный ключ");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        PEM_read_bio_PUBKEY(pem.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(key && ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key.get()) == 1 &&
            EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char*>(signature.data()), signature.size(),
                             reinterpret_cast<const unsigned char*>(description.data()), description.size()) == 1,
            "release.json: не подтверждена подпись release.sig доверенным ключом");
}

void verify(const fs::path& folder, const fs::path& trusted) {
    std::map<std::string, size_t> files{
        {"HB_CODE.fd", 4 * MiB}, {"HB_VARS.fd", MiB}, {"hb-disk.raw", 512 * MiB},
        {"hb-linux.efi", 64 * MiB}, {"kernel.config", MiB}, {"DB.pem", MiB}, {"spec.json", MiB}
    };
    for (const auto& entry : fs::directory_iterator(folder)) {
        const auto name = entry.path().filename().string();
        if (name == "updated.fd") files.emplace(name, MiB);
        require(name == "release.json" || name == "release.sig" || files.contains(name),
                "В каталоге выпуска есть посторонние файлы");
    }
    const auto description = smallFile(folder / "release.json");
    authenticate(trusted, description, smallFile(folder / "release.sig"));
    std::unique_ptr<json_t, decltype(&json_decref)> root(
        json_loadb(description.data(), description.size(), JSON_REJECT_DUPLICATES, nullptr), json_decref);
    require(root && json_object_size(root.get()) == 2, "release.json: неверный формат");
    const auto version = json_integer_value(json_object_get(root.get(), "version"));
    require(version > 0, "release.json: некорректный номер версии");
    const auto* listed = json_object_get(root.get(), "files");
    require(json_object_size(listed) == files.size(), "release.json: состав выпуска не совпадает с перечнем");
    for (const auto& [name, limit] : files) {
        const auto* expected = json_object_get(listed, name.c_str());
        require(json_is_string(expected) && json_string_length(expected) == 64,
                "release.json: отсутствует SHA-256 для " + name);
        Sha256 hash;
        readFile(folder / name, limit, [&](auto part) { hash.add(part); });
        require(hash.hex() == json_string_value(expected), name + ": контрольная сумма не совпадает");
    }
    // Версия и дайджест для accepted.json относятся к тем же байтам, что и подпись.
    Sha256 hash;
    hash.add(description);
    std::cout << version << ' ' << hash.hex() << '\n';
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 3, "Использование: hb-verify КАТАЛОГ ДОВЕРЕННЫЙ_КЛЮЧ.pem");
        verify(argv[1], argv[2]);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
