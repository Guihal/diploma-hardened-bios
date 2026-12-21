#!/usr/bin/env python3
"""Общая конфигурация инструментария изделия: закреплённое дерево EDK II, профили, пути артефактов.

Единственный владелец закреплённой версии и карты профилей: bootstrap.py, build.py, harness.py,
test.py и check_profile.py читают её отсюда, второго списка этих значений нет.
"""

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Закреплённое дерево TianoCore EDK II (docs/environment.md, AGENTS.md проекта).
EDK2_URL = "https://github.com/tianocore/edk2.git"
EDK2_TAG = "edk2-stable202608"
EDK2_COMMIT = "2970e5699ba6267f3384ffab20f96647578aebc8"

# Рабочая область сборки вне репозитория (план, §6.1).
BUILD_ROOT = Path(os.environ.get("HB_BUILD_ROOT", "/home/penis/.pi-rust/native/tmp/hb-build"))
EDK2_TREE = Path(os.environ.get("HB_EDK2_TREE", BUILD_ROOT / "edk2"))

# Профили сборки: параметры макросов EDK II и каталоги результатов.
PROFILES = {
    "hardened": {
        "dsc": "HardenedBiosPkg/Platform/HardenedPlatform.dsc",
        "output": "HardenedX64",
        "defines": {
            "SECURE_BOOT_ENABLE": "TRUE",
            "TPM2_ENABLE": "TRUE",
            "TPM1_ENABLE": "FALSE",
            "CC_MEASUREMENT_ENABLE": "FALSE",
            "NETWORK_TLS_ENABLE": "FALSE",
            "NETWORK_IP6_ENABLE": "FALSE",
            "NETWORK_HTTP_BOOT_ENABLE": "FALSE",
            "NETWORK_ISCSI_ENABLE": "FALSE",
            "NETWORK_PXE_BOOT_ENABLE": "FALSE",
            "BUILD_SHELL": "FALSE",
            "SMM_REQUIRE": "FALSE",
            "FD_SIZE_4MB": "TRUE",
        },
    },
}

TOOL_CHAIN = "GCC"
TARGET = "DEBUG"

# Итерации PBKDF2-HMAC-SHA256 для секрета выпуска. Совпадает с
# kAuthPbkdf2Iterations (HardenedBiosPkg/Include/HbAuthPolicyBounds.hpp) и
# используется release.py и diagnostic.py.
PBKDF2_ITERATIONS = 600000

# Инструменты, без которых не воспроизводится ни сборка, ни стенд.
REQUIRED_TOOLS = (
    "gcc",
    "g++",
    "make",
    "nasm",
    "iasl",
    "python3",
    "git",
    "qemu-system-x86_64",
    "swtpm",
)

# Модули, которых в DXEFV быть не должно (docs/architecture.md#testing, T-BLD-1).
EXCLUDED_MODULES = (
    "SecurityPkg/RandomNumberGenerator/RngDxe/RngDxe.inf",
    "SecurityPkg/Tcg/Tcg2PlatformDxe/Tcg2PlatformDxe.inf",
    "SecurityPkg/Tcg/Tcg2Config/Tcg2ConfigDxe.inf",
    "OvmfPkg/Tcg/TdTcg2Pei/TdTcg2Pei.inf",
    "OvmfPkg/Tcg/TdTcg2Dxe/TdTcg2Dxe.inf",
    "SecurityPkg/VariableAuthenticated/SecureBootDefaultKeysDxe/SecureBootDefaultKeysDxe.inf",
)


def workspace(profile):
    """Одноразовое рабочее дерево профиля: edk2 + HardenedBiosPkg внутри."""
    return BUILD_ROOT / "workspace" / profile


def edk2_workspace(profile):
    return workspace(profile) / "edk2"


def build_dir(profile):
    """Каталог артефактов сборки EDK II (OUTPUT_DIRECTORY из DSC)."""
    return edk2_workspace(profile) / "Build" / PROFILES[profile]["output"] / f"{TARGET}_{TOOL_CHAIN}"


def firmware(profile):
    return build_dir(profile) / "FV" / "HB.fd"


def firmware_code(profile):
    """Кодовая часть pflash (FD.HB_CODE): то, что стенд подаёт readonly-драйвом."""
    return build_dir(profile) / "FV" / "HB_CODE.fd"


def diagnostic(profile):
    """Диагностический образ (HB_DIAG_BUILD=TRUE): отдельные FD и кодовая часть."""
    return build_dir(profile) / "FV" / "HB_DIAG.fd"


def diagnostic_code(profile):
    return build_dir(profile) / "FV" / "HB_DIAG_CODE.fd"


def variables(profile):
    return build_dir(profile) / "FV" / "HB_VARS.fd"


def run_dir(profile):
    return BUILD_ROOT / "run" / profile
