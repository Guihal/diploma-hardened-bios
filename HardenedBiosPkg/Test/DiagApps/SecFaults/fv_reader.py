# SPDX-License-Identifier: BSD-2-Clause-Patent
import struct

FV_SIGNATURE = 0x4856465F
FV_HEADER_SIZE = 56
FFS_HEADER_SIZE = 24
FFS_LARGE_ATTRIBUTE = 0x01
SECTION_GUIDED = 0x02
FILE_FV_IMAGE = 0x0B

FV_MAIN_FILE_GUID = bytes.fromhex("93fd219e729c154c8c4be77f1db2d792")
GUIDED_SECTION_GUID = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
SEC_MAIN_FILE_GUID = bytes.fromhex("f6ce1cdf01f3634a9661fc6030dcc880")


def align(value, boundary):
    return (value + boundary - 1) & ~(boundary - 1)


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u24(data, offset):
    return data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16)


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def write_u24(data, offset, value):
    data[offset] = value & 0xFF
    data[offset + 1] = (value >> 8) & 0xFF
    data[offset + 2] = (value >> 16) & 0xFF


def find_firmware_volumes(image):
    """Все FV образа: (base, length, header_length), где заголовок согласован."""
    volumes = []
    offset = 0
    while offset + FV_HEADER_SIZE <= len(image):
        if u32(image, offset + 40) == FV_SIGNATURE:
            length = u64(image, offset + 32)
            header = u16(image, offset + 48)
            if (header >= FV_HEADER_SIZE and length >= header
                    and offset + length <= len(image)):
                volumes.append((offset, length, header))
        offset += 8
    return volumes


def iter_files(image, base, length, header_length):
    """FFS-файлы FV: (offset, header_size, file_size, type, guid)."""
    offset = header_length
    while offset + FFS_HEADER_SIZE <= length:
        header = image[base + offset:base + offset + FFS_HEADER_SIZE]
        if all(byte == 0xFF for byte in header):
            return
        attributes = header[19]
        if attributes & FFS_LARGE_ATTRIBUTE:
            if offset + 32 > length:
                raise RuntimeError("обрезанный FFS-заголовок2")
            file_size = u64(image, base + offset + 24)
            header_size = 32
        else:
            file_size = u24(image, base + offset + 20)
            header_size = FFS_HEADER_SIZE
        if file_size < header_size or offset + file_size > length:
            raise RuntimeError(f"неверный размер FFS-файла {file_size} по смещению {offset}")
        yield offset, header_size, file_size, header[18], bytes(header[0:16])
        offset = align(offset + file_size, 8)


def iter_sections(image, start, size):
    """Секции FFS-файла: (offset, header_size, section_size, type)."""
    offset = 0
    while offset + 4 <= size:
        header = image[start + offset:start + offset + 4]
        if all(byte == 0xFF for byte in header):
            return
        section_size = u24(image, start + offset)
        section_type = header[3]
        header_size = 4
        if section_size == 0xFFFFFF:
            section_size = u32(image, start + offset + 4)
            header_size = 8
        if section_size < header_size or offset + section_size > size:
            raise RuntimeError(f"неверная длина секции {section_size} по смещению {offset}")
        yield offset, header_size, section_size, section_type
        offset = align(offset + section_size, 4)


def locate_sec_fv(image):
    for base, length, header in find_firmware_volumes(image):
        for file_offset, header_size, file_size, file_type, guid in iter_files(image, base, length, header):
            if guid == SEC_MAIN_FILE_GUID:
                return base, length, header
    raise RuntimeError("SEC FV с SecMain не найден")


def locate_fvmain_section(image):
    for base, length, header in find_firmware_volumes(image):
        for file_offset, header_size, file_size, file_type, guid in iter_files(image, base, length, header):
            if file_type != FILE_FV_IMAGE or guid != FV_MAIN_FILE_GUID:
                continue
            data_start = base + file_offset + header_size
            data_size = file_size - header_size
            for section_offset, section_header, section_size, section_type in iter_sections(
                    image, data_start, data_size):
                if section_type != SECTION_GUIDED:
                    continue
                guid_start = data_start + section_offset + section_header
                if image[guid_start:guid_start + 16] != GUIDED_SECTION_GUID:
                    continue
                return data_start + section_offset, section_size
    raise RuntimeError("GUIDED-секция FVMAIN_COMPACT не найдена")
