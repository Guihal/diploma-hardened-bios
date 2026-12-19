# SecFaults: живые испытания M1 PlatformSec (U8)

Материал испытаний, не входит в прошивку. `sec_fixture.py` собирает приватную
копию диагностической прошивки с настоящим манифестом выпуска (формат
`HbManifestLib`) и одним искажением, после чего сценарий запускается стендом.

## Предусловия

```bash
cd "/home/penis/projects/Диплом Паша"
python3 tools/hb/build.py --profile hardened --diag
```

`sec_fixture.py` использует `rhash` (GOST12-256, SHA-256, SHA-512) как
независимый источник дайджестов и `apps/hb-manifest` для записи фикстурного
манифеста; инструмент `hb-manifest` собирается из `apps/hb-manifest/build.sh`
автоматически.

## Сценарии

Код прошивки: `$BUILD_ROOT/workspace/hardened/edk2/Build/HardenedX64/DEBUG_GCC/FV/HB_CODE.fd`.

```bash
CODE=$BUILD_ROOT/workspace/hardened/edk2/Build/HardenedX64/DEBUG_GCC/FV/HB_CODE.fd

# 1. Манифест отсутствует: HB-SEC-02, POST 0x80, останов.
python3 tools/hb/harness.py --boot --expect halt

# 2. S3 (CMOS 0x0F=0xFE через QMP): HB-SEC-03 до GetS3ResumePeiFv/DecompressMemFvs.
python3 tools/hb/harness.py --boot --expect halt --inject sec-s3

# 3. Положительный: манифест совпадает с GUIDED-секцией, загрузка доходит до BDS.
python3 HardenedBiosPkg/Test/DiagApps/SecFaults/sec_fixture.py --code "$CODE" --out /tmp/sec-ok.fd
python3 tools/hb/harness.py --boot --expect bds --code /tmp/sec-ok.fd

# 4. Искажения (каждое — HB-SEC-01, POST 0x80, останов):
for corrupt in fvmain-byte manifest-digest guided-guid bad-length; do
  python3 HardenedBiosPkg/Test/DiagApps/SecFaults/sec_fixture.py \
    --code "$CODE" --out /tmp/sec-$corrupt.fd --corrupt $corrupt
  python3 tools/hb/harness.py --boot --expect halt --code /tmp/sec-$corrupt.fd
done
```

## Наблюдаемые результаты

| сценарий | ожидание |
| --- | --- |
| без манифеста | `HB-HALT post=0x80 code=HB-SEC-02` |
| S3 | `HB-HALT post=0x80 code=HB-SEC-03` |
| верный манифест | `HB-E2E-OK phase=bds`, в debugcon `HB-SEC manifest_offset=... section_offset=... section_size=...` |
| `fvmain-byte` | `HB-SEC-01` (изменён проверяемый том) |
| `manifest-digest` | `HB-SEC-01` (T-INT-5) |
| `guided-guid` | `HB-SEC-01` (T-INT-7) |
| `bad-length` | `HB-SEC-01` (T-INT-7) |

Смещение и длину секции из строки `HB-SEC` можно независимо сверить с
`FVMAIN_COMPACT.Fv.txt`/`FVMAIN_COMPACT.inf` сборки и с дайджестами `rhash`,
которые печатает `sec_fixture.py` (T-INT-7).

Полная автоматизация матрицы `T-*` принадлежит U17 (`tools/hb/matrix.py`).
