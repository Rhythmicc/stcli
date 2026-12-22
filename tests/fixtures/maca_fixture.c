/* Synthetic MetaX MACA + MxSML test fixture. Never install into system driver directories. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t deviceId;
    int32_t type;
    char bdfId[32];
    uint32_t gpuId;
    uint32_t nodeId;
    char uuid[96];
    int32_t brand;
    int32_t mode;
    char deviceName[32];
} FixtureMxSmlDeviceInfo;
typedef char fixture_assert_mxsml_size[(sizeof(FixtureMxSmlDeviceInfo) == 184) ? 1 : -1];

static int number(const char *name, int fallback) {
    const char *s = getenv(name);
    return s ? atoi(s) : fallback;
}

int mcInit(unsigned int flags) {
    (void)flags;
    return number("FIXTURE_INIT", 0);
}

int mcGetDeviceCount(int *count) {
    if (!count) return 1;
    *count = number("FIXTURE_COUNT", 2);
    return 0;
}

int mcDeviceGet(int *dev, int ordinal) {
    if (!dev) return 1;
    *dev = ordinal;
    return 0;
}

int mcDeviceGetName(char *name, int len, int dev) {
    (void)dev;
    if (number("FIXTURE_MACA_NAME_ERR", 0)) return 1;
    const char *custom = getenv("FIXTURE_NAME");
    snprintf(name, (size_t)len, "%s", custom ? custom : "MetaX C500");
    return 0;
}

int mcDeviceGetPCIBusId(char *pci, int len, int dev) {
    const char *forced = getenv("FIXTURE_PCI");
    if (forced) {
        snprintf(pci, (size_t)len, "%s", forced);
        return 0;
    }
    /* Deliberately reordered visible subset of the 4 MxSML devices below. */
    if (dev == 0) snprintf(pci, (size_t)len, "0000:30:00.0");
    else if (dev == 1) snprintf(pci, (size_t)len, "0000:1d:00.0");
    else snprintf(pci, (size_t)len, "0000:%02x:00.0", 0x40 + dev);
    return 0;
}

int mxSmlInit(void) {
    return number("FIXTURE_MXSML_INIT_ERR", 0);
}

unsigned int mxSmlGetDeviceCount(void) {
    return (unsigned int)number("FIXTURE_MXSML_COUNT", 4);
}

int mxSmlGetDeviceInfo(unsigned int deviceId, FixtureMxSmlDeviceInfo *info) {
    static const char *const BDFS[4] = {
        "0000:1c:00.0",
        "1d:00.0", /* 3-part BDF without domain */
        "0000:2e:00.0",
        "0000:30:00.0",
    };
    static const char *const UUIDS[4] = {
        "GPU-cf5bcc25-411e-9238-6975-34870b52a688",
        "GPU-237232cd-949f-ccce-3d86-46ff1c1934a2",
        "GPU-3d086184-8593-3fd2-6f58-6bac676df966",
        "GPU-61f0ee77-ecc6-6dae-6b90-c26154fa1f02",
    };
    if (!info || deviceId >= 4u) return 1;
    memset(info, 0, sizeof(*info));
    info->deviceId = deviceId;
    info->gpuId = deviceId;
    if (number("FIXTURE_MXSML_BDF_MISMATCH", 0)) {
        snprintf(info->bdfId, sizeof(info->bdfId), "0000:ff:00.0");
    } else {
        snprintf(info->bdfId, sizeof(info->bdfId), "%s", BDFS[deviceId]);
    }
    if (!number("FIXTURE_MXSML_EMPTY_UUID", 0)) {
        snprintf(info->uuid, sizeof(info->uuid), "%s", UUIDS[deviceId]);
    }
    snprintf(info->deviceName, sizeof(info->deviceName), "MXC500");
    return 0;
}

int mxSmlGetBoardSerial(unsigned int deviceId, char *boardSerial, unsigned int *size) {
    static const char *const SERIALS[4] = {
        "AENA2433000379",
        "  AENA2433000195 \n", /* whitespace-padded */
        "AENA2433000683",
        "AENA2433000771",
    };
    if (!boardSerial || !size || *size == 0u || deviceId >= 4u) return 1;
    if (number("FIXTURE_MXSML_SERIAL_ERR", 0)) return 1;
    const char *forced = getenv("FIXTURE_MXSML_SERIAL");
    const char *val = forced ? forced : SERIALS[deviceId];
    int n = snprintf(boardSerial, (size_t)*size, "%s", val);
    if (n < 0) return 1;
    *size = (unsigned int)n;
    return 0;
}
