#include "secure_clock.h"

#include <ps5/kernel.h>
#include <stdint.h>
#include <time.h>

enum { FW_250_08 = 0x02500008 };

#define SRTC_STATE_PTR_RVA UINT64_C(0x0425d738)
#define EPOCH_2012 UINT64_C(1325376000)
#define MAX_CLOCK_DIFFERENCE UINT64_C(900)

int secure_clock_read(uint64_t *unix_seconds)
{
    const uintptr_t base = (uintptr_t)KERNEL_ADDRESS_TEXT_BASE;
    uint64_t state = 0, baseline = 0;
    struct timespec monotonic;
    const time_t wall = time(NULL);
    uint64_t secure, wall_seconds, difference;

    if (unix_seconds == NULL || kernel_get_fw_version() != FW_250_08 ||
        base == 0 || wall < (time_t)EPOCH_2012 ||
        kernel_copyout((intptr_t)(base + SRTC_STATE_PTR_RVA),
                       &state, sizeof(state)) != 0 ||
        (state >> 48) != UINT64_C(0xffff) ||
        kernel_copyout((intptr_t)(state + 40),
                       &baseline, sizeof(baseline)) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &monotonic) != 0 ||
        monotonic.tv_sec < 0 ||
        baseline > UINT64_MAX - EPOCH_2012 - (uint64_t)monotonic.tv_sec)
        return -1;

    secure = EPOCH_2012 + baseline + (uint64_t)monotonic.tv_sec;
    wall_seconds = (uint64_t)wall;
    difference = secure > wall_seconds ? secure - wall_seconds :
                                         wall_seconds - secure;
    if (difference > MAX_CLOCK_DIFFERENCE)
        return -1;
    *unix_seconds = secure;
    return 0;
}
