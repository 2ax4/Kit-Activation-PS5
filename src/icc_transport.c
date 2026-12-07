/* Guarded 2.50 ICC transport. Every temporary kernel change is restored. */

#include <errno.h>
#include <inttypes.h>
#include <ps5/kernel.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "icc_transport.h"
#include "kernel_icc_stub_bytes.h"

#define FW_250_08 UINT32_C(0x02500008)
#define DATA_TEXT_RVA UINT64_C(0x01b80000)
#define OLD_ANCHOR_DELTA UINT64_C(0x01010000)
#define ALLPROC_OFFSET UINT64_C(0x03711c28)
#define SYSENTS_OFFSET UINT64_C(0x01176e00)
#define IDT_OFFSET UINT64_C(0x073bcad0)
#define SIZE_TABLE_RVA UINT64_C(0x0220e340)
#define DMAP_L1_RVA UINT64_C(0x04cb3b50)
#define DMAP_L2_RVA UINT64_C(0x04cb3b54)
#define RECURSIVE_RVA UINT64_C(0x04cb38ac)
#define PROC_SYSENT_OFFSET UINT64_C(0x988)
#define VECTOR_A_RVA UINT64_C(0x027c0458)
#define CFI_FLAG_RVA UINT64_C(0x07f6139f)
#define SCRATCH_RVA UINT64_C(0x01d0b000)
#define ICC_QUERY_RVA UINT64_C(0x009329d0)
#define IMAGE_TEXT_BASE UINT64_C(0xffffffff80210000)
#define ICC_QUERY_STATIC UINT64_C(0xffffffff80b429d0)
#define ENTRY_SIZE 48u
#define SCRATCH_SIZE 0xc00u
#define MESSAGE_OFFSET 0x400u
#define MESSAGE_SIZE 0x800u
#define RESPONSE_SIZE ICC_RESPONSE_CAPACITY
#define NX_BIT (UINT64_C(1) << 63)
#define PDE_REQUIRED_MASK (NX_BIT | UINT64_C(0x183))
#define PDE_REQUIRED_VALUE (NX_BIT | UINT64_C(0x181))
#define PAGE_2M_MASK UINT64_C(0x000fffffffe00000)
#define PAGE_4K_MASK UINT64_C(0x000ffffffffff000)

_Static_assert(IMAGE_TEXT_BASE + ICC_QUERY_RVA == ICC_QUERY_STATIC,
               "ICC query RVA must match the 2.50 IDA image");
_Static_assert(MESSAGE_OFFSET + MESSAGE_SIZE == SCRATCH_SIZE,
               "ICC buffer must fit the scratch span");

int sceKernelDebugOutText(int channel, const char *message);

static void log_line(const char *format, ...)
{
    char line[256];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(line, sizeof(line), format, arguments);
    va_end(arguments);
    fputs(line, stdout);
    sceKernelDebugOutText(0, line);
}

static int read_bytes(uintptr_t address, void *output, size_t length)
{
    return kernel_copyout((intptr_t)address, output, length);
}

static int write_bytes(uintptr_t address, const void *input, size_t length)
{
    return kernel_copyin(input, (intptr_t)address, length);
}

static int restore_if_changed(uintptr_t alias, uintptr_t canonical,
                              const void *original, size_t length,
                              const char *label)
{
    uint8_t current[SCRATCH_SIZE];
    if (length > sizeof(current) ||
        read_bytes(canonical, current, length) != 0 ||
        (memcmp(current, original, length) != 0 &&
         write_bytes(alias, original, length) != 0) ||
        read_bytes(canonical, current, length) != 0 ||
        memcmp(current, original, length) != 0) {
        log_line("[PermDevAct/ICC] ERROR: %s restore failed\n",
                 label);
        return 1;
    }
    log_line("[PermDevAct/ICC] %s restored\n", label);
    return 0;
}

static int replace_imm64(uint8_t *code, size_t length, uint64_t needle,
                         uint64_t replacement, unsigned expected_count)
{
    unsigned count = 0;
    size_t offset;
    for (offset = 0; offset + sizeof(uint64_t) <= length; ++offset) {
        uint64_t value;
        memcpy(&value, code + offset, sizeof(value));
        if (value != needle)
            continue;
        memcpy(code + offset, &replacement, sizeof(replacement));
        count++;
        offset += sizeof(uint64_t) - 1;
    }
    return count == expected_count ? 0 : -1;
}

int icc_exchange(const uint8_t *body, size_t body_size,
                 uint8_t output[ICC_RESPONSE_CAPACITY])
{
    const uint32_t firmware = kernel_get_fw_version();
    const uintptr_t text_base = (uintptr_t)KERNEL_ADDRESS_TEXT_BASE;
    const uintptr_t data_base = (uintptr_t)KERNEL_ADDRESS_DATA_BASE;
    const uintptr_t allproc = (uintptr_t)KERNEL_ADDRESS_ALLPROC;
    const uint32_t expected_sizes[3] = {
        UINT32_C(0x04000000), UINT32_C(0x03e00000), UINT32_C(0x001d3800)
    };
    uint8_t code[sizeof(kernel_icc_stub_template)];
    const uint8_t zeros[SCRATCH_SIZE] = {0};
    uint32_t sizes[3] = {0};
    uint32_t dmap_l1, dmap_l2, recursive_index;
    uint32_t stock_flags, enabled_flags, observed_flags;
    uint64_t dmap_base, recursive_base, slot_pde, slot_pte = 0;
    uint64_t original_pde, executable_pde, slot_pa;
    uint64_t stock_handler, getpid_handler, active_vector, active_table;
    uint64_t active_count, observed_handler, observed_pde;
    uintptr_t old_anchor, idt, table, entry20, entry500, entry504;
    uintptr_t scratch, slot_alias, scratch_alias, alias504_va, slot_pde_va, pde_va;
    uintptr_t slot_pte_va = 0;
    intptr_t proc;
    uint8_t gate80[16], gate81[16], gate82[16], cfi_flag;
    const uint8_t enabled_cfi_flag = 1;
    uint8_t observed_cfi_flag;
    uint8_t stock20[ENTRY_SIZE], stock500[ENTRY_SIZE], stock504[ENTRY_SIZE];
    uint8_t expected_stock[ENTRY_SIZE] = {0};
    uint8_t alias500[ENTRY_SIZE], alias504[ENTRY_SIZE];
    uint8_t stock_scratch[SCRATCH_SIZE], alias_scratch[SCRATCH_SIZE];
    uint8_t observed_code[sizeof(code)];
    uint8_t response[RESPONSE_SIZE] = {0};
    int response_copied = 0;
    int scratch_maybe_changed = 0;
    int pde_maybe_changed = 0;
    int pointer_maybe_changed = 0;
    int cfi_maybe_changed = 0;
    int flags_maybe_changed = 0;
    int called = 0;
    int result = 1;
    long syscall_result;
    int syscall_errno;

    if (body == NULL || output == NULL || body_size == 0 ||
        body_size > MESSAGE_SIZE - 12u)
        return 1;
    log_line("[PermDevAct/ICC] firmware=0x%08" PRIx32
             " text_base=0x%016" PRIxPTR "\n", firmware, text_base);
    if (firmware != FW_250_08 || text_base == 0 || data_base == 0 ||
        data_base != text_base + DATA_TEXT_RVA ||
        allproc != data_base - OLD_ANCHOR_DELTA + ALLPROC_OFFSET ||
        read_bytes(text_base + SIZE_TABLE_RVA, sizes, sizeof(sizes)) != 0 ||
        memcmp(sizes, expected_sizes, sizeof(sizes)) != 0) {
        log_line("[PermDevAct/ICC] STOP: exact 2.50 image required\n");
        return 1;
    }
    old_anchor = data_base - OLD_ANCHOR_DELTA;
    table = old_anchor + SYSENTS_OFFSET;
    entry20 = table + 20u * ENTRY_SIZE;
    entry500 = table + 500u * ENTRY_SIZE;
    entry504 = table + 504u * ENTRY_SIZE;
    scratch = text_base + SCRATCH_RVA;
    proc = kernel_get_proc(getpid());
    if (proc == 0 ||
        read_bytes((uintptr_t)proc + PROC_SYSENT_OFFSET,
                   &active_vector, sizeof(active_vector)) != 0 ||
        active_vector != text_base + VECTOR_A_RVA ||
        read_bytes((uintptr_t)active_vector,
                   &active_count, sizeof(active_count)) != 0 ||
        active_count != 722 ||
        read_bytes((uintptr_t)active_vector + 8,
                   &active_table, sizeof(active_table)) != 0 ||
        active_table != table ||
        read_bytes(text_base + CFI_FLAG_RVA, &cfi_flag, 1) != 0 ||
        cfi_flag != 0) {
        log_line("[PermDevAct/ICC] STOP: active table or"
                 " CFI flag differs\n");
        return 1;
    }
    log_line("[PermDevAct/ICC] active vector=0x%016" PRIx64
             " CFI flag=0x%02x\n", active_vector, cfi_flag);
    idt = old_anchor + IDT_OFFSET;
    if (read_bytes(idt + 16u * 0x80u, gate80, sizeof(gate80)) != 0 ||
        read_bytes(idt + 16u * 0x81u, gate81, sizeof(gate81)) != 0 ||
        read_bytes(idt + 16u * 0x82u, gate82, sizeof(gate82)) != 0 ||
        memcmp(gate80, gate81, sizeof(gate81)) != 0 ||
        memcmp(gate81, gate82, sizeof(gate82)) != 0) {
        log_line("[PermDevAct/ICC] STOP: IDT bridge not cleared\n");
        return 1;
    }
    if (read_bytes(entry20, stock20, sizeof(stock20)) != 0 ||
        read_bytes(entry500, stock500, sizeof(stock500)) != 0 ||
        read_bytes(entry504, stock504, sizeof(stock504)) != 0) {
        log_line("[PermDevAct/ICC] STOP: sysent reads failed\n");
        return 1;
    }
    memcpy(&getpid_handler, stock20 + 8, sizeof(getpid_handler));
    memcpy(&stock_handler, stock500 + 8, sizeof(stock_handler));
    memcpy(&enabled_flags, stock20 + 44, sizeof(enabled_flags));
    memcpy(&stock_flags, stock500 + 44, sizeof(stock_flags));
    memcpy(expected_stock + 8, &stock_handler, sizeof(stock_handler));
    expected_stock[44] = 4;
    if (getpid_handler != text_base + UINT64_C(0x26dd20) ||
        stock_handler != text_base + UINT64_C(0x26e0d0) ||
        enabled_flags != 1 || stock_flags != 4 ||
        memcmp(stock500, expected_stock, ENTRY_SIZE) != 0 ||
        memcmp(stock504, expected_stock, ENTRY_SIZE) != 0 ||
        (entry500 >> 12) != (entry504 >> 12) ||
        (scratch >> 21) != ((scratch + SCRATCH_SIZE - 1) >> 21) ||
        sizeof(code) > SCRATCH_SIZE) {
        log_line("[PermDevAct/ICC] STOP: stock slot"
                 " signatures differ\n");
        return 1;
    }
    log_line("[PermDevAct/ICC] ICC query target=0x%016"
             PRIxPTR " (IDA 9.3 entry checked offline)\n",
             text_base + ICC_QUERY_RVA);
    memcpy(code, kernel_icc_stub_template, sizeof(code));
    if (replace_imm64(code, sizeof(code),
                      UINT64_C(0x4444444444444444),
                      text_base + ICC_QUERY_RVA, 1) != 0) {
        log_line("[PermDevAct/ICC] STOP: kernel stub"
                 " patch markers differ\n");
        return 1;
    }
    if (read_bytes(text_base + DMAP_L1_RVA, &dmap_l1, 4) != 0 ||
        read_bytes(text_base + DMAP_L2_RVA, &dmap_l2, 4) != 0 ||
        read_bytes(text_base + RECURSIVE_RVA, &recursive_index, 4) != 0 ||
        dmap_l1 >= 512 || dmap_l2 >= 512 || recursive_index >= 512) {
        log_line("[PermDevAct/ICC] STOP: page-map indices invalid\n");
        return 1;
    }
    dmap_base = UINT64_C(0xffff800000000000) |
                ((uint64_t)dmap_l1 << 39) | ((uint64_t)dmap_l2 << 30);
    recursive_base = UINT64_C(0xffff800000000000) |
                     ((uint64_t)recursive_index << 39) |
                     ((uint64_t)recursive_index << 30);
    slot_pde_va = (uintptr_t)(recursive_base +
                             8 * ((entry500 >> 21) & UINT64_C(0x7ffffff)));
    pde_va = (uintptr_t)(recursive_base +
                         8 * ((scratch >> 21) & UINT64_C(0x7ffffff)));
    if (read_bytes(slot_pde_va, &slot_pde, sizeof(slot_pde)) != 0 ||
        (slot_pde & 1u) == 0 ||
        read_bytes(pde_va, &original_pde, sizeof(original_pde)) != 0 ||
        (original_pde & PDE_REQUIRED_MASK) != PDE_REQUIRED_VALUE ||
        (original_pde & PAGE_2M_MASK) == 0) {
        log_line("[PermDevAct/ICC] STOP: stock RO/NX"
                 " large-page mapping absent\n");
        return 1;
    }
    if ((slot_pde & UINT64_C(0x80)) != 0) {
        if ((slot_pde & PDE_REQUIRED_MASK) != PDE_REQUIRED_VALUE ||
            (slot_pde & PAGE_2M_MASK) == 0) {
            log_line("[PermDevAct/ICC] STOP: slot large page differs\n");
            return 1;
        }
        slot_pa = (slot_pde & PAGE_2M_MASK) +
                  (entry500 & UINT64_C(0x1fffff));
    } else {
        if ((slot_pde & PAGE_4K_MASK) == 0) {
            log_line("[PermDevAct/ICC] STOP: slot page table absent\n");
            return 1;
        }
        slot_pte_va = (uintptr_t)(dmap_base + (slot_pde & PAGE_4K_MASK) +
                                  8 * ((entry500 >> 12) & UINT64_C(0x1ff)));
        if (read_bytes(slot_pte_va, &slot_pte, sizeof(slot_pte)) != 0 ||
            (slot_pte & 1u) == 0 || (slot_pte & PAGE_4K_MASK) == 0) {
            log_line("[PermDevAct/ICC] STOP: slot PTE absent\n");
            return 1;
        }
        slot_pa = (slot_pte & PAGE_4K_MASK) +
                  (entry500 & UINT64_C(0xfff));
    }
    slot_alias = (uintptr_t)(dmap_base + slot_pa);
    alias504_va = slot_alias + (entry504 - entry500);
    scratch_alias = (uintptr_t)(dmap_base + (original_pde & PAGE_2M_MASK) +
                                (scratch & UINT64_C(0x1fffff)));
    log_line("[PermDevAct/ICC] slot_pte_va=0x%016" PRIxPTR
             " slot_pte=0x%016" PRIx64 "\n", slot_pte_va, slot_pte);
    if (replace_imm64(code, sizeof(code),
                      UINT64_C(0x5555555555555555),
                      scratch_alias + MESSAGE_OFFSET, 1) != 0) {
        log_line("[PermDevAct/ICC] STOP: message alias"
                 " patch marker differs\n");
        return 1;
    }
    code[MESSAGE_OFFSET + 1] = 0x9a;
    {
        const uint16_t subtype = 2;
        const uint16_t length = 12u + body_size;
        if (length > MESSAGE_SIZE || length < 12u) {
            log_line("[PermDevAct/ICC] STOP: request length invalid\n");
            return 1;
        }
        memcpy(code + MESSAGE_OFFSET + 2, &subtype, sizeof(subtype));
        memcpy(code + MESSAGE_OFFSET + 8, &length, sizeof(length));
        memcpy(code + MESSAGE_OFFSET + 12, body, body_size);
    }
    if (read_bytes(slot_alias, alias500, sizeof(alias500)) != 0 ||
        read_bytes(alias504_va, alias504, sizeof(alias504)) != 0 ||
        read_bytes(scratch, stock_scratch, sizeof(stock_scratch)) != 0 ||
        read_bytes(scratch_alias, alias_scratch,
                   sizeof(alias_scratch)) != 0 ||
        memcmp(alias500, stock500, ENTRY_SIZE) != 0 ||
        memcmp(alias504, stock504, ENTRY_SIZE) != 0 ||
        memcmp(stock_scratch, zeros, SCRATCH_SIZE) != 0 ||
        memcmp(alias_scratch, stock_scratch, SCRATCH_SIZE) != 0) {
        log_line("[PermDevAct/ICC] STOP: physical"
                 " aliases or scratch bytes differ\n");
        return 1;
    }
    log_line("[PermDevAct/ICC] slot500=0x%016" PRIxPTR
             " scratch=0x%016" PRIxPTR " size=%zu"
             " slot_pde=0x%016" PRIx64 " scratch_pde=0x%016" PRIx64 "\n",
             entry500, scratch, sizeof(code), slot_pde, original_pde);
    scratch_maybe_changed = 1;
    if (write_bytes(scratch_alias, code,
                    sizeof(code)) != 0 ||
        read_bytes(scratch, observed_code, sizeof(observed_code)) != 0 ||
        memcmp(observed_code, code, sizeof(code)) != 0) {
        log_line("[PermDevAct/ICC] STOP: scratch code"
                 " write failed\n");
        goto cleanup;
    }
    executable_pde = original_pde & ~NX_BIT;
    pde_maybe_changed = 1;
    if (write_bytes(pde_va, &executable_pde,
                    sizeof(executable_pde)) != 0 ||
        read_bytes(pde_va, &observed_pde,
                   sizeof(observed_pde)) != 0 ||
        observed_pde != executable_pde) {
        log_line("[PermDevAct/ICC] STOP: NX change failed\n");
        goto cleanup;
    }
    pointer_maybe_changed = 1;
    if (write_bytes(slot_alias + 8, &scratch, sizeof(scratch)) != 0 ||
        read_bytes(entry500 + 8, &observed_handler,
                   sizeof(observed_handler)) != 0 ||
        observed_handler != scratch) {
        log_line("[PermDevAct/ICC] STOP: handler"
                 " pointer change failed\n");
        goto cleanup;
    }
    log_line("[PermDevAct/ICC] BEFORE temporarily enabling"
             " CFI bypass and slot 500\n");
    cfi_maybe_changed = 1;
    if (write_bytes(text_base + CFI_FLAG_RVA,
                    &enabled_cfi_flag, 1) != 0 ||
        read_bytes(text_base + CFI_FLAG_RVA,
                   &observed_cfi_flag, 1) != 0 ||
        observed_cfi_flag != enabled_cfi_flag) {
        log_line("[PermDevAct/ICC] STOP: temporary CFI"
                 " flag change failed\n");
        goto cleanup;
    }
    flags_maybe_changed = 1;
    if (write_bytes(slot_alias + 44, &enabled_flags,
                    sizeof(enabled_flags)) != 0 ||
        read_bytes(entry500 + 44, &observed_flags,
                   sizeof(observed_flags)) != 0 ||
        observed_flags != enabled_flags) {
        log_line("[PermDevAct/ICC] STOP: admission"
                 " flag change failed\n");
        goto cleanup;
    }
    errno = 0;
    syscall_result = syscall(500);
    syscall_errno = errno;
    called = 1;
    if ((syscall_result & ~0xffL) == 0x25000000L && syscall_errno == 0) {
        if (read_bytes(scratch + MESSAGE_OFFSET,
                       response, sizeof(response)) == 0) {
            response_copied = 1;
            if (syscall_result == 0x25000000L)
                result = 0;
        } else {
            log_line("[PermDevAct/ICC] ERROR: response"
                     " copy from scratch failed\n");
        }
    }

cleanup:
    if (flags_maybe_changed)
        result |= restore_if_changed(slot_alias + 44, entry500 + 44,
                                     &stock_flags, sizeof(stock_flags),
                                     "admission flags");
    if (pointer_maybe_changed)
        result |= restore_if_changed(slot_alias + 8, entry500 + 8,
                                     &stock_handler, sizeof(stock_handler),
                                     "handler pointer");
    if (cfi_maybe_changed)
        result |= restore_if_changed(text_base + CFI_FLAG_RVA,
                                     text_base + CFI_FLAG_RVA,
                                     &cfi_flag, sizeof(cfi_flag),
                                     "CFI flag");
    if (pde_maybe_changed)
        result |= restore_if_changed(pde_va, pde_va,
                                     &original_pde, sizeof(original_pde),
                                     "PDE");
    if (scratch_maybe_changed)
        result |= restore_if_changed(scratch_alias, scratch,
                                     stock_scratch, sizeof(code),
                                     "scratch bytes");
    if (called)
        log_line("[PermDevAct/ICC] AFTER syscall(500)"
                 " result=0x%lx errno=%d ICC status=%lu\n",
                 (unsigned long)syscall_result, syscall_errno,
                 (unsigned long)syscall_result & 0xffffu);
    if (response_copied)
        memcpy(output, response, RESPONSE_SIZE);
    log_line("[PermDevAct] ICC exchange result=%d\n", result);
    return result;
}



