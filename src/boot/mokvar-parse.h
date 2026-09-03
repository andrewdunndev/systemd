/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "efi.h"

#define MOKVAR_NAME_MAX 256U

/* An entry in the MOK variable configuration table: a fixed size name field, a size, then data. The table
 * is terminated by an entry with an empty name and a zero size. */
typedef struct MokVarEntry {
        char name[MOKVAR_NAME_MAX];
        uint64_t data_size;
        uint8_t data[];
} _packed_ MokVarEntry;

/* Pin the layout, since it is ABI: the kernel and shim both encode these offsets. */
assert_cc(offsetof(MokVarEntry, name) == 0);
assert_cc(offsetof(MokVarEntry, data_size) == 256);
assert_cc(offsetof(MokVarEntry, data) == 264);
assert_cc(sizeof(MokVarEntry) == 264);

/* Limits of our own, not the kernel's: the kernel bounds its walk of the table by the EFI memory
 * descriptor the table sits in and by nothing else. We want a bound anyway, because everything here is
 * driven by data that came out of a PE image. */
#define MOKVAR_TABLE_MAX (1024U * 1024U)
#define MOKVAR_ENTRIES_MAX 64U

bool mokvar_signature_lists_validate(
                const uint8_t *blob,
                size_t blob_len,
                size_t *ret_n_signatures,
                size_t *ret_len);

bool mokvar_table_validate(
                const uint8_t *table,
                size_t bound,
                size_t *ret_total,
                size_t *ret_moklist_offset,
                bool *ret_gate_present);
