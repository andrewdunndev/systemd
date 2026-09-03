/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "efi-log.h"
#include "efi-string.h"
#include "memory-util.h"
#include "mokvar-parse.h"
#include "mokvar.h"
#include "secure-boot.h"
#include "util.h"

/* Hands the kernel the certificates carried in the UKI's .mokkeys section, so that they land on the
 * kernel's .machine keyring and can be used to check module signatures.
 *
 * The vehicle is the MOK variable configuration table, which is defined by Linux and of which shim has so
 * far been the only producer. Where there is no table we build one; where shim has installed one already
 * we grow its MokListRT entry and copy the rest of the table through byte for byte, because
 * InstallConfigurationTable() overwrites in place and anything we left out would become unreachable. */

/* Locates the EFI memory descriptor an address falls in, which is how the kernel bounds its own read of
 * the table: it requires the whole table to sit inside a single descriptor and trusts no length beyond
 * it. */
static EFI_STATUS memory_descriptor_of(const void *addr, size_t *ret_remaining) {
        _cleanup_free_ EFI_MEMORY_DESCRIPTOR *map = NULL;
        size_t map_size = 0, map_key = 0, desc_size = 0;
        uint32_t desc_version = 0;
        EFI_STATUS err;

        assert(addr);
        assert(ret_remaining);

        err = BS->GetMemoryMap(&map_size, /* MemoryMap= */ NULL, &map_key, &desc_size, &desc_version);
        if (err != EFI_BUFFER_TOO_SMALL)
                return err == EFI_SUCCESS ? EFI_PROTOCOL_ERROR : err;
        if (desc_size < sizeof(EFI_MEMORY_DESCRIPTOR))
                return EFI_PROTOCOL_ERROR;

        /* Allocating the buffer itself can grow the map, so ask for slack. */
        map_size += 8 * desc_size;
        map = xmalloc(map_size);

        err = BS->GetMemoryMap(&map_size, map, &map_key, &desc_size, &desc_version);
        if (err != EFI_SUCCESS)
                return err;

        uint64_t a = (uint64_t) (uintptr_t) addr;

        /* The stride is desc_size, which the firmware is free to make larger than the structure, so this
         * cannot be a FOREACH_ARRAY() over the buffer. */
        for (size_t off = 0; off + desc_size <= map_size; off += desc_size) {
                const EFI_MEMORY_DESCRIPTOR *d = (const EFI_MEMORY_DESCRIPTOR*) ((const uint8_t*) map + off);
                uint64_t start = d->PhysicalStart, end = start + d->NumberOfPages * EFI_PAGE_SIZE;

                if (a >= start && a < end) {
                        *ret_remaining = (size_t) (end - a);
                        return EFI_SUCCESS;
                }
        }

        return EFI_NOT_FOUND;
}

/* Publishes a table we have built. The pointer is not const, because the firmware keeps it and the kernel
 * reads it long after we are gone. */
static EFI_STATUS install_table(void *table, size_t size) {
        size_t remaining = 0;
        EFI_STATUS err;

        assert(table);

        /* The kernel reads this table late, long after ExitBootServices(), and requires the whole of it to
         * lie inside one EFI memory descriptor. A table that crosses a boundary ends the kernel's walk
         * before the terminator, at which point it discards the table whole. So ask what memory we got
         * before publishing anything, because there is no way to take a configuration table back. */
        err = memory_descriptor_of(table, &remaining);
        if (err != EFI_SUCCESS)
                return log_warning_status(
                                err, "Cannot bound the MOK variable configuration table, ignoring: %m");
        if (remaining < size)
                return log_warning_status(
                                EFI_BUFFER_TOO_SMALL,
                                "MOK variable configuration table crosses a memory descriptor, ignoring.");

        err = BS->InstallConfigurationTable(MAKE_GUID_PTR(LINUX_EFI_MOK_VARIABLE_TABLE), table);
        if (err != EFI_SUCCESS)
                return log_warning_status(
                                err, "Failed to install MOK variable configuration table, ignoring: %m");

        log_debug("Installed a MOK variable configuration table of %zu bytes, %zu spare in the descriptor.",
                  size, remaining - size);
        return EFI_SUCCESS;
}

/* Creates a table from nothing. Distinct from splicing: with no table there is no operator decision
 * recorded in it, so writing the gate entry here takes nothing away. */
static void mokvar_create(const uint8_t *payload, size_t payload_size, size_t n_signatures) {
        assert(payload);

        /* MokListRT with the certificates, then MokListTrustedRT, then the terminator. */
        size_t total = sizeof(MokVarEntry) + payload_size + sizeof(MokVarEntry) + 1 + sizeof(MokVarEntry);
        if (total > MOKVAR_TABLE_MAX)
                return (void) log_warning(
                                "MOK variable configuration table would be %zu bytes, ignoring.", total);

        _cleanup_free_ uint8_t *t = NULL;
        EFI_STATUS err;

        err = BS->AllocatePool(EfiRuntimeServicesData, total, (void**) &t);
        if (err != EFI_SUCCESS)
                return (void) log_warning_status(
                                err,
                                "Failed to allocate MOK variable configuration table, ignoring: %m");

        memzero(t, total);

        MokVarEntry *e = (MokVarEntry*) t;

        strcpy8(e->name, "MokListRT");
        e->data_size = payload_size;
        memcpy(e->data, payload, payload_size);

        e = (MokVarEntry*) (t + sizeof(MokVarEntry) + payload_size);
        strcpy8(e->name, "MokListTrustedRT");
        e->data_size = 1;
        e->data[0] = 1;

        /* The terminator is already zeroed. */

        /* Re-walk what we built before handing it over. A mistake inside our own signature lists only
         * costs us our certificates, but a wrong data_size makes the following entry header unreadable,
         * and the kernel then throws the entire table away. */
        size_t check_total;

        if (!mokvar_table_validate(t,
                                   total,
                                   &check_total,
                                   /* ret_moklist_offset= */ NULL,
                                   /* ret_gate_present= */ NULL) || check_total != total)
                return (void) log_warning(
                                "Built a MOK variable configuration table we cannot validate, ignoring.");

        if (install_table(t, total) != EFI_SUCCESS)
                return;

        /* The firmware owns the table now, and it has to outlive us. */
        TAKE_PTR(t);

        log_debug("Installed %zu certificate(s) from '.mokkeys' for the kernel's machine keyring.",
                  n_signatures);
}

/* Grows the table's existing MokListRT entry with our lists, rather than appending a second entry, because
 * the kernel takes the first entry matching a name and stops looking. Our lists go in after the ones
 * already there, exactly as the section carried them, and nothing else in the table is rewritten except
 * that one data_size. A certificate the table already holds is appended again rather than matched: the
 * kernel tolerates duplicates on the keyring, and comparing every signature against every other one is a
 * walk over attacker-shaped data we would rather not do before ExitBootServices(). */
static void mokvar_splice(
                const uint8_t *old,
                const uint8_t *payload,
                size_t payload_size,
                size_t n_signatures) {

        size_t remaining = 0;
        EFI_STATUS err;

        assert(old);
        assert(payload);

        /* Bound the read the way the kernel does, by the memory descriptor holding the table, rather than
         * by any length inside a structure we did not write. */
        err = memory_descriptor_of(old, &remaining);
        if (err != EFI_SUCCESS)
                return (void) log_warning_status(
                                err,
                                "Cannot bound the existing MOK variable configuration table, ignoring: %m");

        size_t old_total, moklist_offset;
        bool gate;

        if (!mokvar_table_validate(old,
                                   MIN(remaining, (size_t) MOKVAR_TABLE_MAX),
                                   &old_total,
                                   &moklist_offset,
                                   &gate))
                return (void) log_warning(
                                "Existing MOK variable configuration table does not validate, ignoring.");

        /* No gate entry means the operator set MokListTrusted and shim deliberately left it out. Adding it
         * back would re-enable MOK trust they turned off, and would promote shim's own certificates from
         * the platform keyring to the machine keyring along the way. Note that the gate is not consent to
         * these particular certificates: it is a global switch the operator set for the keys they enrolled
         * at a console prompt, and this reuses it for certificates they have never seen. */
        if (!gate)
                return (void) log_warning("MOK trust is disabled, there is no MokListTrustedRT entry, "
                                          "ignoring.");

        /* Growing an entry and creating one are different operations, and inserting a new entry into
         * somebody else's table is not a decision this code gets to make on its own. */
        if (moklist_offset == SIZE_MAX)
                return (void) log_warning(
                                "MOK variable configuration table has no MokListRT entry to grow, "
                                "ignoring.");

        const MokVarEntry *old_entry = (const MokVarEntry*) (old + moklist_offset);
        size_t old_data_size = old_entry->data_size;

        /* Everything up to and including the end of MokListRT's data, then ours, then the remaining
         * entries, then a fresh terminator. */
        size_t head = moklist_offset + sizeof(MokVarEntry) + old_data_size;
        size_t tail = old_total - head - sizeof(MokVarEntry);
        size_t total = head + payload_size + tail + sizeof(MokVarEntry);

        if (total > MOKVAR_TABLE_MAX)
                return (void) log_warning(
                                "Spliced MOK variable configuration table would be %zu bytes, ignoring.",
                                total);

        _cleanup_free_ uint8_t *t = NULL;

        err = BS->AllocatePool(EfiRuntimeServicesData, total, (void**) &t);
        if (err != EFI_SUCCESS)
                return (void) log_warning_status(
                                err,
                                "Failed to allocate MOK variable configuration table, ignoring: %m");

        memcpy(t, old, head);
        memcpy(t + head, payload, payload_size);
        memcpy(t + head + payload_size, old + head, tail);
        memzero(t + head + payload_size + tail, sizeof(MokVarEntry));

        MokVarEntry *e = (MokVarEntry*) (t + moklist_offset);

        e->data_size = old_data_size + payload_size;

        /* Re-walk what we built before handing it over. An error inside our own signature lists only
         * costs us our certificates, but a wrong data_size makes the next entry header unreadable and
         * destroys everything shim put in the table. */
        size_t check_total, check_moklist;
        bool check_gate;

        if (!mokvar_table_validate(t, total, &check_total, &check_moklist, &check_gate) ||
            check_total != total || check_moklist != moklist_offset || !check_gate)
                return (void) log_warning(
                                "Built a spliced MOK variable configuration table we cannot use, ignoring.");

        if (install_table(t, total) != EFI_SUCCESS)
                return;

        /* The firmware owns the table now, and it has to outlive us. */
        TAKE_PTR(t);

        log_debug("Spliced %zu certificate(s) from '.mokkeys' into MokListRT of %zu bytes.",
                  n_signatures, old_data_size);
}

void mokvar_install(EFI_LOADED_IMAGE_PROTOCOL *loaded_image, const PeSectionVector *mokkeys_section) {
        size_t payload_size = 0, n_signatures = 0;

        assert(loaded_image);
        assert(mokkeys_section);

        /* Without the section the feature is inert: no table, no log, nothing that tells a UKI built
         * before this existed apart from one built after. */
        if (!PE_SECTION_VECTOR_IS_SET(mokkeys_section))
                return;

        /* With Secure Boot off the kernel returns before it looks at this table at all, so there is
         * nothing to gain and a table to get wrong. */
        if (!secure_boot_enabled())
                return (void) log_debug("Secure Boot is disabled, not installing '.mokkeys' certificates.");

        const uint8_t *payload = (const uint8_t*) loaded_image->ImageBase + mokkeys_section->memory_offset;

        if (!mokvar_signature_lists_validate(payload,
                                             mokkeys_section->memory_size,
                                             &n_signatures,
                                             &payload_size) || n_signatures == 0)
                return (void) log_warning("Section '.mokkeys' is not a valid EFI signature list, ignoring.");

        const uint8_t *old = find_configuration_table(MAKE_GUID_PTR(LINUX_EFI_MOK_VARIABLE_TABLE));

        if (old)
                mokvar_splice(old, payload, payload_size, n_signatures);
        else
                mokvar_create(payload, payload_size, n_signatures);
}
