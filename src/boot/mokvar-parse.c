/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "efi-string.h"
#include "memory-util.h"
#include "mokvar-parse.h"

/* Walks a run of concatenated EFI_SIGNATURE_LISTs to depth. Validating the list headers alone is not
 * enough: a list whose SignatureListSize is wrong leaves the table looking healthy while the kernel's
 * parse of it fails.
 *
 * Trailing zeroes are tolerated, because a PE section may be padded, but the length reported back excludes
 * them. The kernel's parser walks until its buffer is exhausted and rejects the whole blob on a tail it
 * cannot read as a list header, so padding must never reach it as part of an entry. */
bool mokvar_signature_lists_validate(
                const uint8_t *blob,
                size_t blob_len,
                size_t *ret_n_signatures,
                size_t *ret_len) {

        size_t n = 0, off = 0;

        assert(blob || blob_len == 0);

        while (off < blob_len) {
                EFI_SIGNATURE_LIST esl;

                if (blob_len - off < sizeof(esl)) {
                        if (memeqzero(blob + off, blob_len - off))
                                break;
                        return false;
                }

                /* The payload has no alignment guarantees, so read the header out. */
                memcpy(&esl, blob + off, sizeof(esl));

                if (esl.SignatureListSize == 0) {
                        if (memeqzero(blob + off, blob_len - off))
                                break;
                        return false;
                }

                if (esl.SignatureListSize < sizeof(esl) || esl.SignatureListSize > blob_len - off)
                        return false;
                if (esl.SignatureHeaderSize > esl.SignatureListSize - sizeof(esl))
                        return false;

                size_t payload = esl.SignatureListSize - sizeof(esl) - esl.SignatureHeaderSize;

                /* A signature is at least an owner GUID plus one byte, and the payload must be a whole
                 * number of them. */
                if (esl.SignatureSize <= sizeof(EFI_GUID))
                        return false;
                if (payload == 0 || payload % esl.SignatureSize != 0)
                        return false;

                n += payload / esl.SignatureSize;
                off += esl.SignatureListSize;
        }

        if (ret_n_signatures)
                *ret_n_signatures = n;
        if (ret_len)
                *ret_len = off;

        return true;
}

/* Validates the whole table and reports its total size, the offset of the MokListRT entry, and whether the
 * MokListTrustedRT gate entry is present. Only MokListRT is walked to signature list depth: the other
 * entries are none of our business, and MokListXRT in particular must be left exactly as found. */
bool mokvar_table_validate(
                const uint8_t *table,
                size_t bound,
                size_t *ret_total,
                size_t *ret_moklist_offset,
                bool *ret_gate_present) {

        size_t off = 0, moklist = SIZE_MAX;
        bool gate = false;

        assert(table);

        for (size_t i = 0;; i++) {
                if (i >= MOKVAR_ENTRIES_MAX)
                        return false;
                if (off > bound || bound - off < sizeof(MokVarEntry))
                        return false;

                const MokVarEntry *e = (const MokVarEntry*) (table + off);

                if (e->name[0] == 0) {
                        /* The terminator. The kernel requires a zero size here too. */
                        if (e->data_size != 0)
                                return false;

                        off += sizeof(MokVarEntry);
                        break;
                }

                /* The name field is fixed size and must be terminated inside it. */
                if (!memchr(e->name, 0, sizeof(e->name)))
                        return false;
                if (e->data_size > bound - off - sizeof(MokVarEntry))
                        return false;

                if (streq8(e->name, "MokListRT")) {
                        /* A second one would be unreachable, since the kernel takes the first match. */
                        if (moklist != SIZE_MAX)
                                return false;

                        moklist = off;

                        if (!mokvar_signature_lists_validate(e->data,
                                                             (size_t) e->data_size,
                                                             /* ret_n_signatures= */ NULL,
                                                             /* ret_len= */ NULL))
                                return false;
                } else if (streq8(e->name, "MokListTrustedRT"))
                        gate = true;

                off += sizeof(MokVarEntry) + (size_t) e->data_size;
        }

        if (off > MOKVAR_TABLE_MAX)
                return false;

        if (ret_total)
                *ret_total = off;
        if (ret_moklist_offset)
                *ret_moklist_offset = moklist;
        if (ret_gate_present)
                *ret_gate_present = gate;

        return true;
}
