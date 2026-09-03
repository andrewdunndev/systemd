/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "efi-string.h"
#include "memory-util.h"
#include "mokvar-parse.h"
#include "tests.h"

/* An owner GUID plus four bytes standing in for a certificate, and a list holding one of them. */
#define TEST_SIG_SIZE ((uint32_t) (sizeof(EFI_GUID) + 4))
#define TEST_LIST_SIZE ((uint32_t) (sizeof(EFI_SIGNATURE_LIST) + TEST_SIG_SIZE))

/* Writes one EFI_SIGNATURE_LIST holding n_signatures signatures, and returns its size. */
static size_t put_list(uint8_t *p, size_t n_signatures) {
        EFI_SIGNATURE_LIST esl = {
                .SignatureType = EFI_CERT_X509_GUID,
                .SignatureListSize = (uint32_t) (sizeof(EFI_SIGNATURE_LIST) + n_signatures * TEST_SIG_SIZE),
                .SignatureSize = TEST_SIG_SIZE,
        };

        memcpy(p, &esl, sizeof(esl));
        memset(p + sizeof(esl), 0x41, n_signatures * TEST_SIG_SIZE);

        return esl.SignatureListSize;
}

/* Writes one table entry, and returns its size. */
static size_t put_entry(uint8_t *p, const char *name, const void *data, size_t data_size) {
        MokVarEntry *e = (MokVarEntry*) p;

        ASSERT_LT(strlen8(name), (size_t) MOKVAR_NAME_MAX);

        memzero(e, sizeof(MokVarEntry) + data_size);
        strcpy8(e->name, name);
        e->data_size = data_size;
        if (data_size > 0)
                memcpy(e->data, data, data_size);

        return sizeof(MokVarEntry) + data_size;
}

/* Lays out a single list header with the given fields and reports the verdict on the first len bytes of
 * it. Each case in the reject test below is then one line: the field that is wrong, and the length the
 * validator is handed. */
static bool validate_one_list(uint32_t list_size, uint32_t header_size, uint32_t sig_size, size_t len) {
        EFI_SIGNATURE_LIST esl = {
                .SignatureType = EFI_CERT_X509_GUID,
                .SignatureListSize = list_size,
                .SignatureHeaderSize = header_size,
                .SignatureSize = sig_size,
        };
        uint8_t buf[512] = {};

        ASSERT_LE(len, sizeof(buf));
        memcpy(buf, &esl, sizeof(esl));

        return mokvar_signature_lists_validate(buf,
                                               len,
                                               /* ret_n_signatures= */ NULL,
                                               /* ret_len= */ NULL);
}

/* The table validator's outputs matter in one case below and nowhere else, so most lines want this
 * shape. */
static bool table_validates(const uint8_t *table, size_t bound) {
        return mokvar_table_validate(table,
                                     bound,
                                     /* ret_total= */ NULL,
                                     /* ret_moklist_offset= */ NULL,
                                     /* ret_gate_present= */ NULL);
}

TEST(signature_lists_accept) {
        uint8_t buf[1024] = {};
        size_t n, len;

        /* Nothing at all is a valid run of zero lists. */
        ASSERT_TRUE(mokvar_signature_lists_validate(buf, 0, &n, &len));
        ASSERT_EQ(n, 0u);
        ASSERT_EQ(len, 0u);

        size_t first = put_list(buf, 2);

        ASSERT_TRUE(mokvar_signature_lists_validate(buf, first, &n, &len));
        ASSERT_EQ(n, 2u);
        ASSERT_EQ(len, first);

        /* Lists back to back, which is how a .mokkeys section carries more than one certificate. */
        size_t second = put_list(buf + first, 1);

        ASSERT_TRUE(mokvar_signature_lists_validate(buf, first + second, &n, &len));
        ASSERT_EQ(n, 3u);
        ASSERT_EQ(len, first + second);

        /* A PE section may be padded, so trailing zeroes are tolerated. The reported length excludes
         * them, because the kernel's parser walks the whole length it is handed and rejects a tail it
         * cannot read as a list header. */
        ASSERT_TRUE(mokvar_signature_lists_validate(buf, sizeof(buf), &n, &len));
        ASSERT_EQ(n, 3u);
        ASSERT_EQ(len, first + second);

        /* A tail too short for a list header, and not all zeroes, is not padding. */
        buf[first + second + 3] = 0xff;
        ASSERT_FALSE(mokvar_signature_lists_validate(buf, first + second + 4, &n, &len));
}

TEST(signature_lists_reject) {
        /* Every case below changes one field of a list that is otherwise accepted, so start with the
         * unchanged one. */
        ASSERT_TRUE(validate_one_list(TEST_LIST_SIZE, 0, TEST_SIG_SIZE, TEST_LIST_SIZE));

        /* A zero SignatureListSize would leave a walk of the run standing still. It is only tolerated as
         * padding, i.e. when everything from here on is zero, which is not the case with a signature type
         * still set. */
        ASSERT_FALSE(validate_one_list(0, 0, TEST_SIG_SIZE, TEST_LIST_SIZE));

        /* A list header claiming more than the buffer holds. */
        ASSERT_FALSE(validate_one_list(TEST_LIST_SIZE + 1, 0, TEST_SIG_SIZE, TEST_LIST_SIZE));

        /* A list too small to hold even its own header. */
        ASSERT_FALSE(validate_one_list((uint32_t) sizeof(EFI_SIGNATURE_LIST) - 1,
                                       0,
                                       TEST_SIG_SIZE,
                                       TEST_LIST_SIZE));

        /* A list whose size is not a whole number of signatures past the header. */
        ASSERT_FALSE(validate_one_list(TEST_LIST_SIZE + 1, 0, TEST_SIG_SIZE, TEST_LIST_SIZE + 1));

        /* A list with a header but no signatures in it. */
        ASSERT_FALSE(validate_one_list((uint32_t) sizeof(EFI_SIGNATURE_LIST),
                                       0,
                                       TEST_SIG_SIZE,
                                       sizeof(EFI_SIGNATURE_LIST)));

        /* A signature header that does not fit in the list. */
        ASSERT_FALSE(validate_one_list(TEST_LIST_SIZE, TEST_SIG_SIZE + 1, TEST_SIG_SIZE, TEST_LIST_SIZE));

        /* A signature that is an owner GUID and nothing else. */
        ASSERT_FALSE(validate_one_list(TEST_LIST_SIZE, 0, (uint32_t) sizeof(EFI_GUID), TEST_LIST_SIZE));
}

TEST(mokvar_table) {
        /* Big enough for the unterminated run at the end of this test. */
        static uint8_t buf[(MOKVAR_ENTRIES_MAX + 2) * sizeof(MokVarEntry)];
        uint8_t list[256];
        size_t list_size, off = 0, total, moklist;
        bool gate;

        list_size = put_list(list, 1);

        memzero(buf, sizeof(buf));
        off += put_entry(buf + off, "MokListRT", list, list_size);
        off += put_entry(buf + off, "MokListTrustedRT", (const uint8_t[]) { 1 }, 1);
        off += put_entry(buf + off, "", /* data= */ NULL, 0);

        ASSERT_TRUE(mokvar_table_validate(buf, sizeof(buf), &total, &moklist, &gate));
        ASSERT_EQ(total, off);
        ASSERT_EQ(moklist, 0u);
        ASSERT_TRUE(gate);

        /* The table ends where its terminator says, not where the bound is, so a bound stopping short of
         * the terminator is a rejection rather than a short read. */
        ASSERT_FALSE(table_validates(buf, off - 1));

        /* The kernel wants the terminator's size to be zero as well as its name to be empty. */
        MokVarEntry *term = (MokVarEntry*) (buf + off - sizeof(MokVarEntry));

        term->data_size = 1;
        ASSERT_FALSE(table_validates(buf, sizeof(buf)));
        term->data_size = 0;
        ASSERT_TRUE(table_validates(buf, sizeof(buf)));

        MokVarEntry *e = (MokVarEntry*) buf;

        /* A MokListRT whose signature lists do not validate takes the whole table with it, because that
         * is what the kernel does with it. The byte picked here is the low one of SignatureListSize. */
        uint8_t saved = e->data[sizeof(EFI_GUID)];

        e->data[sizeof(EFI_GUID)] = 0xff;
        ASSERT_FALSE(table_validates(buf, sizeof(buf)));
        e->data[sizeof(EFI_GUID)] = saved;
        ASSERT_TRUE(table_validates(buf, sizeof(buf)));

        /* An entry whose data runs past the bound. Reading the next entry header at the offset this
         * implies is the out of bounds read the kernel's own walk is bounded against. */
        e->data_size = sizeof(buf);
        ASSERT_FALSE(table_validates(buf, sizeof(buf)));
        e->data_size = list_size;
        ASSERT_TRUE(table_validates(buf, sizeof(buf)));

        /* A name filling its whole fixed size field, leaving no room for the terminating NUL that the
         * kernel would otherwise write into the table itself. */
        memset(e->name, 'x', MOKVAR_NAME_MAX);
        ASSERT_FALSE(table_validates(buf, sizeof(buf)));

        /* A run of entries with no terminator anywhere. */
        memzero(buf, sizeof(buf));
        for (size_t i = 0; i < MOKVAR_ENTRIES_MAX + 1; i++)
                put_entry(buf + i * sizeof(MokVarEntry), "MokFoo", /* data= */ NULL, 0);
        ASSERT_FALSE(table_validates(buf, sizeof(buf)));
}

DEFINE_TEST_MAIN(LOG_INFO);
