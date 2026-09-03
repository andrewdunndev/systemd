/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "alloc-util.h"
#include "fuzz.h"
#include "mokvar-parse.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
        _cleanup_free_ void *p = NULL;

        /* Larger than the table sd-stub is willing to build or to read. */
        if (outside_size_range(size, 0, 2*1024*1024))
                return 0;

        fuzz_setup_logging();

        p = memdup(data, size);
        assert_se(p);

        /* Both of these are handed bytes that came out of a PE image, before ExitBootServices(), so
         * whatever is in them they must stay inside the buffer they were given. */
        size_t n_signatures, len;
        DO_NOT_OPTIMIZE(mokvar_signature_lists_validate(p, size, &n_signatures, &len));

        size_t total, moklist;
        bool gate;
        DO_NOT_OPTIMIZE(mokvar_table_validate(p, size, &total, &moklist, &gate));

        return 0;
}
