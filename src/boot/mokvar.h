/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "efi.h"
#include "pe.h"
#include "proto/loaded-image.h"

/* The Linux MOK variable configuration table, as installed by shim and consumed by the kernel's integrity
 * subsystem. See drivers/firmware/efi/mokvar-table.c in the Linux sources. */
#define LINUX_EFI_MOK_VARIABLE_TABLE_GUID \
        { 0xc451ed2b, 0x9694, 0x45d3, { 0xba, 0xba, 0xed, 0x9f, 0x89, 0x88, 0xa3, 0x89 } }

void mokvar_install(EFI_LOADED_IMAGE_PROTOCOL *loaded_image, const PeSectionVector *mokkeys_section);
