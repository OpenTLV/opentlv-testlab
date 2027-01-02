/* SPDX-FileCopyrightText: 2026 Marek Cingel
 * SPDX-License-Identifier: MIT
 *
 * Parse the octets on stdin with tlv_box, look up one tag, and print what the library returned.
 * Arguments: the tag as hexadecimal digits, and the number of octets.
 */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#include "tlv_box.h"

/* tlv_box_parse reads the tag and the length as native int fields. */
_Static_assert(CHAR_BIT == 8 && sizeof(int) == 4, "requires a four-octet int");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "requires a little-endian host");

int main(int argc, char **argv)
{
    if (argc != 3) {
        return EXIT_FAILURE;
    }
    const int tag = (int)strtoul(argv[1], NULL, 16);
    const unsigned long size = strtoul(argv[2], NULL, 10);
    /* One more octet, so that the library also gets a valid pointer for the empty input. */
    unsigned char *input = size <= INT_MAX ? malloc(size + 1) : NULL;
    if (input == NULL || fread(input, 1, size, stdin) != size) {
        return EXIT_FAILURE;
    }
    tlv_box_t *box = tlv_box_parse(input, (int)size);
    if (box == NULL) {
        return EXIT_FAILURE;
    }
    unsigned char *value = NULL;
    int length = 0;
    /* The only failure that this call reports is a tag that the box does not have. */
    if (tlv_box_get_bytes_ptr(box, tag, &value, &length) != 0) {
        puts("absent");
    } else {
        puts("value");
        for (int i = 0; i < length; ++i) {
            printf("%02x", (unsigned int)value[i]);
        }
        putchar('\n');
    }
    tlv_box_destroy(box);
    free(input);
    return EXIT_SUCCESS;
}
