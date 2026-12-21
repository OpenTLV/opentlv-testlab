/* SPDX-FileCopyrightText: 2026 Marek Cingel
 * SPDX-License-Identifier: MIT
 */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#include "tlv_box.h"
#include "subjects.h"

_Static_assert(CHAR_BIT == 8 && sizeof(int) == 4, "requires four-octet int");

static void observe(const char *label, unsigned char *input, int length)
{
    tlv_box_t *box = tlv_box_parse(input, length);
    if (box == NULL) {
        fprintf(stderr, "%s: no box returned\n", label);
        exit(EXIT_FAILURE);
    }
    puts(label);
    key_list_foreach(box->m_list, node) {
        const tlv_t *element = node->value.value;
        printf("%08x ", (unsigned int)element->type);
        for (int i = 0; i < element->length; ++i) {
            printf("%02x", (unsigned int)element->value[i]);
        }
        putchar('\n');
    }
    tlv_box_destroy(box);
}

int main(void)
{
    observe("fixed.flat.000130", corpus_input, sizeof corpus_input);
    observe("repeated-tag", repeated_input, sizeof repeated_input);
    return EXIT_SUCCESS;
}
