// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

import java.io.IOException;
import java.util.HexFormat;

/** Parses the octets on stdin with TlvBox, looks up one tag, and prints what the library returned. */
public class JhusterObserver {
    public static void main(String[] args) throws IOException {
        int tag = Integer.parseUnsignedInt(args[0], 16);
        byte[] input = System.in.readAllBytes();
        TlvBox box;
        try {
            box = TlvBox.parse(input, 0, input.length);
        } catch (IndexOutOfBoundsException | NegativeArraySizeException error) {
            // Any other exception or error ends the process and is not a rejection.
            String kind = error instanceof IndexOutOfBoundsException ? "truncated" : "rejected";
            System.out.print(kind + "\n" + error + "\n");
            return;
        }
        byte[] value = box.getBytesValue(tag);
        System.out.print(value == null ? "absent\n" : "value\n" + HexFormat.of().formatHex(value) + "\n");
    }
}
