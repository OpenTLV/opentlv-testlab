// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

import java.util.HexFormat;

public class JhusterObserver {
    private static final HexFormat HEX = HexFormat.of();

    private static TlvBox parse(String hex) {
        byte[] input = HEX.parseHex(hex);
        return TlvBox.parse(input, 0, input.length);
    }

    private static void lookup(TlvBox box, int tag) {
        byte[] value = box.getBytesValue(tag);
        System.out.printf("lookup %08x %s\n", tag, value == null ? "null" : HEX.formatHex(value));
    }

    public static void main(String[] args) {
        TlvBox single = parse(args[0]);
        System.out.print("fixed.flat.000130\n");
        lookup(single, 0x00123456);

        TlvBox repeated = parse(args[1]);
        System.out.print("repeated-tag\n");
        lookup(repeated, 2);
        lookup(repeated, 1);
        System.out.printf("serialized %s\n", HEX.formatHex(repeated.serialize()));
    }
}
