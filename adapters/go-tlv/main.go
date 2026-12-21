// SPDX-FileCopyrightText: 2026 Marek Cingel
// SPDX-License-Identifier: MIT

// Command go-tlv reads one binary subject and emits the library observation.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/pauloavelar/go-tlv/tlv"
)

type element struct {
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

func observe(args []string) error {
	if len(args) == 1 && args[0] == "--version" {
		info, ok := debug.ReadBuildInfo()
		if ok {
			for _, dep := range info.Deps {
				if dep.Path == "github.com/pauloavelar/go-tlv" && dep.Replace == nil {
					fmt.Println(dep.Version, dep.Sum)
					return nil
				}
			}
		}
		return fmt.Errorf("missing go-tlv module identity")
	}
	if len(args) != 3 {
		return fmt.Errorf("expected tag width, length width and byte order")
	}
	tagWidth, err := strconv.ParseUint(args[0], 10, 8)
	if err != nil {
		return err
	}
	lengthWidth, err := strconv.ParseUint(args[1], 10, 8)
	if err != nil {
		return err
	}
	var order binary.ByteOrder = binary.BigEndian
	switch args[2] {
	case "big-endian":
	case "little-endian":
		order = binary.LittleEndian
	default:
		return fmt.Errorf("unknown byte order %q", args[2])
	}
	decoder, err := tlv.CreateDecoder(uint8(tagWidth), uint8(lengthWidth), order)
	if err != nil {
		return err
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	nodes, err := decoder.DecodeBytes(input)
	output := json.NewEncoder(os.Stdout)
	if err != nil {
		detail := err.Error()
		var reason string
		switch {
		case strings.HasPrefix(detail, "message is too short ("):
			reason = "truncated.header"
		case strings.HasPrefix(detail, "value length mismatch, expected "):
			reason = "truncated.value"
		default:
			return err
		}
		return output.Encode(map[string]any{
			"status": "completed", "detail": detail,
			"observation": map[string]string{"outcome": "reject", "reason": reason},
		})
	}
	elements := make([]element, 0, len(nodes))
	for _, node := range nodes {
		elements = append(elements, element{
			Tag:   fmt.Sprintf("%0*x", 2*int(tagWidth), uint64(node.Tag)),
			Value: hex.EncodeToString(node.Value),
		})
	}
	return output.Encode(map[string]any{
		"status": "completed", "observation": map[string]any{"outcome": "accept", "elements": elements},
	})
}

func main() {
	if err := observe(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
