package catalog

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func writeInventoryFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func pcapBytes(order binary.ByteOrder, nano bool, payloads ...[]byte) []byte {
	var b bytes.Buffer
	magic := uint32(0xa1b2c3d4)
	if nano {
		magic = 0xa1b23c4d
	}
	binary.Write(&b, order, magic)
	binary.Write(&b, order, uint16(2))
	binary.Write(&b, order, uint16(4))
	binary.Write(&b, order, [4]uint32{0, 0, 65535, 1})
	for i, payload := range payloads {
		binary.Write(&b, order, [4]uint32{uint32(i), 0, uint32(len(payload)), uint32(len(payload))})
		b.Write(payload)
	}
	return b.Bytes()
}

func pcapngBlock(order binary.ByteOrder, kind uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	var b bytes.Buffer
	length := uint32(12 + len(body))
	binary.Write(&b, order, kind)
	binary.Write(&b, order, length)
	b.Write(body)
	binary.Write(&b, order, length)
	return b.Bytes()
}

func pcapngBytes(order binary.ByteOrder) []byte {
	var b bytes.Buffer
	shb := new(bytes.Buffer)
	binary.Write(shb, order, uint32(0x1a2b3c4d))
	binary.Write(shb, order, uint16(1))
	binary.Write(shb, order, uint16(0))
	binary.Write(shb, order, int64(-1))
	b.Write(pcapngBlock(order, 0x0a0d0d0a, shb.Bytes()))
	idb := new(bytes.Buffer)
	binary.Write(idb, order, uint16(1))
	binary.Write(idb, order, uint16(0))
	binary.Write(idb, order, uint32(65535))
	b.Write(pcapngBlock(order, 1, idb.Bytes()))
	for i := 0; i < 2; i++ {
		epb := new(bytes.Buffer)
		binary.Write(epb, order, [5]uint32{0, 0, uint32(i), 5, 5})
		epb.Write([]byte("hello"))
		b.Write(pcapngBlock(order, 6, epb.Bytes()))
	}
	spb := new(bytes.Buffer)
	binary.Write(spb, order, uint32(3))
	spb.Write([]byte("abc"))
	b.Write(pcapngBlock(order, 3, spb.Bytes()))
	b.Write(pcapngBlock(order, 5, []byte{1, 2, 3, 4})) // statistics block: not a frame
	return b.Bytes()
}

func expectInventory(t *testing.T, got sourceInventory, status string, count int64) {
	t.Helper()
	if got.Version != inventoryVersion || got.Status != status || got.Count == nil || *got.Count != count {
		c := int64(-1)
		if got.Count != nil {
			c = *got.Count
		}
		t.Fatalf("got status=%s count=%d reason=%s, want %s %d", got.Status, c, got.Reason, status, count)
	}
}

func TestInventoryCountsPcapFramesInBothByteOrders(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, nano := range []bool{false, true} {
			path := writeInventoryFixture(t, "a.pcap", pcapBytes(order, nano, []byte("one"), []byte{}, bytes.Repeat([]byte{7}, 1500)))
			got := inventorySource(path, ".pcap")
			expectInventory(t, got, "counted", 3)
			if got.Unit != "frames" || got.Format != "pcap" {
				t.Fatalf("unit=%s format=%s", got.Unit, got.Format)
			}
		}
	}
}

func TestInventoryReportsTruncatedAndCorruptCaptures(t *testing.T) {
	full := pcapBytes(binary.LittleEndian, false, []byte("one"), []byte("two"))
	expectInventory(t, inventorySource(writeInventoryFixture(t, "t.pcap", full[:len(full)-1]), ".pcap"), "truncated", 1)
	expectInventory(t, inventorySource(writeInventoryFixture(t, "h.pcap", full[:len(full)-3-8]), ".pcap"), "truncated", 1)
	corrupt := pcapBytes(binary.LittleEndian, false, []byte("one"))
	binary.LittleEndian.PutUint32(corrupt[24+8:], 1<<30)
	expectInventory(t, inventorySource(writeInventoryFixture(t, "c.pcap", corrupt), ".pcap"), "invalid", 0)
	expectInventory(t, inventorySource(writeInventoryFixture(t, "m.pcap", []byte("not a capture file")), ".pcap"), "invalid", 0)
	expectInventory(t, inventorySource(writeInventoryFixture(t, "e.pcap", nil), ".pcap"), "invalid", 0)
}

func TestInventoryCountsPcapngPacketBlocksOnly(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		data := pcapngBytes(order)
		got := inventorySource(writeInventoryFixture(t, "a.pcapng", data), ".pcapng")
		expectInventory(t, got, "counted", 3)
		if got.Format != "pcapng" {
			t.Fatalf("format=%s", got.Format)
		}
		expectInventory(t, inventorySource(writeInventoryFixture(t, "t.pcapng", data[:len(data)-2]), ".pcapng"), "truncated", 3)
		bad := append([]byte{}, data...)
		order.PutUint32(bad[len(bad)-4:], 99)
		expectInventory(t, inventorySource(writeInventoryFixture(t, "b.pcapng", bad), ".pcapng"), "invalid", 3)
	}
}

func TestInventoryCountsCSVRecordsWithQuotingAndBOM(t *testing.T) {
	data := "\xef\xbb\xbftime,FIT101,note\n2026-10-24T00:00:00Z,2.4,\"multi\nline\"\n2026-10-24T00:00:01Z,2.5,ok\n"
	got := inventorySource(writeInventoryFixture(t, "p.csv", []byte(data)), ".csv")
	expectInventory(t, got, "counted", 2)
	if got.Unit != "records" || got.Columns == nil || *got.Columns != 3 {
		t.Fatalf("csv=%+v", got)
	}
	expectInventory(t, inventorySource(writeInventoryFixture(t, "h.csv", []byte("a,b\n")), ".csv"), "counted", 0)
	ragged := inventorySource(writeInventoryFixture(t, "r.csv", []byte("a,b\n1,2\n3\n")), ".csv")
	expectInventory(t, ragged, "invalid", 1)
	if ragged.Reason != "csv_parse_error_line_3" {
		t.Fatalf("reason=%s", ragged.Reason)
	}
	empty := inventorySource(writeInventoryFixture(t, "e.csv", nil), ".csv")
	if empty.Status != "invalid" || empty.Reason != "csv_empty" || empty.Count != nil {
		t.Fatalf("empty=%+v", empty)
	}
}

func TestInventoryLeavesSpreadsheetsUncounted(t *testing.T) {
	got := inventorySource(writeInventoryFixture(t, "p.xlsx", []byte("PK")), ".xlsx")
	if got.Status != "unsupported" || got.Count != nil || got.Reason != "spreadsheet_not_counted" {
		t.Fatalf("xlsx=%+v", got)
	}
	missing := inventorySource(filepath.Join(t.TempDir(), "gone.csv"), ".csv")
	if missing.Status != "unavailable" {
		t.Fatalf("missing=%+v", missing)
	}
}
