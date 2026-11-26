package catalog

import (
	"bufio"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// sourceInventory is a display-only count of the records a source file's container holds.
// It is derived from the stored bytes at upload (or on first listing for older files) and is
// never read by preflight, analysis or publication. It says nothing about protocol content,
// timestamps, coverage or alignment.
type sourceInventory struct {
	Version string `json:"version"`
	Format  string `json:"format"`
	Unit    string `json:"unit,omitempty"`
	Count   *int64 `json:"count,omitempty"`
	Columns *int   `json:"columns,omitempty"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Basis   string `json:"basis"`
}

const inventoryVersion = "source-inventory-1"

// maxCaptureRecord bounds one capture record so a corrupt length cannot make us skip the whole file silently.
const maxCaptureRecord = 16 << 20

func inventorySource(path, ext string) sourceInventory {
	file, err := os.Open(path)
	if err != nil {
		return sourceInventory{Version: inventoryVersion, Format: strings.TrimPrefix(ext, "."), Status: "unavailable", Reason: "file_unreadable", Basis: "stored bytes could not be read"}
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 1<<16)
	switch ext {
	case ".pcap", ".pcapng":
		return countCapture(reader)
	case ".csv":
		return countCSV(reader)
	default:
		return sourceInventory{Version: inventoryVersion, Format: strings.TrimPrefix(ext, "."), Status: "unsupported", Reason: "spreadsheet_not_counted", Basis: "spreadsheet workbooks are not counted by the API"}
	}
}

func countCapture(r *bufio.Reader) sourceInventory {
	magic, err := r.Peek(4)
	if err != nil {
		return captureResult("pcap", 0, "invalid", "missing_capture_header")
	}
	switch binary.LittleEndian.Uint32(magic) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		return countPcap(r, binary.LittleEndian)
	case 0xd4c3b2a1, 0x4d3cb2a1:
		return countPcap(r, binary.BigEndian)
	case 0x0a0d0d0a:
		return countPcapng(r)
	}
	return captureResult("pcap", 0, "invalid", "unknown_capture_magic")
}

func countPcap(r *bufio.Reader, order binary.ByteOrder) sourceInventory {
	if _, err := r.Discard(24); err != nil {
		return captureResult("pcap", 0, "invalid", "truncated_global_header")
	}
	var frames int64
	header := make([]byte, 16)
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			if errors.Is(err, io.EOF) {
				return captureResult("pcap", frames, "counted", "")
			}
			return captureResult("pcap", frames, "truncated", "partial_record_header")
		}
		length := order.Uint32(header[8:12])
		if length > maxCaptureRecord {
			return captureResult("pcap", frames, "invalid", fmt.Sprintf("record_%d_length_out_of_bounds", frames+1))
		}
		if _, err := r.Discard(int(length)); err != nil {
			return captureResult("pcap", frames, "truncated", "partial_record_data")
		}
		frames++
	}
}

func countPcapng(r *bufio.Reader) sourceInventory {
	var frames int64
	var order binary.ByteOrder = binary.LittleEndian
	head := make([]byte, 12)
	for {
		if _, err := io.ReadFull(r, head[:8]); err != nil {
			if errors.Is(err, io.EOF) {
				return captureResult("pcapng", frames, "counted", "")
			}
			return captureResult("pcapng", frames, "truncated", "partial_block_header")
		}
		kind := binary.LittleEndian.Uint32(head[0:4])
		if kind == 0x0a0d0d0a {
			if _, err := io.ReadFull(r, head[8:12]); err != nil {
				return captureResult("pcapng", frames, "truncated", "partial_section_header")
			}
			switch binary.LittleEndian.Uint32(head[8:12]) {
			case 0x1a2b3c4d:
				order = binary.LittleEndian
			case 0x4d3c2b1a:
				order = binary.BigEndian
			default:
				return captureResult("pcapng", frames, "invalid", "bad_byte_order_magic")
			}
		} else {
			kind = order.Uint32(head[0:4])
		}
		length := order.Uint32(head[4:8])
		consumed := uint32(8)
		if kind == 0x0a0d0d0a {
			consumed = 12
		}
		if length < 12 || (kind == 0x0a0d0d0a && length < 28) || length%4 != 0 || length > maxCaptureRecord {
			return captureResult("pcapng", frames, "invalid", fmt.Sprintf("block_length_out_of_bounds_after_%d_frames", frames))
		}
		if _, err := r.Discard(int(length - consumed - 4)); err != nil {
			return captureResult("pcapng", frames, "truncated", "partial_block_body")
		}
		tail := make([]byte, 4)
		if _, err := io.ReadFull(r, tail); err != nil {
			return captureResult("pcapng", frames, "truncated", "partial_block_trailer")
		}
		if order.Uint32(tail) != length {
			return captureResult("pcapng", frames, "invalid", "block_trailer_mismatch")
		}
		// Enhanced (6), simple (3) and obsolete (2) packet blocks each carry one captured frame.
		if kind == 6 || kind == 3 || kind == 2 {
			frames++
		}
	}
}

func captureResult(format string, frames int64, status, reason string) sourceInventory {
	count := frames
	return sourceInventory{Version: inventoryVersion, Format: format, Unit: "frames", Count: &count, Status: status, Reason: reason, Basis: "capture container records counted from the stored bytes; protocol content and timestamps not parsed"}
}

func countCSV(r *bufio.Reader) sourceInventory {
	if bom, err := r.Peek(3); err == nil && string(bom) == "\xef\xbb\xbf" {
		_, _ = r.Discard(3)
	}
	reader := csv.NewReader(r)
	reader.ReuseRecord = true
	header, err := reader.Read()
	if err != nil {
		reason := "csv_header_unreadable"
		if errors.Is(err, io.EOF) {
			reason = "csv_empty"
		}
		return sourceInventory{Version: inventoryVersion, Format: "csv", Unit: "records", Status: "invalid", Reason: reason, Basis: csvBasis}
	}
	columns := len(header)
	var records int64
	for {
		_, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			count := records
			line := 0
			var parseErr *csv.ParseError
			if errors.As(err, &parseErr) {
				line = parseErr.Line
			}
			return sourceInventory{Version: inventoryVersion, Format: "csv", Unit: "records", Count: &count, Columns: &columns, Status: "invalid", Reason: fmt.Sprintf("csv_parse_error_line_%d", line), Basis: csvBasis}
		}
		records++
	}
	return sourceInventory{Version: inventoryVersion, Format: "csv", Unit: "records", Count: &records, Columns: &columns, Status: "counted", Basis: csvBasis}
}

const csvBasis = "data rows after one header row, counted from the stored bytes with RFC 4180 quoting; values, timestamps and column meaning not validated"
