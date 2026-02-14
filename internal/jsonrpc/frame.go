package jsonrpc

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

type Frame struct {
	Payload       []byte
	ContentLength bool
}

type FrameReader struct {
	reader *bufio.Reader
}

type FrameWriter struct {
	writer io.Writer
	mu     sync.Mutex
}

func NewFrameReader(r io.Reader) *FrameReader {
	return &FrameReader{reader: bufio.NewReader(r)}
}

func NewFrameWriter(w io.Writer) *FrameWriter {
	return &FrameWriter{writer: w}
}

func (r *FrameReader) ReadFrame() (Frame, error) {
	line, err := r.reader.ReadBytes('\n')
	if err != nil {
		if err == io.EOF && len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				return Frame{}, io.EOF
			}
			return Frame{Payload: append([]byte(nil), trimmed...), ContentLength: false}, nil
		}
		return Frame{}, err
	}

	trimmedLine := strings.TrimSpace(string(line))
	if strings.HasPrefix(strings.ToLower(trimmedLine), "content-length:") {
		lengthValue := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(trimmedLine), "content-length:"))
		size, err := strconv.Atoi(lengthValue)
		if err != nil {
			return Frame{}, fmt.Errorf("invalid content-length value %q: %w", lengthValue, err)
		}

		for {
			headerLine, err := r.reader.ReadBytes('\n')
			if err != nil {
				return Frame{}, err
			}
			if bytes.Equal(bytes.TrimSpace(headerLine), []byte{}) {
				break
			}
		}

		payload := make([]byte, size)
		if _, err := io.ReadFull(r.reader, payload); err != nil {
			return Frame{}, err
		}

		return Frame{Payload: payload, ContentLength: true}, nil
	}

	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return r.ReadFrame()
	}

	return Frame{Payload: append([]byte(nil), trimmed...), ContentLength: false}, nil
}

func (w *FrameWriter) WriteFrame(payload []byte, contentLength bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if contentLength {
		if _, err := fmt.Fprintf(w.writer, "Content-Length: %d\r\n\r\n", len(payload)); err != nil {
			return err
		}
		_, err := w.writer.Write(payload)
		return err
	}

	if _, err := w.writer.Write(payload); err != nil {
		return err
	}
	_, err := w.writer.Write([]byte("\n"))
	return err
}
