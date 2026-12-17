package hybrid

import (
	"bufio"
	"encoding/binary"
	"os"
)

// A query uses at most one 16-byte rank word per 64 source rows, plus
// one page of hits. A smaller operator budget spills the rank directory
// to a private temporary file. No profiles or keys are written here.
const (
	DefaultBudget = 8 << 20
	MaxBudget     = 256 << 20 // reserve the rest of the 512 MiB ceiling for I/O and encoders
	wordSize      = 12
)

type workspace struct {
	memory []rankWord
	file   *os.File
	writer *bufio.Writer
	length int
}

func newWorkspace(dir string, budget, words int) (*workspace, error) {
	if budget <= 0 || budget > MaxBudget || words < 0 || words > (maxRows+63)/64+maxSources {
		return nil, ErrInvalid
	}
	if words <= budget/16 {
		return &workspace{memory: make([]rankWord, words)}, nil
	}
	f, err := os.CreateTemp(dir, "ranks-*")
	if err != nil {
		return nil, errUnavailable
	}
	return &workspace{file: f, writer: bufio.NewWriterSize(f, 32<<10)}, nil
}

func (w *workspace) append(v rankWord) error {
	if w.file == nil {
		w.memory[w.length] = v
	} else {
		var raw [wordSize]byte
		binary.LittleEndian.PutUint64(raw[:8], v.mask)
		binary.LittleEndian.PutUint32(raw[8:], v.before)
		if _, err := w.writer.Write(raw[:]); err != nil {
			return errUnavailable
		}
	}
	w.length++
	return nil
}

func (w *workspace) finish() error {
	if w.writer != nil && w.writer.Flush() != nil {
		return errUnavailable
	}
	return nil
}

func (w *workspace) get(i int) (rankWord, error) {
	if w.file == nil {
		return w.memory[i], nil
	}
	var raw [wordSize]byte
	if _, err := w.file.ReadAt(raw[:], int64(i*wordSize)); err != nil {
		return rankWord{}, errUnavailable
	}
	return rankWord{binary.LittleEndian.Uint64(raw[:8]), binary.LittleEndian.Uint32(raw[8:])}, nil
}

func (w *workspace) close() {
	if w.file != nil {
		w.file.Close()
		os.Remove(w.file.Name())
	}
}
