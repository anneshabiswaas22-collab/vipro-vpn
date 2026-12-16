package fleet

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/tetratelabs/wazero"
)

// fleet_v1(phase, router, allowLAN) -> deny (0), keep (1), remove LAN (2).
// The only capabilities in the worker are three bits and a restrictive vote.
// The fixed module envelope admits one straight-line function with no imports,
// memory, tables, extra locals, globals, calls, loops or start section.
var header = []byte{
	0, 'a', 's', 'm', 1, 0, 0, 0,
	1, 8, 1, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f, // type
	3, 2, 1, 0, // function
	7, 12, 1, 8, 'f', 'l', 'e', 'e', 't', '_', 'v', '1', 0, 0, // export
	10, // code
}

const maxCode = 96

// HookModule assembles the fleet_v1 ABI around a bounded WebAssembly i32
// expression. The SDK takes only the expression, without the final end.
func HookModule(expr []byte) ([]byte, error) {
	n := len(expr)
	if n == 0 || n > maxCode {
		return nil, errors.New("invalid hook size")
	}
	module := append([]byte(nil), header...)
	module = append(module, byte(n+4), 1, byte(n+2), 0)
	module = append(module, expr...)
	module = append(module, 0x0b)
	if !validModule(module) {
		return nil, errors.New("invalid hook expression")
	}
	return module, nil
}

// Reject over-budget programs before compilation. For these opcodes each
// byte executes at most once and the operand stack is bounded by maxCode.
func validModule(m []byte) bool {
	if !bytes.HasPrefix(m, header) {
		return false
	}
	b := m[len(header):]
	n := len(b) - 5
	if n < 1 || n > maxCode || b[0] != byte(n+4) || b[1] != 1 || b[2] != byte(n+2) || b[3] != 0 || b[len(b)-1] != 0x0b {
		return false
	}
	code := b[4 : len(b)-1]
	depth := 0
	for len(code) > 0 {
		op := code[0]
		code = code[1:]
		switch op {
		case 0x20, 0x41: // local.get 0..2, i32.const 0..2
			if len(code) == 0 || code[0] > 2 {
				return false
			}
			code = code[1:]
			depth++
		case 0x45: // i32.eqz
		case 0x46, 0x47, 0x71, 0x72, 0x73: // eq, ne, and, or, xor
			depth--
		case 0x1b: // select
			depth -= 2
		default:
			return false
		}
		if depth < 1 {
			return false
		}
	}
	return depth == 1
}

var errHook = errors.New("fleet hook failed")

// RunWorker evaluates one binary IPC request in a disposable child. The
// static instruction and memory bounds also apply during CPU contention.
func RunWorker(in io.Reader, out io.Writer) error {
	b, err := io.ReadAll(io.LimitReader(in, int64(len(header)+maxCode+8)))
	if err != nil || len(b) < 3 || b[0] > 1 || b[1] > 1 || !validModule(b[2:]) {
		return errHook
	}
	// Loading this fixed envelope runs no guest code. Charge only the
	// lifecycle calls to the guest budget, not process or interpreter setup.
	host := context.Background()
	runtime := wazero.NewRuntimeWithConfig(host, wazero.NewRuntimeConfigInterpreter().
		WithMemoryLimitPages(1).WithDebugInfoEnabled(false).WithCloseOnContextDone(true))
	defer runtime.Close(host)
	mod, err := runtime.Instantiate(host, b[2:])
	if err != nil {
		return errHook
	}
	ctx, cancel := context.WithTimeout(host, 4*time.Millisecond)
	defer cancel()
	vote := byte(1)
	for phase := uint64(0); phase < 2; phase++ {
		ret, err := mod.ExportedFunction("fleet_v1").Call(ctx, phase, uint64(b[0]), uint64(b[1]))
		if err != nil || ctx.Err() != nil || ret[0] > 2 {
			return errHook
		}
		if ret[0] == 0 {
			vote = 0
			break
		}
		if ret[0] == 2 {
			vote = 2
			b[1] = 0
		}
	}
	_, err = out.Write([]byte{vote})
	return err
}

type Hook func(ctx context.Context, module []byte, router, lan bool) (byte, error)

// ProcessHook re-executes the controller in worker mode. No shell, inherited
// environment, secrets, file descriptors or request-selected executable.
func ProcessHook(executable string) Hook {
	return func(ctx context.Context, module []byte, router, lan bool) (byte, error) {
		cmd := exec.CommandContext(ctx, executable, "hook-v1")
		cmd.Env = []string{"GOMAXPROCS=1"}
		var flags [2]byte
		if router {
			flags[0] = 1
		}
		if lan {
			flags[1] = 1
		}
		cmd.Stdin = io.MultiReader(bytes.NewReader(flags[:]), bytes.NewReader(module))
		b, err := cmd.Output()
		if err != nil || len(b) != 1 || b[0] > 2 {
			return 0, errHook
		}
		return b[0], nil
	}
}
