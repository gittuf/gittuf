// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cleanupProfiling() {
	pprof.StopCPUProfile()
	stopProfilingQueue = nil
}

func TestProfiling(t *testing.T) {
	t.Cleanup(cleanupProfiling)

	t.Run("stop profiling without active profiling", func(t *testing.T) {
		cleanupProfiling()

		err := StopProfiling()
		assert.NoError(t, err)
	})

	t.Run("invalid cpu profile path", func(t *testing.T) {
		cleanupProfiling()

		err := StartProfiling("/nonexistent/directory/cpu.pprof", "")
		assert.Error(t, err)
	})

	t.Run("cpu profile already active error", func(t *testing.T) {
		cleanupProfiling()

		tmpDir := t.TempDir()
		cpuFile1 := filepath.Join(tmpDir, "cpu1.pprof")
		cpuFile2 := filepath.Join(tmpDir, "cpu2.pprof")
		memFile := filepath.Join(tmpDir, "mem.pprof")

		err := StartProfiling(cpuFile1, memFile)
		assert.NoError(t, err)

		err = StartProfiling(cpuFile2, memFile)
		assert.Error(t, err)
		require.NoError(t, os.Remove(cpuFile2))

		_ = StopProfiling()
		cleanupProfiling()
	})

	t.Run("invalid memory profile path cleans up cpu profiler", func(t *testing.T) {
		cleanupProfiling()

		tmpDir := t.TempDir()
		cpuFile := filepath.Join(tmpDir, "cpu.pprof")

		err := StartProfiling(cpuFile, "/nonexistent/directory/mem.pprof")
		assert.Error(t, err)
		assert.Empty(t, stopProfilingQueue)

		// Verify CPU profiling was stopped so a subsequent StartProfiling succeeds
		// without requiring callers to invoke StopProfiling after a failed start.
		validCPU := filepath.Join(tmpDir, "cpu-valid.pprof")
		validMem := filepath.Join(tmpDir, "mem-valid.pprof")
		require.NoError(t, StartProfiling(validCPU, validMem))
		assert.NoError(t, StopProfiling())
		cleanupProfiling()
	})

	t.Run("stop profiling with queue error", func(t *testing.T) {
		cleanupProfiling()

		stopProfilingQueue = []func() error{
			func() error {
				return errors.New("simulated queue error")
			},
		}

		err := StopProfiling()
		assert.ErrorContains(t, err, "simulated queue error")

		cleanupProfiling()
	})

	t.Run("runs all cleanup callbacks and retains their errors", func(t *testing.T) {
		cleanupProfiling()

		firstErr := errors.New("first cleanup failed")
		secondErr := errors.New("second cleanup failed")
		var calls []int
		stopProfilingQueue = []func() error{
			func() error { calls = append(calls, 1); return firstErr },
			nil,
			func() error { calls = append(calls, 2); return nil },
			func() error { calls = append(calls, 3); return secondErr },
		}

		err := StopProfiling()
		assert.Equal(t, []int{1, 2, 3}, calls)
		assert.ErrorIs(t, err, firstErr)
		assert.ErrorIs(t, err, secondErr)
		assert.Empty(t, stopProfilingQueue)
		assert.NoError(t, StopProfiling())
		assert.Equal(t, []int{1, 2, 3}, calls)
	})

	t.Run("successful cleanup callbacks run only once", func(t *testing.T) {
		cleanupProfiling()

		calls := 0
		stopProfilingQueue = []func() error{
			func() error { calls++; return nil },
		}

		assert.NoError(t, StopProfiling())
		assert.NoError(t, StopProfiling())
		assert.Equal(t, 1, calls)
		assert.Empty(t, stopProfilingQueue)
	})

	t.Run("successful profiling start and stop", func(t *testing.T) {
		cleanupProfiling()

		tmpDir := t.TempDir()
		cpuFile := filepath.Join(tmpDir, "cpu.pprof")
		memFile := filepath.Join(tmpDir, "mem.pprof")

		err := StartProfiling(cpuFile, memFile)
		assert.NoError(t, err)

		err = StopProfiling()
		assert.NoError(t, err)
		assert.NoError(t, StopProfiling())

		assert.FileExists(t, cpuFile)
		assert.FileExists(t, memFile)

		if runtime.GOOS != "windows" {
			cpuInfo, err := os.Stat(cpuFile)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), cpuInfo.Mode().Perm())

			memInfo, err := os.Stat(memFile)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), memInfo.Mode().Perm())
		}

		cleanupProfiling()
	})
}
