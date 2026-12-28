// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"errors"
	"os"
	"runtime/pprof"
)

var stopProfilingQueue = []func() error{}

func openProfileFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // path is an explicit user-supplied CLI profile destination
}

func StartProfiling(cpuFile, memoryFile string) error {
	cpuF, err := openProfileFile(cpuFile)
	if err != nil {
		return err
	}

	if err := pprof.StartCPUProfile(cpuF); err != nil {
		return errors.Join(err, cpuF.Close())
	}

	memoryF, err := openProfileFile(memoryFile)
	if err != nil {
		pprof.StopCPUProfile()
		return errors.Join(err, cpuF.Close())
	}

	stopProfilingQueue = append(stopProfilingQueue,
		func() error {
			pprof.StopCPUProfile()
			return cpuF.Close()
		},
		func() error {
			return errors.Join(pprof.WriteHeapProfile(memoryF), memoryF.Close())
		},
	)

	return nil
}

func StopProfiling() error {
	queue := stopProfilingQueue
	stopProfilingQueue = nil

	var err error
	for _, f := range queue {
		if f != nil {
			err = errors.Join(err, f())
		}
	}

	return err
}
