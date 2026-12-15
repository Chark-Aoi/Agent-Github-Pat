//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	pCreateMutexW        = kernel32.NewProc("CreateMutexW")
	pWaitForSingleObject = kernel32.NewProc("WaitForSingleObject")
	pReleaseMutex        = kernel32.NewProc("ReleaseMutex")
	pCloseHandle         = kernel32.NewProc("CloseHandle")
)

const (
	waitObject0   = 0
	waitAbandoned = 0x80
	waitTimeout   = 0x102
)

// stateMutexName scopes a kernel object to one state directory. Production,
// arena and GHTB_STATE_DIR test runs therefore never wait on each other.
func stateMutexName(kind string) string {
	dir := strings.ToLower(filepath.Clean(stateDir()))
	sum := sha256.Sum256([]byte(dir))
	return `Local\ghgit-` + kind + `-` + hex.EncodeToString(sum[:8])
}

// acquireStateMutex serializes a short critical section across processes.
//
// WaitForSingleObject grants ownership to the calling OS thread, so the
// goroutine is pinned until ReleaseMutex has run. Without the pin, the runtime
// could resume it on another thread and the release would fail.
func acquireStateMutex(kind string, timeout time.Duration) (func(), error) {
	name, err := syscall.UTF16PtrFromString(stateMutexName(kind))
	if err != nil {
		return nil, err
	}
	h, _, callErr := pCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return nil, fmt.Errorf("CreateMutexW: %w", callErr)
	}
	runtime.LockOSThread()
	ms := timeout / time.Millisecond
	if ms < 0 {
		ms = 0
	}
	r, _, _ := pWaitForSingleObject.Call(h, uintptr(uint32(ms)))
	if r != waitObject0 && r != waitAbandoned {
		pCloseHandle.Call(h)
		runtime.UnlockOSThread()
		if r == waitTimeout {
			return nil, fmt.Errorf("%s", L("另一个 ghgit 进程仍在处理上一个请求", "another ghgit process is still handling an earlier request"))
		}
		return nil, fmt.Errorf("WaitForSingleObject: %d", r)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			pReleaseMutex.Call(h)
			pCloseHandle.Call(h)
			runtime.UnlockOSThread()
		})
	}, nil
}
