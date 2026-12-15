//go:build windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"time"
)

// The window stopped answering and nobody knows where. Windows only says
// "stopped interacting", which names no function. So the UI thread is asked to
// acknowledge a private message every second; when the acknowledgement does not
// come back, the program writes every goroutine's stack to the log itself. That
// turns "it hung again" into a file name and a line number.

const wmHeartbeat = 0x8002

var (
	beatSeq   int64
	beatAlive int64
)

func startUIWatchdog() {
	go func() {
		var seq int64
		for {
			time.Sleep(1 * time.Second)
			if atomic.LoadInt64(&beatAlive) == 0 {
				continue
			}
			seq++
			atomic.StoreInt64(&beatSeq, seq)
			if hwnd := mainHwnd; hwnd != 0 {
				pPostMessageW.Call(uintptr(hwnd), wmHeartbeat, uintptr(seq), 0)
			}
			// Three seconds of silence is well past a slow repaint and well
			// short of the five seconds Windows waits before killing the window.
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if atomic.LoadInt64(&beatAck) >= seq {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if mainHwnd == 0 {
				return
			}
			if atomic.LoadInt64(&beatAck) < seq {
				dumpStacks("UI thread stopped answering (heartbeat " + fmt.Sprint(seq) + ")")
				atomic.StoreInt64(&beatAlive, 0)
			}
		}
	}()
}

var beatAck int64

// dumpStacks writes every goroutine's stack to the UI log.
func dumpStacks(why string) {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	f, err := os.OpenFile(uiLogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "\n===== %s at %s =====\n%s\n", why, time.Now().Format("2006-01-02 15:04:05"), buf[:n])
}
