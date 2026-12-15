//go:build windows

package main

import (
	"fmt"
	"os"
	"time"
)

// gateToken registers one pending task, offers the clipboard bait and waits for
// the approval key to be injected into a text input. The shortcut no longer
// releases the token: it only injects the key. A separate ghgit -k command must
// verify the key and release the task.
func gateToken(summary, taskName string) (token string, ok bool) {
	if locked, _ := isLocked(); locked {
		return "", false
	}
	task, key, err := createPendingTask(taskName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghgit: %v\n", err)
		return "", false
	}
	decoy, offered := offerDecoy(summary)
	if !offered {
		removePendingTask(task.ID)
		return "", false
	}
	done := false
	defer func() {
		if !done {
			removePendingTask(task.ID)
			clearClipboardIfIdle(decoy)
		}
	}()

	printGatePrompt(task)

	if !pollHotkey(hotkeyHash(), approvalHotkeyWait) {
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 任务 %s 等待快捷键超时，已注销。\n", "ghgit: task %s timed out waiting for the shortcut and is cancelled.\n", task.Name))
		return "", false
	}
	if locked, _ := isLocked(); locked {
		return "", false
	}
	injected, noInput := injectApprovalKey(task, key)
	if !injected {
		if noInput {
			fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 快捷键按下时没有选中输入框，任务 %s 和本次真假密钥已注销。\n", "ghgit: no text input was focused when the shortcut was pressed; task %s and this round's fake and approval keys are cancelled.\n", task.Name))
			retireDecoy(decoy)
			if current := readClipboard(); current == decoy {
				_ = setClipboard("")
			}
		} else {
			fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 审批密钥注入失败，任务 %s 已注销。\n", "ghgit: could not inject the approval key; task %s is cancelled.\n", task.Name))
		}
		return "", false
	}
	if err := markTaskInjected(task.ID); err != nil {
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 无法登记已注入的审批密钥：%v\n", "ghgit: could not record the injected approval key: %v\n", err))
		return "", false
	}
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 已将审批密钥注入当前输入框（任务 %s，仅一次）。在密钥里插入任意一个字符后，运行 ghgit -k <插入后的结果>，%d 秒内放行。\n", "ghgit: approval key injected into the focused input (task %s, once only). Insert any one character into it and run ghgit -k <result> within %d seconds to release.\n", task.Name, int(approvalReleaseWait/time.Second)))

	deadline := time.Now().Add(approvalReleaseWait)
	for time.Now().Before(deadline) {
		if taskReleased(task.ID) {
			if verifyApprovalRelease(task.ID, key) {
				done = true
				clearClipboardIfIdle(decoy)
				fmt.Fprintln(os.Stderr, L("ghgit: 已放行，仅限本次命令。", "ghgit: released for this command only."))
				return currentTokenAfterGate()
			}
			tripLock(L("审批凭据无效", "invalid approval proof"))
			return "", false
		}
		if !taskPresent(task.ID) {
			fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 任务 %s 已被取消。\n", "ghgit: task %s was cancelled.\n", task.Name))
			return "", false
		}
		time.Sleep(25 * time.Millisecond)
	}
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 任务 %s 等待 ghgit -k 超时，已注销。\n", "ghgit: task %s timed out waiting for ghgit -k and is cancelled.\n", task.Name))
	return "", false
}

func printGatePrompt(task *pendingTask) {
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 任务 %s 已登记。\n", "ghgit: task %s registered.\n", task.Name))
	fmt.Fprintln(os.Stderr, L("ghgit: 请先点击一个文本输入框，再按审批快捷键；快捷键按下时若没有输入框，本次真假密钥和任务会立即注销。", "ghgit: click into a text input first, then press the approval shortcut; if no input is focused at that moment, this round's fake and approval keys and the task are cancelled immediately."))
	fmt.Fprintln(os.Stderr, L("ghgit: 快捷键只把审批密钥注入当前输入框，且只注入一次；拿到后把密钥任意插入一个字符，再运行 ghgit -k <结果> 放行。", "ghgit: the shortcut only injects the approval key into the focused input, once; after reading it, insert one character anywhere and run ghgit -k <result> to release."))
}

// injectApprovalKey makes the focus decision once for all tasks in this press
// and serializes the actual typing so keys from several gates cannot interleave.
// noInput is true only when the shared decision is that no text input had focus.
func injectApprovalKey(task *pendingTask, key string) (injected, noInput bool) {
	release, err := acquireStateMutex("inject", 30*time.Second)
	if err != nil {
		return false, false
	}
	defer release()
	created := parseTaskTime(task.CreatedAt)
	targetPid, targetTid, hasTarget := approvalInputTarget()
	input, decided := readApprovalDecision(created)
	if !decided {
		input = hasTarget
		_ = writeApprovalDecision(input)
		if !input {
			return false, true
		}
	} else if !input {
		return false, true
	}
	if !waitForApprovalChordRelease(3 * time.Second) {
		return false, false
	}
	text := "[" + task.Name + "] " + key + " | "
	if hasTarget {
		pid, tid, ok := foregroundWindowInfo()
		if !ok || pid != targetPid || tid != targetTid {
			return false, false
		}
		sent, total := sendApprovalUnicode(text)
		if total > 0 && sent == total {
			return true, false
		}
		if sent > 0 {
			// Some keyboard events were taken but not all. Sending the rest
			// through WM_CHAR could put a partial second copy in the input.
			return false, false
		}
	}
	hwnd, focused := focusedTextInput()
	if !focused {
		return false, false
	}
	if err := injectApprovalText(hwnd, text); err != nil {
		return false, false
	}
	return true, false
}

// clearClipboardIfIdle only removes the bait when no other pending task still
// needs it. It intentionally does not restore an earlier clipboard value:
// multiple concurrent gates cannot agree on which earlier value is the right
// one, and leaving the bait behind would keep a live trap on the clipboard.
func clearClipboardIfIdle(decoy string) {
	if decoy == "" || hasPendingTasks() {
		return
	}
	if current := readClipboard(); current == decoy {
		_ = setClipboard("")
	}
}

func currentTokenAfterGate() (string, bool) {
	if locked, _ := isLocked(); locked {
		return "", false
	}
	tok, err := currentToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ghgit: %v\n", err)
		return "", false
	}
	return tok, true
}
