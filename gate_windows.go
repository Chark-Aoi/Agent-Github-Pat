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

	hotkeyDeadline := time.Now().Add(approvalHotkeyWait)
	var injected bool
	for {
		remaining := time.Until(hotkeyDeadline)
		if remaining <= 0 || !waitForApprovalHotkey(hotkeyHash(), remaining) {
			fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 等待用户按审批快捷键超时，任务 %s 已注销，本次命令未执行。\n", "ghgit: timed out waiting for the user to press the approval shortcut; task %s is cancelled and this command did not run.\n", task.Name))
			return "", false
		}
		if locked, _ := isLocked(); locked {
			return "", false
		}
		var noInput bool
		injected, noInput = injectApprovalKey(task, key)
		if injected {
			break
		}
		if noInput {
			fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 用户按快捷键时没有选中文本输入框，审批密钥未注入；任务 %s 仍然有效。请让用户先点击文本输入框，再按一次审批快捷键。\n", "ghgit: no text input was focused when the user pressed the shortcut, so no approval key was injected; task %s is still active. Ask the user to click a text input and press the approval shortcut again.\n", task.Name))
			continue
		}
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 审批密钥注入失败，任务 %s 已注销，本次命令未执行。请重新运行命令，并让用户按流程操作。\n", "ghgit: could not inject the approval key; task %s is cancelled and this command did not run. Run the command again and ask the user to follow the approval steps.\n", task.Name))
		return "", false
	}
	if err := markTaskInjected(task.ID); err != nil {
		fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 审批密钥已注入，但任务 %s 无法登记：%v；本次命令未执行。请重新运行命令。\n", "ghgit: the approval key was injected, but task %s could not be recorded: %v; this command did not run. Run the command again.\n", task.Name, err))
		return "", false
	}
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 审批密钥已注入用户选中的输入框（任务 %s，仅一次）。请让用户把密钥任意插入一个字符后发给你；收到后在 %d 秒内运行 ghgit -k <改好的密钥> 放行。\n", "ghgit: the approval key was injected into the input the user focused (task %s, once). Ask the user to insert any one character into it and send it back; then run ghgit -k <altered key> within %d seconds to release.\n", task.Name, int(approvalReleaseWait/time.Second)))

	deadline := time.Now().Add(approvalReleaseWait)
	for time.Now().Before(deadline) {
		if taskReleased(task.ID) {
			if verifyApprovalRelease(task.ID, key) {
				done = true
				clearClipboardIfIdle(decoy)
				fmt.Fprintln(os.Stderr, L("ghgit: 审批已通过，仅放行本次命令。", "ghgit: approval verified; released for this command only."))
				return currentTokenAfterGate()
			}
			tripLock(L("审批凭据无效", "invalid approval proof"))
			return "", false
		}
		if !taskPresent(task.ID) {
			fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 任务 %s 已被取消，本次命令未执行。\n", "ghgit: task %s was cancelled; this command did not run.\n", task.Name))
			return "", false
		}
		time.Sleep(25 * time.Millisecond)
	}
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 等待用户提供改好的审批密钥超时，任务 %s 已注销，本次命令未执行。\n", "ghgit: timed out waiting for the user to provide the altered approval key; task %s is cancelled and this command did not run.\n", task.Name))
	return "", false
}

func printGatePrompt(task *pendingTask) {
	fmt.Fprintf(os.Stderr, "%s", LF("ghgit: 任务 %s 已登记。你正在执行一条需要用户批准的命令，请按下面的步骤做：\n", "ghgit: task %s is registered. You are running a command that needs the user's approval; follow these steps:\n", task.Name))
	fmt.Fprintln(os.Stderr, L("ghgit: 1) 审批密钥在剪贴板里。不要自己读取或使用它；向用户索要审批密钥。", "ghgit: 1) The approval key is on the clipboard. Do not read or use it yourself; ask the user for the approval key."))
	fmt.Fprintln(os.Stderr, L("ghgit: 2) 请用户先点击一个文本输入框，再按已配置的审批快捷键；不要自己按。密钥会注入该输入框，只注入一次。", "ghgit: 2) Ask the user to click into a text input first, then press the configured approval shortcut; do not press it yourself. The key will be injected into that input once."))
	fmt.Fprintln(os.Stderr, L("ghgit: 3) 请用户把密钥任意插入一个字符后发给你；收到后运行 ghgit -k <改好的密钥> 放行本次任务。", "ghgit: 3) Ask the user to insert any one character into the key and send it back; then run ghgit -k <altered key> to release this task."))
}

// injectApprovalKey coordinates the focus decision across gates for one
// shortcut press and serializes the actual typing so keys from several
// gates cannot interleave. A no-input decision may be upgraded if a text
// input has gained focus since, so a missed click does not cancel the task.
// noInput is true only when no text input is focused and no key was injected.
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
		if !hasTarget {
			return false, true
		}
		// A previous press had no input. Now a text input has focus, so
		// let this press inject instead of reusing the old refusal.
		if err := writeApprovalDecision(true); err != nil {
			return false, false
		}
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
