package main

import (
"os/exec"
"net/http"
)

func handleRequest(username string) {
// ❌ VULNERABLE: Variable passed directly to exec.Command
cmd := exec.Command("ls", username)
cmd.Run()

// ✅ SECURE: Hardcoded string literal
safeCmd := exec.Command("ls", "-l")
safeCmd.Run()
}
