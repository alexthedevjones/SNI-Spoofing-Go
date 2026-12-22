//go:build windows

package spawn

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// guiEventHandle stays open for the GUI process lifetime. SignalGUIExit sets it
// so the elevated helper can shut down without relying on TCP or parent PID.
var guiEventHandle windows.Handle

// CreateGUIEvent creates a manual-reset event the GUI holds until exit.
func CreateGUIEvent() (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	name := fmt.Sprintf("Local\\SNI-Spoofing-GUI-%d-%s", os.Getpid(), hex.EncodeToString(rnd[:]))
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateEvent(nil, 1, 0, ptr)
	if err != nil {
		return "", err
	}
	guiEventHandle = h
	return name, nil
}

// SignalGUIExit wakes helpers waiting on the GUI shutdown event.
func SignalGUIExit() {
	if guiEventHandle == 0 {
		return
	}
	_ = windows.SetEvent(guiEventHandle)
}
