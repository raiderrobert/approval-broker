package core

/*
#cgo LDFLAGS: -framework CoreFoundation -framework IOKit
#include "session.h"
*/
import "C"

import (
	"fmt"

	"golang.org/x/sys/unix"
)

type State struct {
	Open   bool
	Locked bool
	ID     string
}

func ReadSession(uid int) State {
	var locked, user, session C.int
	if C.read_session(&locked, &user, &session) == 0 {
		return State{}
	}
	if locked != 0 {
		return State{Locked: true}
	}
	slept, err := unix.SysctlTimeval("kern.sleeptime")
	if err != nil || int(user) != uid {
		return State{}
	}
	woke, err := unix.SysctlTimeval("kern.waketime")
	if err != nil {
		return State{}
	}
	return State{Open: true, ID: fmt.Sprintf("%d/%d.%d/%d.%d", session, slept.Sec, slept.Usec, woke.Sec, woke.Usec)}
}
