//go:build !linux && !darwin

package main

import (
	"context"
	"errors"
	"syscall"
)

func startCapture(context.Context, string, string, syscall.RawConn) (func(*hop), error) {
	return nil, errors.New("packet capture requires macOS or Linux, TLS records remain available")
}
