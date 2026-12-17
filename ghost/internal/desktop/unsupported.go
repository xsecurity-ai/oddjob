//go:build !linux

// Package desktop provides the native browser recording interface, which requires Linux.
package desktop

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("native browser recording requires a Linux Ghost with Xvfb, x11vnc and bubblewrap")

type Options struct {
	Browser         string
	Width, Height   int
	Prefix          []string
	AllowInvalidTLS bool
}

type Session struct{}

func Start(context.Context, Options, string) (*Session, error) { return nil, errUnsupported }
func SelfCheck(context.Context, string, []string) []string     { return []string{errUnsupported.Error()} }
func (*Session) Open() error                                   { return errUnsupported }
func (*Session) ToV([]byte) error                              { return errUnsupported }
func (*Session) Trace() <-chan []byte                          { return nil }
func (*Session) Done() <-chan struct{}                         { return nil }
func (*Session) SayError(string)                               {}
func (*Session) Finish()                                       {}
func (*Session) Close()                                        {}
