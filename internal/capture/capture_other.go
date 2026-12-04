//go:build !linux

package capture

import (
	"context"
	"errors"
)

// Source is only implemented on Linux.
type Source struct{}

// Open always fails on non-Linux platforms.
func Open() (*Source, error) { return nil, errors.New("capture is only supported on Linux") }

func (s *Source) Close() error                              { return nil }
func (s *Source) InterfaceName(int) string                  { return "" }
func (s *Source) Run(ctx context.Context, t *Tracker) error { return errors.New("unsupported") }
