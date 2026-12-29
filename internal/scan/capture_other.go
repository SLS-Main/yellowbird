//go:build !linux

package scan

import (
	"context"
	"log/slog"
	"sync"
)

func (*Detector) capture(context.Context, *slog.Logger, *sync.WaitGroup)     {}
func (*Detector) captureICMP(context.Context, *slog.Logger, *sync.WaitGroup) {}
