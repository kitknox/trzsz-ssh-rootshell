/*
MIT License

Copyright (c) 2023-2026 The Trzsz SSH Authors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package iosbridge

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHealthReporterOrder(t *testing.T) {
	var lost atomic.Bool
	var delivered []bool
	report := newHealthReporter(lost.Load, func(isLost bool) {
		time.Sleep(time.Duration(len(delivered)%3) * 100 * time.Microsecond)
		delivered = append(delivered, isLost)
	})
	for range 20 {
		var events sync.WaitGroup
		for i := range 21 {
			lost.Store(i%2 == 0)
			events.Go(report.changed)
		}
		events.Wait()
		if len(delivered) == 0 || !delivered[len(delivered)-1] {
			t.Fatal("the last report is not the final state")
		}
	}
	for i := 1; i < len(delivered); i++ {
		if delivered[i] == delivered[i-1] {
			t.Fatal("a state was reported twice in a row")
		}
	}
}
