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

import "sync"

// healthReporter turns tsshd's health events into an ordered sequence. Each event
// runs on its own goroutine, so they can overtake each other. All that counts is
// the state they find, and the last one always finds the final state.
type healthReporter struct {
	mu      sync.Mutex
	last    bool
	isLost  func() bool
	deliver func(isLost bool)
}

func newHealthReporter(isLost func() bool, deliver func(isLost bool)) *healthReporter {
	return &healthReporter{last: isLost(), isLost: isLost, deliver: deliver}
}

// changed delivers the current state unless it was delivered last. The next one
// waits until deliver has returned.
func (r *healthReporter) changed() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if lost := r.isLost(); lost != r.last {
		r.last = lost
		r.deliver(lost)
	}
}
