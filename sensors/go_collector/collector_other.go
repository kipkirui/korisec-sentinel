//go:build !linux

package main

import "errors"

// newCollector reports that flow collection requires Linux (uses /proc/net
// or eBPF, neither available on other platforms).
func newCollector(mode string) (Collector, error) {
	return nil, errors.New("flow collector requires Linux (uses /proc/net or eBPF)")
}
