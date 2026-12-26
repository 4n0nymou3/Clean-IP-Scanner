package main

import (
	"fmt"
	"os"
	"sync"

	"github.com/fatih/color"
)

type scanPhase int

const (
	phasePing scanPhase = iota
	phaseSpeed
	phaseFinished
)

type interruptAction int

const (
	interruptStopPing interruptAction = iota
	interruptStopSpeed
	interruptAfterFinish
)

type interruptController struct {
	mu        sync.Mutex
	phase     scanPhase
	stopPing  chan struct{}
	stopSpeed chan struct{}
	release   func()
	second    string
}

func newInterruptController(release func()) *interruptController {
	return &interruptController{
		stopPing:  make(chan struct{}),
		stopSpeed: make(chan struct{}),
		release:   release,
		second:    "speed test",
	}
}

func (c *interruptController) setSecondPhaseName(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.second = name
}

func (c *interruptController) secondPhaseName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.second
}

func (c *interruptController) pingStop() <-chan struct{} {
	return c.stopPing
}

func (c *interruptController) speedStop() <-chan struct{} {
	return c.stopSpeed
}

func closeOnce(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func (c *interruptController) handleSignal() interruptAction {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.phase {
	case phasePing:
		closeOnce(c.stopPing)
		return interruptStopPing
	case phaseSpeed:
		closeOnce(c.stopSpeed)
		return interruptStopSpeed
	default:
		return interruptAfterFinish
	}
}

func (c *interruptController) beginSpeed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phase = phaseSpeed
	select {
	case <-c.stopPing:
		return true
	default:
		return false
	}
}

func (c *interruptController) finish() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phase = phaseFinished
}

func (c *interruptController) currentPhase() scanPhase {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.phase
}

func startInterruptHandling(signals <-chan os.Signal, release func(), resumeInSpeed bool) *interruptController {
	c := newInterruptController(release)
	if resumeInSpeed {
		c.beginSpeed()
	}
	go c.listen(signals)
	return c
}

func (c *interruptController) listen(signals <-chan os.Signal) {
	for range signals {
		fmt.Println()
		switch c.handleSignal() {
		case interruptStopPing:
			color.New(color.FgYellow, color.Bold).Println("Interrupt received. Stopping ping phase and proceeding to " + c.secondPhaseName() + " with IPs found so far...")
		case interruptStopSpeed:
			color.New(color.FgYellow, color.Bold).Println("Interrupt received. Stopping " + c.secondPhaseName() + " and collecting results...")
			c.release()
			return
		default:
			color.New(color.FgYellow, color.Bold).Println("The search has already finished. Saving results...")
		}
	}
}