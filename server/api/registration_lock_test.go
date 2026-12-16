package api

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistrationLocksReclaimEntriesAndCancelWaiters(t *testing.T) {
	locks := newRegistrationSessionLocks()
	unlock, err := locks.LockContext(context.Background(), "device")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { _, err := locks.LockContext(ctx, "device"); result <- err }()
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter ignored cancellation: %v", err)
	}
	unlock()
	unlock()
	if len(locks.locks) != 0 || locks.users != 0 {
		t.Fatalf("session locks retained: entries=%d users=%d", len(locks.locks), locks.users)
	}
}

func TestRegistrationLockAdmissionIsBounded(t *testing.T) {
	locks := newRegistrationSessionLocks()
	releases := make([]func(), 0, maxRegistrationSessionUsers)
	for i := 0; i < maxRegistrationSessionUsers; i++ {
		unlock, err := locks.LockContext(context.Background(), fmt.Sprint(i))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, unlock)
	}
	if _, err := locks.LockContext(context.Background(), "overflow"); !errors.Is(err, errRegistrationSessionCapacity) {
		t.Fatalf("unbounded admission: %v", err)
	}
	for _, unlock := range releases {
		unlock()
	}
	if len(locks.locks) != 0 || locks.users != 0 {
		t.Fatal("released registration entries were not reclaimed")
	}
}

func TestRegistrationLockRemainsExclusiveAcrossRetirement(t *testing.T) {
	locks := newRegistrationSessionLocks()
	var active atomic.Int64
	var violated atomic.Bool
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 100 {
				unlock, err := locks.LockContext(context.Background(), "same-device")
				if errors.Is(err, errRegistrationSessionDeviceBusy) {
					// Queue pressure is a valid answer for a repeat caller; this
					// test only asserts exclusivity of the admitted work.
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				if active.Add(1) != 1 {
					violated.Store(true)
				}
				active.Add(-1)
				unlock()
			}
		})
	}
	workers.Wait()
	if violated.Load() || len(locks.locks) != 0 {
		t.Fatal("entry retirement broke exclusive ownership or leaked a lock")
	}
}

// awaitRegistrationQueueFull blocks until deviceID has exactly its per-device
// reference budget holding or waiting on the session lock.
func awaitRegistrationQueueFull(t *testing.T, locks *deviceRegistrationSessionLocks, deviceID string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		locks.mu.Lock()
		entry := locks.locks[deviceID]
		full := entry != nil && entry.refs == maxRegistrationSessionRefsPerDevice
		locks.mu.Unlock()
		if full {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("queued work for %q never reached the per-device bound", deviceID)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRegistrationLockRejectsOnlyTheFloodingDevice(t *testing.T) {
	locks := newRegistrationSessionLocks()
	holderUnlock, err := locks.LockContext(context.Background(), "flood")
	if err != nil {
		t.Fatal(err)
	}
	defer holderUnlock()
	var waiters sync.WaitGroup
	for queued := 1; queued < maxRegistrationSessionRefsPerDevice; queued++ {
		waiters.Go(func() {
			unlock, err := locks.LockContext(context.Background(), "flood")
			if err != nil {
				t.Error(err)
				return
			}
			// The queue only needs to be full while the holder is running, so
			// each admitted waiter releases immediately and never blocks the
			// next one.
			unlock()
		})
	}
	awaitRegistrationQueueFull(t, locks, "flood")
	if _, err := locks.LockContext(context.Background(), "flood"); !errors.Is(err, errRegistrationSessionDeviceBusy) {
		t.Fatalf("flooding device kept admitting work past its bound: %v", err)
	}
	quietUnlock, err := locks.LockContext(context.Background(), "quiet")
	if err != nil {
		t.Fatalf("a healthy device was starved by another device's backlog: %v", err)
	}
	quietUnlock()
	holderUnlock()
	waiters.Wait()
	if len(locks.locks) != 0 || locks.users != 0 {
		t.Fatalf("registration bound leaked entries: entries=%d users=%d", len(locks.locks), locks.users)
	}
}

