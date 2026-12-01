package clock_test

import (
	"sync"
	"testing"
	"time"

	"github.com/andynghi/betx-kit/clock"
)

func TestSystemClock(t *testing.T) {
	c := clock.NewSystem()

	now := c.Now()
	if now.Location() != time.UTC {
		t.Fatalf("expected UTC location, got %v", now.Location())
	}

	past := now.Add(-50 * time.Millisecond)
	if elapsed := c.Since(past); elapsed < 50*time.Millisecond {
		t.Fatalf("expected Since >= 50ms, got %v", elapsed)
	}

	select {
	case fired := <-c.After(0):
		if fired.Location() != time.UTC {
			t.Fatalf("expected UTC from After(0), got %v", fired.Location())
		}
	case <-time.After(time.Second):
		t.Fatal("After(0) did not fire immediately")
	}

	select {
	case fired := <-c.After(15 * time.Millisecond):
		if fired.Location() != time.UTC {
			t.Fatalf("expected UTC from After, got %v", fired.Location())
		}
	case <-time.After(time.Second):
		t.Fatal("After(15ms) did not fire")
	}
}

func TestFakeClock_NowSinceAdvanceSet(t *testing.T) {
	loc := time.FixedZone("SGT", 8*3600)
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, loc)
	f := clock.NewFake(start)

	if got := f.Now(); !got.Equal(start) || got.Location() != time.UTC {
		t.Fatalf("Now() = %v (%v), want %v UTC", got, got.Location(), start.UTC())
	}

	f.Advance(10 * time.Second)
	if got := f.Since(start); got != 10*time.Second {
		t.Fatalf("Since() = %v, want 10s", got)
	}

	target := time.Date(2026, 6, 1, 15, 0, 0, 0, loc)
	f.Set(target)
	if got := f.Now(); !got.Equal(target) || got.Location() != time.UTC {
		t.Fatalf("after Set(), Now() = %v (%v), want %v UTC", got, got.Location(), target.UTC())
	}
}

func TestFakeClock_AfterWaiters(t *testing.T) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f := clock.NewFake(start)

	immediate := f.After(0)
	select {
	case got := <-immediate:
		if !got.Equal(start) {
			t.Fatalf("After(0) = %v, want %v", got, start)
		}
	default:
		t.Fatal("After(0) should be ready immediately")
	}

	negative := f.After(-time.Second)
	select {
	case got := <-negative:
		if !got.Equal(start) {
			t.Fatalf("After(-1s) = %v, want %v", got, start)
		}
	default:
		t.Fatal("After(-1s) should be ready immediately")
	}

	ch5 := f.After(5 * time.Second)
	ch10 := f.After(10 * time.Second)
	ch20 := f.After(20 * time.Second)

	f.Advance(4 * time.Second)
	select {
	case got := <-ch5:
		t.Fatalf("ch5 fired early at %v", got)
	default:
	}

	f.Advance(6 * time.Second)
	wantAt10 := start.Add(10 * time.Second)

	for name, ch := range map[string]<-chan time.Time{"ch5": ch5, "ch10": ch10} {
		select {
		case got := <-ch:
			if !got.Equal(wantAt10) {
				t.Fatalf("%s fired at %v, want %v", name, got, wantAt10)
			}
		default:
			t.Fatalf("%s did not fire", name)
		}
	}

	select {
	case got := <-ch20:
		t.Fatalf("ch20 fired early at %v", got)
	default:
	}

	wantAt25 := start.Add(25 * time.Second)
	f.Set(wantAt25)
	select {
	case got := <-ch20:
		if !got.Equal(wantAt25) {
			t.Fatalf("ch20 fired at %v, want %v", got, wantAt25)
		}
	default:
		t.Fatal("ch20 did not fire on Set")
	}
}

func TestFakeClock_ConcurrentAccess(t *testing.T) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f := clock.NewFake(start)

	const workers = 32
	var waitersWG sync.WaitGroup
	waitersWG.Add(workers)

	for i := range workers {
		go func(step int) {
			defer waitersWG.Done()
			ch := f.After(time.Duration(step+1) * time.Millisecond)
			_ = f.Now()
			_ = f.Since(start)
			<-ch
		}(i)
	}

	done := make(chan struct{})
	go func() {
		waitersWG.Wait()
		close(done)
	}()

	var advancersWG sync.WaitGroup
	for range 4 {
		advancersWG.Add(1)
		go func() {
			defer advancersWG.Done()
			for {
				select {
				case <-done:
					return
				default:
					f.Advance(5 * time.Millisecond)
					time.Sleep(time.Millisecond)
				}
			}
		}()
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fake clock waiters")
	}
	advancersWG.Wait()
}
