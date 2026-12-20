package core

import (
	"sync"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core/app/dispatcher"
)

func TestV2CoreNilAndClosedSafety(t *testing.T) {
	var nilCore *V2Core
	if err := nilCore.Close(); err != nil {
		t.Fatalf("nil Close returned err: %v", err)
	}
	if got, err := nilCore.GetUserTrafficSlice("tag", 0); err != nil || got != nil {
		t.Fatalf("nil GetUserTrafficSlice = (%v, %v), want (nil, nil)", got, err)
	}
	if _, err := nilCore.GetUserManager("tag"); err == nil {
		t.Fatalf("nil GetUserManager expected error")
	}
	if err := nilCore.DelUsers(nil, "tag", nil); err == nil {
		t.Fatalf("nil DelUsers expected error")
	}
	if _, err := nilCore.AddUsers(nil); err == nil {
		t.Fatalf("nil AddUsers expected error")
	}

	vc := New(&conf.Conf{})
	if err := vc.Close(); err != nil {
		t.Fatalf("unstarted Close returned err: %v", err)
	}
	if got, err := vc.GetUserTrafficSlice("tag", 0); err != nil || got != nil {
		t.Fatalf("closed GetUserTrafficSlice = (%v, %v), want (nil, nil)", got, err)
	}
	if _, err := vc.GetUserManager("tag"); err == nil {
		t.Fatalf("closed GetUserManager expected error")
	}
	if err := vc.DelUsers([]panel.UserInfo{{Id: 1, Uuid: "u1"}}, "tag", nil); err == nil {
		t.Fatalf("closed DelUsers expected error")
	}
	if err := vc.removeInbound("tag"); err == nil {
		t.Fatalf("closed removeInbound expected error")
	}
	if err := vc.addInbound(nil); err == nil {
		t.Fatalf("closed addInbound expected error")
	}
}

func TestV2CoreConcurrentTrafficReadAndClose(t *testing.T) {
	vc := New(&conf.Conf{})
	vc.dispatcher = &dispatcher.DefaultDispatcher{}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = vc.GetUserTrafficSlice("tag-1", 0)
				}
			}
		}()
	}

	if err := vc.Close(); err != nil {
		t.Fatalf("Close returned err: %v", err)
	}
	close(stop)
	wg.Wait()
}
