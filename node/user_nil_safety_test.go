package node

import (
	"context"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
)

func TestReportUserTrafficTaskNilSafety(t *testing.T) {
	var nilCtrl *Controller
	if err := nilCtrl.reportUserTrafficTask(context.Background()); err != nil {
		t.Fatalf("nil controller returned err: %v", err)
	}

	closedCore := core.New(&conf.Conf{})
	_ = closedCore.Close()

	ctrl := &Controller{
		server:    closedCore,
		apiClient: &panel.Client{},
		tag:       "tag-test",
		info:      nil,
		limiter:   nil,
	}
	if err := ctrl.reportUserTrafficTask(context.Background()); err != nil {
		t.Fatalf("controller with closed core and nil info/limiter returned err: %v", err)
	}
}
