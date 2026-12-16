package main

import (
	"context"
	"github.com/IDisposable/docker-wyze-bridge/internal/camera"
	"github.com/IDisposable/docker-wyze-bridge/internal/config"
	"github.com/IDisposable/docker-wyze-bridge/internal/go2rtcmgr"
	"github.com/IDisposable/docker-wyze-bridge/internal/wyzeapi"
	"github.com/rs/zerolog"
	"testing"
	"time"
)

func TestLateDiscovery(t *testing.T) {
	wyzeapi.ApplyModelOverrides("GW_DUO:is_gwell=true,is_gwell_p2p=true,is_webrtc=false")
	cfg := &config.Config{}
	manager := camera.NewManager(cfg, nil, nil, zerolog.Nop())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if startGwellProxyIfEnabled(ctx, cfg, manager) != nil {
		t.Fatal("disabled")
	}
	cfg.GwellEnabled = true
	manager.InjectCamera("other", camera.NewCamera(wyzeapi.CameraInfo{Model: "GW_BE1"}, "hd", false, false))
	handle := startGwellProxyIfEnabled(ctx, cfg, manager)
	if handle == nil {
		t.Fatal("startup gave up after empty discovery")
	}
	if err := handle.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() { done <- waitForGwell(ctx, manager, time.Millisecond) }()
	select {
	case <-done:
		t.Fatal("started on a doorbell")
	case <-time.After(10 * time.Millisecond):
	}
	manager.InjectCamera("north", camera.NewCamera(wyzeapi.CameraInfo{Model: "GW_DUO", LanIP: "192.0.2.2"}, "hd", false, false))
	if !<-done {
		t.Fatal("late Duo ignored")
	}
}

func TestPublishSlots(t *testing.T) {
	builder := go2rtcmgr.NewConfigBuilder("warn", "", "")
	reserveDuoSlots(builder)
	slots := builder.Build().Streams
	for _, name := range []string{"north_sky_cam", "east_sky_cam"} {
		if sources, ok := slots[name].([]string); !ok || len(sources) != 0 {
			t.Fatal("missing slot", name)
		}
	}
}
