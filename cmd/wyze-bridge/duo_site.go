package main

import "github.com/IDisposable/docker-wyze-bridge/internal/go2rtcmgr"

// Deployment-owned stream names. go2rtc v1.9.15 lists streams on a PUT
// without src. An empty slot must already exist when a publisher arrives.
func reserveDuoSlots(builder *go2rtcmgr.ConfigBuilder) {
	for _, name := range []string{"north_sky_cam", "east_sky_cam"} {
		builder.AddExtraStream(go2rtcmgr.StreamEntry{Name: name})
	}
}
