package camera

import (
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/go2rtcmgr"
)

// These site streams have continuous recorder demand even when a stalled
// producer has lost all its readers. Other streams can be idle by design.
func continuousPull(name string) bool {
	switch name {
	case "south_sky_cam", "west_sky_cam", "zenith_sky_cam":
		return true
	}
	return false
}

// Protected by Camera.mu. A successful PUT alone does not prove recovery.
type videoWatch struct {
	id, packets       uint64
	seen, moved, next time.Time
	delay             time.Duration
	waiting           bool
}

func (v *videoWatch) deferRetry(now time.Time) {
	v.delay = min(max(time.Minute, 2*v.delay), 5*time.Minute)
	v.next = now.Add(v.delay)
}

func (v *videoWatch) observe(now time.Time, id, packets uint64) bool {
	v.waiting = false
	// A new receiver, counter reset or missed poll starts a new observation.
	if id == 0 || packets == 0 || id != v.id || packets < v.packets || now.Sub(v.seen) > 45*time.Second {
		v.id, v.packets, v.seen, v.moved = id, packets, now, now
		return false
	}
	v.seen = now
	if packets > v.packets {
		v.packets, v.moved = packets, now
		v.next, v.delay = time.Time{}, 0
		return false
	}
	if now.Sub(v.moved) < 90*time.Second || now.Before(v.next) {
		return false
	}
	v.deferRetry(now)
	return true
}

// A configured pull source can remain a URL with no receiver indefinitely.
// Count from registration only on the first timely poll. After a blind spot
// require a fresh observation window. A retry PUT must not restart the timer.
func (v *videoWatch) waitingForVideo(now, registered time.Time) bool {
	if !v.waiting || now.Sub(v.seen) > 45*time.Second {
		v.moved = now
		if v.seen.IsZero() && !registered.After(now) && now.Sub(registered) <= 45*time.Second {
			v.moved = registered
		}
		v.id, v.packets = 0, 0
		v.waiting = true
	}
	v.seen = now
	if now.Sub(v.moved) < 90*time.Second || now.Before(v.next) {
		return false
	}
	v.deferRetry(now)
	return true
}

// Do not let the regular error or discovery loop bypass a stall cooldown
// if go2rtc rejected the previous registration.
func (c *Camera) retryAllowed(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recording.delay == 0 {
		return true
	}
	if now.Before(c.recording.next) {
		return false
	}
	c.recording.deferRetry(now)
	return true
}

func (c *Camera) videoStalled(now time.Time, info *go2rtcmgr.StreamInfo) bool {
	if !continuousPull(c.Name()) {
		return false
	}
	var id, packets uint64
	configured := false
	if info != nil && len(info.Producers) == 1 {
		configured = info.Producers[0].SourceURL() != ""
		videoCount := 0
		for _, r := range info.Producers[0].Receivers {
			if r.Codec.Type != "video" {
				continue
			}
			videoCount++
			if videoCount > 1 {
				configured = false
				id, packets = 0, 0
				break
			}
			id, packets = r.ID, uint64(max(0, r.Packets))
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.State != StateStreaming {
		return false
	}
	if packets == 0 && (configured || id != 0) {
		return c.recording.waitingForVideo(now, c.ConnectedAt)
	}
	return c.recording.observe(now, id, packets)
}
