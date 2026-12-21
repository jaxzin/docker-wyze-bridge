package camera

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/IDisposable/docker-wyze-bridge/internal/go2rtcmgr"
	"github.com/IDisposable/docker-wyze-bridge/internal/wyzeapi"
	"github.com/rs/zerolog"
)

func TestRecordingHealth(t *testing.T) {
	var mu sync.Mutex
	var changes []string
	var sample string
	failPut := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "GET" {
			fmt.Fprint(w, sample)
			return
		}
		field := "name"
		if r.Method == "DELETE" {
			field = "src"
		}
		changes = append(changes, r.Method+" "+r.URL.Query().Get(field))
		if r.Method == "PUT" && failPut {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	mgr, _ := newTestManager(t)
	mgr.SetGo2RTCAPI(go2rtcmgr.NewAPIClient(srv.URL, zerolog.Nop()))
	for _, name := range []string{"west_sky_cam", "south_sky_cam", "zenith_sky_cam", "north_sky_cam", "east_sky_cam", "idle"} {
		c := NewCamera(wyzeapi.CameraInfo{Name: name}, "hd", true, false)
		c.SetState(StateStreaming)
		mgr.cameras[name] = c
	}
	start := time.Unix(12345, 0)
	tick := func(s, packets, want int) {
		t.Helper()
		mu.Lock()
		sample = fmt.Sprintf(`{"west_sky_cam":{"producers":[{"receivers":[{"id":1,"codec":{"codec_type":"audio"},"packets":%d},{"id":2,"codec":{"codec_type":"video"},"packets":%d}]}],"consumers":[]},
   "south_sky_cam":{"producers":[{"receivers":[{"id":3,"codec":{"codec_type":"video"},"packets":%d}]}]},
   "zenith_sky_cam":{"producers":[{}]},
   "east_sky_cam":{"producers":[{"receivers":[{"id":4,"codec":{"codec_type":"video"},"packets":99}]}]},
   "north_sky_cam":{"producers":[{"receivers":[{"id":5,"codec":{"codec_type":"video"},"packets":99}]}]},
   "idle":{"producers":[{"receivers":[{"id":6,"codec":{"codec_type":"video"},"packets":99}]}]}}`, s, packets, s+1)
		mu.Unlock()
		mgr.healthCheckAt(context.Background(), start.Add(time.Duration(s)*time.Second))
		mu.Lock()
		defer mu.Unlock()
		var expected []string
		for range want {
			expected = append(expected, "DELETE west_sky_cam", "PUT west_sky_cam")
		}
		if !reflect.DeepEqual(changes, expected) {
			t.Fatalf("at %d: %v, want %v", s, changes, expected)
		}
	}
	for _, s := range []int{0, 30, 60} {
		tick(s, 100, 0)
	}
	tick(90, 100, 1)
	tick(120, 100, 1)
	tick(150, 100, 2)
	for s := 180; s <= 240; s += 30 {
		tick(s, 100, 2)
	}
	tick(270, 100, 3)
	tick(300, 101, 3)
	tick(330, 110, 3)
	for s := 360; s <= 390; s += 30 {
		tick(s, 110, 3)
	}
	mu.Lock()
	failPut = true
	mu.Unlock()
	tick(420, 110, 4)
	if mgr.cameras["west_sky_cam"].GetState() != StateError {
		t.Fatal("failed registration did not enter recovery")
	}
	if mgr.cameras["west_sky_cam"].retryAllowed(start.Add(450 * time.Second)) {
		t.Fatal("error path bypassed cooldown")
	}
}

func TestVideoObservation(t *testing.T) {
	var v videoWatch
	start := time.Unix(12345, 0)
	for _, x := range []struct {
		sec, id, count int
		want           bool
	}{
		{0, 1, 0, false}, {30, 1, 0, false}, {60, 1, 0, false}, {90, 1, 0, false},
		{120, 1, 3, false}, {150, 1, 3, false}, {180, 0, 0, false}, {210, 1, 3, false},
		{240, 1, 3, false}, {270, 1, 3, false}, {300, 2, 3, false}, {330, 2, 3, false},
		{360, 2, 2, false}, {390, 2, 2, false}, {420, 2, 2, false}, {480, 2, 2, false},
		{510, 2, 2, false}, {540, 2, 2, false}, {570, 2, 2, true},
	} {
		if got := v.observe(start.Add(time.Duration(x.sec)*time.Second), uint64(x.id), uint64(x.count)); got != x.want {
			t.Fatalf("at %d: got %v", x.sec, got)
		}
	}
	for i, d := range []int{60, 120, 240, 300, 300} {
		if v.delay != time.Duration(d)*time.Second {
			t.Fatalf("attempt %d: %s", i, v.delay)
		}
		v.deferRetry(v.next)
	}
}

func TestFirstVideoRecovery(t *testing.T) {
	var mu sync.Mutex
	var changes []string
	var south string
	const configured = `{"producers":[{"url":"webrtc:registered"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "GET" {
			if south == "unavailable" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			fmt.Fprintf(w, `{"south_sky_cam":%s,"north_sky_cam":%s,"idle":%s,"west_sky_cam":{"producers":[{}]},"zenith_sky_cam":{"producers":[{},{}]}}`, south, configured, configured)
			return
		}
		field := "name"
		if r.Method == "DELETE" {
			field = "src"
		}
		changes = append(changes, r.Method+" "+r.URL.Query().Get(field))
	}))
	defer srv.Close()
	mgr, _ := newTestManager(t)
	mgr.SetGo2RTCAPI(go2rtcmgr.NewAPIClient(srv.URL, zerolog.Nop()))
	start := time.Unix(5000, 0)
	for _, name := range []string{"south_sky_cam", "north_sky_cam", "idle", "west_sky_cam", "zenith_sky_cam"} {
		c := NewCamera(wyzeapi.CameraInfo{Name: name}, "hd", true, false)
		c.SetState(StateStreaming)
		c.ConnectedAt = start
		mgr.cameras[name] = c
	}
	tick := func(sec int, stream string, want int) {
		t.Helper()
		mu.Lock()
		south = stream
		mu.Unlock()
		mgr.healthCheckAt(context.Background(), start.Add(time.Duration(sec)*time.Second))
		mu.Lock()
		defer mu.Unlock()
		var expected []string
		for range want {
			expected = append(expected, "DELETE south_sky_cam", "PUT south_sky_cam")
		}
		if !reflect.DeepEqual(changes, expected) {
			t.Fatalf("at %d: got %v, want %v", sec, changes, expected)
		}
	}
	tick(30, configured, 0)
	tick(60, configured, 0)
	tick(90, configured, 1)
	tick(120, configured, 1)
	tick(150, configured, 2)
	for sec := 180; sec < 270; sec += 30 {
		tick(sec, configured, 2)
	}
	tick(270, configured, 3)
	for sec := 300; sec <= 390; sec += 30 {
		tick(sec, fmt.Sprintf(`{"producers":[{"receivers":[{"id":2,"codec":{"codec_type":"video"},"packets":%d}]}]}`, sec), 3)
	}
	tick(420, configured, 3)
	tick(450, configured, 3)
	tick(480, "unavailable", 3)
	tick(510, configured, 3)
	tick(540, "null", 3)
	tick(570, configured, 3)
	tick(600, `{"producers":[{"url":"webrtc:registered","receivers":[{"id":1,"codec":{"codec_type":"audio"},"packets":5}]}]}`, 3)
	const zero = `{"producers":[{"receivers":[{"id":8,"codec":{"codec_type":"video"},"packets":0}]}]}`
	tick(630, zero, 3)
	tick(660, zero, 4)
}
