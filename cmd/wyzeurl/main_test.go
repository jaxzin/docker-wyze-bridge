package main

import (
	"bytes"
	"testing"

	"github.com/IDisposable/docker-wyze-bridge/internal/wyzeapi"
)

func TestWriteListPrintsOnlyModelAndNickname(t *testing.T) {
	cams := []wyzeapi.CameraInfo{
		{Nickname: "Garden Cam", Name: "garden_cam", Model: "HL_CAM4", MAC: "MACVALUE", LanIP: "192.0.2.10", P2PID: "UIDVALUE", ENR: "ENRVALUE"},
		{Nickname: "Roof\tDuo\n", Model: "GW_DUO", MAC: "MAC2"},
		{Nickname: "  ", Name: "derived", Model: "WYZEC1"}, // no nickname: left out
	}
	var buf bytes.Buffer
	writeList(&buf, cams)
	want := "HL_CAM4\tGarden Cam\nGW_DUO\tRoof Duo \n"
	if buf.String() != want {
		t.Fatalf("got %q want %q", buf.String(), want)
	}
	for _, secret := range []string{"MAC", "192.0.2", "UID", "ENR", "derived", "garden_cam"} {
		if bytes.Contains(buf.Bytes(), []byte(secret)) {
			t.Fatalf("output contains %q", secret)
		}
	}
}
