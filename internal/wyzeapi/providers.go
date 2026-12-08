package wyzeapi

import (
	"fmt"
	"sort"
)

// CameraProviders is a non-secret view of one device record: which
// transports Wyze lists for it. Local addition for the night-vision
// investigation; read-only.
type CameraProviders struct {
	Nickname  string
	Model     string
	Firmware  string
	Providers []string // device_params.p2p.providers, in cloud order
	P2PType   int
	P2PKeys   []string // field names inside device_params.p2p (no values)
	ParamKeys []string // field names inside device_params (no values)
}

// GetCameraProviders fetches the device list and returns, per device,
// only the transport fields. It returns no keys, IDs or addresses.
func (c *Client) GetCameraProviders() ([]CameraProviders, error) {
	resp, err := c.postJSON(
		c.WyzeURL+"/v2/home_page/get_object_list",
		c.defaultHeaders(),
		c.authenticatedPayload("default"),
	)
	if err != nil {
		return nil, fmt.Errorf("get_object_list failed")
	}
	list, _ := resp["device_list"].([]interface{})
	var out []CameraProviders
	for _, item := range list {
		dev, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		params, _ := dev["device_params"].(map[string]interface{})
		if params == nil {
			continue
		}
		cp := CameraProviders{
			Nickname: getString(dev, "nickname"),
			Model:    getString(dev, "product_model"),
			Firmware: getString(dev, "firmware_ver"),
			P2PType:  getInt(params, "p2p_type"),
		}
		for k := range params {
			cp.ParamKeys = append(cp.ParamKeys, k)
		}
		sort.Strings(cp.ParamKeys)
		if p2p, ok := params["p2p"].(map[string]interface{}); ok {
			for k := range p2p {
				cp.P2PKeys = append(cp.P2PKeys, k)
			}
			sort.Strings(cp.P2PKeys)
			if provs, ok := p2p["providers"].([]interface{}); ok {
				for _, p := range provs {
					if s, ok := p.(string); ok {
						cp.Providers = append(cp.Providers, s)
					}
				}
			}
		}
		out = append(out, cp)
	}
	return out, nil
}
