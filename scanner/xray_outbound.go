package scanner

import (
	"fmt"
	"strings"
)

var legacyServerListKeys = map[string]string{
	"vless":       "vnext",
	"vmess":       "vnext",
	"trojan":      "servers",
	"shadowsocks": "servers",
	"socks":       "servers",
	"http":        "servers",
}

func singleObject(raw interface{}, name string) (map[string]interface{}, error) {
	list, ok := raw.([]interface{})
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("outbound '%s' is empty", name)
	}
	if len(list) > 1 {
		return nil, fmt.Errorf("outbound '%s' must contain exactly one entry — the Xray core accepts one server and one user per outbound", name)
	}
	entry, ok := list[0].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("outbound '%s' entry is not a valid object", name)
	}
	return entry, nil
}

func flattenOutboundSettings(protocol string, settings map[string]interface{}) (map[string]interface{}, error) {
	protocol = strings.ToLower(protocol)
	listKey, known := legacyServerListKeys[protocol]
	if !known {
		return settings, nil
	}
	flat := make(map[string]interface{}, len(settings))
	for k, v := range settings {
		if k != "vnext" && k != "servers" {
			flat[k] = v
		}
	}
	if flat["address"] == nil {
		raw, has := settings[listKey]
		if !has {
			return nil, fmt.Errorf("outbound settings are missing 'address' (or the older '%s' list)", listKey)
		}
		server, err := singleObject(raw, listKey)
		if err != nil {
			return nil, err
		}
		for k, v := range server {
			if k != "users" {
				flat[k] = v
			}
		}
		rawUsers := server["users"]
		needsUser := protocol == "vless" || protocol == "vmess"
		if needsUser {
			if list, _ := rawUsers.([]interface{}); len(list) == 0 {
				return nil, fmt.Errorf("%s outbound has no users — the user id (UUID) is missing", strings.ToUpper(protocol))
			}
		}
		if list, _ := rawUsers.([]interface{}); len(list) > 0 {
			user, err := singleObject(rawUsers, "users")
			if err != nil {
				return nil, err
			}
			for k, v := range user {
				flat[k] = v
			}
		}
	}
	delete(flat, "alterId")
	return flat, nil
}

func normalizeStreamMethod(ss map[string]interface{}) {
	if method, has := ss["method"]; has {
		if method != nil && method != "" {
			ss["network"] = method
		}
		delete(ss, "method")
	}
}

func moveWebSocketHost(ss map[string]interface{}) {
	ws, ok := ss["wsSettings"].(map[string]interface{})
	if !ok {
		return
	}
	headers, ok := ws["headers"].(map[string]interface{})
	if !ok {
		return
	}
	for key, value := range headers {
		if !strings.EqualFold(key, "host") {
			continue
		}
		host, isText := value.(string)
		if !isText {
			continue
		}
		if current, _ := ws["host"].(string); current == "" {
			ws["host"] = host
		}
		delete(headers, key)
	}
	if len(headers) == 0 {
		delete(ws, "headers")
	}
}

func prepareConfigForCore(cfg map[string]interface{}) {
	outbounds, _ := cfg["outbounds"].([]interface{})
	for _, raw := range outbounds {
		outbound, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		ss, ok := outbound["streamSettings"].(map[string]interface{})
		if !ok {
			continue
		}
		if network, has := ss["network"]; has {
			ss["method"] = network
			delete(ss, "network")
		}
		moveWebSocketHost(ss)
	}
}