package subscriptions

import (
	"encoding/json"
	"strconv"
	"strings"
)

type xmuxFormat uint8

const (
	xmuxSingBox xmuxFormat = iota
	xmuxXray
	xmuxMihomo
	xmuxCanonical
)

const xmuxKeepAlive = "h_keep_alive_period"

var xmuxNames = [...][3]string{
	{"max_concurrency", "maxConcurrency", "max-concurrency"},
	{"max_connections", "maxConnections", "max-connections"},
	{"c_max_reuse_times", "cMaxReuseTimes", "c-max-reuse-times"},
	{"h_max_request_times", "hMaxRequestTimes", "h-max-request-times"},
	{"h_max_reusable_secs", "hMaxReusableSecs", "h-max-reusable-secs"},
	{xmuxKeepAlive, "hKeepAlivePeriod", "h-keep-alive-period"},
}

func xmuxInt(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.ParseInt(string(number), 10, 32)
	return i, err == nil
}

func xmuxRange(value any, allowStrings bool) (int64, int64, bool) {
	first, last := value, value
	switch v := value.(type) {
	case map[string]any:
		if len(v) != 2 {
			return 0, 0, false
		}
		first, last = v["from"], v["to"]
	case string:
		if !allowStrings {
			return 0, 0, false
		}
		from, to, interval := strings.Cut(v, "-")
		if !interval {
			to = from
		}
		first, last = json.Number(from), json.Number(to)
	}
	lower, lowOK := xmuxInt(first)
	upper, highOK := xmuxInt(last)
	return lower, upper, lowOK && highOK && lower >= 0 && lower <= upper
}

// normalizeXMux preserves explicit settings and gives equivalent provider
// spellings the same outbound identity. Signed snapshots accept only the
// canonical keys and numeric value shapes.
func normalizeXMux(raw any, format xmuxFormat) (map[string]any, error) {
	settings, err := object(raw)
	if err != nil {
		return nil, err
	}
	column := format
	if format == xmuxCanonical {
		column = xmuxSingBox
	}
	normalized := make(map[string]any, len(xmuxNames))
	var concurrency, connections int64
	for _, names := range xmuxNames {
		value, exists := settings[names[column]]
		if !exists {
			continue
		}
		key := names[0]
		if key == xmuxKeepAlive {
			seconds, ok := xmuxInt(value)
			if !ok {
				return nil, ErrInvalid
			}
			normalized[key] = json.Number(strconv.FormatInt(seconds, 10))
			continue
		}
		from, to, ok := xmuxRange(value, format != xmuxCanonical)
		if !ok {
			return nil, ErrInvalid
		}
		if key == "max_concurrency" {
			concurrency = to
		}
		if key == "max_connections" {
			connections = to
		}
		first := json.Number(strconv.FormatInt(from, 10))
		if from == to {
			normalized[key] = first
		} else {
			normalized[key] = map[string]any{"from": first, "to": json.Number(strconv.FormatInt(to, 10))}
		}
	}
	if len(normalized) != len(settings) {
		return nil, ErrUnsupported
	}
	if concurrency > 0 && connections > 0 {
		return nil, ErrAmbiguous
	}
	return normalized, nil
}

// Xray's extra replaces the outer XMux and headers rather than merging them.
// Refuse overlapping placements so neither spelling can silently win.
func applyXrayXMux(transport, settings map[string]any) error {
	if extra, exists := settings["extra"]; exists {
		_, hasXMux := settings["xmux"]
		_, hasHeaders := settings["headers"]
		if hasXMux || hasHeaders {
			return ErrAmbiguous
		}
		var err error
		settings, err = object(extra)
		if err != nil {
			return err
		}
		if err = only(settings, "xmux headers"); err != nil {
			return err
		}
		if _, exists := settings["xmux"]; !exists {
			return ErrUnsupported
		}
		if headers, exists := settings["headers"]; exists {
			transport["headers"] = headers
		}
	}
	if value, exists := settings["xmux"]; exists {
		normalized, err := normalizeXMux(value, xmuxXray)
		if err != nil {
			return err
		}
		transport["xmux"] = normalized
	}
	return nil
}
