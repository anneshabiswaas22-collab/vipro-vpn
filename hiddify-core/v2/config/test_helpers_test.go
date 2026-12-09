package config

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
)

const geoURL = "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set"

const oneProxyProfile = `{"outbounds":[
	{"type":"socks","tag":"proxy-1","server":"127.0.0.1","server_port":1080}
]}`

const chainTestProfile = oneProxyProfile

func testContext(t *testing.T) context.Context {
	t.Helper()
	return libbox.BaseContext(nil)
}

func chainTestOptions(t *testing.T, settings string) *HiddifyOptions {
	t.Helper()
	opts := DefaultHiddifyOptions()
	if err := json.Unmarshal([]byte(settings), opts); err != nil {
		t.Fatalf("unmarshal settings %s: %v", settings, err)
	}
	return opts
}

func buildChainConfig(t *testing.T, settings string) *option.Options {
	t.Helper()
	options, err := BuildConfig(libbox.BaseContext(nil), chainTestOptions(t, settings), &ReadOptions{Content: chainTestProfile})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	if err := libbox.CheckConfigOptions(options); err != nil {
		t.Fatalf("sing-box rejected the config: %v", err)
	}
	return options
}

func selectorItems(options *option.Options) []string {
	for _, out := range options.Outbounds {
		if out.Tag == OutboundSelectTag {
			if sel, ok := out.Options.(*option.SelectorOutboundOptions); ok {
				return sel.Outbounds
			}
		}
	}
	return nil
}
