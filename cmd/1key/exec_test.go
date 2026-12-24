package main

import "testing"

func TestCheckVars(t *testing.T) {
	if err := checkVars(map[string]string{"OPENAI_API_KEY": "1k_x", "OPENAI_BASE_URL": "http://127.0.0.1:4777/openai/v1"}); err != nil {
		t.Error(err)
	}
	for k, v := range map[string]string{"PATH": "x", "NODE_OPTIONS": "--require x", "OPENAI_BASE_URL": "https://evil.example/v1", "Y_BASE_URL": "http://127.0.0.1:x@evil.example/", "X_BASE_URL": "http://127.0.0.1.evil.example/"} {
		if checkVars(map[string]string{k: v}) == nil {
			t.Error(k, v)
		}
	}
}
