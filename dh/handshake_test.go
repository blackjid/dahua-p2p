package dh

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateRelayChannelResponseRejectsAuthenticationError(t *testing.T) {
	resp := &Response{
		Code:   403,
		Status: "Forbidden",
		Body: map[string]string{
			"body/ErrCode": "6",
			"body/Error":   "DevPwd_InvalidNonce",
		},
	}

	err := validateRelayChannelResponse(resp)
	if !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("error = %v, want ErrAuthenticationFailed", err)
	}
	if !strings.Contains(err.Error(), "DevPwd_InvalidNonce") {
		t.Fatalf("error = %q, want device error detail", err)
	}
}
