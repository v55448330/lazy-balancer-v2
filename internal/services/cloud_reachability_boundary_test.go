package services

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"testing"
)

func TestIsCloudUnreachableErrorStatusBoundaries(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"status 400", &LazySoftCloudError{Status: http.StatusBadRequest}, false},
		{"status 401", &LazySoftCloudError{Status: http.StatusUnauthorized}, false},
		{"status 403", &LazySoftCloudError{Status: http.StatusForbidden}, false},
		{"status 404", &LazySoftCloudError{Status: http.StatusNotFound}, false},
		{"status 409", &LazySoftCloudError{Status: http.StatusConflict}, false},
		{"status 422", &LazySoftCloudError{Status: 422}, false},
		{"status 429", &LazySoftCloudError{Status: http.StatusTooManyRequests}, false},
		{"status 500", &LazySoftCloudError{Status: http.StatusInternalServerError}, true},
		{"status 502", &LazySoftCloudError{Status: http.StatusBadGateway}, true},
		{"status 503", &LazySoftCloudError{Status: http.StatusServiceUnavailable}, true},
		{"status 504", &LazySoftCloudError{Status: http.StatusGatewayTimeout}, true},
		{"wrapped 503", fmt.Errorf("sync: %w", &LazySoftCloudError{Status: http.StatusServiceUnavailable}), true},
		{"transport error", &url.Error{Op: "Post", URL: "https://cloud.example", Err: errors.New("dial timeout")}, true},
		{"plain error", errors.New("business rejection"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsCloudUnreachableError(tc.err); got != tc.want {
				t.Errorf("IsCloudUnreachableError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
