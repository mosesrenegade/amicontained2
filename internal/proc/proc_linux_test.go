package proc

import (
	"reflect"
	"testing"
)

func TestParseNamespaceLink(t *testing.T) {
	tests := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{"pid:[4026531836]", 0xEFFFFFFC, false},
		{"user:[4026533562]", 4026533562, false},
		{"pid:4026531836", 0, true},
		{"garbage", 0, true},
	}
	for _, tt := range tests {
		got, err := parseNamespaceLink(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("parseNamespaceLink(%q) = %d, %v; want %d, err=%v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestParseUserMappings(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []UserMapping
	}{
		{"initial namespace", "         0          0 4294967295", nil},
		{"single mapping", "         0     886432      65536", []UserMapping{{0, 886432, 65536}}},
		{"multiple mappings", "0 1000 1\n1 100000 65536", []UserMapping{{0, 1000, 1}, {1, 100000, 65536}}},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseUserMappings(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseUserMappings() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetStatusEntry(t *testing.T) {
	status := "Name:\tami\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"
	if got := getStatusEntry(status, "Seccomp"); got != "2" {
		t.Errorf("Seccomp = %q, want 2", got)
	}
	if got := getStatusEntry(status, "NoNewPrivs"); got != "1" {
		t.Errorf("NoNewPrivs = %q, want 1", got)
	}
}
