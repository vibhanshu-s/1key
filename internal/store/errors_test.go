package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

type fakeCodeError struct {
	code int
	msg  string
}

func (e fakeCodeError) Error() string { return e.msg }
func (e fakeCodeError) Code() int     { return e.code }

func TestMapSQLiteCode(t *testing.T) {
	cases := []struct {
		name string
		code int
		want error
	}{
		{"busy", 5, ErrStoreBusy},
		{"locked", 6, ErrStoreBusy},
		{"busy extended", 5 | (1 << 8), ErrStoreBusy},
		{"readonly", 8, ErrStoreReadOnly},
		{"perm", 3, ErrStoreReadOnly},
		{"readonly extended", 8 | (1 << 8), ErrStoreReadOnly},
		{"corrupt", 11, ErrStoreCorrupt},
		{"notadb", 26, ErrStoreCorrupt},
		{"ioerr", 10, ErrStoreIO},
		{"ioerr extended", 10 | (3 << 8), ErrStoreIO},
		{"full", 13, ErrStoreIO},
		{"cantopen", 14, ErrStoreIO},
		{"unknown", 999, ErrStoreIO},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mapSQLiteCode(tc.code)
			if !errors.Is(got, tc.want) {
				t.Errorf("mapSQLiteCode(%d) = %v, want %v", tc.code, got, tc.want)
			}
		})
	}
}

func TestMapError(t *testing.T) {
	if got := mapError(nil); got != nil {
		t.Errorf("mapError(nil) = %v, want nil", got)
	}

	cases := []struct {
		name string
		err  error
		want error
	}{
		{"wrapped busy", fmt.Errorf("outer: %w", fakeCodeError{code: 5, msg: "synthetic busy"}), ErrStoreBusy},
		{"wrapped readonly", fakeCodeError{code: 8, msg: "synthetic readonly"}, ErrStoreReadOnly},
		{"wrapped corrupt", fmt.Errorf("outer: %w", fakeCodeError{code: 11, msg: "synthetic corrupt"}), ErrStoreCorrupt},
		{"wrapped notadb", fakeCodeError{code: 26, msg: "synthetic notadb"}, ErrStoreCorrupt},
		{"opaque error fail closed", errors.New("opaque failure"), ErrStoreIO},
		{"context deadline fail closed", fmt.Errorf("query: %w", context.DeadlineExceeded), ErrStoreIO},
		{"context canceled fail closed", fmt.Errorf("query: %w", context.Canceled), ErrStoreIO},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mapError(tc.err)
			if got == nil {
				t.Fatal("mapError returned nil for non-nil error")
			}
			if !errors.Is(got, tc.want) {
				t.Errorf("mapError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
