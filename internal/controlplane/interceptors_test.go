package controlplane

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

var fakeInfo = &grpc.UnaryServerInfo{FullMethod: "/test.Service/Method"}

func TestRecoveryInterceptor_Normal(t *testing.T) {
	want := "result"
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return want, nil
	}

	resp, err := RecoveryInterceptor()(context.Background(), nil, fakeInfo, handler)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp != want {
		t.Errorf("response: got %v want %v", resp, want)
	}
}

func TestRecoveryInterceptor_Panic(t *testing.T) {
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		panic("something went wrong")
	}

	_, err := RecoveryInterceptor()(context.Background(), nil, fakeInfo, handler)
	if err == nil {
		t.Fatal("expected error after panic, got nil")
	}
	if code := status.Code(err); code != codes.Internal {
		t.Errorf("gRPC code: got %v want %v", code, codes.Internal)
	}
}

func TestRecoveryInterceptor_HandlerError(t *testing.T) {
	want := errors.New("handler error")
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return nil, want
	}

	_, err := RecoveryInterceptor()(context.Background(), nil, fakeInfo, handler)
	if !errors.Is(err, want) {
		t.Errorf("error: got %v want %v", err, want)
	}
}

func TestLoggingInterceptor_PassThrough(t *testing.T) {
	want := "logged-result"
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return want, nil
	}

	resp, err := LoggingInterceptor()(context.Background(), nil, fakeInfo, handler)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp != want {
		t.Errorf("response: got %v want %v", resp, want)
	}
}

func TestLoggingInterceptor_PropagatesError(t *testing.T) {
	want := status.Errorf(codes.NotFound, "not found")
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return nil, want
	}

	_, err := LoggingInterceptor()(context.Background(), nil, fakeInfo, handler)
	if status.Code(err) != codes.NotFound {
		t.Errorf("error code: got %v want NotFound", status.Code(err))
	}
}

func TestMTLSInterceptor_RejectsEmptyCN(t *testing.T) {
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: ""}}
	ctx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{leaf}},
		}},
	})
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return "ok", nil
	}

	_, err := MTLSInterceptor()(ctx, nil, fakeInfo, handler)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code: got %v want Unauthenticated", status.Code(err))
	}
}

func TestRateLimitInterceptor_PerPeerIsolation(t *testing.T) {
	interceptor := RateLimitInterceptor(1, 1)
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return "ok", nil
	}

	if _, err := interceptor(ctxWithCN("noisy-host"), nil, fakeInfo, handler); err != nil {
		t.Fatalf("first request: unexpected error: %v", err)
	}
	_, err := interceptor(ctxWithCN("noisy-host"), nil, fakeInfo, handler)
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("second request code: got %v want ResourceExhausted", status.Code(err))
	}
	if _, err := interceptor(ctxWithCN("other-host"), nil, fakeInfo, handler); err != nil {
		t.Fatalf("other-host was throttled by noisy-host: %v", err)
	}
}
