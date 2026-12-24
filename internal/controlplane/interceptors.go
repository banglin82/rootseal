package controlplane

import (
	"context"
	"log/slog"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// peerCNKey is the context key for the mTLS client common name.
type peerCNKey struct{}

// PeerCNFromContext extracts the mTLS client CN stored by MTLSInterceptor.
func PeerCNFromContext(ctx context.Context) (string, bool) {
	cn, ok := ctx.Value(peerCNKey{}).(string)
	return cn, ok
}

// unauthenticatedMethods lists gRPC methods that do not require mTLS peer
// verification (e.g. health checks). All other RPCs are rejected unless a
// verified client certificate is present.
var unauthenticatedMethods = map[string]bool{
	"/grpc.health.v1.Health/Check": true,
	"/grpc.health.v1.Health/Watch": true,
}

// MTLSInterceptor verifies that a TLS client certificate is present on every
// RPC (except health checks) and stores the peer CN in the context.
func MTLSInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if unauthenticatedMethods[info.FullMethod] {
			return handler(ctx, req)
		}

		// Reflection endpoints are blocked unless explicitly enabled via
		// ROOTSEAL_DEBUG; the reflection service is only registered when
		// that env var is set.  If someone still manages to reach a
		// reflection method we reject it here as well.
		if strings.HasPrefix(info.FullMethod, "/grpc.reflection.") {
			return nil, status.Errorf(codes.PermissionDenied, "reflection disabled")
		}

		ctx, err := authenticatePeer(ctx, info.FullMethod)
		if err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// MTLSStreamInterceptor is the streaming counterpart of MTLSInterceptor.
// Reflection is a streaming service registered only in debug mode, so it is
// authenticated like any other stream rather than rejected.
func MTLSStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if unauthenticatedMethods[info.FullMethod] {
			return handler(srv, ss)
		}
		ctx, err := authenticatePeer(ss.Context(), info.FullMethod)
		if err != nil {
			return err
		}
		return handler(srv, &contextStream{ServerStream: ss, ctx: ctx})
	}
}

type contextStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *contextStream) Context() context.Context { return s.ctx }

// authenticatePeer requires a verified client certificate with a non-empty CN
// and returns a context carrying that CN.
func authenticatePeer(ctx context.Context, method string) (context.Context, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Errorf(codes.Unauthenticated, "no peer info")
	}

	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, status.Errorf(codes.Unauthenticated, "missing TLS credentials")
	}

	if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return nil, status.Errorf(codes.Unauthenticated, "no verified client certificate")
	}

	cn := tlsInfo.State.VerifiedChains[0][0].Subject.CommonName
	if cn == "" {
		return nil, status.Errorf(codes.Unauthenticated, "client certificate missing common name")
	}
	slog.Debug("mTLS peer authenticated", "cn", cn, "method", method)

	return context.WithValue(ctx, peerCNKey{}, cn), nil
}

// LoggingInterceptor logs gRPC requests with structured logging
func LoggingInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		start := time.Now()

		resp, err := handler(ctx, req)

		duration := time.Since(start)
		code := codes.OK
		if err != nil {
			code = status.Code(err)
		}

		slog.Info("grpc request",
			"method", info.FullMethod,
			"duration_ms", duration.Milliseconds(),
			"code", code.String(),
		)

		return resp, err
	}
}

// TimeoutInterceptor enforces a maximum handler deadline on every RPC, bounding
// resource use and preventing slow requests from pinning the server. A caller's
// shorter deadline is preserved.
func TimeoutInterceptor(d time.Duration) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		ctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		return handler(ctx, req)
	}
}

// globalRateFactor sizes the server-wide limit relative to the per-peer limit.
const globalRateFactor = 10

// maxPeerLimiters bounds the per-peer limiter map.
const maxPeerLimiters = 10000

type peerLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type peerLimiters struct {
	mu      sync.Mutex
	entries map[string]*peerLimiter
	limit   rate.Limit
	burst   int
}

func (l *peerLimiters) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	e, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= maxPeerLimiters {
			l.evict(now)
		}
		e = &peerLimiter{limiter: rate.NewLimiter(l.limit, l.burst)}
		l.entries[key] = e
	}
	e.lastSeen = now
	return e.limiter.Allow()
}

// evict drops idle entries, then arbitrary ones until the map is at most 90%
// full so that eviction does not run on every new peer.
func (l *peerLimiters) evict(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.lastSeen) > time.Minute {
			delete(l.entries, k)
		}
	}
	for k := range l.entries {
		if len(l.entries) <= maxPeerLimiters*9/10 {
			return
		}
		delete(l.entries, k)
	}
}

// rateLimitKey identifies the caller by mTLS CN, falling back to peer IP.
func rateLimitKey(ctx context.Context) string {
	if cn, ok := PeerCNFromContext(ctx); ok && cn != "" {
		return "cn:" + cn
	}
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		addr := p.Addr.String()
		if host, _, err := net.SplitHostPort(addr); err == nil {
			addr = host
		}
		return "ip:" + addr
	}
	return "unknown"
}

// RateLimitInterceptor applies a per-peer token-bucket limit, backed by a
// larger server-wide limit, to blunt brute-force and denial-of-service attempts
// against the unlock and enrollment surfaces. Health checks are exempt so
// liveness probes are not throttled.
func RateLimitInterceptor(rps float64, burst int) grpc.UnaryServerInterceptor {
	global := rate.NewLimiter(rate.Limit(rps*globalRateFactor), burst*globalRateFactor)
	peers := &peerLimiters{
		entries: make(map[string]*peerLimiter),
		limit:   rate.Limit(rps),
		burst:   burst,
	}
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if unauthenticatedMethods[info.FullMethod] {
			return handler(ctx, req)
		}
		// Per-peer first, so a throttled peer does not drain the global bucket.
		if !peers.allow(rateLimitKey(ctx)) || !global.Allow() {
			return nil, status.Error(codes.ResourceExhausted, "rate limit exceeded")
		}
		return handler(ctx, req)
	}
}

// RecoveryInterceptor recovers from panics and returns an internal error
func RecoveryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp interface{}, err error) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("panic recovered",
					"method", info.FullMethod,
					"panic", r,
					"stack", string(debug.Stack()),
				)
				err = status.Errorf(codes.Internal, "internal server error")
			}
		}()

		return handler(ctx, req)
	}
}

// RecoveryStreamInterceptor is the streaming counterpart of RecoveryInterceptor.
func RecoveryStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("panic recovered",
					"method", info.FullMethod,
					"panic", r,
					"stack", string(debug.Stack()),
				)
				err = status.Errorf(codes.Internal, "internal server error")
			}
		}()

		return handler(srv, ss)
	}
}
