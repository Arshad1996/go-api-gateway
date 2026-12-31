// Package observability wires OpenTelemetry tracing, OTel metrics exported to
// Prometheus and W3C trace-context propagation for the gateway.
package observability

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// Options configures telemetry providers.
type Options struct {
	ServiceName      string
	OTLPEndpoint     string // e.g. http://localhost:4318 ; empty disables trace export
	TraceSampleRatio float64
}

// Telemetry holds the tracer, metric instruments and the Prometheus handler.
type Telemetry struct {
	Tracer           trace.Tracer
	HTTPRequests     metric.Int64Counter
	HTTPDuration     metric.Float64Histogram
	UpstreamRequests metric.Int64Counter
	UpstreamDuration metric.Float64Histogram
	Retries          metric.Int64Counter
	RateLimited      metric.Int64Counter
	CircuitOpen      metric.Int64Counter

	Prometheus http.Handler
	shutdown   []func(context.Context) error
}

// Setup installs the global propagator, meter provider and tracer provider. The
// caller must call Shutdown on graceful exit.
func Setup(ctx context.Context, opts Options, logger *slog.Logger) (*Telemetry, error) {
	if logger == nil {
		logger = slog.Default()
	}

	// W3C trace context is always installed so trace IDs flow into logs and
	// upstream traceparent headers even when no collector is configured.
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metricExporter, err := otelprom.New(otelprom.WithRegisterer(registry))
	if err != nil {
		return nil, fmt.Errorf("create prometheus exporter: %w", err)
	}
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricExporter))
	otel.SetMeterProvider(mp)

	t := &Telemetry{Prometheus: promhttp.HandlerFor(registry, promhttp.HandlerOpts{})}
	t.shutdown = append(t.shutdown, mp.Shutdown)

	meter := mp.Meter("github.com/Arshad1996/go-api-gateway")
	if err := t.createInstruments(meter); err != nil {
		return nil, err
	}

	// Tracing: only export when an OTLP endpoint is configured.
	endpoint := strings.TrimSpace(opts.OTLPEndpoint)
	if endpoint == "" {
		otel.SetTracerProvider(noop.NewTracerProvider())
		t.Tracer = otel.Tracer("gateway")
		logger.Info("tracing disabled: OTEL_EXPORTER_OTLP_ENDPOINT is empty")
		return t, nil
	}

	exp, err := newTraceExporter(ctx, endpoint)
	if err != nil {
		otel.SetTracerProvider(noop.NewTracerProvider())
		t.Tracer = otel.Tracer("gateway")
		logger.Warn("tracing disabled: could not configure OTLP exporter", "error", err.Error())
		return t, nil
	}

	ratio := opts.TraceSampleRatio
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	serviceName := opts.ServiceName
	if serviceName == "" {
		serviceName = "go-api-gateway"
	}
	res := resource.NewSchemaless(attribute.String("service.name", serviceName))
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
	)
	otel.SetTracerProvider(tp)
	t.Tracer = tp.Tracer("gateway")
	t.shutdown = append(t.shutdown, tp.Shutdown)
	logger.Info("tracing enabled", "otlp_endpoint", endpoint, "sample_ratio", ratio)
	return t, nil
}

func (t *Telemetry) createInstruments(meter metric.Meter) error {
	var err error
	if t.HTTPRequests, err = meter.Int64Counter("gateway.http.server.requests",
		metric.WithDescription("Requests handled by the gateway by route, method and status code.")); err != nil {
		return fmt.Errorf("create gateway.http.server.requests: %w", err)
	}
	if t.HTTPDuration, err = meter.Float64Histogram("gateway.http.server.duration",
		metric.WithDescription("Gateway request duration."), metric.WithUnit("s")); err != nil {
		return fmt.Errorf("create gateway.http.server.duration: %w", err)
	}
	if t.UpstreamRequests, err = meter.Int64Counter("gateway.upstream.requests",
		metric.WithDescription("Upstream attempts by route and outcome.")); err != nil {
		return fmt.Errorf("create gateway.upstream.requests: %w", err)
	}
	if t.UpstreamDuration, err = meter.Float64Histogram("gateway.upstream.duration",
		metric.WithDescription("Single upstream attempt duration."), metric.WithUnit("s")); err != nil {
		return fmt.Errorf("create gateway.upstream.duration: %w", err)
	}
	if t.Retries, err = meter.Int64Counter("gateway.upstream.retries",
		metric.WithDescription("Retries scheduled for safe requests.")); err != nil {
		return fmt.Errorf("create gateway.upstream.retries: %w", err)
	}
	if t.RateLimited, err = meter.Int64Counter("gateway.rate_limit.denied",
		metric.WithDescription("Requests rejected by a rate limit.")); err != nil {
		return fmt.Errorf("create gateway.rate_limit.denied: %w", err)
	}
	if t.CircuitOpen, err = meter.Int64Counter("gateway.circuit_breaker.rejected",
		metric.WithDescription("Requests rejected because the route circuit breaker was open.")); err != nil {
		return fmt.Errorf("create gateway.circuit_breaker.rejected: %w", err)
	}
	return nil
}

func newTraceExporter(ctx context.Context, endpoint string) (*otlptrace.Exporter, error) {
	var opts []otlptracehttp.Option
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		opts = append(opts, otlptracehttp.WithEndpoint(u.Host))
		if u.Scheme != "https" {
			opts = append(opts, otlptracehttp.WithInsecure())
		}
	} else {
		opts = append(opts, otlptracehttp.WithEndpoint(endpoint), otlptracehttp.WithInsecure())
	}
	return otlptracehttp.New(ctx, opts...)
}

// Shutdown flushes and stops all providers.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	var firstErr error
	for _, fn := range t.shutdown {
		if err := fn(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// TraceID returns the current trace ID or an empty string when untraced.
func TraceID(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return ""
	}
	return sc.TraceID().String()
}
