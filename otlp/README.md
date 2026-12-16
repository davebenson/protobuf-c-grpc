# OTLP protos

`opentelemetry/proto/**/*.proto` are the OpenTelemetry protocol definitions
([opentelemetry-proto](https://github.com/open-telemetry/opentelemetry-proto),
v1.12.0, Apache License 2.0, as in the headers of the files): the common types,
the resource, the metrics, and the collector's `MetricsService`, which is all
that `libprotobuf-c-grpc-otlp` (`protobuf-c-grpc-otlp.h`) needs to push metrics.
The `.pb-c.[ch]` and `.svc.pb-c.[ch]` next to them are generated, as for the
other .proto files of the library (see `legacy/README.md` for the copies made
with the 1.5.2 plugin):

    protoc -I otlp --plugin=protoc-gen-c=... --c_out=otlp \
        otlp/opentelemetry/proto/{common/v1/common,resource/v1/resource,metrics/v1/metrics,collector/metrics/v1/metrics_service}.proto
    protoc -I otlp --plugin=protoc-gen-c-svc=... --c-svc_out=otlp \
        otlp/opentelemetry/proto/collector/metrics/v1/metrics_service.proto
