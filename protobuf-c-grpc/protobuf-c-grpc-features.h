/*
 * What this library can use of protobuf-c, by its version.
 *
 * protobuf-c 1.5.3 added what the JSON, text and YAML code, the descriptor
 * printer and the registry make use of: the resolved edition features of
 * messages, enums and fields (ProtobufCFeatures), a field's ProtobufCFieldDescriptorExt
 * (the `json_name`, and the features that differ), PROTOBUF_C_FIELD_FLAG_MAP,
 * and ProtobufCManifest. Against an older protobuf-c this library builds
 * without them:
 *
 *  - JSON and text name fields in lowerCamelCase (or as written, for text),
 *    treat every enum as open, check the UTF-8 of every string, and show maps
 *    as the repeated messages that they are;
 *  - the descriptor printer (protobuf-c-grpc-describe.h) writes proto2 and
 *    proto3 with the labels as they are;
 *  - the registry (protobuf-c-registry.h), which makes descriptors from the
 *    features, is not built, and neither are the manifests, the reflection
 *    client and what builds on them (the grpcurl-clone example), and neither is
 *    the OTLP exporter (protobuf-c-grpc-otlp.h: its protos need proto3 `optional`).
 *
 * Code that must work with both tests these macros, which are 1 or 0.
 */
#ifndef PROTOBUF_C_GRPC_FEATURES_H_
#define PROTOBUF_C_GRPC_FEATURES_H_

#include <protobuf-c/protobuf-c.h>

/** Field descriptors have `ext`, with a `json_name`. */
#define PROTOBUF_C_GRPC_USE_JSON_NAMES	(PROTOBUF_C_VERSION_NUMBER >= 1005003)
/** Messages, enums and (through `ext`) fields have `features`. */
#define PROTOBUF_C_GRPC_USE_FEATURES	(PROTOBUF_C_VERSION_NUMBER >= 1005003)
/** PROTOBUF_C_FIELD_FLAG_MAP exists, and is set on map fields. */
#define PROTOBUF_C_GRPC_USE_MAP_FLAG	(PROTOBUF_C_VERSION_NUMBER >= 1005003)
/** ProtobufCManifest exists. */
#define PROTOBUF_C_GRPC_USE_MANIFEST	(PROTOBUF_C_VERSION_NUMBER >= 1005003)
/** The registry, and what is built on it, can be built. */
#define PROTOBUF_C_GRPC_HAVE_REGISTRY \
	(PROTOBUF_C_GRPC_USE_JSON_NAMES && PROTOBUF_C_GRPC_USE_FEATURES && \
	 PROTOBUF_C_GRPC_USE_MAP_FLAG && PROTOBUF_C_GRPC_USE_MANIFEST)

#if PROTOBUF_C_GRPC_USE_MAP_FLAG
#define PROTOBUF_C_GRPC_FIELD_IS_MAP(f) (((f)->flags & PROTOBUF_C_FIELD_FLAG_MAP) != 0)
#else
#define PROTOBUF_C_GRPC_FIELD_IS_MAP(f) 0
#endif

#endif
