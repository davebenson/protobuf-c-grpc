// Protocol Buffers - Google's data interchange format
// Copyright 2008 Google Inc.  All rights reserved.
// http://code.google.com/p/protobuf/
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above
// copyright notice, this list of conditions and the following disclaimer
// in the documentation and/or other materials provided with the
// distribution.
//     * Neither the name of Google Inc. nor the names of its
// contributors may be used to endorse or promote products derived from
// this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
// A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT

// protoc-gen-c-svc: the code of services that stream and report errors
// (ProtobufCAsyncSvc, ProtobufCSyncSvc of protobuf-c-grpc), for the files that
// protoc-gen-c makes the messages of. For foo.proto, which has services, it
// writes foo.svc.pb-c.h and foo.svc.pb-c.c.

#ifndef PROTOBUF_C_GRPC_SVC_GENERATOR_H__
#define PROTOBUF_C_GRPC_SVC_GENERATOR_H__

#include <string>
#include <vector>

#include <google/protobuf/compiler/code_generator.h>
#include <google/protobuf/descriptor.h>

namespace protobuf_c_svc {

class SvcGenerator : public google::protobuf::compiler::CodeGenerator {
 public:
  bool Generate(const google::protobuf::FileDescriptor* file,
                const std::string& parameter,
                google::protobuf::compiler::GeneratorContext* context,
                std::string* error) const;

  // Also, with the generator option manifest-tag=<tag>: <tag>-svc-manifest.pb-c.[ch],
  // with the ProtobufCSvcManifest <tag>__svc_manifest of all the services of the run.
  bool GenerateAll(const std::vector<const google::protobuf::FileDescriptor*>& files,
                   const std::string& parameter,
                   google::protobuf::compiler::GeneratorContext* context,
                   std::string* error) const;

  uint64_t GetSupportedFeatures() const {
#if GOOGLE_PROTOBUF_VERSION >= 5026000
    return FEATURE_PROTO3_OPTIONAL | FEATURE_SUPPORTS_EDITIONS;
#else
    return FEATURE_PROTO3_OPTIONAL;
#endif
  }

#if GOOGLE_PROTOBUF_VERSION >= 5026000
  google::protobuf::Edition GetMinimumEdition() const { return google::protobuf::Edition::EDITION_PROTO2; }
  google::protobuf::Edition GetMaximumEdition() const { return google::protobuf::Edition::EDITION_2023; }
#endif
};

}  // namespace protobuf_c_svc

#endif  // PROTOBUF_C_GRPC_SVC_GENERATOR_H__
