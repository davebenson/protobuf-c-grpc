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
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

// Author: kenton@google.com (Kenton Varda)
//  Based on original Protocol Buffers design by
//  Sanjay Ghemawat, Jeff Dean, and others.

// Copyright (c) 2008-2025, Dave Benson and the protobuf-c authors.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above
// copyright notice, this list of conditions and the following disclaimer
// in the documentation and/or other materials provided with the
// distribution.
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
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

// Derived from the service generator of protoc-gen-c (protobuf-c), by Dave Benson.

#include <google/protobuf/descriptor.h>
#include <google/protobuf/io/printer.h>

#include "svc_helpers.h"
#include "svc_service.h"

namespace protobuf_c_svc {

// The streaming flags of a method (see ProtobufCSvcDescriptor).
static std::string MethodFlags(const google::protobuf::MethodDescriptor* method) {
  std::string flags;
  if (method->client_streaming()) flags = "PROTOBUF_C_METHOD_FLAG_INPUT_STREAMING";
  if (method->server_streaming()) {
    if (!flags.empty()) flags += " | ";
    flags += "PROTOBUF_C_METHOD_FLAG_OUTPUT_STREAMING";
  }
  return flags.empty() ? "0" : flags;
}

// The parameters after `service`, which depend on the kind of method (see
// ProtobufCAsyncInvokeData). Requests always come before responses.
static std::vector<std::string> Parameters(const google::protobuf::MethodDescriptor* method) {
  std::vector<std::string> params;
  if (method->client_streaming()) {
    params.push_back("ProtobufCPushStream *requests");
  } else {
    params.push_back("const " + FullNameToC(method->input_type()->full_name(),
                                            method->input_type()->file()) + " *input");
  }
  if (method->server_streaming()) {
    params.push_back("ProtobufCPushStream *responses");
  } else {
    params.push_back(FullNameToC(method->output_type()->full_name(),
                                 method->output_type()->file()) + "__AsyncSvcClosure closure");
    params.push_back("void *closure_data");
  }
  return params;
}

// The same for the synchronous service: what comes after `service`, and the
// type returned. A method with one response also has somewhere to put the
// error.
static std::vector<std::string> SyncParameters(const google::protobuf::MethodDescriptor* method) {
  std::vector<std::string> params;
  if (method->client_streaming()) {
    params.push_back("ProtobufCPullStream *requests");
  } else {
    params.push_back("const " + FullNameToC(method->input_type()->full_name(),
                                            method->input_type()->file()) + " *input");
  }
  if (!method->server_streaming()) params.push_back("ProtobufCError *error");
  return params;
}

static std::string SyncReturnType(const google::protobuf::MethodDescriptor* method) {
  if (method->server_streaming()) return "ProtobufCPullStream *";
  return FullNameToC(method->output_type()->full_name(),
                     method->output_type()->file()) + " *";
}

// `head` is everything up to and including the "(" and the service parameter.
static void PrintSignature(google::protobuf::io::Printer* printer,
                           const std::string& head, const std::string& pad,
                           const google::protobuf::MethodDescriptor* method,
                           const std::string& tail) {
  std::string text = head;
  for (const std::string& param : Parameters(method)) {
    text += ",\n" + pad + param;
  }
  text += tail;
  printer->PrintRaw(text);
}

ServiceGenerator::ServiceGenerator(const google::protobuf::ServiceDescriptor* descriptor,
                                   const std::string& dllexport_decl)
  : descriptor_(descriptor) {
  vars_["name"] = std::string(descriptor_->name());
  vars_["fullname"] = std::string(descriptor_->full_name());
  vars_["cname"] = FullNameToC(descriptor_->full_name(), descriptor_->file());
  vars_["lcfullname"] = FullNameToLower(descriptor_->full_name(), descriptor_->file());
  vars_["ucfullname"] = FullNameToUpper(descriptor_->full_name(), descriptor_->file());
  vars_["lcfullpadd"] = ConvertToSpaces(vars_["lcfullname"]);
  vars_["package"] = std::string(descriptor_->file()->package());
  if (dllexport_decl.empty()) {
    vars_["dllexport"] = "";
  } else {
    vars_["dllexport"] = dllexport_decl + " ";
  }
}

ServiceGenerator::~ServiceGenerator() {}

// Header stuff.
// Source file stuff.
struct MethodIndexAndName { unsigned i; compat::StringView name; };
static int
compare_method_index_and_name_by_name (const void *a, const void *b)
{
  const MethodIndexAndName *ma = (const MethodIndexAndName *) a;
  const MethodIndexAndName *mb = (const MethodIndexAndName *) b;
  return ma->name.compare(mb->name);
}

void ServiceGenerator::GenerateSyncSvcVfuncs(google::protobuf::io::Printer* printer)
{
  printer->Print(vars_,
		 "typedef struct $cname$__SyncSvc $cname$__SyncSvc;\n"
		 "struct $cname$__SyncSvc\n"
		 "{\n"
		 "  ProtobufCSyncSvc base;\n");
  for (int i = 0; i < descriptor_->method_count(); i++) {
    const google::protobuf::MethodDescriptor* method = descriptor_->method(i);
    std::string head = "  " + SyncReturnType(method) + "(*" +
        CamelToLower(method->name()) + ")(";
    std::string pad(head.size(), ' ');
    std::string text = head + vars_["cname"] + "__SyncSvc *service";
    for (const std::string& param : SyncParameters(method))
      text += ",\n" + pad + param;
    printer->PrintRaw(text + ");\n");
  }
  printer->Print(vars_,
		 "};\n"
		 "typedef void (*$cname$__SyncSvcDestroy)($cname$__SyncSvc *);\n"
		 "void $lcfullname$__sync_svc_init ($cname$__SyncSvc *service,\n"
		 "     $lcfullpadd$             $cname$__SyncSvcDestroy destroy);\n");
}
void ServiceGenerator::GenerateSyncSvcInitMacros(google::protobuf::io::Printer* printer)
{
  printer->Print(vars_,
		 "#define $ucfullname$__SYNC_SVC_BASE_INIT \\\n"
		 "    { &$lcfullname$__svc_descriptor, protobuf_c_sync_svc_invoke_internal, \\\n"
		 "      protobuf_c_sync_svc_default_free_message, NULL }\n"
		 "#define $ucfullname$__SYNC_SVC_INIT(function_prefix__) \\\n"
		 "    { $ucfullname$__SYNC_SVC_BASE_INIT");
  for (int i = 0; i < descriptor_->method_count(); i++) {
    vars_["method"] = CamelToLower(descriptor_->method(i)->name());
    printer->Print(vars_, ",\\\n      function_prefix__ ## $method$");
  }
  printer->Print(vars_, "  }\n");
}
void ServiceGenerator::GenerateSyncSvcCallersDeclarations(google::protobuf::io::Printer* printer)
{
  std::string lcfullname = FullNameToLower(descriptor_->full_name(), descriptor_->file());
  for (int i = 0; i < descriptor_->method_count(); i++) {
    const google::protobuf::MethodDescriptor* method = descriptor_->method(i);
    std::string head = SyncReturnType(method) + lcfullname + "__sync_svc__" +
        CamelToLower(method->name()) + "(";
    std::string pad(head.size(), ' ');
    std::string text = head + "ProtobufCSyncSvc *service";
    for (const std::string& param : SyncParameters(method))
      text += ",\n" + pad + param;
    printer->PrintRaw(text + ");\n");
    if (!method->server_streaming()) {
      // the response is the service's to release, not __free_unpacked()'s
      std::string name = lcfullname + "__sync_svc__" + CamelToLower(method->name());
      printer->PrintRaw(
          "static inline void\n" + name + "__free_response(ProtobufCSyncSvc *service,\n" +
          std::string(name.size() + 16, ' ') + SyncReturnType(method) + "response)\n" +
          "{\n  protobuf_c_sync_svc_free_message(service, response);\n}\n");
    }
  }
}
void ServiceGenerator::GenerateSvcVfuncs(google::protobuf::io::Printer* printer)
{
  printer->Print(vars_,
		 "typedef struct $cname$__AsyncSvc $cname$__AsyncSvc;\n"
		 "struct $cname$__AsyncSvc\n"
		 "{\n"
		 "  ProtobufCAsyncSvc base;\n");
  for (int i = 0; i < descriptor_->method_count(); i++) {
    const google::protobuf::MethodDescriptor* method = descriptor_->method(i);
    std::string lcname = CamelToLower(method->name());
    vars_["method"] = lcname;
    vars_["metpad"] = ConvertToSpaces(lcname);
    {
      std::string head = "  void (*" + lcname + ")(";
      std::string pad(head.size(), ' ');
      PrintSignature(printer, head + vars_["cname"] + "__AsyncSvc *service", pad,
                     method, ");\n");
    }
  }
  printer->Print(vars_,
		 "};\n");
  printer->Print(vars_,
		 "typedef void (*$cname$__AsyncSvcDestroy)($cname$__AsyncSvc *);\n"
		 "void $lcfullname$__async_svc_init ($cname$__AsyncSvc *service,\n"
		 "     $lcfullpadd$        $cname$__AsyncSvcDestroy destroy);\n");
}
void ServiceGenerator::GenerateSvcInitMacros(google::protobuf::io::Printer* printer)
{
  printer->Print(vars_,
		 "#define $ucfullname$__ASYNC_SVC_BASE_INIT \\\n"
		 "    { &$lcfullname$__svc_descriptor, protobuf_c_async_svc_invoke_internal, NULL }\n"
		 "#define $ucfullname$__ASYNC_SVC_INIT(function_prefix__) \\\n"
		 "    { $ucfullname$__ASYNC_SVC_BASE_INIT");
  for (int i = 0; i < descriptor_->method_count(); i++) {
    const google::protobuf::MethodDescriptor* method = descriptor_->method(i);
    std::string lcname = CamelToLower(method->name());
    vars_["method"] = lcname;
    vars_["metpad"] = ConvertToSpaces(lcname);
    printer->Print(vars_,
                   ",\\\n      function_prefix__ ## $method$");
  }
  printer->Print(vars_,
		 "  }\n");
}
void ServiceGenerator::GenerateSvcCallersDeclarations(google::protobuf::io::Printer* printer)
{
  for (int i = 0; i < descriptor_->method_count(); i++) {
    const google::protobuf::MethodDescriptor* method = descriptor_->method(i);
    std::string lcname = CamelToLower(method->name());
    std::string lcfullname = FullNameToLower(descriptor_->full_name(), descriptor_->file());
    vars_["method"] = lcname;
    vars_["metpad"] = ConvertToSpaces(lcname);
    {
      std::string head = "void " + lcfullname + "__async_svc__" + lcname + "(";
      std::string pad(head.size(), ' ');
      PrintSignature(printer, head + "ProtobufCAsyncSvc *service", pad, method,
                     ");\n");
    }
  }
}

void ServiceGenerator::GenerateSyncSvcInit(google::protobuf::io::Printer* printer)
{
  printer->Print(vars_,
		 "void $lcfullname$__sync_svc_init ($cname$__SyncSvc *service,\n"
		 "     $lcfullpadd$             $cname$__SyncSvcDestroy destroy)\n"
		 "{\n"
		 "  protobuf_c_sync_svc_generated_init (&service->base,\n"
		 "                                          &$lcfullname$__svc_descriptor,\n"
		 "                                          (void (*)(ProtobufCSyncSvc *)) destroy);\n"
		 "}\n");
}
void ServiceGenerator::GenerateSyncSvcCallersImplementations(google::protobuf::io::Printer* printer)
{
  std::string lcfullname = FullNameToLower(descriptor_->full_name(), descriptor_->file());
  for (int i = 0; i < descriptor_->method_count(); i++) {
    const google::protobuf::MethodDescriptor* method = descriptor_->method(i);
    std::string head = SyncReturnType(method) + lcfullname + "__sync_svc__" +
        CamelToLower(method->name()) + "(";
    std::string pad(head.size(), ' ');
    std::string text = head + "ProtobufCSyncSvc *service";
    for (const std::string& param : SyncParameters(method))
      text += ",\n" + pad + param;
    text += ")\n{\n";
    bool in = method->client_streaming(), out = method->server_streaming();
    if (out) {
      text += "  ProtobufCPullStream *responses = NULL;\n";
    } else {
      text += "  ProtobufCSyncCallResult result = { PROTOBUF_C_ERROR_INIT, NULL };\n";
    }
    text += "  ProtobufCSyncInvokeData data = { sizeof(ProtobufCSyncInvokeData), " +
        SimpleItoa(i) + ",\n    ";
    text += in ? "NULL, requests" : "(const ProtobufCMessage *) input, NULL";
    text += ",\n    ";
    text += out ? "NULL, &responses" : "&result, NULL";
    text += " };\n";
    text += "  protobuf_c_sync_svc_invoke(service, &" + lcfullname +
        "__svc_descriptor, &data);\n";
    if (out) {
      text += "  return responses;\n}\n";
    } else {
      text += "  return (" + SyncReturnType(method) +
          ") protobuf_c_sync_call_result_take(&result, error);\n}\n";
    }
    printer->PrintRaw(text);
  }
}
void ServiceGenerator::GenerateSvcInit(google::protobuf::io::Printer* printer)
{
  printer->Print(vars_,
		 "void $lcfullname$__async_svc_init ($cname$__AsyncSvc *service,\n"
		 "     $lcfullpadd$        $cname$__AsyncSvcDestroy destroy)\n"
		 "{\n"
		 "  protobuf_c_async_svc_generated_init (&service->base,\n"
		 "                                     &$lcfullname$__svc_descriptor,\n"
		 "                                     (ProtobufCAsyncSvcDestroy) destroy);\n"
		 "}\n");
}

void ServiceGenerator::GenerateSvcCallersImplementations(google::protobuf::io::Printer* printer)
{
  for (int i = 0; i < descriptor_->method_count(); i++) {
    const google::protobuf::MethodDescriptor* method = descriptor_->method(i);
    std::string lcname = CamelToLower(method->name());
    std::string lcfullname = FullNameToLower(descriptor_->full_name(), descriptor_->file());
    vars_["method"] = lcname;
    vars_["metpad"] = ConvertToSpaces(lcname);
    {
      std::string head = "void " + lcfullname + "__async_svc__" + lcname + "(";
      std::string pad(head.size(), ' ');
      PrintSignature(printer, head + "ProtobufCAsyncSvc *service", pad, method,
                     ")\n{\n");
    }
    std::string body =
        "  ProtobufCAsyncInvokeData data = { sizeof(ProtobufCAsyncInvokeData), " +
        SimpleItoa(i) + ",\n";
    body += "    ";
    body += method->client_streaming() ? "NULL, requests"
                                       : "(const ProtobufCMessage *) input, NULL";
    body += ", ";
    body += method->server_streaming() ? "responses" : "NULL";
    body += ",\n    ";
    body += method->server_streaming() ? "NULL, NULL"
                                       : "(ProtobufCAsyncSvcClosure) closure, closure_data";
    body += " };\n";
    body += "  assert(service->descriptor == &" + lcfullname + "__svc_descriptor);\n";
    body += "  service->invoke(service, &data);\n}\n";
    printer->PrintRaw(body);
  }
}


// The streaming flags of the methods, and the ProtobufCSvcDescriptor.
void ServiceGenerator::GenerateSvcDescriptor(google::protobuf::io::Printer* printer)
{
  int n_methods = descriptor_->method_count();
  std::vector<MethodIndexAndName> mi_array;
  bool optimize_code_size = descriptor_->file()->options().has_optimize_for() &&
    descriptor_->file()->options().optimize_for() ==
    google::protobuf::FileOptions_OptimizeMode_CODE_SIZE;

  vars_["n_methods"] = SimpleItoa(n_methods);
  printer->Print(vars_, "static const ProtobufCSvcMethodDescriptor $lcfullname$__svc_method_descriptors[$n_methods$] =\n"
                        "{\n");
  for (int i = 0; i < n_methods; i++) {
    const google::protobuf::MethodDescriptor* method = descriptor_->method(i);
    vars_["method"] = std::string(method->name());
    vars_["input_descriptor"] = "&" + FullNameToLower(method->input_type()->full_name(), method->input_type()->file()) + "__descriptor";
    vars_["output_descriptor"] = "&" + FullNameToLower(method->output_type()->full_name(), method->output_type()->file()) + "__descriptor";
    vars_["method_flags"] = MethodFlags(method);
    if (optimize_code_size) {
      printer->Print(vars_,
          "  { NULL, $input_descriptor$, $output_descriptor$, $method_flags$, 0, NULL, NULL }, /* CODE_SIZE */\n");
    } else {
      printer->Print(vars_,
          "  { \"$method$\", $input_descriptor$, $output_descriptor$, $method_flags$, 0, NULL, NULL },\n");
    }
    mi_array.push_back({static_cast<unsigned>(i), method->name()});
  }
  printer->Print(vars_, "};\n");

  if (!optimize_code_size) {
    qsort(&mi_array[0],
          mi_array.size(),
          sizeof(MethodIndexAndName),
          compare_method_index_and_name_by_name);
    printer->Print(vars_, "static const unsigned $lcfullname$__svc_method_indices_by_name[] = {\n");
    for (int i = 0; i < n_methods; i++) {
      vars_["i"] = SimpleItoa(mi_array[i].i);
      vars_["name"] = std::string(mi_array[i].name);
      vars_["comma"] = (i + 1 < n_methods) ? "," : " ";
      printer->Print(vars_, "  $i$$comma$        /* $name$ */\n");
    }
    printer->Print(vars_, "};\n");
  }

  vars_["name"] = std::string(descriptor_->name());
  if (optimize_code_size) {
    printer->Print(vars_, "const ProtobufCSvcDescriptor $lcfullname$__svc_descriptor =\n"
        "{\n"
        "  PROTOBUF_C__SVC_DESCRIPTOR_MAGIC,\n"
        "  NULL,NULL,NULL,NULL, /* CODE_SIZE */\n"
        "  $n_methods$,\n"
        "  $lcfullname$__svc_method_descriptors,\n"
        "  NULL, /* CODE_SIZE */\n"
        "  NULL, NULL, NULL\n"
        "};\n");
  } else {
    printer->Print(vars_, "const ProtobufCSvcDescriptor $lcfullname$__svc_descriptor =\n"
        "{\n"
        "  PROTOBUF_C__SVC_DESCRIPTOR_MAGIC,\n"
        "  \"$fullname$\",\n"
        "  \"$name$\",\n"
        "  \"$cname$\",\n"
        "  \"$package$\",\n"
        "  $n_methods$,\n"
        "  $lcfullname$__svc_method_descriptors,\n"
        "  $lcfullname$__svc_method_indices_by_name,\n"
        "  NULL, NULL, NULL\n"
        "};\n");
  }
}

void ServiceGenerator::GenerateHeader(google::protobuf::io::Printer* printer)
{
  printer->Print(vars_,
		 "extern const ProtobufCSvcDescriptor $lcfullname$__svc_descriptor;\n");
  GenerateSvcVfuncs(printer);
  GenerateSvcInitMacros(printer);
  GenerateSvcCallersDeclarations(printer);
  GenerateSyncSvcVfuncs(printer);
  GenerateSyncSvcInitMacros(printer);
  GenerateSyncSvcCallersDeclarations(printer);
}

void ServiceGenerator::GenerateSource(google::protobuf::io::Printer* printer)
{
  GenerateSvcDescriptor(printer);
  GenerateSvcCallersImplementations(printer);
  GenerateSvcInit(printer);
  GenerateSyncSvcInit(printer);
  GenerateSyncSvcCallersImplementations(printer);
}

}  // namespace protobuf_c_svc
