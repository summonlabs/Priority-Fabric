// Priority Fabric -- authoritative network priority classes.
// Copyright 2026 Summon Software Labs.
// SPDX-License-Identifier: Apache-2.0

#ifndef PRIORITY_FABRIC_EXPORT_HPP
#define PRIORITY_FABRIC_EXPORT_HPP

// The library is usable as a static archive (default) or as a shared library.
// PRIORITY_FABRIC_SHARED is defined by the build system only when the shared
// flavour is selected.
//
// An exported class with members of the standard library is warning C4251, which
// is an error here. On Windows every symbol therefore leaves the library through
// a module definition file (WINDOWS_EXPORT_ALL_SYMBOLS), and nothing is marked.
#if !defined(_WIN32) && defined(PRIORITY_FABRIC_SHARED)
#define PF_API __attribute__((visibility("default")))
#else
#define PF_API
#endif

#if defined(__GNUC__) || defined(__clang__)
#define PF_HIDDEN __attribute__((visibility("hidden")))
#else
#define PF_HIDDEN
#endif

// Marks internal linkage helpers that are intentionally part of the public translation
// unit set but not part of the documented API surface.
#define PF_INTERNAL

#endif  // PRIORITY_FABRIC_EXPORT_HPP
