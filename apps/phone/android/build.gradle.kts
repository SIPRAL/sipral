// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// The same plugin versions as bindings/kotlin/android/build.gradle.kts, so
// the telecom helper compiles here exactly as it does there.

plugins {
    id("com.android.application") version "9.4.1" apply false
    id("com.android.library") version "9.4.1" apply false
    id("org.jetbrains.kotlin.android") version "2.4.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.21" apply false
}

// The helper's sources are shared with the bindings' build; its output is
// kept under this build, so the two builds never write into one directory.
project(":telecom") {
    layout.buildDirectory.set(rootProject.layout.buildDirectory.dir("telecom"))
}
