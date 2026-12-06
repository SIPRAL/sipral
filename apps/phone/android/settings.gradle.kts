// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Sipral Phone for Android: the application (:app) over the telecom helper
// (:telecom), which is built from bindings/kotlin/android/telecom where it
// lives, not copied. Built by scripts/package/android.sh inside the image
// bindings/kotlin/android/Dockerfile describes, after the bindings' own
// build; sipral.aar is read from the local Maven repository that run
// writes, as the bindings' build reads it.

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

// Where scripts/package/android.sh put sipral.aar and its POM. A different
// place is named with -Psipral.repo=DIR.
val sipralRepo: File = settingsDir.resolve(
    providers.gradleProperty("sipral.repo").getOrElse("../../../target/android/maven"),
)

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven {
            url = sipralRepo.toURI()
            content { includeGroup("org.sipral") }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "sipral-phone"
include(":app", ":telecom")
project(":telecom").projectDir = settingsDir.resolve("../../../bindings/kotlin/android/telecom")
