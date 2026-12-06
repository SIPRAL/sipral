// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// Sipral Phone: one SIP account, one call at a time, through the telecom
// helper, built to show what the stack does on a phone. The AndroidX and
// Compose versions are the ones bindings/kotlin/android/sample pins, so the
// two applications are built from one set.
//
// -Psipral.variant=opus builds over the sipral.aar that carries libopus, as
// for the sample. -Psipral.phoneVersionCode=N sets the version code a store
// upload needs to be higher than the last one; without it the code is
// derived from the workspace version below.

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// the workspace's single version, read from where it is kept
val sipralVersion: String = rootDir.resolve("../../../Cargo.toml").readLines()
    .dropWhile { it.trim() != "[workspace.package]" }
    .first { it.trim().startsWith("version") }
    .substringAfter('"').substringBefore('"')
val withOpus: Boolean = providers.gradleProperty("sipral.variant").orNull == "opus"

// 1.2.3 is 100 000 000 + 10203 * 100, plus one for the variant with Opus:
// a range of its own, far above the sample's codes (10203 * 10 for 1.2.3),
// with room below the next release for uploads of the same version.
val derivedVersionCode: Int = sipralVersion.split('.').map { it.takeWhile(Char::isDigit).toInt() }
    .let { (major, minor, patch) -> 100_000_000 + ((major * 100 + minor) * 100 + patch) * 100 + if (withOpus) 1 else 0 }

android {
    namespace = "org.sipral.phone"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.sipral.phone"
        minSdk = 26
        targetSdk = 37
        versionCode = providers.gradleProperty("sipral.phoneVersionCode").orNull?.toInt() ?: derivedVersionCode
        versionName = sipralVersion + if (withOpus) "-opus" else ""
        // The ABIs sipral.aar carries, as in the sample.
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildTypes {
        // Signed afterwards, on the machine that holds the key
        // (scripts/package/android-sign.sh). Not shrunk: the natives look
        // listener classes up by name.
        release {
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // The application's own logic on the JVM against the stub jar, with
    // TestNG rather than JUnit's EPL.
    testOptions {
        unitTests {
            isReturnDefaultValues = true
            all { it.useTestNG() }
        }
    }
}

dependencies {
    implementation(project(":telecom"))
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.core:core:1.19.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.0")
    testImplementation("org.testng:testng:7.12.0")
}
