// build.gradle.kts|client/android/app-integration/v6/build.gradle.kts|rev 6.1.0
plugins {
    id("com.android.application") version "8.11.1"
}

android {
    namespace = "io.netbranch.mobile"
    compileSdk = 36
    defaultConfig {
        applicationId = "io.netbranch.mobile"
        minSdk = 26
        targetSdk = 36
        versionCode = 60000
        versionName = "6.0.0"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(files("libs/mobilejoin.aar"))
}
