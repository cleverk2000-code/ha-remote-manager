plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "local.y700.sensevoice"
    compileSdk = 35
    defaultConfig {
        applicationId = "local.y700.sensevoice"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
        ndk { abiFilters += "arm64-v8a" }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies {
    implementation(files("libs/sherpa.aar"))
    implementation("org.apache.commons:commons-compress:1.27.1")
}
