plugins {
    id("com.android.application")
}

android {
    namespace = "com.ogpoopdogg.scan"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.ogpoopdogg.scan"
        minSdk = 33          // Galaxy S23 shipped with Android 13
        targetSdk = 36
        versionCode = (System.getenv("GITHUB_RUN_NUMBER") ?: "1").toInt()
        versionName = "0.1." + (System.getenv("GITHUB_RUN_NUMBER") ?: "0")
        // Ed25519 public key for the signed feed bundle, from the FEED_PUBLIC_KEY repo variable.
        buildConfigField("String", "FEED_PUBLIC_KEY", "\"" + (System.getenv("FEED_PUBLIC_KEY") ?: "") + "\"")
    }

    signingConfigs {
        create("release") {
            val ks = System.getenv("SCAN_KEYSTORE_PATH")
            if (ks != null && file(ks).exists()) {
                storeFile = file(ks)
                storePassword = System.getenv("SCAN_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("SCAN_KEY_ALIAS")
                keyPassword = System.getenv("SCAN_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            val ks = System.getenv("SCAN_KEYSTORE_PATH")
            signingConfig = if (ks != null && file(ks).exists()) signingConfigs.getByName("release")
                            else signingConfigs.getByName("debug")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        // QUERY_ALL_PACKAGES is required: this is an antivirus-style scanner.
        disable += "QueryAllPackagesPermission"
        abortOnError = false
    }
}

dependencies {
    implementation("androidx.work:work-runtime-ktx:2.12.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
}
