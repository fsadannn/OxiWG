import org.gradle.process.ExecOperations
import javax.inject.Inject

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

/** An Android architecture: what Flutter, Android and Rust call it. */
class Target(val flutter: String, val abi: String, val rust: String)

// 64-bit ARM only. The emulator's x86_64 is there for testing: `--target-platform android-x64`.
val targets =
    listOf(
        Target("android-arm64", "arm64-v8a", "aarch64-linux-android"),
        Target("android-x64", "x86_64", "x86_64-linux-android"),
    ).let { all ->
        val asked = (findProperty("target-platform") as String?)?.split(',').orEmpty()
        all.filter { it.flutter in asked }.ifEmpty { all.take(1) }
    }

android {
    namespace = "io.github.fsadannn.oxiwg"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // ".test" while these are test builds: they are signed with a throwaway key,
        // and the real app has to be installable next to it with its own.
        applicationId = "io.github.fsadannn.oxiwg.test"
        // Android 8: foreground services and notification channels as the app uses them.
        minSdk = 26
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    packaging {
        // Libraries bring theirs for every architecture, and with one of those the app would
        // install on phones the engine isn't built for. Flutter overrides `abiFilters`.
        val built = targets.map { it.abi }
        jniLibs.excludes += listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64").minus(built).map { "lib/$it/**" }
    }

    signingConfigs {
        // Where the key is stays out of the repository; see "The Android app" in
        // docs/DEVELOPMENT.md. Without it, Gradle signs with this computer's debug key.
        val keystore = System.getenv("OXIWG_KEYSTORE")
        if (keystore != null) {
            create("oxiwg") {
                storeFile = file(keystore)
                storePassword = System.getenv("OXIWG_KEYSTORE_PASSWORD")
                keyAlias = "oxiwg"
                keyPassword = System.getenv("OXIWG_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("oxiwg") ?: signingConfigs.getByName("debug")
            proguardFile("proguard-rules.pro")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    implementation("androidx.camera:camera-camera2:1.7.0")
    implementation("androidx.camera:camera-lifecycle:1.7.0")
    // Decodes QR codes. Google's ML Kit would report its use to Google.
    implementation("com.google.zxing:core:3.6.0")
}

/** Builds crates/android for each architecture, laid out as Android expects its libraries. */
abstract class CargoBuild
    @Inject
    constructor(private val exec: ExecOperations) : DefaultTask() {
        @get:Input abstract val abiToTarget: MapProperty<String, String>

        @get:Input abstract val minSdk: Property<Int>

        @get:Internal abstract val workspace: DirectoryProperty

        @get:Internal abstract val ndk: DirectoryProperty

        @get:OutputDirectory abstract val output: DirectoryProperty

        @TaskAction
        fun build() {
            val windows = System.getProperty("os.name").startsWith("Windows")
            val bin = ndk.get().dir("toolchains/llvm/prebuilt").asFile.listFiles()!!.single().resolve("bin")
            // Nothing left of an earlier build for another architecture.
            output.get().asFile.deleteRecursively()
            for ((abi, target) in abiToTarget.get()) {
                val clang = bin.resolve("$target${minSdk.get()}-clang" + if (windows) ".cmd" else "")
                val env = target.replace('-', '_')
                exec.exec {
                    workingDir = workspace.get().asFile
                    environment("CARGO_TARGET_${env.uppercase()}_LINKER", clang)
                    environment("CC_$env", clang)
                    environment("AR_$env", bin.resolve("llvm-ar" + if (windows) ".exe" else ""))
                    // Always optimized: this is what gets measured, also in a debug app.
                    commandLine("cargo", "build", "--locked", "--release", "-p", "oxiwg-android", "--target", target)
                }
                val built = System.getenv("CARGO_TARGET_DIR")?.let(::File) ?: workspace.get().asFile.resolve("target")
                built.resolve("$target/release/liboxiwg_android.so")
                    .copyTo(output.get().asFile.resolve("$abi/liboxiwg_android.so"), overwrite = true)
            }
        }
    }

androidComponents {
    onVariants { variant ->
        val name = variant.name.replaceFirstChar { it.uppercase() }
        val cargo =
            tasks.register<CargoBuild>("cargoBuild$name") {
                abiToTarget.set(targets.associate { it.abi to it.rust })
                minSdk.set(variant.minSdk.apiLevel)
                workspace.set(rootProject.layout.projectDirectory.dir("../.."))
                ndk.set(sdkComponents.ndkDirectory)
                // Cargo knows what changed.
                outputs.upToDateWhen { false }
            }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargo, CargoBuild::output)
    }
}
