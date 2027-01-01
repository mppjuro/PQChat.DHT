import org.gradle.api.file.ArchiveOperations
import org.gradle.api.file.FileSystemOperations
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import javax.inject.Inject

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("com.google.devtools.ksp")
    id("org.jetbrains.dokka")
    id("jacoco")
}

if (file("google-services.json").exists()) {
    apply(plugin = "com.google.gms.google-services")
}

val releaseKeystore = providers.environmentVariable("PQCHAT_RELEASE_KEYSTORE").orNull
val torExecutables = configurations.create("torExecutables") {
    isCanBeConsumed = false
    isTransitive = false
}
val detektCli = configurations.create("detektCli") {
    isCanBeConsumed = false
    isTransitive = true
}
val ktlintCli = configurations.create("ktlintCli") {
    isCanBeConsumed = false
    isTransitive = true
}

jacoco {
    toolVersion = "0.8.14"
}

abstract class UnpackTorExecutables : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val archives: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    @get:Inject
    abstract val archiveOperations: ArchiveOperations

    @get:Inject
    abstract val fileSystemOperations: FileSystemOperations

    @TaskAction
    fun unpack() {
        fileSystemOperations.sync {
            from(archives.map(archiveOperations::zipTree))
            include("*/libtor.so", "*/liblyrebird.so")
            into(outputDirectory)
        }
    }
}

val unpackTorExecutables = tasks.register<UnpackTorExecutables>("unpackTorExecutables") {
    archives.from(torExecutables)
    outputDirectory.set(layout.buildDirectory.dir("generated/tor-jni"))
}

androidComponents {
    onVariants { variant ->
        variant.sources.jniLibs?.addGeneratedSourceDirectory(unpackTorExecutables, UnpackTorExecutables::outputDirectory)
    }
}

val tier5 = providers.gradleProperty("tier5").orNull == "true"

android {
    namespace = "org.pqchat.dht"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "org.pqchat.dht"
        minSdk = 26
        targetSdk = 35
        versionCode = providers.gradleProperty("releaseVersionCode").map(String::toInt).getOrElse(1)
        versionName = providers.gradleProperty("releaseVersionName").getOrElse("1.0.0")

        testInstrumentationRunner = if (tier5) "org.pqchat.dht.performance.IsolatedRunner" else "androidx.test.runner.AndroidJUnitRunner"
        testInstrumentationRunnerArguments["timeout_msec"] = "120000"
        val exactResearchMetrics = providers.gradleProperty("pqchatExactResearchMetrics").orNull == "true"
        buildConfigField("boolean", "EXACT_RESEARCH_METRICS", exactResearchMetrics.toString())
        vectorDrawables {
            useSupportLibrary = true
        }

        // Programmatic Firebase configuration via env vars / Gradle properties
        val fbProjectId = providers.environmentVariable("FIREBASE_PROJECT_ID")
            .orElse(providers.gradleProperty("FIREBASE_PROJECT_ID"))
            .getOrElse("")
        val fbAppId = providers.environmentVariable("FIREBASE_APP_ID")
            .orElse(providers.gradleProperty("FIREBASE_APP_ID"))
            .getOrElse("")
        val fbApiKey = providers.environmentVariable("FIREBASE_API_KEY")
            .orElse(providers.gradleProperty("FIREBASE_API_KEY"))
            .getOrElse("")

        buildConfigField("String", "FIREBASE_PROJECT_ID", "\"$fbProjectId\"")
        buildConfigField("String", "FIREBASE_APP_ID", "\"$fbAppId\"")
        buildConfigField("String", "FIREBASE_API_KEY", "\"$fbApiKey\"")
    }

    signingConfigs {
        if (releaseKeystore != null) {
            create("officialRelease") {
                storeFile = file(releaseKeystore)
                storePassword = providers.environmentVariable("PQCHAT_RELEASE_STORE_PASSWORD").get()
                keyAlias = providers.environmentVariable("PQCHAT_RELEASE_KEY_ALIAS").get()
                keyPassword = providers.environmentVariable("PQCHAT_RELEASE_KEY_PASSWORD").get()
            }
        }
    }

    buildTypes {
        debug {
            enableUnitTestCoverage = true
            if (tier5) applicationIdSuffix = ".tier5"
        }
        release {
            signingConfig = signingConfigs.findByName("officialRelease")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    lint {
        abortOnError = true
        warningsAsErrors = true
        checkDependencies = false
        disable += setOf(
            "GradleDependency",
            "AndroidGradlePluginVersion",
            "MonochromeLauncherIcon",
            "UnusedResources",
            "UseKtx",
            "ObsoleteSdkInt",
            "OldTargetApi",
            "SelectedPhotoAccess"
        )
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
        jniLibs {
            useLegacyPackaging = true
            keepDebugSymbols += setOf(
                "**/libtor.so",
                "**/liblyrebird.so",
                "**/libandroidx.graphics.path.so",
                "**/libdatastore_shared_counter.so",
                "**/libimage_processing_util_jni.so",
                "**/libsurface_util_jni.so"
            )
        }
    }

    sourceSets {
        getByName("test") {
            java.directories.add("src/test/java")
            kotlin.directories.add("src/performance/java")
        }
        if (tier5) {
            getByName("androidTest").kotlin.directories.addAll(listOf("src/performance/java", "src/tier5/java"))
        }
    }

    testOptions {
        animationsDisabled = true
        unitTests {
            isIncludeAndroidResources = true
            all {
                it.maxHeapSize = "2048m"
                listOf("runSlowTests", "runNightlyTests", "runRealDhtTests", "useFakeDht", "measuredIterations", "jazzer.max_duration", "jazzer.corpus", "jazzer.keep_going").forEach { prop ->
                    System.getProperty(prop)?.let { value -> it.systemProperty(prop, value) }
                }
                it.systemProperty("junit.jupiter.execution.timeout.default", "5m")
                it.systemProperty("junit.jupiter.execution.timeout.testable.method.default", "5m")
                it.systemProperty(
                    "pqchat.disableDebugMessageLogger",
                    System.getProperty("pqchat.disableDebugMessageLogger") ?: "true"
                )
                val isJazzerFuzzMode = System.getenv("JAZZER_FUZZ") == "1" || System.getProperty("jazzer.fuzz") == "true"
                val jazzerInstrumentPackages = System.getProperty("jazzer.instrument") ?: if (isJazzerFuzzMode) {
                    "org.pqchat.dht.dht.bencode.**,org.pqchat.dht.dht.krpc.**,org.pqchat.dht.dht.fuzz.**,org.pqchat.dht.crypto.**,org.pqchat.dht.media.**,org.pqchat.dht.protocol.**"
                } else {
                    "org.pqchat.dht.dht.bencode.**,org.pqchat.dht.dht.krpc.**,org.pqchat.dht.dht.fuzz.**"
                }
                it.systemProperty("jazzer.instrument", jazzerInstrumentPackages)
                it.testLogging {
                    events("passed", "skipped", "failed")
                    showExceptions = true
                    showCauses = true
                    showStackTraces = true
                    exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
                }
                it.useJUnitPlatform {
                    if (System.getenv("RUN_SLOW_TESTS") != "true" && System.getProperty("runSlowTests") != "true") {
                        excludeTags("slow", "org.pqchat.dht.SlowTest")
                    }
                    if (System.getenv("RUN_REAL_DHT_TESTS") != "true" && System.getProperty("runRealDhtTests") != "true") {
                        excludeTags("real-dht")
                    }
                }
                it.extensions.findByType(org.gradle.testing.jacoco.plugins.JacocoTaskExtension::class.java)?.apply {
                    isIncludeNoLocationClasses = true
                    excludes = listOf("jdk.internal.*")
                }
                if (System.getenv("RUN_REAL_DHT_TESTS") != "true" && System.getProperty("runRealDhtTests") != "true") {
                    it.exclude("**/integration/**")
                }
            }
        }
    }
}

tasks.withType<Test>().configureEach {
    extensions.findByType(org.gradle.testing.jacoco.plugins.JacocoTaskExtension::class.java)?.apply {
        isIncludeNoLocationClasses = true
        excludes = listOf("jdk.internal.*")
    }
    maxHeapSize = "2048m"
    listOf("runSlowTests", "runNightlyTests", "runRealDhtTests", "useFakeDht", "measuredIterations", "jazzer.max_duration", "jazzer.corpus", "jazzer.keep_going").forEach { prop ->
        System.getProperty(prop)?.let { systemProperty(prop, it) }
    }
    systemProperty("junit.jupiter.execution.timeout.default", "5m")
    systemProperty("junit.jupiter.execution.timeout.testable.method.default", "5m")
    systemProperty(
        "pqchat.disableDebugMessageLogger",
        System.getProperty("pqchat.disableDebugMessageLogger") ?: "true"
    )
    val isJazzerFuzzMode = System.getenv("JAZZER_FUZZ") == "1" || System.getProperty("jazzer.fuzz") == "true"
    val jazzerInstrumentPackages = System.getProperty("jazzer.instrument") ?: if (isJazzerFuzzMode) {
        "org.pqchat.dht.dht.bencode.**,org.pqchat.dht.dht.krpc.**,org.pqchat.dht.dht.fuzz.**,org.pqchat.dht.crypto.**,org.pqchat.dht.media.**,org.pqchat.dht.protocol.**"
    } else {
        "org.pqchat.dht.dht.bencode.**,org.pqchat.dht.dht.krpc.**,org.pqchat.dht.dht.fuzz.**"
    }
    systemProperty("jazzer.instrument", jazzerInstrumentPackages)
    testLogging {
        events("passed", "skipped", "failed")
        showExceptions = true
        showCauses = true
        showStackTraces = true
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

afterEvaluate {
    val testDebugTask = tasks.named<Test>("testDebugUnitTest")
    tasks.register<Test>("slowTest") {
        description = "Runs the slow unit and integration tests tagged with @Tag(\"slow\")."
        group = "verification"
        testClassesDirs = testDebugTask.get().testClassesDirs
        classpath = testDebugTask.get().classpath
        systemProperty("runSlowTests", "true")
        if (System.getProperty("useFakeDht") != null) {
            systemProperty("useFakeDht", System.getProperty("useFakeDht")!!)
        }
        useJUnitPlatform {
            includeTags("slow", "org.pqchat.dht.SlowTest")
        }
    }

    tasks.register<Test>("integrationTest") {
        description = "Runs the integration tests against real network / DHT."
        group = "verification"
        testClassesDirs = testDebugTask.get().testClassesDirs
        classpath = testDebugTask.get().classpath
        systemProperty("runRealDhtTests", "true")
        if (System.getProperty("measuredIterations") != null) {
            systemProperty("measuredIterations", System.getProperty("measuredIterations")!!)
        }
        useJUnitPlatform {
            includeTags("real-dht")
        }
        shouldRunAfter("testDebugUnitTest")
    }

    tasks.register("resolveUnitTestDependencies") {
        description = "Pre-resolves the exact testDebugUnitTest runtime classpath including AGP artifact transforms."
        group = "verification"
        dependsOn("compileDebugUnitTestKotlin")
        doLast {
            val resolved = testDebugTask.get().classpath.files
            logger.lifecycle("Pre-resolved ${resolved.size} unit-test runtime classpath entries.")
        }
    }

    val jacocoExcludes = listOf(
        "**/R.class",
        "**/R$*.class",
        "**/BuildConfig.*",
        "**/Manifest*.*",
        "**/*_Impl*.*",
        "**/*Test*.*",
        "**/*Preview*.*",
        "**/ComposableSingletons*.*",
        "android/**/*.*"
    )

    tasks.register<JacocoReport>("jacocoDebugUnitTestReport") {
        description = "Generates JaCoCo XML and HTML unit-test coverage reports for debug."
        group = "verification"
        dependsOn(testDebugTask)

        reports {
            xml.required.set(true)
            xml.outputLocation.set(layout.buildDirectory.file("reports/jacoco/jacocoDebugUnitTestReport/jacocoDebugUnitTestReport.xml"))
            html.required.set(true)
            html.outputLocation.set(layout.buildDirectory.dir("reports/jacoco/jacocoDebugUnitTestReport/html"))
            csv.required.set(false)
        }

        val builtInKotlinDir = layout.buildDirectory.dir("intermediates/built_in_kotlinc/debug/compileDebugKotlin/classes").get().asFile
        val kotlinClasses = if (builtInKotlinDir.exists()) {
            fileTree(builtInKotlinDir) { exclude(jacocoExcludes) }
        } else {
            fileTree(layout.buildDirectory.dir("tmp/kotlin-classes/debug")) { exclude(jacocoExcludes) }
        }
        val javaClasses = fileTree(layout.buildDirectory.dir("intermediates/javac/debug/compileDebugJavaWithJavac/classes")) {
            exclude(jacocoExcludes)
        }

        sourceDirectories.setFrom(files("src/main/java"))
        classDirectories.setFrom(files(kotlinClasses, javaClasses))
        executionData.setFrom(
            fileTree(layout.buildDirectory) {
                include(
                    "outputs/unit_test_code_coverage/debugUnitTest/testDebugUnitTest.exec",
                    "jacoco/testDebugUnitTest.exec"
                )
            }
        )
    }

    tasks.register<JavaExec>("detektCheck") {
        description = "Runs Detekt static analysis on Kotlin main sources."
        group = "verification"
        classpath = detektCli
        mainClass.set("io.gitlab.arturbosch.detekt.cli.Main")
        val reportDir = layout.buildDirectory.dir("reports/detekt").get().asFile
        val baselineFile = rootProject.file("config/detekt/baseline.xml")
        doFirst {
            reportDir.mkdirs()
        }
        args = buildList {
            add("--input")
            add(file("src/main/java").absolutePath)
            add("--config")
            add(rootProject.file("config/detekt/detekt.yml").absolutePath)
            if (baselineFile.exists()) {
                add("--baseline")
                add(baselineFile.absolutePath)
            }
            add("--report")
            add("xml:${File(reportDir, "detekt.xml").absolutePath}")
            add("--report")
            add("sarif:${File(reportDir, "detekt.sarif").absolutePath}")
            add("--report")
            add("md:${File(reportDir, "detekt.md").absolutePath}")
        }
    }

    tasks.register<JavaExec>("ktlintCheck") {
        description = "Runs ktlint formatting checks on Kotlin main sources."
        group = "verification"
        classpath = ktlintCli
        mainClass.set("com.pinterest.ktlint.Main")
        val reportDir = layout.buildDirectory.dir("reports/ktlint").get().asFile
        val baselineFile = rootProject.file("config/ktlint/baseline.xml")
        doFirst {
            reportDir.mkdirs()
        }
        args = buildList {
            add("--relative")
            add("--editorconfig=${rootProject.file(".editorconfig").absolutePath}")
            if (baselineFile.exists()) {
                add("--baseline=${baselineFile.absolutePath}")
            }
            add("--reporter=plain")
            add("--reporter=checkstyle,output=${File(reportDir, "ktlint.xml").absolutePath}")
            add("src/main/java/**/*.kt")
        }
    }
}

dependencies {
    // Executables distributed in ABI-directory JARs by the Briar Project.
    add(torExecutables.name, "org.briarproject:tor-android:0.4.9.15")
    add(torExecutables.name, "org.briarproject:lyrebird-android:0.6.2")
    // Kotlin & Coroutines
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")

    // AndroidX Core & Lifecycle
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.fragment:fragment-ktx:1.9.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.3")
    implementation("androidx.lifecycle:lifecycle-process:2.8.3")
    implementation("androidx.activity:activity-compose:1.9.0")

    // Compose
    val composeBom = platform("androidx.compose:compose-bom:2026.12.00")
    implementation(composeBom)
    androidTestImplementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    // Cryptography: Bouncy Castle (ML-KEM / Kyber-512, Ed25519, AES, HKDF)
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("net.lingala.zip4j:zip4j:2.12.0")

    // Room Database
    val roomVersion = "2.8.5"
    implementation("androidx.room:room-runtime:$roomVersion")
    implementation("androidx.room:room-ktx:$roomVersion")
    ksp("androidx.room:room-compiler:$roomVersion")

    // WorkManager (for deep sleep / doze mode polling)
    implementation("androidx.work:work-runtime-ktx:2.12.0")

    // QR Code Engine (Generation & ZXing Core)
    implementation("com.google.zxing:core:3.6.0")

    // Biometric Authentication (Optional App Lock)
    implementation("androidx.biometric:biometric:1.4.0")


    // CameraX (16 KB page-size aligned since 1.4.0+)
    implementation("androidx.camera:camera-core:1.7.0")
    implementation("androidx.camera:camera-camera2:1.7.0")
    implementation("androidx.camera:camera-lifecycle:1.7.0")
    implementation("androidx.camera:camera-view:1.7.0")

    // Firebase (Master's Thesis Anonymous Research Telemetry - Firestore & Auth only)
    implementation(platform("com.google.firebase:firebase-bom:35.3.0"))
    implementation("com.google.firebase:firebase-firestore")
    implementation("com.google.firebase:firebase-auth")

    // Testing
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    testRuntimeOnly("org.junit.vintage:junit-vintage-engine:6.1.3")
    testImplementation("org.robolectric:robolectric:4.18.1")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    testImplementation("androidx.room:room-testing:$roomVersion")
    testImplementation("com.code-intelligence:jazzer-api:0.30.0")
    testImplementation("com.code-intelligence:jazzer-junit:0.30.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:rules:1.6.1")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.4.1")

    // Documentation (Dokka Android rendering)
    dokkaPlugin("org.jetbrains.dokka:android-documentation-plugin:2.3.1")

    // Static Analysis CLI tools (AGP 9.x built-in Kotlin safe)
    add(detektCli.name, "io.gitlab.arturbosch.detekt:detekt-cli:1.23.8")
    // Keep ktlint's runtime above the Logback 1.5.34 deserialization fixes.
    constraints {
        for (module in listOf("logback-classic", "logback-core")) {
            add(ktlintCli.name, "ch.qos.logback:$module:1.5.38") {
                because("GHSA-jhq6-gfmj-v8fx, GHSA-p47f-322f-whfh and GHSA-qqpg-mvqg-649v")
            }
        }
    }
    add(ktlintCli.name, "com.pinterest.ktlint:ktlint-cli:1.8.0")
}

dokka {
    moduleName.set("PQChat.DHT")
    dokkaPublications.html {
        outputDirectory.set(rootProject.layout.buildDirectory.dir("docs/kotlin"))
        failOnWarning.set(false)
        suppressInheritedMembers.set(false)
    }
    dokkaSourceSets.configureEach {
        skipEmptyPackages.set(true)
        reportUndocumented.set(true)
        skipDeprecated.set(false)
        documentedVisibilities(
            org.jetbrains.dokka.gradle.engine.parameters.VisibilityModifier.Public,
            org.jetbrains.dokka.gradle.engine.parameters.VisibilityModifier.Protected,
            org.jetbrains.dokka.gradle.engine.parameters.VisibilityModifier.Internal
        )
        sourceLink {
            localDirectory.set(file("src/main/java"))
            remoteUrl("https://github.com/mppjuro/PQChat.DHT/tree/main/app/src/main/java")
            remoteLineSuffix.set("#L")
        }
    }
}

ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
}

kotlin {
    jvmToolchain(17)
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        freeCompilerArgs.addAll(
            "-opt-in=kotlin.RequiresOptIn",
            "-opt-in=kotlinx.coroutines.ExperimentalCoroutinesApi"
        )
    }
}

