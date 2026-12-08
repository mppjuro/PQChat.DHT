buildscript {
    fun isVersionOlderThan(current: String?, minimum: String): Boolean {
        if (current.isNullOrBlank()) return false
        val currentParts = current.substringBefore("-").split(".").map { it.toIntOrNull() ?: return false }
        val minParts = minimum.substringBefore("-").split(".").map { it.toIntOrNull() ?: return false }
        for (i in 0 until maxOf(currentParts.size, minParts.size)) {
            val c = currentParts.getOrElse(i) { 0 }
            val m = minParts.getOrElse(i) { 0 }
            if (c != m) return c < m
        }
        return false
    }

    configurations.configureEach {
        resolutionStrategy.eachDependency {
            val g = requested.group
            val n = requested.name
            val v = requested.version
            if (g == "org.bouncycastle" && n in setOf("bcprov-jdk18on", "bcpkix-jdk18on", "bcutil-jdk18on")) {
                if (isVersionOlderThan(v, "1.87")) {
                    useVersion("1.87")
                    because("Upgrade Bouncy Castle to >= 1.85 / 1.84 for Dependabot security advisories")
                }
            }
            if (g == "com.google.guava" && n == "guava") {
                val target = if (v?.endsWith("-android") == true) "33.7.2-android" else "33.7.2-jre"
                if (isVersionOlderThan(v, target)) {
                    useVersion(target)
                    because("Upgrade Guava to >= 33.7.2 for deserialization DoS advisory")
                }
            }
            if ((g == "com.fasterxml.jackson" && n == "jackson-bom") ||
                (g == "com.fasterxml.jackson.core" && n in setOf("jackson-core", "jackson-databind")) ||
                (g == "com.fasterxml.jackson.module" && n == "jackson-module-kotlin") ||
                (g == "com.fasterxml.jackson.dataformat" && n == "jackson-dataformat-xml")
            ) {
                if (isVersionOlderThan(v, "2.22.4")) {
                    useVersion("2.22.4")
                    because("Upgrade Jackson to >= 2.22.3 for ReDoS and databind advisories")
                }
            }
            if (g == "org.jdom" && n == "jdom2") {
                if (isVersionOlderThan(v, "2.0.6.1")) {
                    useVersion("2.0.6.1")
                    because("Upgrade JDOM2 to >= 2.0.6.1 for XXE advisory")
                }
            }
            if (g == "org.bitbucket.b_c" && n == "jose4j") {
                if (isVersionOlderThan(v, "0.9.7")) {
                    useVersion("0.9.7")
                    because("Upgrade jose4j to >= 0.9.6 for compressed JWE DoS advisory")
                }
            }
            if (g == "org.apache.commons" && n == "commons-lang3") {
                if (isVersionOlderThan(v, "3.22.0")) {
                    useVersion("3.22.0")
                    because("Upgrade Commons Lang3 to >= 3.18.0 for uncontrolled recursion advisory")
                }
            }
            if (g == "org.apache.httpcomponents" && n == "httpclient") {
                if (isVersionOlderThan(v, "4.5.14")) {
                    useVersion("4.5.14")
                    because("Upgrade Apache HttpClient to >= 4.5.13 for XSS advisory")
                }
            }
        }
    }
}

plugins {
    id("com.android.application") version "9.5.3" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0" apply false
    id("com.google.devtools.ksp") version "2.3.15" apply false
    id("com.google.gms.google-services") version "4.6.0" apply false
    id("org.jetbrains.dokka") version "2.3.0" apply false
}

private fun isVersionOlderThan(current: String?, minimum: String): Boolean {
    if (current.isNullOrBlank()) return false
    val currentParts = current.substringBefore("-").split(".").map { it.toIntOrNull() ?: return false }
    val minParts = minimum.substringBefore("-").split(".").map { it.toIntOrNull() ?: return false }
    for (i in 0 until maxOf(currentParts.size, minParts.size)) {
        val c = currentParts.getOrElse(i) { 0 }
        val m = minParts.getOrElse(i) { 0 }
        if (c != m) return c < m
    }
    return false
}

allprojects {
    configurations.configureEach {
        resolutionStrategy.eachDependency {
            val g = requested.group
            val n = requested.name
            val v = requested.version
            if (g == "org.bouncycastle" && n in setOf("bcprov-jdk18on", "bcpkix-jdk18on", "bcutil-jdk18on")) {
                if (isVersionOlderThan(v, "1.87")) {
                    useVersion("1.87")
                    because("Upgrade Bouncy Castle to >= 1.85 / 1.84 for Dependabot security advisories")
                }
            }
            if (g == "com.google.guava" && n == "guava") {
                val target = if (v?.endsWith("-android") == true) "33.7.2-android" else "33.7.2-jre"
                if (isVersionOlderThan(v, target)) {
                    useVersion(target)
                    because("Upgrade Guava to >= 33.7.2 for deserialization DoS advisory")
                }
            }
            if ((g == "com.fasterxml.jackson" && n == "jackson-bom") ||
                (g == "com.fasterxml.jackson.core" && n in setOf("jackson-core", "jackson-databind")) ||
                (g == "com.fasterxml.jackson.module" && n == "jackson-module-kotlin") ||
                (g == "com.fasterxml.jackson.dataformat" && n == "jackson-dataformat-xml")
            ) {
                if (isVersionOlderThan(v, "2.22.4")) {
                    useVersion("2.22.4")
                    because("Upgrade Jackson to >= 2.22.3 for ReDoS and databind advisories")
                }
            }
            if (g == "org.jdom" && n == "jdom2") {
                if (isVersionOlderThan(v, "2.0.6.1")) {
                    useVersion("2.0.6.1")
                    because("Upgrade JDOM2 to >= 2.0.6.1 for XXE advisory")
                }
            }
            if (g == "org.bitbucket.b_c" && n == "jose4j") {
                if (isVersionOlderThan(v, "0.9.7")) {
                    useVersion("0.9.7")
                    because("Upgrade jose4j to >= 0.9.6 for compressed JWE DoS advisory")
                }
            }
            if (g == "org.apache.commons" && n == "commons-lang3") {
                if (isVersionOlderThan(v, "3.22.0")) {
                    useVersion("3.22.0")
                    because("Upgrade Commons Lang3 to >= 3.18.0 for uncontrolled recursion advisory")
                }
            }
            if (g == "org.apache.httpcomponents" && n == "httpclient") {
                if (isVersionOlderThan(v, "4.5.14")) {
                    useVersion("4.5.14")
                    because("Upgrade Apache HttpClient to >= 4.5.13 for XSS advisory")
                }
            }
        }
    }
}

tasks.register<Exec>("generateChangelog") {
    description = "Generates CHANGELOG.md from git commit history following Conventional Commits"
    group = "documentation"
    commandLine("python", "scripts/generate_changelog.py")
}

tasks.register("generateKotlinDocs") {
    description = "Generates Kotlin API HTML documentation via Dokka into build/docs/kotlin"
    group = "documentation"
    dependsOn(":app:dokkaGenerateHtml")
}

tasks.register<Exec>("generatePythonDocs") {
    description = "Generates Python API HTML documentation via pydoctor into build/docs/python"
    group = "documentation"
    commandLine("python", "-m", "pydoctor")
}

tasks.register("generateDocs") {
    description = "Generates both Kotlin (Dokka) and Python (pydoctor) API documentation"
    group = "documentation"
    dependsOn("generateKotlinDocs", "generatePythonDocs")
}
