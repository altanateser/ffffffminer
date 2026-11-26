import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar

plugins {
    java
    id("com.gradleup.shadow") version "9.6.1"
}

group = "com.ffffff"
version = "0.1.0"

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

repositories {
    mavenCentral()
}

dependencies {
    // Burp supplies Montoya at runtime. Bundling it is actively harmful:
    // ObjectFactoryLocator.FACTORY is a mutable public static that Burp populates on
    // ITS copy of the class. If our copy ever won class resolution, every
    // HttpRequest.httpRequest(..) / ByteArray.byteArray(..) / JsonNode.jsonNode(..)
    // call would NPE. compileOnly is the only correct scope.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.7")
    testImplementation("net.portswigger.burp.extensions:montoya-api:2026.7")

    // The ONLY runtime dependency. java.util.regex catastrophic backtracking on
    // multi-megabyte minified bundles is unkillable -- Matcher.find() never checks
    // Thread.interrupted(), so neither a watchdog nor shutdownNow() can stop it, and
    // one bad bundle wedges a worker thread for the life of the classloader.
    // RE2 gives linear-time guarantees. No transitive deps.
    implementation("com.google.re2j:re2j:1.8")

    testImplementation(platform("org.junit:junit-bom:5.14.1"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

/**
 * Writes the built-in skill index consumed by SkillLoader.
 *
 * Enumerating a resource directory inside a jar is not something the classloader offers, so
 * the pack ships a manifest of its own filenames. Generating it here rather than checking it
 * in means adding a skill is dropping in a .md file - the index cannot drift out of sync
 * with the directory, because it does not exist until the build recreates it.
 */
val skillIndex by tasks.registering {
    val skillDir = layout.projectDirectory.dir("src/main/resources/spidey/skills")
    val outputFile = layout.buildDirectory.file("generated/spidey/skills/index.txt")
    inputs.dir(skillDir)
    outputs.file(outputFile)
    doLast {
        val names = skillDir.asFile.listFiles { f -> f.isFile && f.name.endsWith(".md") }
            ?.map { it.name }?.sorted() ?: emptyList()
        val target = outputFile.get().asFile
        target.parentFile.mkdirs()
        target.writeText(names.joinToString("\n", postfix = "\n"))
        logger.lifecycle("spidEy: indexed ${names.size} built-in skills")
    }
}

tasks.named<ProcessResources>("processResources") {
    dependsOn(skillIndex)
    from(layout.buildDirectory.dir("generated/spidey/skills")) { into("spidey/skills") }
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Xlint:-serial", "-Xlint:-processing"))
}

tasks.test {
    useJUnitPlatform()
    testLogging { events("passed", "skipped", "failed") }
    // UI tests build real Swing components; headless keeps them off the screen and the Dock.
    systemProperty("java.awt.headless", "true")

    // Gradle's -D lands on the Gradle daemon, not the forked test JVM, so the opt-in
    // properties have to be forwarded explicitly. Absent means empty, which fails the
    // @EnabledIfSystemProperty pattern and leaves the live tests skipped - the safe default
    // for anything that reaches out to a real host.
    for (name in listOf("spidey.liveSite", "spidey.reportOut", "spidey.measure", "spidey.liveOllama")) {
        systemProperty(name, System.getProperty(name) ?: "")
    }
}

tasks.named<ShadowJar>("shadowJar") {
    archiveBaseName = "ffffffminer"
    archiveClassifier = ""
    // No version in the filename: Burp stores an absolute path per extension, so a
    // versioned name would force re-adding the extension on every build. The version
    // lives in the manifest and the startup banner instead.
    archiveVersion = ""

    // Keep our shaded copy under our own root so it can never collide with a
    // dependency's own relocation.
    relocate("com.google.re2j", "com.ffffff.miner.shaded.re2j")

    mergeServiceFiles()
    exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/versions/**/module-info.class", "module-info.class")

    // Reproducible output, so `shasum` before/after a Burp reload proves the new
    // build was actually picked up.
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true

    manifest {
        attributes(
            "Implementation-Title" to "ffffffminer",
            "Implementation-Version" to project.version,
        )
    }
}

tasks.build {
    dependsOn(tasks.named("shadowJar"))
}

/** Prints the absolute path of the jar to load into Burp. */
tasks.register("jarPath") {
    val jar = tasks.named<ShadowJar>("shadowJar").flatMap { it.archiveFile }
    doLast { println(jar.get().asFile.absolutePath) }
}

/**
 * Starts the spidEy lab: a simulated practice target on 127.0.0.1 (default port 8088).
 * Every response is canned; nothing executes. Usage: ./build.sh lab [-Pport=8088]
 */
tasks.register<JavaExec>("lab") {
    group = "spidey"
    description = "Runs the simulated spidEy practice target on 127.0.0.1"
    classpath = sourceSets["test"].runtimeClasspath
    mainClass.set("com.ffffff.spidey.lab.SpideyLab")
    args((project.findProperty("port") ?: "8088").toString())
    standardInput = System.`in`
}
