import org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.KotlinPublicationFormat
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget
import org.jetbrains.kotlin.gradle.plugin.mpp.TestExecutable
import org.jetbrains.kotlin.gradle.plugin.mpp.apple.XCFramework
import org.jetbrains.kotlin.konan.target.HostManager
import org.jetbrains.kotlin.konan.target.KonanTarget
import java.util.*

plugins {
	kotlinMultiplatform()
	kotest()
	androidLibrary()
	ksp()
	id("maven-publish")
	signing
	id("com.vanniktech.maven.publish") version "0.34.0"
}

group = "com.icure.kryptom"

val repoUsername: String by project
val repoPassword: String by project
val mavenReleasesRepository: String by project

project.version = "1.6.1"

val localProperties = Properties().apply {
	kotlin.runCatching {
		load(rootProject.file("local.properties").reader())
	}
}

// Gradle property (-P, ORG_GRADLE_PROJECT_*, gradle.properties) if set, otherwise value from local.properties
fun propertyOrLocal(name: String): String? =
	project.findProperty(name)?.toString() ?: localProperties.getProperty(name)


kotlin {
	val frameworkName = "Kryptom"
	val xcf = XCFramework(frameworkName)
	jvm {
		compilerOptions {
			jvmTarget.set(JvmTarget.JVM_11)
		}
	}
	js {
		browser {
			testTask {
				useKarma {
					useChromeHeadless()
					useFirefoxHeadless()
				}
			}
		}
		nodejs()
		useEsModules()
		binaries.library()
		generateTypeScriptDefinitions()
		compilations["main"].packageJson {
			customField("engines", mapOf("node" to ">=24"))
		}
	}
	android {
		configureAndroidLibrary()
	}
	val iosSimulators = listOf(
		iosSimulatorArm64()
	)
	val iosAll = iosSimulators + iosArm64()
	iosAll.forEach { target ->
		target.binaries.framework {
			baseName = frameworkName
			xcf.add(this)
		}
	}
	iosSimulators.forEach { target ->
		target.testRuns.forEach { testRun ->
			(localProperties["ios.simulator"] as? String)?.let { testRun.deviceId = it }
		}
	}
	val macosTarget = macosArm64()
	(iosAll + macosTarget).forEach { configureSwiftBridge(it) }
	val hostIsLinux = HostManager.hostIsLinux
	val linux64Target = linuxX64()
	val linuxArmTarget = linuxArm64()
	listOf(
		linuxArmTarget,
		linux64Target
	).forEach { target ->
		target.compilations.named("main") {
			cinterops {
				val libcrypto by registering {
					definitionFile = project.file("src/nativeInterop/cinterop/libcrypto.def")
					localProperties["cinteropsIncludeDir"]?.also {
						compilerOpts += "-I$it"
					}
				}
			}
		}
		target.binaries {
			all {
				freeCompilerArgs += listOf("-linker-option", "--allow-shlib-undefined")
				localProperties["cinteropsLibsDir"]?.also {
					linkerOpts.add(0, "-L$it")
				}
				// Test executables link against a Linux libcrypto, which a macOS or Windows host does not have
				// (cinteropsLibsDir holds the host's own), and they could not run there anyway.
				if (this is TestExecutable) {
					linkTaskProvider.configure {
						onlyIf("Linux test executables are linked on a Linux host only") { hostIsLinux }
					}
				}
			}
		}
	}
	mingwX64()
	applyDefaultHierarchyTemplate()

	// Publishes the platform artifacts (all but JVM and Android) as a single .kar archive instead of one publication per target
	@OptIn(ExperimentalKotlinGradlePluginApi::class)
	publishing {
		publicationFormat.set(KotlinPublicationFormat.KOTLIN_ARCHIVE)
	}

	with(sourceSets) {
		val commonMain = get("commonMain")
		val jvmAndAndroidMain = create("jvmAndAndroidMain").apply {
			dependsOn(commonMain)
		}
		get("jvmMain").dependsOn(jvmAndAndroidMain)
		get("androidMain").dependsOn(jvmAndAndroidMain)
	}

	compilerOptions {
		freeCompilerArgs.add("-Xexpect-actual-classes")
	}

	sourceSets {
		commonMain.dependencies {
			implementation(libs.kotlinIo)
		}
		commonTest.dependencies {
			implementation(libs.kotestAssertions)
			implementation(libs.kotestEngine)
			implementation(kotlin("test-common"))
			implementation(kotlin("test-annotations-common"))
		}
		jvmTest.dependencies{
			implementation(libs.kotestRunnerJunit)
		}
		jsMain.apply {
			languageSettings {
				optIn("kotlin.js.ExperimentalJsExport")
			}
			dependencies {
				implementation(libs.kotlinCoroutines)
			}
		}
		val jvmAndAndroidMain by getting {
			dependencies {
				implementation(libs.bouncyCastle)
			}
		}
		val androidHostTest by getting {
			dependencies {
				implementation(libs.kotestRunnerJunit)
			}
		}
		optInApple("kotlinx.cinterop.ExperimentalForeignApi", "kotlinx.cinterop.BetaInteropApi")
	}
}

configureJvmTest()

/**
 * Compiles the Swift bridge to CryptoKit (src/appleMain/swift) into a static library for an Apple target, and binds it
 * through the kryptomSwift cinterop, which embeds the library in the klib.
 * The bridge is built for the minimum system versions of Kotlin/Native (minVersion in konan.properties): it checks
 * at runtime for apis of newer systems, which are weakly linked.
 */
fun configureSwiftBridge(target: KotlinNativeTarget) {
	val (swiftTarget, sdk) = when (target.konanTarget) {
		KonanTarget.IOS_ARM64 -> "arm64-apple-ios14.0" to "iphoneos"
		KonanTarget.IOS_X64 -> "x86_64-apple-ios14.0-simulator" to "iphonesimulator"
		KonanTarget.IOS_SIMULATOR_ARM64 -> "arm64-apple-ios14.0-simulator" to "iphonesimulator"
		KonanTarget.MACOS_ARM64 -> "arm64-apple-macos11.0" to "macosx"
		else -> error("No Swift bridge for ${target.name}")
	}
	val sources = fileTree("src/appleMain/swift") { include("**/*.swift") }
	val outputDir = layout.buildDirectory.dir("swift/${target.name}")
	val compileSwiftBridge = tasks.register<Exec>("compileSwiftBridge${target.name.replaceFirstChar { it.uppercase() }}") {
		// xcrun only exists on macOS; on other hosts the Apple targets are disabled, but IDE sync still pulls this task in
		onlyIf("The Swift bridge is compiled on a macOS host only") { HostManager.hostIsMac }
		inputs.files(sources)
		outputs.dir(outputDir)
		doFirst { outputDir.get().asFile.mkdirs() }
		val out = outputDir.get().asFile
		executable = "xcrun"
		args(
			"--sdk", sdk, "swiftc", "-parse-as-library", "-emit-library", "-static", "-O",
			"-module-name", "KryptomSwift", "-target", swiftTarget,
			// No back deployment libraries: the bridge only uses apis of the systems that have them, checked at runtime
			"-runtime-compatibility-version", "none",
			"-emit-objc-header", "-emit-objc-header-path", out.resolve("KryptomSwift-Swift.h").path,
			"-o", out.resolve("libKryptomSwift.a").path
		)
		args(sources.files.map { it.path })
	}
	target.compilations.named("main") {
		cinterops.register("kryptomSwift") {
			definitionFile = project.file("src/nativeInterop/cinterop/kryptomSwift.def")
			includeDirs(outputDir)
			extraOpts("-libraryPath", outputDir.get().asFile.path)
		}
	}
	tasks.named("cinteropKryptomSwift${target.name.replaceFirstChar { it.uppercase() }}") { dependsOn(compileSwiftBridge) }
}

fun projectHasSignatureProperties() =
	listOf("signing.keyId", "signing.secretKeyRingFile", "signing.password").all { propertyOrLocal(it) != null }

if (projectHasSignatureProperties()) {
	signing {
		useInMemoryPgpKeys(
			file(propertyOrLocal("signing.secretKeyRingFile")!!).readText(),
			propertyOrLocal("signing.password")!!
		)
		sign(publishing.publications)
	}
}

mavenPublishing {
	coordinates(group as String, rootProject.name, project.version as String)

	pom {
		name.set("Kryptom")
		description.set("""
			Provides access from kotlin multiplatform to:

			- Native cryptographic primitives and digest algorithms including:
				- Secure random
				- Aes encryption
				- Rsa encryption and signing
				- Hmac signing
			- Byte array encoding and decoding (hex, base64)
		""".trimIndent())
		url.set("https://github.com/icure/kryptom")

		licenses {
			license {
				name.set("MIT License")
				url.set("https://choosealicense.com/licenses/mit/")
				distribution.set("https://choosealicense.com/licenses/mit/")
			}
		}
		developers {
			developer {
				id.set("icure")
				name.set("iCure")
				url.set("https://github.com/iCure/")
			}
		}
		scm {
			url.set("https://github.com/icure/kryptom")
			connection.set("scm:git:git://github.com/icure/kryptom.git")
			developerConnection.set("scm:git:ssh://git@github.com:icure/kryptom.git")
		}
	}

	publishToMavenCentral(automaticRelease = true)

	if (projectHasSignatureProperties()) {
		signAllPublications()
	}
}

// The vanniktech plugin reads mavenCentralUsername/mavenCentralPassword only through providers.gradleProperty,
// which ignores local.properties: fall back to local.properties on its (internal) build service parameters.
gradle.sharedServices.registrations.named("maven-central-build-service") {
	val params = parameters
	listOf("Username", "Password").forEach { suffix ->
		@Suppress("UNCHECKED_CAST")
		val credential = params.javaClass.getMethod("getRepository$suffix").invoke(params) as Property<String>
		credential.set(
			providers.gradleProperty("mavenCentral$suffix")
				.orElse(provider { localProperties.getProperty("mavenCentral$suffix") })
		)
	}
}

//rootProject.plugins.withType(org.jetbrains.kotlin.gradle.targets.js.nodejs.NodeJsRootPlugin::class.java) {
//	rootProject.the<NodeJsRootExtension>().version = "20.13.1"
//}

// Configure all publishing tasks
if (!projectHasSignatureProperties()) {
	tasks.withType<PublishToMavenRepository> {
		doFirst {
			throw IllegalStateException("Cannot publish to Maven Central without signing properties")
		}
	}
}
