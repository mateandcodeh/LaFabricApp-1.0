'use strict';

function generarProyectoKotlin({ appName, packageId, versionName, versionCode, logoBase64, manualCode, assets }) {
  const pkgPath = packageId.replace(/\./g, '/');
  const files = {};

  // 1. Archivos de Gradle (Configuración de Android)
  files['settings.gradle.kts'] = `pluginManagement {\n    repositories {\n        google()\n        mavenCentral()\n        gradlePluginPortal()\n    }\n}\ndependencyResolutionManagement {\n    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)\n    repositories {\n        google()\n        mavenCentral()\n    }\n}\nrootProject.name = "${appName.replace(/"/g,'')}"\ninclude(":app")`;
  
  files['build.gradle.kts'] = `plugins {\n    id("com.android.application") version "8.2.2" apply false\n    id("org.jetbrains.kotlin.android") version "1.9.22" apply false\n}`;
  
  files['gradle.properties'] = `org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8\nandroid.useAndroidX=true\nkotlin.code.style=official\nandroid.nonTransitiveRClass=true`;
  
  // 2. Configuración de la App
  files['app/build.gradle.kts'] = `plugins {\n    id("com.android.application")\n    id("org.jetbrains.kotlin.android")\n}\n\nandroid {\n    namespace = "${packageId}"\n    compileSdk = 34\n\n    defaultConfig {\n        applicationId = "${packageId}"\n        minSdk = 24\n        targetSdk = 34\n        versionCode = ${versionCode}\n        versionName = "${versionName}"\n    }\n\n    buildTypes {\n        release {\n            isMinifyEnabled = false\n            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")\n        }\n    }\n    compileOptions {\n        sourceCompatibility = JavaVersion.VERSION_17\n        targetCompatibility = JavaVersion.VERSION_17\n    }\n    kotlinOptions {\n        jvmTarget = "17"\n    }\n}\n\ndependencies {\n    implementation("androidx.core:core-ktx:1.12.0")\n    implementation("androidx.appcompat:appcompat:1.6.1")\n    implementation("com.google.android.material:material:1.11.0")\n}`;

  // 3. Manifest (Permisos y configuración)
  files['app/src/main/AndroidManifest.xml'] = `<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n    <uses-permission android:name="android.permission.INTERNET" />\n    <application\n        android:allowBackup="true"\n        android:icon="@mipmap/ic_launcher"\n        android:label="@string/app_name"\n        android:theme="@style/Theme.LaFabricApp">\n        <activity\n            android:name=".MainActivity"\n            android:exported="true">\n            <intent-filter>\n                <action android:name="android.intent.action.MAIN" />\n                <category android:name="android.intent.category.LAUNCHER" />\n            </intent-filter>\n        </activity>\n    </application>\n</manifest>`;

  // 4. El código Kotlin (MainActivity que carga el HTML)
  files[`app/src/main/java/${pkgPath}/MainActivity.kt`] = `package ${packageId}\n\nimport android.os.Bundle\nimport android.webkit.WebView\nimport android.webkit.WebViewClient\nimport androidx.appcompat.app.AppCompatActivity\n\nclass MainActivity : AppCompatActivity() {\n    override fun onCreate(savedInstanceState: Bundle?) {\n        super.onCreate(savedInstanceState)\n        val webView = WebView(this)\n        webView.settings.javaScriptEnabled = true\n        webView.settings.domStorageEnabled = true\n        webView.webViewClient = WebViewClient()\n        webView.loadUrl("file:///android_asset/index.html")\n        setContentView(webView)\n    }\n}`;

  // 5. Recursos (Textos y Tema)
  files['app/src/main/res/values/strings.xml'] = `<resources>\n    <string name="app_name">${appName.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</string>\n</resources>`;
  
  files['app/src/main/res/values/themes.xml'] = `<resources>\n    <style name="Theme.LaFabricApp" parent="Theme.MaterialComponents.DayNight.NoActionBar">\n        <item name="colorPrimary">#8b5cf6</item>\n    </style>\n</resources>`;

  // 6. Contenido Web (HTML y Assets)
  if (manualCode) {
    files['app/src/main/assets/index.html'] = Buffer.from(manualCode, 'utf8').toString('base64');
  }
  for (const [assetName, dataUrl] of Object.entries(assets || {})) {
    const b64 = dataUrl.includes(',') ? dataUrl.split(',')[1] : dataUrl;
    files['app/src/main/assets/' + assetName] = b64;
  }

  // 7. Logo (Mipmap principal)
  if (logoBase64) {
    const logoB64 = logoBase64.includes(',') ? logoBase64.split(',')[1] : logoBase64;
    files['app/src/main/res/mipmap-xxxhdpi/ic_launcher.png'] = logoB64;
    files['app/src/main/res/mipmap-xxhdpi/ic_launcher.png'] = logoB64;
    files['app/src/main/res/mipmap-xhdpi/ic_launcher.png'] = logoB64;
    files['app/src/main/res/mipmap-hdpi/ic_launcher.png'] = logoB64;
    files['app/src/main/res/mipmap-mdpi/ic_launcher.png'] = logoB64;
  }

  return files;
}

module.exports = { generarProyectoKotlin };
