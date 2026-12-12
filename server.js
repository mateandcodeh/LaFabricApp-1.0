'use strict';

const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { execFile } = require('child_process');
const { promisify } = require('util');
const execFileAsync = promisify(execFile);
const sodium = require('libsodium-wrappers');

const app = express();
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

app.use((req, res, next) => {
  const origin = req.headers.origin || '*';
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.use(express.static(path.join(__dirname, 'public')));

const PORT = process.env.PORT || 3000;
const GITHUB_CLIENT_ID = process.env.GITHUB_CLIENT_ID || '';
const GITHUB_CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET || '';
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || 'https://lafabricapp-1-0.onrender.com').replace(/\/+$/, '');
const PLAY_PACKAGE_NAME = process.env.PLAY_PACKAGE_NAME || '';
const PLAY_SERVICE_ACCOUNT_JSON = process.env.PLAY_SERVICE_ACCOUNT_JSON || '';
let playAccessCache = { token: '', expiresAt: 0 };

const sessions = new Map();
const linkCodes = new Map();

function crearSessionToken(ghToken, login) {
  const apiToken = 'lf_' + crypto.randomBytes(24).toString('hex');
  sessions.set(apiToken, { ghToken, login, createdAt: Date.now() });
  return apiToken;
}

function resolverAuth(req) {
  const auth = req.headers.authorization || '';
  const raw = auth.startsWith('Bearer ') ? auth.slice(7).trim() : (req.query.token || '').trim();
  if (!raw) return null;
  if (sessions.has(raw)) return sessions.get(raw);
  if (/^(ghp_|github_pat_|gho_)/.test(raw)) return { ghToken: raw, login: null };
  return null;
}

async function ghFetch(ghToken, endpoint, opts = {}) {
  const url = endpoint.startsWith('http') ? endpoint : 'https://api.github.com' + endpoint;
  const headers = Object.assign({
    'Authorization': 'Bearer ' + ghToken,
    'Accept': 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'LaFabricApp-Server'
  }, opts.headers || {});
  return fetch(url, Object.assign({}, opts, { headers }));
}

async function obtenerUsuarioGitHub(ghToken) {
  const r = await ghFetch(ghToken, '/user');
  if (!r.ok) throw new Error('Token de GitHub inválido o sin permisos.');
  return r.json();
}

function inyectarEscudoSeguridadServidor(html) {
  if (!html || html.includes('id="lf-privacy-shield"')) return html;
  const bloque = [
    '<meta http-equiv="X-Content-Type-Options" content="nosniff">',
    '<meta name="referrer" content="no-referrer">',
    '<script id="lf-privacy-shield">(function(){window.lfSafeText=function(el,v){if(!el)return;el.textContent=v==null?"":String(v);};try{window.eval=function(){throw new Error("eval bloqueado");};window.Function=function(){throw new Error("Function bloqueado");};}catch(e){}document.addEventListener("click",function(ev){var a=ev.target&&ev.target.closest?ev.target.closest("a[href]"):null;if(!a)return;var h=a.getAttribute("href")||"";if(/^https?:\/\//i.test(h)){var rel=new Set((a.getAttribute("rel")||"").toLowerCase().split(/\s+/).filter(Boolean));rel.add("noopener");rel.add("noreferrer");a.setAttribute("rel",Array.from(rel).join(" "));}},true);})();<\/script>'
  ].join('\n');
  const idx = html.lastIndexOf('</body>');
  if (idx === -1) return html + '\n' + bloque;
  return html.slice(0, idx) + bloque + '\n' + html.slice(idx);
}

async function asegurarRepositorio({ ghToken, owner, repoName, privateRepo = false, description = 'Generado con LaFabricApp' }) {
  const check = await ghFetch(ghToken, '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repoName));
  if (check.ok) return check.json();
  
  const create = await ghFetch(ghToken, '/user/repos', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: repoName, description, private: Boolean(privateRepo), auto_init: false })
  });
  if (!create.ok) {
    const err = await create.json().catch(() => ({}));
    throw new Error(err.message || ('No se pudo crear el repositorio (' + create.status + ')'));
  }
  return create.json();
}

async function subirArchivoGitHub({ ghToken, owner, repo, filePath, contentBase64, message, branch = 'main' }) {
  const cleanPath = filePath.replace(/^\/+/, '');
  const apiPath = '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/contents/' + cleanPath.split('/').map(encodeURIComponent).join('/');

  let sha;
  const existing = await ghFetch(ghToken, apiPath + '?ref=' + encodeURIComponent(branch));
  if (existing.ok) {
    const data = await existing.json();
    sha = data.sha;
  }

  const body = { message: message || ('Update ' + cleanPath), content: contentBase64, branch };
  if (sha) body.sha = sha;

  const putRes = await ghFetch(ghToken, apiPath, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });

  if (!putRes.ok) {
    const err = await putRes.json().catch(() => ({}));
    throw new Error('Error subiendo ' + cleanPath + ': ' + (err.message || putRes.status));
  }
  return putRes.json();
}

function dataUrlToBase64(dataUrlOrText, isBinary = false) {
  if (!dataUrlOrText) return '';
  if (typeof dataUrlOrText === 'string' && dataUrlOrText.startsWith('data:')) {
    const idx = dataUrlOrText.indexOf(',');
    return idx !== -1 ? dataUrlOrText.slice(idx + 1) : '';
  }
  if (isBinary) return Buffer.from(dataUrlOrText, 'base64').toString('base64');
  return Buffer.from(String(dataUrlOrText), 'utf8').toString('base64');
}

function extraerKeystoreBase64(signing) {
  const files = (signing && signing.keystoreFiles) || {};
  const firstKey = Object.keys(files)[0];
  if (!firstKey) return '';
  return dataUrlToBase64(files[firstKey], true);
}

async function guardarSecretGitHub({ ghToken, owner, repo, secretName, secretValue }) {
  if (!secretValue) return;
  await sodium.ready;
  const keyRes = await ghFetch(ghToken, '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/actions/secrets/public-key');
  if (!keyRes.ok) throw new Error('No se pudo obtener public-key para secrets');
  const { key, key_id } = await keyRes.json();
  const binKey = sodium.from_base64(key, sodium.base64_variants.ORIGINAL);
  const binSecret = sodium.from_string(String(secretValue));
  const encryptedBytes = sodium.crypto_box_seal(binSecret, binKey);
  const encrypted_value = sodium.to_base64(encryptedBytes, sodium.base64_variants.ORIGINAL);
  const putRes = await ghFetch(ghToken, '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/actions/secrets/' + encodeURIComponent(secretName), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ encrypted_value, key_id })
  });
  if (!putRes.ok) throw new Error('Error guardando secret ' + secretName);
}

async function asegurarGitHubPagesMain({ owner, repo, ghToken, branch = 'main', sitePath = '/' }) {
  const baseUrl = '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/pages';
  const createRes = await ghFetch(ghToken, baseUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: { branch, path: sitePath } })
  });
  if (createRes.ok) return { ok: true, url: 'https://' + owner + '.github.io/' + repo + '/' };
  const updateRes = await ghFetch(ghToken, baseUrl, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: { branch, path: sitePath } })
  });
  if (updateRes.ok) return { ok: true, url: 'https://' + owner + '.github.io/' + repo + '/' };
  return { ok: false };
}

// ---- WORKFLOWS ----
function generarWorkflowApkCapacitor({ signing, appName, packageId, branch = 'main', distributionTarget = 'externa' }) {
  const firmaActiva = Boolean(signing && signing.enabled && signing.alias && signing.storePassword);
  const destinoPlay = distributionTarget === 'google-play';
  const destinoPrueba = distributionTarget === 'prueba';
  const storeType = signing && signing.storeType === 'PKCS12' ? 'PKCS12' : 'JKS';
  const safeAppName = String(appName || 'Mi App').replace(/"/g, '');
  const safeBranch = String(branch || 'main').replace(/[^A-Za-z0-9._/-]/g, '-');

  const pasosFirma = firmaActiva ? [
    '      - name: Decodificar Keystore', '        env:', '          KEYSTORE_B64: ${{ secrets.LF_KEYSTORE_B64 }}', '        run: |',
    '          if [ -n "$KEYSTORE_B64" ]; then', '            echo "$KEYSTORE_B64" | base64 -d > "$RUNNER_TEMP/release.keystore"', '          fi',
    '      - name: Compilar Release firmado', '        env:', '          STORE_PASS: ${{ secrets.LF_STORE_PASS }}', '          KEY_PASS: ${{ secrets.LF_KEY_PASS }}', '          KEY_ALIAS: ${{ secrets.LF_KEY_ALIAS }}', '        run: |',
    '          cd android', '          chmod +x gradlew', '          gradle ' + (destinoPlay ? 'bundleRelease' : 'assembleRelease') + ' \\',
    '            -Pandroid.injected.signing.store.file="$RUNNER_TEMP/release.keystore" \\',
    '            -Pandroid.injected.signing.store.password="$STORE_PASS" \\',
    '            -Pandroid.injected.signing.store.type="' + storeType + '" \\',
    '            -Pandroid.injected.signing.key.alias="$KEY_ALIAS" \\',
    '            -Pandroid.injected.signing.key.password="${KEY_PASS:-$STORE_PASS}"'
  ].join('\n') : [
    '      - name: Compilar APK Debug', '        run: |', '          cd android', '          gradle assembleDebug'
  ].join('\n');

  const rutaApk = destinoPlay ? 'android/app/build/outputs/bundle/release/*.aab' : (firmaActiva ? 'android/app/build/outputs/apk/release/*.apk' : 'android/app/build/outputs/apk/debug/*.apk');
  const nombreArtefacto = destinoPlay ? 'google-play-aab' : (destinoPrueba ? 'debug-apk' : 'distribution-apk');

  return ['name: Build Capacitor APK', 'on:', '  workflow_dispatch:', '  push:', '    branches: [ ' + safeBranch + ' ]', 'jobs:', '  build:', '    runs-on: ubuntu-latest', '    steps:',
    '      - uses: actions/checkout@v4', '      - uses: actions/setup-node@v4', '        with:', '          node-version: \'20\'',
    '      - uses: actions/setup-java@v4', '        with:', '          distribution: \'temurin\'', '          java-version: \'17\'',
    '      - name: Install Gradle', '        uses: gradle/gradle-build-action@v2', '        with:', '          gradle-version: 8.2',
    '      - name: Setup Capacitor', '        run: |', '          npm init -y', '          npm install @capacitor/core@6 @capacitor/cli@6 @capacitor/android@6', '          npx cap init "' + safeAppName + '" "' + packageId + '" --web-dir=www', '          npx cap add android', '          npx cap sync android',
    '      - name: Aplicar logo y splash propio (centrado y reducido)', '        run: |',
    '          test -s icon.png || (echo "No se encontró icon.png en el repositorio" && exit 1)',
    '          python3 -m venv .lf-image-env',
    '          . .lf-image-env/bin/activate && pip -q install pillow',
    "          . .lf-image-env/bin/activate && python -c 'from PIL import Image; src=Image.open(\"icon.png\").convert(\"RGBA\"); src.thumbnail((700,700), Image.Resampling.LANCZOS); icon=Image.new(\"RGBA\",(1024,1024),(0,0,0,0)); icon.alpha_composite(src,((1024-src.width)//2,(1024-src.height)//2)); icon.save(\"icon_padded.png\"); logo=Image.open(\"icon.png\").convert(\"RGBA\"); logo.thumbnail((420,420), Image.Resampling.LANCZOS); logo.save(\"splash_logo.png\")'",
    '          for density in mdpi hdpi xhdpi xxhdpi xxxhdpi; do',
    '            mkdir -p "android/app/src/main/res/mipmap-$density"',
    '            cp icon_padded.png "android/app/src/main/res/mipmap-$density/ic_launcher.png"',
    '            cp icon_padded.png "android/app/src/main/res/mipmap-$density/ic_launcher_round.png"',
    '          done',
    '          rm -f android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml android/app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml',
    '          rm -f android/app/src/main/res/drawable/capacitor_splash_screen.xml android/app/src/main/res/drawable/splash.xml android/app/src/main/res/drawable-v21/splash.xml android/app/src/main/res/drawable-v31/splash.xml',
    '          mkdir -p android/app/src/main/res/drawable android/app/src/main/res/drawable-land android/app/src/main/res/drawable-v21 android/app/src/main/res/drawable-v31 android/app/src/main/res/values-v31',
    '          cp splash_logo.png android/app/src/main/res/drawable/lf_splash_logo.png',
    '          cp splash_logo.png android/app/src/main/res/drawable-land/lf_splash_logo.png',
    '          cp splash_logo.png android/app/src/main/res/drawable-v21/lf_splash_logo.png',
    '          cp splash_logo.png android/app/src/main/res/drawable-v31/lf_splash_logo.png',
    '          cat > android/app/src/main/res/drawable/lf_splash_background.xml <<"EOF"',
    '          <layer-list xmlns:android="http://schemas.android.com/apk/res/android">',
    '              <item android:drawable="@android:color/white" />',
    '              <item android:gravity="center" android:drawable="@drawable/lf_splash_logo" />',
    '          </layer-list>',
    '          EOF',
    '          cat > android/app/src/main/res/values/styles.xml <<"EOF"',
    '          <resources>',
    '              <style name="AppTheme" parent="Theme.AppCompat.NoActionBar">',
    '                  <item name="android:windowNoTitle">true</item>',
    '              </style>',
    '              <style name="AppTheme.NoActionBar" parent="Theme.AppCompat.NoActionBar">',
    '                  <item name="android:windowNoTitle">true</item>',
    '              </style>',
    '              <style name="AppTheme.NoActionBarLaunch" parent="Theme.AppCompat.NoActionBar">',
    '                  <item name="android:windowNoTitle">true</item>',
    '                  <item name="android:windowBackground">@drawable/lf_splash_background</item>',
    '              </style>',
    '          </resources>',
    '          EOF',
    '          cat > android/app/src/main/res/values-v31/styles.xml <<"EOF"',
    '          <resources>',
    '              <style name="AppTheme.NoActionBarLaunch" parent="Theme.AppCompat.NoActionBar">',
    '                  <item name="android:windowNoTitle">true</item>',
    '                  <item name="android:windowBackground">@drawable/lf_splash_background</item>',
    '              </style>',
    '          </resources>',
    '          EOF',
    pasosFirma, '      - uses: actions/upload-artifact@v4', '        with:', '          name: ' + nombreArtefacto, '          path: ' + rutaApk].join('\n');
}

function generarWorkflowApkGodot({ signing, appName, packageId, versionName, versionCode, branch = 'main', distributionTarget = 'prueba' }) {
  const firmaActiva = Boolean(signing && signing.enabled && signing.alias && signing.storePassword);
  const esAab = distributionTarget === 'google-play';
  const safeBranch = String(branch || 'main').replace(/[^A-Za-z0-9._/-]/g, '-');
  const safeName = String(appName || 'Juego Godot').replace(/"/g, '').replace(/\\/g, ' ');
  const safePackage = String(packageId || 'com.lafabricapp.juego').replace(/"/g, '');
  const safeVersion = String(versionName || '1.0.0').replace(/"/g, '');
  const safeCode = Math.max(1, Number(versionCode) || 1);
  const signingPreset = firmaActiva ? [
    '          keystore/release="${KEYSTORE_PATH}"',
    '          keystore/release_user="${KEY_ALIAS}"',
    '          keystore/release_password="${STORE_PASS}"'
  ] : [];
  const decodeKey = firmaActiva ? [
    '      - name: Preparar firma Android',
    '        env:',
    '          KEYSTORE_B64: ${{ secrets.LF_KEYSTORE_B64 }}',
    '          STORE_PASS: ${{ secrets.LF_STORE_PASS }}',
    '          KEY_ALIAS: ${{ secrets.LF_KEY_ALIAS }}',
    '        run: |',
    '          test -n "$KEYSTORE_B64" || (echo "Falta el secret LF_KEYSTORE_B64" && exit 1)',
    '          echo "$KEYSTORE_B64" | base64 -d > "$RUNNER_TEMP/release.keystore"',
    '          echo "KEYSTORE_PATH=$RUNNER_TEMP/release.keystore" >> "$GITHUB_ENV"'
  ] : [];
  const preset = [
    '          [preset.0]',
    '          name="Android"',
    '          platform="Android"',
    '          runnable=true',
    '          advanced_options=false',
    '          dedicated_server=false',
    '          custom_features=""',
    '          export_filter="all_resources"',
    '          include_filter=""',
    '          exclude_filter=".godot/*,android/*,build/*"',
    '          export_path="build/' + (esAab ? 'app-release.aab' : (firmaActiva ? 'app-release.apk' : 'app-debug.apk')) + '"',
    '          patches=PackedStringArray()',
    '          encryption_include_filters=""',
    '          encryption_exclude_filters=""',
    '          seed=0',
    '          encrypt_pck=false',
    '          encrypt_directory=false',
    '          script_export_mode=2',
    '          [preset.0.options]',
    '          custom_template/debug=""',
    '          custom_template/release=""',
    '          gradle_build/use_gradle_build=true',
    '          gradle_build/gradle_build_directory=""',
    '          gradle_build/android_source_template=""',
    '          gradle_build/compress_native_libraries=false',
    '          gradle_build/export_format=' + (esAab ? '1' : '0'),
    '          gradle_build/min_sdk=""',
    '          gradle_build/target_sdk=""',
    '          gradle_build/custom_theme_attributes={}',
    '          architectures/armeabi-v7a=true',
    '          architectures/arm64-v8a=true',
    '          architectures/x86=false',
    '          architectures/x86_64=false',
    '          version/code=' + safeCode,
    '          version/name="' + safeVersion + '"',
    '          package/unique_name="' + safePackage + '"',
    '          package/name="' + safeName + '"',
    '          package/signed=' + (firmaActiva ? 'true' : 'false'),
    '          package/app_category=2',
    '          package/retain_data_on_uninstall=false',
    '          package/exclude_from_recents=false',
    '          package/show_in_android_tv=false',
    '          package/show_in_app_library=true',
    '          package/show_as_launcher_app=true',
    '          launcher_icons/main_192x192=""',
    '          launcher_icons/adaptive_foreground_432x432=""',
    '          launcher_icons/adaptive_background_432x432=""',
    '          launcher_icons/adaptive_monochrome_432x432=""',
    '          graphics/opengl_debug=false',
    '          screen/immersive_mode=true',
    '          screen/edge_to_edge=false',
    '          screen/support_small=true',
    '          screen/support_normal=true',
    '          screen/support_large=true',
    '          screen/support_xlarge=true',
    '          screen/background_color=Color(0, 0, 0, 1)',
    '          user_data_backup/allow=false',
    '          command_line/extra_args=""',
    '          apk_expansion/enable=false',
    '          permissions/custom_permissions=PackedStringArray()',
    '          permissions/internet=true'
  ].concat(signingPreset);
  const exportCommand = firmaActiva ? 'godot --headless --path . --export-release "Android" ' + (esAab ? 'build/app-release.aab' : 'build/app-release.apk') : 'godot --headless --path . --export-debug "Android" build/app-debug.apk';
  const outputPath = esAab ? 'build/app-release.aab' : (firmaActiva ? 'build/app-release.apk' : 'build/app-debug.apk');
  const artifactName = esAab ? 'godot-aab' : (firmaActiva ? 'godot-release-apk' : 'godot-debug-apk');
  return [
    'name: Build Godot Android',
    'on:',
    '  workflow_dispatch:',
    '  push:',
    '    branches: [ ' + safeBranch + ' ]',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    env:',
    '      ANDROID_HOME: /usr/local/lib/android/sdk',
    '      ANDROID_SDK_ROOT: /usr/local/lib/android/sdk',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: actions/setup-java@v4',
    '        with:',
    '          distribution: \'temurin\'',
    '          java-version: \'17\'',
    '      - name: Configurar Android SDK para Godot',
    '        run: |',
    '          test -d "$ANDROID_SDK_ROOT" || (echo "No se encontró Android SDK en $ANDROID_SDK_ROOT" && exit 1)',
    '          test -x "$ANDROID_SDK_ROOT/platform-tools/adb" || (echo "Falta platform-tools/adb" && exit 1)',
    '          BUILD_TOOLS_DIR="$(find "$ANDROID_SDK_ROOT/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"',
    '          test -n "$BUILD_TOOLS_DIR" || (echo "No se encontró Android Build Tools" && exit 1)',
    '          test -x "$BUILD_TOOLS_DIR/apksigner" || (echo "Falta apksigner en $BUILD_TOOLS_DIR" && exit 1)',
    '          test -d "$ANDROID_SDK_ROOT/platforms" || (echo "Falta Android SDK Platform" && exit 1)',
    '          echo "ANDROID_HOME=$ANDROID_SDK_ROOT" >> "$GITHUB_ENV"',
    '          echo "ANDROID_SDK_ROOT=$ANDROID_SDK_ROOT" >> "$GITHUB_ENV"',
    '          echo "PATH=$ANDROID_SDK_ROOT/platform-tools:$BUILD_TOOLS_DIR:$PATH" >> "$GITHUB_ENV"',
    '      - name: Instalar Godot 4.3',
    '        run: |',
    '          wget -q https://github.com/godotengine/godot/releases/download/4.3-stable/Godot_v4.3-stable_linux.x86_64.zip',
    '          unzip -q Godot_v4.3-stable_linux.x86_64.zip',
    '          mv Godot_v4.3-stable_linux.x86_64 godot',
    '          chmod +x godot',
    '          echo "$GITHUB_WORKSPACE" >> "$GITHUB_PATH"',
    '          wget -q https://github.com/godotengine/godot/releases/download/4.3-stable/Godot_v4.3-stable_export_templates.tpz',
    '          mkdir -p "$HOME/.local/share/godot/export_templates/4.3.stable" /tmp/godot-export-templates',
    '          unzip -q Godot_v4.3-stable_export_templates.tpz -d /tmp/godot-export-templates',
    '          if [ -d /tmp/godot-export-templates/templates ]; then cp -a /tmp/godot-export-templates/templates/. "$HOME/.local/share/godot/export_templates/4.3.stable/"; else cp -a /tmp/godot-export-templates/. "$HOME/.local/share/godot/export_templates/4.3.stable/"; fi',
    '          test -s "$HOME/.local/share/godot/export_templates/4.3.stable/android_debug.apk" || (echo "No se encontró android_debug.apk en las plantillas de Godot" && find "$HOME/.local/share/godot/export_templates/4.3.stable" -maxdepth 2 -type f -print && exit 1)',
    '      - name: Configurar rutas de Godot 4.3',
    '        run: |',
    '          mkdir -p "$HOME/.config/godot"',
    '          cat > "$HOME/.config/godot/editor_settings-4.3.tres" <<EOF',
    '          [gd_resource type="EditorSettings" format=3]',
    '',
    '          [resource]',
    '          export/android/android_sdk_path = "$ANDROID_SDK_ROOT"',
    '          export/android/java_sdk_path = "$JAVA_HOME"',
    '          EOF',
    '          test -n "$JAVA_HOME" && test -d "$JAVA_HOME" || (echo "JAVA_HOME no apunta a un JDK válido" && exit 1)',
    '          echo "--- Godot editor settings ---"',
    '          cat "$HOME/.config/godot/editor_settings-4.3.tres"',
    '          echo "--- Android SDK tools ---"',
    '          "$ANDROID_SDK_ROOT/platform-tools/adb" version',
  ].concat(decodeKey).concat([
    '      - name: Configurar exportación Android',
    '        env:',
    '          KEYSTORE_PATH: ${{ runner.temp }}/release.keystore',
    '          STORE_PASS: ${{ secrets.LF_STORE_PASS }}',
    '          KEY_ALIAS: ${{ secrets.LF_KEY_ALIAS }}',
    '        run: |',
    '          mkdir -p build',
    '          cat > export_presets.cfg <<EOF',
  ]).concat(preset).concat([
    '          EOF',
  ]).concat([
    '      - name: Preparar icono Godot centrado',
    "        run: |",
    "          if [ -f icon.png ]; then",
    "            python3 -m venv .lf-image-env",
    "            . .lf-image-env/bin/activate && pip -q install pillow",
    "            . .lf-image-env/bin/activate && python -c 'from PIL import Image; src=Image.open(\"icon.png\").convert(\"RGBA\"); src.thumbnail((700,700), Image.Resampling.LANCZOS); out=Image.new(\"RGBA\",(1024,1024),(0,0,0,0)); out.alpha_composite(src,((1024-src.width)//2,(1024-src.height)//2)); out.save(\"icon_padded.png\")'",
    "            cp icon_padded.png icon.png",
    "          fi",
    '      - name: Aplicar icono propio',
    "        run: |",
    "          if [ -f icon.png ] && grep -q '^\\[application\\]' project.godot && ! grep -q '^config/icon=' project.godot; then",
    "            sed -i '/^\\[application\\]/a config/icon=\"res://icon.png\"' project.godot",
    '          fi',
    '      - name: Exportar juego Godot',
    '        run: |',
    '          mkdir -p build',
    '          echo "--- export_presets.cfg ---"',
    '          cat export_presets.cfg',
    '          echo "--- Validación Godot (verbose) ---"',
    '          godot --headless --path . --editor --quit --verbose',
    '          echo "--- Exportación Godot (verbose) ---"',
    '          ' + exportCommand + ' --verbose',
    '      - uses: actions/upload-artifact@v4',
    '        with:',
    '          name: ' + artifactName,
    '          path: ' + outputPath
  ]).join('\n');
}

function generarWorkflowApkKotlin({ signing }) {
  const firmaActiva = Boolean(signing && signing.enabled && signing.alias && signing.storePassword);
  const pasosFirma = firmaActiva ? [
    '      - name: Decodificar Keystore', '        env:', '          KEYSTORE_B64: ${{ secrets.LF_KEYSTORE_B64 }}', '        run: |', '          echo "$KEYSTORE_B64" | base64 -d > "$RUNNER_TEMP/release.keystore"',
    '      - name: Compilar Release', '        env:', '          STORE_PASS: ${{ secrets.LF_STORE_PASS }}', '          KEY_PASS: ${{ secrets.LF_KEY_PASS }}', '          KEY_ALIAS: ${{ secrets.LF_KEY_ALIAS }}',
    '        run: |', '          gradle assembleRelease \\', '            -Pandroid.injected.signing.store.file="$RUNNER_TEMP/release.keystore" \\', '            -Pandroid.injected.signing.store.password="$STORE_PASS" \\', '            -Pandroid.injected.signing.store.type="' + (signing.storeType || 'JKS') + '" \\', '            -Pandroid.injected.signing.key.alias="$KEY_ALIAS" \\', '            -Pandroid.injected.signing.key.password="${KEY_PASS:-$STORE_PASS}"'
  ].join('\n') : ['      - run: gradle assembleDebug'].join('\n');

  return ['name: Build Kotlin APK', 'on:', '  workflow_dispatch:', '  push:', '    branches: [ main ]', 'jobs:', '  build:', '    runs-on: ubuntu-latest', '    steps:', '      - uses: actions/checkout@v4', '      - uses: actions/setup-java@v4', '        with:', '          distribution: \'temurin\'', '          java-version: \'17\'', '      - name: Install Gradle', '        uses: gradle/gradle-build-action@v2', '        with:', '          gradle-version: 8.2', pasosFirma, '      - uses: actions/upload-artifact@v4', '        with:', '          name: kotlin-apk', '          path: ' + (firmaActiva ? 'app/build/outputs/apk/release/*.apk' : 'app/build/outputs/apk/debug/*.apk')].join('\n');
}

function generarWorkflowApkFlutter({ signing }) {
  const firmaActiva = Boolean(signing && signing.enabled && signing.alias && signing.storePassword);
  
  const pasosFirma = firmaActiva ? [
    '      - name: Configurar Firma (Flutter)', '        env:', '          KEYSTORE_B64: ${{ secrets.LF_KEYSTORE_B64 }}', '          STORE_PASS: ${{ secrets.LF_STORE_PASS }}', '          KEY_PASS: ${{ secrets.LF_KEY_PASS }}', '          KEY_ALIAS: ${{ secrets.LF_KEY_ALIAS }}', '        run: |',
    '          echo "$KEYSTORE_B64" | base64 -d > android/app/keystore.jks',
    '          echo "storePassword=$STORE_PASS" > android/key.properties',
    '          echo "keyPassword=${KEY_PASS:-$STORE_PASS}" >> android/key.properties',
    '          echo "keyAlias=$KEY_ALIAS" >> android/key.properties',
    '          echo "storeFile=keystore.jks" >> android/key.properties',
    '      - run: flutter build apk --release'
  ].join('\n') : ['      - run: flutter build apk --debug'].join('\n');

  const rutaApk = firmaActiva ? 'build/app/outputs/flutter-apk/app-release.apk' : 'build/app/outputs/flutter-apk/app-debug.apk';

  return ['name: Build Flutter APK', 'on:', '  workflow_dispatch:', '  push:', '    branches: [ main ]', 'jobs:', '  build:', '    runs-on: ubuntu-latest', '    steps:', '      - uses: actions/checkout@v4', '      - uses: actions/setup-java@v4', '        with:', '          distribution: \'temurin\'', '          java-version: \'17\'', '      - uses: subosito/flutter-action@v2', '        with:', '          flutter-version: \'3.19.0\'', '          channel: \'stable\'', '      - run: flutter pub get', pasosFirma, '      - uses: actions/upload-artifact@v4', '        with:', '          name: flutter-apk', '          path: ' + rutaApk].join('\n');
}

function generarWorkflowApkRN({ signing }) {
  const firmaActiva = Boolean(signing && signing.enabled && signing.alias && signing.storePassword);
  
  const pasosFirma = firmaActiva ? [
    '      - name: Decodificar Keystore', '        env:', '          KEYSTORE_B64: ${{ secrets.LF_KEYSTORE_B64 }}', '        run: |', '          echo "$KEYSTORE_B64" | base64 -d > "$RUNNER_TEMP/release.keystore"',
    '      - name: Compilar RN Release firmado', '        env:', '          STORE_PASS: ${{ secrets.LF_STORE_PASS }}', '          KEY_PASS: ${{ secrets.LF_KEY_PASS }}', '          KEY_ALIAS: ${{ secrets.LF_KEY_ALIAS }}',
    '        run: |', '          cd android', '          gradle assembleRelease \\', '            -Pandroid.injected.signing.store.file="$RUNNER_TEMP/release.keystore" \\', '            -Pandroid.injected.signing.store.password="$STORE_PASS" \\', '            -Pandroid.injected.signing.store.type="' + (signing.storeType || 'JKS') + '" \\', '            -Pandroid.injected.signing.key.alias="$KEY_ALIAS" \\', '            -Pandroid.injected.signing.key.password="${KEY_PASS:-$STORE_PASS}"'
  ].join('\n') : ['      - run: cd android && gradle assembleDebug'].join('\n');

  const rutaApk = firmaActiva ? 'android/app/build/outputs/apk/release/*.apk' : 'android/app/build/outputs/apk/debug/*.apk';

  return ['name: Build React Native APK', 'on:', '  workflow_dispatch:', '  push:', '    branches: [ main ]', 'jobs:', '  build:', '    runs-on: ubuntu-latest', '    steps:', '      - uses: actions/checkout@v4', '      - uses: actions/setup-node@v4', '        with:', '          node-version: \'20\'', '      - uses: actions/setup-java@v4', '        with:', '          distribution: \'temurin\'', '          java-version: \'17\'', '      - name: Install Gradle', '        uses: gradle/gradle-build-action@v2', '        with:', '          gradle-version: 8.2', '      - run: npm install', pasosFirma, '      - uses: actions/upload-artifact@v4', '        with:', '          name: rn-apk', '          path: ' + rutaApk].join('\n');
}

// ---- GENERADORES ----
function generarProyectoKotlin({ appName, packageId, versionName, versionCode, logoBase64, manualCode, assets }) {
  const pkgPath = packageId.replace(/\./g, '/');
  const files = {};

  files['settings.gradle.kts'] = `pluginManagement {\n    repositories {\n        google()\n        mavenCentral()\n        gradlePluginPortal()\n    }\n}\ndependencyResolutionManagement {\n    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)\n    repositories {\n        google()\n        mavenCentral()\n    }\n}\nrootProject.name = "${appName.replace(/"/g,'')}"\ninclude(":app")`;
  files['build.gradle.kts'] = `plugins {\n    id("com.android.application") version "8.2.2" apply false\n    id("org.jetbrains.kotlin.android") version "1.9.22" apply false\n}`;
  files['gradle.properties'] = `org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8\nandroid.useAndroidX=true\nkotlin.code.style=official\nandroid.nonTransitiveRClass=true`;
  files['app/build.gradle.kts'] = `plugins {\n    id("com.android.application")\n    id("org.jetbrains.kotlin.android")\n}\n\nandroid {\n    namespace = "${packageId}"\n    compileSdk = 34\n\n    defaultConfig {\n        applicationId = "${packageId}"\n        minSdk = 24\n        targetSdk = 34\n        versionCode = ${versionCode}\n        versionName = "${versionName}"\n    }\n    buildTypes {\n        release {\n            isMinifyEnabled = false\n        }\n    }\n    compileOptions {\n        sourceCompatibility = JavaVersion.VERSION_17\n        targetCompatibility = JavaVersion.VERSION_17\n    }\n    kotlinOptions {\n        jvmTarget = "17"\n    }\n}\n\ndependencies {\n    implementation("androidx.core:core-ktx:1.12.0")\n    implementation("androidx.appcompat:appcompat:1.6.1")\n    implementation("com.google.android.material:material:1.11.0")\n}`;
  files['app/src/main/AndroidManifest.xml'] = `<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n    <uses-permission android:name="android.permission.INTERNET" />\n    <application\n        android:allowBackup="true"\n        android:icon="@mipmap/ic_launcher"\n        android:label="@string/app_name"\n        android:theme="@style/Theme.LaFabricApp">\n        <activity android:name=".MainActivity" android:exported="true">\n            <intent-filter>\n                <action android:name="android.intent.action.MAIN" />\n                <category android:name="android.intent.category.LAUNCHER" />\n            </intent-filter>\n        </activity>\n    </application>\n</manifest>`;
  files[`app/src/main/java/${pkgPath}/MainActivity.kt`] = `package ${packageId}\n\nimport android.os.Bundle\nimport android.webkit.WebView\nimport android.webkit.WebViewClient\nimport androidx.appcompat.app.AppCompatActivity\n\nclass MainActivity : AppCompatActivity() {\n    override fun onCreate(savedInstanceState: Bundle?) {\n        super.onCreate(savedInstanceState)\n        val webView = WebView(this)\n        webView.settings.javaScriptEnabled = true\n        webView.settings.domStorageEnabled = true\n        webView.webViewClient = WebViewClient()\n        webView.loadUrl("file:///android_asset/index.html")\n        setContentView(webView)\n    }\n}`;
  files['app/src/main/res/values/strings.xml'] = `<resources>\n    <string name="app_name">${appName.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</string>\n</resources>`;
  files['app/src/main/res/values/themes.xml'] = `<resources>\n    <style name="Theme.LaFabricApp" parent="Theme.MaterialComponents.DayNight.NoActionBar">\n        <item name="colorPrimary">#8b5cf6</item>\n    </style>\n</resources>`;

  if (manualCode) {
    files['app/src/main/assets/index.html'] = Buffer.from(manualCode, 'utf8').toString('base64');
  }
  for (const [assetName, dataUrl] of Object.entries(assets || {})) {
    const b64 = dataUrl.includes(',') ? dataUrl.split(',')[1] : dataUrl;
    files['app/src/main/assets/' + assetName] = b64;
  }
  
  // LOGO CORREGIDO: Aseguramos que sea PNG y Base64
  if (logoBase64) {
    let logoB64 = logoBase64.includes(',') ? logoBase64.split(',')[1] : logoBase64;
    // Si es SVG, no lo podemos usar como mipmap directamente, pero si es base64 de PNG/JPG, lo ponemos.
    files['app/src/main/res/mipmap-xxxhdpi/ic_launcher.png'] = logoB64;
    files['app/src/main/res/mipmap-xxhdpi/ic_launcher.png'] = logoB64;
    files['app/src/main/res/mipmap-xhdpi/ic_launcher.png'] = logoB64;
    files['app/src/main/res/mipmap-hdpi/ic_launcher.png'] = logoB64;
    files['app/src/main/res/mipmap-mdpi/ic_launcher.png'] = logoB64;
  }
  return files;
}

function generarProyectoFlutter({ appName, packageId, versionName, versionCode, logoBase64, manualCode, assets }) {
  const files = {};
  const safeAppName = appName.replace(/[^a-zA-Z0-9 ]/g, '');
  files['pubspec.yaml'] = `name: lafabricapp_gen\nversion: ${versionName}+${versionCode}\ndescription: App generada por LaFabricApp\nenvironment:\n  sdk: ">=3.0.0 <4.0.0"\ndependencies:\n  flutter:\n    sdk: flutter\n  webview_flutter: ^4.7.0\nflutter:\n  uses-material-design: true`;
  files['lib/main.dart'] = `import 'package:flutter/material.dart';\nimport 'package:webview_flutter/webview_flutter.dart';\n\nvoid main() {\n  runApp(const MyApp());\n}\n\nclass MyApp extends StatelessWidget {\n  const MyApp({super.key});\n  @override\n  Widget build(BuildContext context) {\n    return MaterialApp(\n      title: '${safeAppName}',\n      theme: ThemeData(primarySwatch: Colors.deepPurple),\n      home: const WebViewScreen(),\n    );\n  }\n}\n\nclass WebViewScreen extends StatefulWidget {\n  const WebViewScreen({super.key});\n  @override\n  State<WebViewScreen> createState() => _WebViewScreenState();\n}\n\nclass _WebViewScreenState extends State<WebViewScreen> {\n  late final WebViewController _controller;\n  @override\n  void initState() {\n    super.initState();\n    _controller = WebViewController()\n      ..setJavaScriptMode(JavaScriptMode.unrestricted)\n      ..loadRequest(Uri.parse('https://lafabricapp-1-0.onrender.com'));\n  }\n  @override\n  Widget build(BuildContext context) {\n    return Scaffold(body: WebViewWidget(controller: _controller));\n  }\n}`;
  files['android/app/build.gradle'] = `def localProperties = new Properties()\ndef localPropertiesFile = rootProject.file('local.properties')\nif (localPropertiesFile.exists()) { localPropertiesFile.withReader('UTF-8') { reader -> localProperties.load(reader) } }\n\ndef flutterRoot = localProperties.getProperty('flutter.sdk')\nif (flutterRoot == null) { throw new GradleException("Flutter SDK not found.") }\n\ndef flutterVersionCode = localProperties.getProperty('flutter.versionCode') ?: '${versionCode}'\ndef flutterVersionName = localProperties.getProperty('flutter.versionName') ?: '${versionName}'\n\napply plugin: 'com.android.application'\napply plugin: 'kotlin-android'\napply from: "$flutterRoot/packages/flutter_tools/gradle/flutter.gradle"\n\nandroid {\n    namespace "${packageId}"\n    compileSdkVersion flutter.compileSdkVersion\n    defaultConfig {\n        applicationId "${packageId}"\n        minSdkVersion 21\n        targetSdkVersion flutter.targetSdkVersion\n        versionCode flutterVersionCode.toInteger()\n        versionName flutterVersionName\n    }\n    signingConfigs {\n        release {\n            if (System.getenv("STORE_PASS") != null) {\n                storeFile file("keystore.jks")\n                storePassword System.getenv("STORE_PASS")\n                keyAlias System.getenv("KEY_ALIAS")\n                keyPassword System.getenv("KEY_PASS") ?: System.getenv("STORE_PASS")\n            }\n        }\n    }\n    buildTypes {\n        release {\n            signingConfig signingConfigs.release\n        }\n    }\n}\n\nflutter { source '../..' }`;
  files['android/app/src/main/AndroidManifest.xml'] = `<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET"/>
    <application android:label="${safeAppName}" android:icon="@mipmap/ic_launcher" android:name="${applicationName}">
        <activity android:name=".MainActivity" android:exported="true" android:launchMode="singleTop" android:theme="@style/LaunchTheme" android:configChanges="orientation|keyboardHidden|keyboard|screenSize|smallestScreenSize|locale|layoutDirection|fontScale|screenLayout|density|uiMode" android:hardwareAccelerated="true" android:windowSoftInputMode="adjustResize">
            <meta-data android:name="io.flutter.embedding.android.NormalTheme" android:resource="@style/NormalTheme"/>
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <meta-data android:name="flutterEmbedding" android:value="2" />
    </application>
</manifest>`;
  if (logoBase64) {
    const logoB64 = logoBase64.includes(',') ? logoBase64.split(',')[1] : logoBase64;
    files['android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png'] = logoB64;
    files['android/app/src/main/res/mipmap-xxhdpi/ic_launcher.png'] = logoB64;
    files['android/app/src/main/res/mipmap-xhdpi/ic_launcher.png'] = logoB64;
    files['android/app/src/main/res/mipmap-hdpi/ic_launcher.png'] = logoB64;
    files['android/app/src/main/res/mipmap-mdpi/ic_launcher.png'] = logoB64;
  }
  return files;
}

function generarProyectoRN({ appName, packageId, versionName, versionCode, logoBase64, manualCode, assets }) {
  const files = {};
  const safeAppName = appName.replace(/[^a-zA-Z0-9]/g, '') || 'MiApp';

  files['package.json'] = `{\n  "name": "${safeAppName.toLowerCase()}",\n  "version": "${versionName}",\n  "private": true,\n  "scripts": {\n    "android": "react-native run-android",\n    "start": "react-native start"\n  },\n  "dependencies": {\n    "react": "18.2.0",\n    "react-native": "0.73.4",\n    "react-native-webview": "^13.8.1"\n  },\n  "devDependencies": {\n    "@babel/core": "^7.20.0",\n    "@babel/preset-env": "^7.20.0",\n    "@babel/runtime": "^7.20.0",\n    "metro-react-native-babel-preset": "0.77.0"\n  }\n}`;
  files['App.js'] = `import React from 'react';\nimport { SafeAreaView, StyleSheet } from 'react-native';\nimport { WebView } from 'react-native-webview';\n\nconst App = () => {\n  return (\n    <SafeAreaView style={styles.container}>\n      <WebView source={{ uri: 'https://lafabricapp-1-0.onrender.com' }} />\n    </SafeAreaView>\n  );\n};\n\nconst styles = StyleSheet.create({\n  container: { flex: 1, backgroundColor: '#0d1117' },\n});\n\nexport default App;`;

  files['android/build.gradle'] = `buildscript {\n    ext {\n        buildToolsVersion = "34.0.0"\n        minSdkVersion = 23\n        compileSdkVersion = 34\n        targetSdkVersion = 34\n        ndkVersion = "25.1.8937393"\n        kotlinVersion = "1.9.22"\n    }\n    repositories {\n        google()\n        mavenCentral()\n    }\n    dependencies {\n        classpath("com.android.tools.build:gradle")\n        classpath("com.facebook.react:react-native-gradle-plugin")\n        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin")\n    }\n}\n\napply plugin: "com.facebook.react.rootproject"`;
  files['android/settings.gradle'] = `rootProject.name = '${safeAppName}'\napply from: file("../node_modules/@react-native-community/cli-platform-android/native_modules.gradle"); applyNativeModulesSettingsGradle(settings)\ninclude ':app'\nincludeBuild('../node_modules/@react-native/gradle-plugin')`;
  files['android/app/build.gradle'] = `apply plugin: "com.android.application"\napply plugin: "com.facebook.react"\n\nandroid {\n    namespace "${packageId}"\n    compileSdkVersion rootProject.ext.compileSdkVersion\n    defaultConfig {\n        applicationId "${packageId}"\n        minSdkVersion rootProject.ext.minSdkVersion\n        targetSdkVersion rootProject.ext.targetSdkVersion\n        versionCode ${versionCode}\n        versionName "${versionName}"\n    }\n    buildTypes {\n        release {\n            signingConfig signingConfigs.debug\n            minifyEnabled false\n        }\n    }\n}\n\ndependencies {\n    implementation("com.facebook.react:react-android")\n    implementation("com.facebook.react:hermes-android")\n    implementation project(':react-native-webview')\n}`;
  files['android/gradle.properties'] = `org.gradle.jvmargs=-Xmx2048m -XX:MaxMetaspaceSize=512m\nandroid.useAndroidX=true\nandroid.enableJetifier=true`;
  files['android/app/src/main/AndroidManifest.xml'] = `<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n    <uses-permission android:name="android.permission.INTERNET"/>\n    <application android:label="${safeAppName}" android:icon="@mipmap/ic_launcher" android:theme="@style/AppTheme">\n        <activity android:name=".MainActivity" android:exported="true" android:launchMode="singleTask">\n            <intent-filter>\n                <action android:name="android.intent.action.MAIN"/>\n                <category android:name="android.intent.category.LAUNCHER"/>\n            </intent-filter>\n        </activity>\n    </application>\n</manifest>`;
  files['android/app/src/main/res/values/styles.xml'] = `<resources>\n    <style name="AppTheme" parent="Theme.AppCompat.NoActionBar">\n        <item name="android:textColor">#000000</item>\n    </style>\n</resources>`;

  const pkgPath = packageId.replace(/\./g, '/');
  files[`android/app/src/main/java/${pkgPath}/MainActivity.java`] = `package ${packageId};\n\nimport com.facebook.react.ReactActivity;\n\npublic class MainActivity extends ReactActivity {\n    @Override\n    protected String getMainComponentName() {\n        return "${safeAppName}";\n    }\n}`;

  if (logoBase64) {
    const logoB64 = logoBase64.includes(',') ? logoBase64.split(',')[1] : logoBase64;
    files['android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png'] = logoB64;
    files['android/app/src/main/res/mipmap-xxhdpi/ic_launcher.png'] = logoB64;
    files['android/app/src/main/res/mipmap-xhdpi/ic_launcher.png'] = logoB64;
    files['android/app/src/main/res/mipmap-hdpi/ic_launcher.png'] = logoB64;
    files['android/app/src/main/res/mipmap-mdpi/ic_launcher.png'] = logoB64;
  }

  return files;
}

// ---- Google Play Developer API (preparada, desactivada si no hay secrets) ----
function leerPlayServiceAccount() {
  if (!PLAY_SERVICE_ACCOUNT_JSON) return null;
  try { return JSON.parse(PLAY_SERVICE_ACCOUNT_JSON); } catch (e) { throw new Error('PLAY_SERVICE_ACCOUNT_JSON no contiene JSON válido.'); }
}
function base64url(v) { return Buffer.from(v).toString('base64').replace(/=/g,'').replace(/\\+/g,'-').replace(/\\//g,'_'); }
async function obtenerPlayAccessToken() {
  const sa = leerPlayServiceAccount();
  if (!sa || !sa.client_email || !sa.private_key) throw new Error('Google Play no está configurado: faltan credenciales seguras.');
  if (playAccessCache.token && playAccessCache.expiresAt > Date.now() + 60000) return playAccessCache.token;
  const ahora = Math.floor(Date.now()/1000);
  const header = base64url(JSON.stringify({ alg:'RS256', typ:'JWT' }));
  const claim = base64url(JSON.stringify({ iss:sa.client_email, scope:'https://www.googleapis.com/auth/androidpublisher', aud:'https://oauth2.googleapis.com/token', iat:ahora, exp:ahora+3600 }));
  const signer = crypto.createSign('RSA-SHA256'); signer.update(header+'.'+claim); signer.end();
  const assertion = header+'.'+claim+'.'+signer.sign(sa.private_key,'base64url');
  const tokenRes = await fetch('https://oauth2.googleapis.com/token', { method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'}, body:new URLSearchParams({ grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString() });
  const data = await tokenRes.json().catch(()=>({}));
  if (!tokenRes.ok || !data.access_token) throw new Error(data.error_description || 'No se pudo autenticar con Google Play Developer API.');
  playAccessCache = { token:data.access_token, expiresAt:Date.now() + Number(data.expires_in || 3600)*1000 };
  return data.access_token;
}
async function playFetch(path, opts={}) {
  const token = await obtenerPlayAccessToken();
  return fetch('https://androidpublisher.googleapis.com/androidpublisher/v3' + path, Object.assign({}, opts, { headers:Object.assign({'Authorization':'Bearer '+token,'Content-Type':'application/json'}, opts.headers||{}) }));
}
app.get('/api/google-play/status', async (req,res) => {
  const auth = resolverAuth(req); if (!auth) return res.status(401).json({error:'No conectado a GitHub.'});
  const configured = Boolean(PLAY_PACKAGE_NAME && PLAY_SERVICE_ACCOUNT_JSON);
  if (!configured) return res.json({ ok:true, configured:false, packageName:PLAY_PACKAGE_NAME || null, message:'Integración preparada. Faltan PLAY_PACKAGE_NAME y PLAY_SERVICE_ACCOUNT_JSON en Render.' });
  try { await obtenerPlayAccessToken(); res.json({ok:true,configured:true,connected:true,packageName:PLAY_PACKAGE_NAME}); }
  catch(e) { res.status(502).json({ok:false,configured:true,connected:false,error:e.message}); }
});
app.post('/api/google-play/edits', async (req,res) => {
  const auth = resolverAuth(req); if (!auth) return res.status(401).json({error:'No conectado a GitHub.'});
  const pkg = String(req.body?.packageName || PLAY_PACKAGE_NAME || '').trim();
  if (!pkg) return res.status(400).json({error:'Falta packageName de Google Play.'});
  try {
    const r = await playFetch('/applications/' + encodeURIComponent(pkg) + '/edits', {method:'POST', body:JSON.stringify({})});
    const data = await r.json().catch(()=>({}));
    if (!r.ok) return res.status(r.status).json({error:data.error?.message || 'Google Play rechazó el inicio de edición.'});
    res.json({ok:true,packageName:pkg,editId:data.id,expiryTime:data.expiryTime});
  } catch(e) { res.status(502).json({error:e.message}); }
});

// ---- ENDPOINTS ----
app.get('/api/state', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.json({ ok: true, github: false });
  try {
    const user = auth.login ? { login: auth.login } : await obtenerUsuarioGitHub(auth.ghToken);
    auth.login = user.login;
    res.json({ ok: true, github: true, login: user.login });
  } catch (e) { res.json({ ok: true, github: false }); }
});

app.post('/api/token', async (req, res) => {
  try {
    const token = String(req.body?.token || '').trim();
    if (!token) return res.status(400).json({ error: 'Falta el token de GitHub.' });
    const user = await obtenerUsuarioGitHub(token);
    const apiToken = crearSessionToken(token, user.login);
    res.json({ ok: true, login: user.login, token: apiToken });
  } catch (e) { res.status(401).json({ error: e.message || 'Token inválido.' }); }
});

app.get('/api/link/start', (req, res) => {
  const code = crypto.randomBytes(3).toString('hex').toUpperCase();
  linkCodes.set(code, { ok: false, createdAt: Date.now() });
  res.json({ ok: true, code });
});

app.get('/api/link/status', (req, res) => {
  const code = String(req.query.code || '').trim().toUpperCase();
  res.json(linkCodes.get(code) || { ok: false });
});

app.get('/auth/github', (req, res) => {
  if (!GITHUB_CLIENT_ID) return res.status(500).send('Falta configurar GITHUB_CLIENT_ID.');
  const state = String(req.query.state || '');
  const redirectUri = PUBLIC_BASE_URL + '/auth/github/callback';
  res.redirect('https://github.com/login/oauth/authorize?client_id=' + encodeURIComponent(GITHUB_CLIENT_ID) + '&redirect_uri=' + encodeURIComponent(redirectUri) + '&scope=' + encodeURIComponent('repo workflow delete_repo') + '&state=' + encodeURIComponent(state));
});

app.get('/auth/github/callback', async (req, res) => {
  try {
    const code = String(req.query.code || '');
    const state = String(req.query.state || '');
    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST', headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: GITHUB_CLIENT_ID, client_secret: GITHUB_CLIENT_SECRET, code })
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) throw new Error('No se recibió access_token.');
    const user = await obtenerUsuarioGitHub(tokenData.access_token);
    const apiToken = crearSessionToken(tokenData.access_token, user.login);
    if (state.startsWith('link-')) {
      linkCodes.set(state.slice(5).toUpperCase(), { ok: true, login: user.login, token: apiToken });
      return res.send('<h2>¡Conectado!</h2>');
    }
    res.redirect('/?token=' + encodeURIComponent(apiToken));
  } catch (e) { res.redirect('/?error=' + encodeURIComponent(e.message)); }
});

function separarRepo(raw) {
  const value = String(raw || '').trim().replace(/^https?:\/\/github\.com\//i, '').replace(/^\/+|\/+$/g, '').replace(/\/actions(?:\/.*)?$/i, '');
  const parts = value.split('/').filter(Boolean);
  return parts.length === 2 ? { owner: parts[0], repo: parts[1] } : null;
}

function validarNombreRepo(value) {
  return /^[A-Za-z0-9_.-]+$/.test(String(value || ''));
}

app.get('/api/repos', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.status(401).json({ error: 'No conectado a GitHub.' });
  try {
    const all = [];
    for (let page = 1; page <= 5; page++) {
      const r = await ghFetch(auth.ghToken, '/user/repos?per_page=100&page=' + page + '&sort=updated&direction=desc');
      if (!r.ok) throw new Error('GitHub no pudo listar repositorios (' + r.status + ').');
      const batch = await r.json();
      all.push(...batch);
      if (batch.length < 100) break;
    }
    res.json({ ok: true, repos: all.map(repo => ({
      name: repo.name, fullName: repo.full_name, htmlUrl: repo.html_url,
      private: repo.private, defaultBranch: repo.default_branch, updatedAt: repo.updated_at,
      description: repo.description || ''
    })) });
  } catch (e) { res.status(502).json({ error: e.message || 'No se pudieron listar los repositorios.' }); }
});

app.get('/api/repos/:owner/:repo/file', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.status(401).json({ error: 'No conectado a GitHub.' });
  const { owner, repo } = req.params;
  const filePath = String(req.query.path || '').replace(/^\/+/, '');
  const ref = String(req.query.ref || '').trim();
  if (!owner || !validarNombreRepo(repo) || !filePath || filePath.includes('..')) return res.status(400).json({ error: 'Ruta de archivo inválida.' });
  try {
    const r = await ghFetch(auth.ghToken, '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/contents/' + filePath.split('/').map(encodeURIComponent).join('/') + (ref ? '?ref=' + encodeURIComponent(ref) : ''));
    if (!r.ok) return res.status(r.status).json({ error: 'No se pudo leer el archivo (' + r.status + ').' });
    const data = await r.json();
    if (data.type !== 'file' || !data.content) return res.status(400).json({ error: 'La ruta no apunta a un archivo.' });
    const content = Buffer.from(data.content.replace(/\s/g, ''), 'base64').toString('utf8');
    res.json({ ok: true, path: filePath, content, sha: data.sha, encoding: data.encoding });
  } catch (e) { res.status(502).json({ error: e.message || 'No se pudo leer el archivo.' }); }
});

app.put('/api/repos/:owner/:repo/file', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.status(401).json({ error: 'No conectado a GitHub.' });
  const { owner, repo } = req.params;
  const filePath = String(req.body?.path || '').replace(/^\/+/, '');
  const content = String(req.body?.content || '');
  const message = String(req.body?.message || ('Actualización desde LaFabricApp'));
  const branch = String(req.body?.branch || 'main');
  if (!owner || !validarNombreRepo(repo) || !filePath || filePath.includes('..')) return res.status(400).json({ error: 'Ruta de archivo inválida.' });
  try {
    const result = await subirArchivoGitHub({
      ghToken: auth.ghToken, owner, repo, filePath,
      contentBase64: Buffer.from(content, 'utf8').toString('base64'), message, branch
    });
    res.json({ ok: true, path: filePath, branch, commit: result.commit?.sha || '' });
  } catch (e) { res.status(502).json({ error: e.message || 'No se pudo guardar el archivo.' }); }
});



app.get('/api/repos/:owner/:repo/tree', async (req,res) => {
  const auth=resolverAuth(req); if(!auth)return res.status(401).json({error:'No conectado a GitHub.'}); const ref=String(req.query.ref||'main');
  try{const r=await ghFetch(auth.ghToken,'/repos/'+encodeURIComponent(req.params.owner)+'/'+encodeURIComponent(req.params.repo)+'/git/trees/'+encodeURIComponent(ref)+'?recursive=1');const d=await r.json();if(!r.ok)throw new Error(d.message||'No se pudo leer el árbol.');res.json({ok:true,entries:(d.tree||[]).filter(x=>x.type==='blob'||x.type==='tree').map(x=>({path:x.path,type:x.type,size:x.size||0,sha:x.sha}))});}catch(e){res.status(502).json({error:e.message});}
});
app.delete('/api/repos/:owner/:repo/file', async (req,res) => {
  const auth=resolverAuth(req);if(!auth)return res.status(401).json({error:'No conectado a GitHub.'});const {owner,repo}=req.params;const filePath=String(req.body?.path||'').replace(/^\/+/, '');const branch=String(req.body?.branch||'main');if(!validarNombreRepo(repo)||!validarRutaEditable(filePath))return res.status(400).json({error:'Ruta inválida.'});
  try{const current=await obtenerArchivoRepo(auth.ghToken,owner,repo,filePath,branch);if(!current)throw new Error('El archivo no existe en esa rama.');const endpoint='/repos/'+encodeURIComponent(owner)+'/'+encodeURIComponent(repo)+'/contents/'+filePath.split('/').map(encodeURIComponent).join('/');const r=await ghFetch(auth.ghToken,endpoint,{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:String(req.body?.message||'Eliminar '+filePath),sha:current.sha,branch})});const d=await r.json();if(!r.ok)throw new Error(d.message||'GitHub rechazó la eliminación.');res.json({ok:true,path:filePath,branch,commit:d.commit?.sha||''});}catch(e){res.status(502).json({error:e.message});}
});
app.post('/api/repos/:owner/:repo/upload', async (req,res) => {
  const auth=resolverAuth(req);if(!auth)return res.status(401).json({error:'No conectado a GitHub.'});const {owner,repo}=req.params;const filePath=String(req.body?.path||'').replace(/^\/+/, '');const branch=String(req.body?.branch||'main');const b64=String(req.body?.contentBase64||'').replace(/\s/g,'');if(!validarNombreRepo(repo)||!validarRutaEditable(filePath)||!b64)return res.status(400).json({error:'Ruta o contenido inválidos.'});
  try{const result=await subirArchivoGitHub({ghToken:auth.ghToken,owner,repo,filePath,contentBase64:b64,message:String(req.body?.message||'Reemplazar '+filePath),branch});res.json({ok:true,path:filePath,branch,commit:result.commit?.sha||''});}catch(e){res.status(502).json({error:e.message});}
});

async function obtenerArchivoRepo(ghToken, owner, repo, filePath, ref) {
  const endpoint = '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/contents/' + filePath.split('/').map(encodeURIComponent).join('/') + (ref ? '?ref=' + encodeURIComponent(ref) : '');
  const r = await ghFetch(ghToken, endpoint);
  if (!r.ok) return null;
  const d = await r.json();
  return d.type === 'file' && d.content ? { content: Buffer.from(d.content.replace(/\s/g,''),'base64').toString('utf8'), sha:d.sha } : null;
}
async function crearRamaRepo(ghToken, owner, repo, base, branch) {
  const refRes = await ghFetch(ghToken, '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/git/ref/heads/' + encodeURIComponent(base));
  if (!refRes.ok) throw new Error('No se pudo obtener la rama base (' + refRes.status + ').');
  const refData = await refRes.json();
  const create = await ghFetch(ghToken, '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo) + '/git/refs', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ref:'refs/heads/'+branch, sha:refData.object.sha}) });
  if (!create.ok) {
    const msg = await create.json().catch(()=>({}));
    if (!String(msg.message||'').toLowerCase().includes('reference already exists')) throw new Error(msg.message || 'No se pudo crear la rama.');
  }
  return branch;
}
function validarRutaEditable(filePath) { return filePath && !filePath.includes('..') && !filePath.startsWith('/') && /^[A-Za-z0-9_./@-]+$/.test(filePath); }
app.post('/api/repos/:owner/:repo/validate', async (req,res) => {
  const auth=resolverAuth(req); if(!auth)return res.status(401).json({error:'No conectado a GitHub.'});
  const filePath=String(req.body?.path||'').trim(), content=String(req.body?.content||'');
  if(!validarRutaEditable(filePath))return res.status(400).json({error:'Ruta inválida.'});
  try {
    if(/\.json$/i.test(filePath)){ JSON.parse(content); return res.json({ok:true,message:'JSON válido ✓'}); }
    if(/\.m?js$/i.test(filePath)){ const dir=await fs.promises.mkdtemp(path.join(os.tmpdir(),'lf-')); const f=path.join(dir,path.basename(filePath)); await fs.promises.writeFile(f,content,'utf8'); try{await execFileAsync(process.execPath,['--check',f]);}finally{await fs.promises.rm(dir,{recursive:true,force:true});} return res.json({ok:true,message:'JavaScript válido ✓'}); }
    if(/\.html?$/i.test(filePath) && !/<html|<!doctype/i.test(content)) return res.status(400).json({error:'El archivo no parece HTML completo.'});
    if(/\.ya?ml$/i.test(filePath) && !/^[\s\S]+:\s*/.test(content)) return res.status(400).json({error:'YAML vacío o sin estructura reconocible.'});
    res.json({ok:true,message:'Validación básica correcta ✓'});
  } catch(e){res.status(400).json({error:e.message||'Error de validación.'});}
});
app.get('/api/repos/:owner/:repo/history', async (req,res) => {
  const auth=resolverAuth(req); if(!auth)return res.status(401).json({error:'No conectado a GitHub.'}); const filePath=String(req.query.path||'').replace(/^\/+/, '');
  if(!validarRutaEditable(filePath))return res.status(400).json({error:'Ruta inválida.'});
  try{const r=await ghFetch(auth.ghToken,'/repos/'+encodeURIComponent(req.params.owner)+'/'+encodeURIComponent(req.params.repo)+'/commits?path='+encodeURIComponent(filePath)+'&per_page=20');const d=await r.json();if(!r.ok)throw new Error(d.message||'No se pudo consultar el historial.');res.json({ok:true,commits:(d||[]).map(x=>({sha:x.sha,message:x.commit?.message||'',date:x.commit?.author?.date||'',author:x.author?.login||x.commit?.author?.name||''}))});}catch(e){res.status(502).json({error:e.message});}
});
app.post('/api/repos/:owner/:repo/update', async (req,res) => {
  const auth=resolverAuth(req); if(!auth)return res.status(401).json({error:'No conectado a GitHub.'}); const {owner,repo}=req.params; const filePath=String(req.body?.path||'').replace(/^\/+/, ''); const content=String(req.body?.content||''); const mode=req.body?.mode==='review'?'review':'direct'; const baseBranch=String(req.body?.baseBranch||'main'); let branch=String(req.body?.branch||'').trim();
  if(!validarNombreRepo(repo)||!validarRutaEditable(filePath))return res.status(400).json({error:'Repositorio o ruta inválidos.'});
  try{
    if(mode==='review'){branch=branch.replace(/[^A-Za-z0-9._/-]/g,'-').replace(/^\/+|\/+$/g,'');if(!branch||branch===baseBranch)throw new Error('La rama de revisión debe tener otro nombre.');await crearRamaRepo(auth.ghToken,owner,repo,baseBranch,branch);}
    else branch=branch||baseBranch;
    let backupPath='';
    if(mode==='direct' && req.body?.backup!==false){const old=await obtenerArchivoRepo(auth.ghToken,owner,repo,filePath,branch);if(old){backupPath='.lafabricapp/backups/'+new Date().toISOString().replace(/[:.]/g,'-')+'/'+filePath;await subirArchivoGitHub({ghToken:auth.ghToken,owner,repo,filePath:backupPath,contentBase64:Buffer.from(old.content,'utf8').toString('base64'),message:'Backup automático antes de actualizar '+filePath,branch});}}
    const result=await subirArchivoGitHub({ghToken:auth.ghToken,owner,repo,filePath,contentBase64:Buffer.from(content,'utf8').toString('base64'),message:String(req.body?.message||'Actualización desde LaFabricApp'),branch});
    res.json({ok:true,mode,branch,backupPath,commit:result.commit?.sha||''});
  }catch(e){res.status(502).json({error:e.message||'No se pudo actualizar el repositorio.'});}
});
app.post('/api/repos/:owner/:repo/merge', async (req,res) => {
  const auth=resolverAuth(req);if(!auth)return res.status(401).json({error:'No conectado a GitHub.'});const {owner,repo}=req.params;const head=String(req.body?.head||'').trim(),base=String(req.body?.base||'main').trim();if(!head||!base)return res.status(400).json({error:'Falta rama de revisión o base.'});
  try{const pr=await ghFetch(auth.ghToken,'/repos/'+encodeURIComponent(owner)+'/'+encodeURIComponent(repo)+'/pulls',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:String(req.body?.title||'Cambios desde LaFabricApp'),head,base,body:'Actualización creada desde LaFabricApp.'})});let pd=await pr.json();if(!pr.ok){const open=await ghFetch(auth.ghToken,'/repos/'+encodeURIComponent(owner)+'/'+encodeURIComponent(repo)+'/pulls?state=open&head='+encodeURIComponent(owner+':'+head));const od=await open.json();pd=od[0];if(!pd)throw new Error(pd?.message||'No se pudo crear la solicitud de fusión.');}const mr=await ghFetch(auth.ghToken,'/repos/'+encodeURIComponent(owner)+'/'+encodeURIComponent(repo)+'/pulls/'+encodeURIComponent(String(pd.number))+'/merge',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({merge_method:'squash'})});const md=await mr.json();if(!mr.ok||!md.merged)throw new Error(md.message||'GitHub no pudo fusionar la rama.');res.json({ok:true,merged:true,pr:pd.number,message:md.message});}catch(e){res.status(502).json({error:e.message||'No se pudo fusionar la rama.'});}
});

app.delete('/api/repos/:owner/:repo', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.status(401).json({ error: 'No conectado a GitHub.' });
  const { owner, repo } = req.params;
  if (!owner || !validarNombreRepo(repo)) return res.status(400).json({ error: 'Repositorio inválido.' });
  if (String(req.body?.confirm || '') !== owner + '/' + repo) return res.status(400).json({ error: 'Confirmación de eliminación inválida.' });
  try {
    const r = await ghFetch(auth.ghToken, '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo), { method: 'DELETE' });
    if (!r.ok) {
      const data = await r.json().catch(() => ({}));
      throw new Error(data.message || ('GitHub rechazó la eliminación (' + r.status + '). Verificá que OAuth incluya delete_repo.'));
    }
    res.json({ ok: true, deleted: owner + '/' + repo });
  } catch (e) { res.status(502).json({ error: e.message || 'No se pudo eliminar el repositorio.' }); }
});

app.get('/api/runs', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.status(401).json({ error: 'No conectado a GitHub.' });
  try {
    const parsed = separarRepo(req.query.repo);
    if (!parsed) return res.status(400).json({ error: 'Repositorio inválido.' });
    const after = req.query.after ? Date.parse(String(req.query.after)) : 0;
    const runsRes = await ghFetch(auth.ghToken, '/repos/' + encodeURIComponent(parsed.owner) + '/' + encodeURIComponent(parsed.repo) + '/actions/runs?per_page=10');
    if (!runsRes.ok) throw new Error('GitHub no pudo consultar Actions (' + runsRes.status + ').');
    const runsData = await runsRes.json();
    const run = (runsData.workflow_runs || []).find(item => !after || Date.parse(item.created_at || item.updated_at || '') >= after - 120000);
    if (!run) return res.json({ none: true, repo: parsed.owner + '/' + parsed.repo });

    let artifact = null;
    if (run.status === 'completed' && run.conclusion === 'success') {
      const artifactsRes = await ghFetch(auth.ghToken, '/repos/' + encodeURIComponent(parsed.owner) + '/' + encodeURIComponent(parsed.repo) + '/actions/runs/' + encodeURIComponent(String(run.id)) + '/artifacts');
      if (artifactsRes.ok) {
        const data = await artifactsRes.json();
        const candidate = (data.artifacts || []).find(a => !a.expired) || null;
        if (candidate) artifact = {
          id: candidate.id,
          name: candidate.name,
          size: candidate.size_in_bytes,
          downloadUrl: '/api/artifacts/download?repo=' + encodeURIComponent(parsed.owner + '/' + parsed.repo) + '&artifact_id=' + encodeURIComponent(String(candidate.id))
        };
      }
    }
    res.json({
      id: run.id,
      status: run.status,
      conclusion: run.conclusion,
      created_at: run.created_at,
      updated_at: run.updated_at,
      html_url: run.html_url,
      artifact
    });
  } catch (e) {
    console.error(e);
    res.status(502).json({ error: e.message || 'No se pudo consultar GitHub Actions.' });
  }
});

app.get('/api/artifacts/download', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.status(401).json({ error: 'No conectado a GitHub.' });
  try {
    const parsed = separarRepo(req.query.repo);
    const artifactId = String(req.query.artifact_id || '').replace(/[^0-9]/g, '');
    if (!parsed || !artifactId) return res.status(400).json({ error: 'Artefacto inválido.' });
    const artifactRes = await ghFetch(auth.ghToken, '/repos/' + encodeURIComponent(parsed.owner) + '/' + encodeURIComponent(parsed.repo) + '/actions/artifacts/' + artifactId + '/zip', { headers: { Accept: 'application/vnd.github+json' } });
    if (!artifactRes.ok) return res.status(artifactRes.status).json({ error: 'GitHub no pudo descargar el artefacto (' + artifactRes.status + ').' });
    const bytes = await artifactRes.arrayBuffer();
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="' + parsed.repo + '-apk.zip"');
    res.send(Buffer.from(bytes));
  } catch (e) {
    console.error(e);
    res.status(502).json({ error: e.message || 'No se pudo descargar el artefacto.' });
  }
});

app.post('/api/build', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.status(401).json({ error: 'No conectado a GitHub.' });

  try {
    const user = auth.login ? { login: auth.login } : await obtenerUsuarioGitHub(auth.ghToken);
    auth.login = user.login;
    const owner = user.login;

    const body = req.body || {};
    const type = body.type || 'web';
    const distributionTarget = ['prueba', 'externa', 'google-play'].includes(body.distributionTarget) ? body.distributionTarget : 'prueba';
    const kind = body.kind || 'web';
    const appName = String(body.appName || 'Mi App').trim();
    const repoName = String(body.repoSlug || body.repoName || 'mi-app').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'mi-app';
    
    let packageId = String(body.packageId || body.applicationId || ('com.lafabricapp.' + repoName.replace(/-/g, '')))
      .toLowerCase()
      .replace(/[^a-z0-9.]/g, '')
      .replace(/\.{2,}/g, '.')
      .replace(/^\.+|\.+$/g, '');
    if (!packageId || !packageId.includes('.')) {
      packageId = 'com.lafabricapp.' + repoName.replace(/-/g, '');
    }

    const versionName = String(body.versionName || '1.0.0');
    const versionCode = Number(body.versionCode) || 1;
    const changelog = String(body.changelog || ('Build ' + versionName));
    const privateRepo = Boolean(body.privateRepo);
    const signing = (body.signing && body.signing.enabled) ? body.signing : null;
    if ((kind === 'web' || kind === 'html5' || kind === 'godot') && type === 'apk' && distributionTarget === 'externa' && !signing) {
      throw new Error('La distribución externa requiere una firma Release y un keystore.');
    }
    if ((kind === 'web' || kind === 'html5' || kind === 'godot') && type === 'apk' && distributionTarget === 'google-play' && !signing) {
      throw new Error('Google Play requiere una clave de carga para generar el AAB Release.');
    }

    const repoInfo = await asegurarRepositorio({ ghToken: auth.ghToken, owner, repoName, privateRepo, description: appName });
    const defaultBranch = repoInfo.default_branch || 'main';

    if (signing) {
      await guardarSecretGitHub({ ghToken: auth.ghToken, owner, repo: repoName, secretName: 'LF_STORE_PASS', secretValue: signing.storePassword });
      await guardarSecretGitHub({ ghToken: auth.ghToken, owner, repo: repoName, secretName: 'LF_KEY_ALIAS', secretValue: signing.alias });
      await guardarSecretGitHub({ ghToken: auth.ghToken, owner, repo: repoName, secretName: 'LF_KEY_PASS', secretValue: signing.keyPassword || signing.storePassword });
      const keystoreB64 = extraerKeystoreBase64(signing);
      if (keystoreB64) await guardarSecretGitHub({ ghToken: auth.ghToken, owner, repo: repoName, secretName: 'LF_KEYSTORE_B64', secretValue: keystoreB64 });
    }

    let htmlFinal = String(body.manualCode || '');
    if (body.includeSecurityShield && htmlFinal) htmlFinal = inyectarEscudoSeguridadServidor(htmlFinal);
    const assets = body.assets || {};
    const logoBase64 = body.logo || assets['logo.png'] || assets['icon.png'] || '';

    if (kind === 'godot') {
      const godotEntries = Object.entries(assets).filter(([assetPath]) => assetPath !== 'logo.png');
      if (!godotEntries.length) throw new Error('Para Godot subí un ZIP con project.godot, escenas y scripts.');
      const rawPaths = godotEntries.map(([assetPath]) => String(assetPath).replace(/^\/+/, '').replace(/\\/g, '/'));
      const tieneRaiz = rawPaths.some(p => p.toLowerCase() === 'project.godot');
      const firstParts = rawPaths.map(p => p.split('/')[0]);
      const commonRoot = !tieneRaiz && firstParts.length && firstParts.every(x => x === firstParts[0]) ? firstParts[0] + '/' : '';
      let tieneProject = false;
      for (let i = 0; i < godotEntries.length; i++) {
        const originalPath = rawPaths[i];
        const filePath = (commonRoot && originalPath.startsWith(commonRoot)) ? originalPath.slice(commonRoot.length) : originalPath;
        if (!filePath || filePath.endsWith('/')) continue;
        if (filePath.toLowerCase() === 'project.godot') tieneProject = true;
        const lower = filePath.toLowerCase();
        const binary = /\.(png|jpe?g|gif|webp|svg|avif|mp3|ogg|wav|mp4|webm|ttf|otf|woff2|jks|keystore|p12|pfx)$/i.test(filePath);
        await subirArchivoGitHub({
          ghToken: auth.ghToken, owner, repo: repoName, filePath,
          contentBase64: dataUrlToBase64(godotEntries[i][1], binary),
          message: 'godot: ' + filePath, branch: defaultBranch
        });
      }
      if (!tieneProject) throw new Error('El ZIP de Godot debe contener project.godot en su raíz o dentro de una carpeta principal.');
      if (logoBase64) {
        const logoB64 = dataUrlToBase64(logoBase64, true);
        if (logoB64) await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: 'icon.png', contentBase64: logoB64, message: 'Logo Godot', branch: defaultBranch });
      }
      const workflowYml = generarWorkflowApkGodot({ signing, appName, packageId, versionName, versionCode, branch: defaultBranch, distributionTarget });
      await new Promise(r => setTimeout(r, 2000));
      await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: '.github/workflows/build.yml', contentBase64: Buffer.from(workflowYml, 'utf8').toString('base64'), message: 'Workflow Godot Android', branch: defaultBranch });

    } else if (kind === 'kotlin' || kind === 'flutter' || kind === 'rn') {
      let projectFiles = {};
      let workflowYml = '';

      if (kind === 'kotlin') {
        projectFiles = generarProyectoKotlin({ appName, packageId, versionName, versionCode, logoBase64, manualCode: htmlFinal, assets });
        workflowYml = generarWorkflowApkKotlin({ signing });
      } else if (kind === 'flutter') {
        projectFiles = generarProyectoFlutter({ appName, packageId, versionName, versionCode, logoBase64, manualCode: htmlFinal, assets });
        workflowYml = generarWorkflowApkFlutter({ signing });
      } else if (kind === 'rn') {
        projectFiles = generarProyectoRN({ appName, packageId, versionName, versionCode, logoBase64, manualCode: htmlFinal, assets });
        workflowYml = generarWorkflowApkRN({ signing });
      }

      for (const [filePath, contentRaw] of Object.entries(projectFiles)) {
        const isBinary = filePath.endsWith('.html') || filePath.endsWith('.png');
        await subirArchivoGitHub({
          ghToken: auth.ghToken, owner, repo: repoName, filePath,
          contentBase64: isBinary ? contentRaw : Buffer.from(contentRaw, 'utf8').toString('base64'),
          message: kind + ': ' + filePath, branch: defaultBranch
        });
      }

      await new Promise(r => setTimeout(r, 2000));
      await subirArchivoGitHub({
        ghToken: auth.ghToken, owner, repo: repoName, filePath: '.github/workflows/build.yml',
        contentBase64: Buffer.from(workflowYml, 'utf8').toString('base64'),
        message: 'Workflow ' + kind, branch: defaultBranch
      });

    } else {
      // FLUJO WEB / CAPACITOR
      const htmlB64 = dataUrlToBase64(htmlFinal, false);
      await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: 'index.html', contentBase64: htmlB64, message: 'index.html', branch: defaultBranch });
      if (type === 'apk' || type === 'pwa') {
        await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: 'www/index.html', contentBase64: htmlB64, message: 'www/index.html', branch: defaultBranch });
      }
      for (const [assetPath, dataUrl] of Object.entries(assets)) {
        const b64 = dataUrlToBase64(dataUrl, true);
        if (!b64) continue;
        await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: assetPath, contentBase64: b64, message: 'Asset', branch: defaultBranch });
      }
      if (logoBase64) {
        const logoB64 = dataUrlToBase64(logoBase64, true);
        if (logoB64) await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: 'icon.png', contentBase64: logoB64, message: 'Logo', branch: defaultBranch });
      }
      const workflowYml = generarWorkflowApkCapacitor({ signing, appName, packageId, branch: defaultBranch, distributionTarget });
      await new Promise(r => setTimeout(r, 2000));
      await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: '.github/workflows/build.yml', contentBase64: Buffer.from(workflowYml, 'utf8').toString('base64'), message: 'Workflow Capacitor', branch: defaultBranch });
    }

    let siteUrl = null;
    if (type === 'web' || type === 'pwa') {
      const pages = await asegurarGitHubPagesMain({ owner, repo: repoName, ghToken: auth.ghToken, branch: defaultBranch });
      if (pages.ok) siteUrl = pages.url;
    }

    res.json({ ok: true, repo: owner + '/' + repoName, repoUrl: 'https://github.com/' + owner + '/' + repoName, siteUrl, buildType: kind, distributionTarget, artifactKind: distributionTarget === 'google-play' ? 'aab' : (distributionTarget === 'prueba' ? 'debug-apk' : 'apk') });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || 'Error interno del servidor.' });
  }
});

app.listen(PORT, () => console.log('LaFabricApp Server corriendo en puerto ' + PORT));
