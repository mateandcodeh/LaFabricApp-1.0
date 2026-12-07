'use strict';

const express = require('express');
const crypto = require('crypto');
const path = require('path');
const sodium = require('libsodium-wrappers');
const { generarProyectoKotlin } = require('./generarKotlin'); // IMPORT KOTLIN

const app = express();
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// CORS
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

// ---- Workflow Capacitor (Web/PWA) ----
function generarWorkflowApkCapacitor({ appName, packageId, versionName, versionCode, signing }) {
  const firmaActiva = Boolean(signing && signing.enabled && signing.alias && signing.storePassword);
  const storeType = signing && signing.storeType === 'PKCS12' ? 'PKCS12' : 'JKS';
  const safeAppName = String(appName || 'Mi App').replace(/"/g, '');
  const safeVersionName = String(versionName || '1.0.0').replace(/"/g, '');
  const safeVersionCode = String(Number(versionCode) || 1);

  const pasosFirma = firmaActiva ? [
    '      - name: Decodificar Keystore',
    '        env:',
    '          KEYSTORE_B64: ${{ secrets.LF_KEYSTORE_B64 }}',
    '        run: |',
    '          if [ -n "$KEYSTORE_B64" ]; then',
    '            echo "$KEYSTORE_B64" | base64 -d > "$RUNNER_TEMP/release.keystore"',
    '          fi',
    '      - name: Compilar APK Release firmado',
    '        env:',
    '          STORE_PASS: ${{ secrets.LF_STORE_PASS }}',
    '          KEY_PASS: ${{ secrets.LF_KEY_PASS }}',
    '          KEY_ALIAS: ${{ secrets.LF_KEY_ALIAS }}',
    '        run: |',
    '          cd android',
    '          chmod +x gradlew',
    '          ./gradlew assembleRelease \\',
    '            -Pandroid.injected.signing.store.file="$RUNNER_TEMP/release.keystore" \\',
    '            -Pandroid.injected.signing.store.password="$STORE_PASS" \\',
    '            -Pandroid.injected.signing.store.type="' + storeType + '" \\',
    '            -Pandroid.injected.signing.key.alias="$KEY_ALIAS" \\',
    '            -Pandroid.injected.signing.key.password="${KEY_PASS:-$STORE_PASS}"'
  ].join('\n') : [
    '      - name: Compilar APK Debug (sin firma)',
    '        run: |',
    '          cd android',
    '          chmod +x gradlew',
    '          ./gradlew assembleDebug'
  ].join('\n');

  const rutaApk = firmaActiva ? 'android/app/build/outputs/apk/release/*.apk' : 'android/app/build/outputs/apk/debug/*.apk';

  return [
    'name: Build Android APK (Capacitor)',
    'on:', '  push:', '    branches: [ main ]', '  workflow_dispatch:',
    'jobs:', '  build-apk:', '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: actions/setup-node@v4', '        with:', '          node-version: \'20\'',
    '      - uses: actions/setup-java@v4', '        with:', '          distribution: \'temurin\'', '          java-version: \'17\'',
    '      - name: Instalar Capacitor',
    '        run: |',
    '          npm init -y',
    '          npm install @capacitor/core@6 @capacitor/cli@6 @capacitor/android@6',
    '          npx cap init "' + safeAppName + '" "' + packageId + '" --web-dir=www',
    '          npx cap add android',
    '          node -e \'const fs=require("fs");const p="android/app/build.gradle";if(fs.existsSync(p)){let g=fs.readFileSync(p,"utf8");g=g.replace(/versionCode\\s+\\d+/,"versionCode ' + safeVersionCode + '");g=g.replace(/versionName\\s+"[^"]*"/,"versionName \\"' + safeVersionName + '\\"");fs.writeFileSync(p,g);}\'',
    '          npx cap sync android',
    pasosFirma,
    '      - name: Subir artefacto APK',
    '        uses: actions/upload-artifact@v4',
    '        with:', '          name: app-android-apk', '          path: ' + rutaApk, '          if-no-files-found: error'
  ].join('\n');
}

// ---- Workflow Kotlin Nativo ----
function generarWorkflowApkKotlin({ signing }) {
  const firmaActiva = Boolean(signing && signing.enabled && signing.alias && signing.storePassword);
  const storeType = signing && signing.storeType === 'PKCS12' ? 'PKCS12' : 'JKS';

  const pasosFirma = firmaActiva ? [
    '      - name: Decodificar Keystore',
    '        env:',
    '          KEYSTORE_B64: ${{ secrets.LF_KEYSTORE_B64 }}',
    '        run: |',
    '          if [ -n "$KEYSTORE_B64" ]; then',
    '            echo "$KEYSTORE_B64" | base64 -d > "$RUNNER_TEMP/release.keystore"',
    '          fi',
    '      - name: Compilar APK Release firmado',
    '        env:',
    '          STORE_PASS: ${{ secrets.LF_STORE_PASS }}',
    '          KEY_PASS: ${{ secrets.LF_KEY_PASS }}',
    '          KEY_ALIAS: ${{ secrets.LF_KEY_ALIAS }}',
    '        run: |',
    '          chmod +x gradlew',
    '          ./gradlew assembleRelease \\',
    '            -Pandroid.injected.signing.store.file="$RUNNER_TEMP/release.keystore" \\',
    '            -Pandroid.injected.signing.store.password="$STORE_PASS" \\',
    '            -Pandroid.injected.signing.store.type="' + storeType + '" \\',
    '            -Pandroid.injected.signing.key.alias="$KEY_ALIAS" \\',
    '            -Pandroid.injected.signing.key.password="${KEY_PASS:-$STORE_PASS}"'
  ].join('\n') : [
    '      - name: Compilar APK Debug',
    '        run: |',
    '          chmod +x gradlew',
    '          ./gradlew assembleDebug'
  ].join('\n');

  const rutaApk = firmaActiva ? 'app/build/outputs/apk/release/*.apk' : 'app/build/outputs/apk/debug/*.apk';

  return [
    'name: Build Android Kotlin Native',
    'on:', '  push:', '    branches: [ main ]', '  workflow_dispatch:',
    'jobs:', '  build-apk:', '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: actions/setup-java@v4', '        with:', '          distribution: \'temurin\'', '          java-version: \'17\'',
    pasosFirma,
    '      - name: Subir artefacto APK',
    '        uses: actions/upload-artifact@v4',
    '        with:', '          name: kotlin-app-apk', '          path: ' + rutaApk, '          if-no-files-found: error'
  ].join('\n');
}

// ---- Endpoints API ----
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
  if (!GITHUB_CLIENT_ID) return res.status(500).send('Falta configurar GITHUB_CLIENT_ID en Render.');
  const state = String(req.query.state || '');
  const redirectUri = PUBLIC_BASE_URL + '/auth/github/callback';
  res.redirect('https://github.com/login/oauth/authorize?client_id=' + encodeURIComponent(GITHUB_CLIENT_ID) + '&redirect_uri=' + encodeURIComponent(redirectUri) + '&scope=' + encodeURIComponent('repo workflow') + '&state=' + encodeURIComponent(state));
});

app.get('/auth/github/callback', async (req, res) => {
  try {
    const code = String(req.query.code || '');
    const state = String(req.query.state || '');
    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: GITHUB_CLIENT_ID, client_secret: GITHUB_CLIENT_SECRET, code })
    });
    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) throw new Error('No se recibió access_token de GitHub.');
    const user = await obtenerUsuarioGitHub(tokenData.access_token);
    const apiToken = crearSessionToken(tokenData.access_token, user.login);
    if (state.startsWith('link-')) {
      const linkCode = state.slice(5).toUpperCase();
      linkCodes.set(linkCode, { ok: true, login: user.login, token: apiToken });
      return res.send('<h2>¡Conectado a GitHub!</h2><p>Ya podés volver a LaFabricApp.</p>');
    }
    res.redirect('/?token=' + encodeURIComponent(apiToken));
  } catch (e) {
    res.redirect('/?error=' + encodeURIComponent(e.message || 'Error OAuth'));
  }
});

// ---- Ruta principal de construcción ----
app.post('/api/build', async (req, res) => {
  const auth = resolverAuth(req);
  if (!auth) return res.status(401).json({ error: 'No conectado a GitHub.' });

  try {
    const user = auth.login ? { login: auth.login } : await obtenerUsuarioGitHub(auth.ghToken);
    auth.login = user.login;
    const owner = user.login;

    const body = req.body || {};
    const type = body.type || 'web';
    const kind = body.kind || 'web'; // WEB o KOTLIN
    const appName = String(body.appName || 'Mi App').trim();
    const repoName = String(body.repoSlug || body.repoName || 'mi-app')
      .toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'mi-app';
    const packageId = String(body.packageId || body.applicationId || ('com.lafabricapp.' + repoName.replace(/-/g, '')));
    const versionName = String(body.versionName || '1.0.0');
    const versionCode = Number(body.versionCode) || 1;
    const changelog = String(body.changelog || ('Build ' + versionName));
    const privateRepo = Boolean(body.privateRepo);
    const signing = (body.signing && body.signing.enabled) ? body.signing : null;

    // 1. Crear o recuperar repositorio
    const repoInfo = await asegurarRepositorio({ ghToken: auth.ghToken, owner, repoName, privateRepo, description: appName + ' (' + versionName + ')' });
    const defaultBranch = repoInfo.default_branch || 'main';

    // 2. Subir firma (secrets) si corresponde
    if (signing) {
      await guardarSecretGitHub({ ghToken: auth.ghToken, owner, repo: repoName, secretName: 'LF_STORE_PASS', secretValue: signing.storePassword });
      await guardarSecretGitHub({ ghToken: auth.ghToken, owner, repo: repoName, secretName: 'LF_KEY_ALIAS', secretValue: signing.alias });
      await guardarSecretGitHub({ ghToken: auth.ghToken, owner, repo: repoName, secretName: 'LF_KEY_PASS', secretValue: signing.keyPassword || signing.storePassword });
      const keystoreB64 = extraerKeystoreBase64(signing);
      if (keystoreB64) {
        await guardarSecretGitHub({ ghToken: auth.ghToken, owner, repo: repoName, secretName: 'LF_KEYSTORE_B64', secretValue: keystoreB64 });
      }
    }

    // 3. Preparar HTML y Assets
    let htmlFinal = String(body.manualCode || '<!DOCTYPE html><html><body><h1>Hola</h1></body></html>');
    if (body.includeSecurityShield) htmlFinal = inyectarEscudoSeguridadServidor(htmlFinal);

    const assets = body.assets || {};

    // 4. GENERAR ARCHIVOS SEGÚN TECNOLOGÍA (WEB O KOTLIN)
    if (kind === 'kotlin') {
      // --- FLUJO KOTLIN NATIVO ---
      const kotlinFiles = generarProyectoKotlin({
        appName, packageId, versionName, versionCode,
        logoBase64: body.logo, manualCode: htmlFinal, assets
      });

      // Subir archivos de Kotlin
      for (const [filePath, contentRaw] of Object.entries(kotlinFiles)) {
        await subirArchivoGitHub({
          ghToken: auth.ghToken, owner, repo: repoName, filePath,
          contentBase64: Buffer.from(contentRaw, 'utf8').toString('base64'),
          message: 'Kotlin: ' + filePath,
          branch: defaultBranch
        });
      }

      // Generar Workflow de Kotlin
      const workflowYml = generarWorkflowApkKotlin({ signing });
      await new Promise(r => setTimeout(r, 2000)); // Espera 2 seg para que GitHub cree la rama
      await subirArchivoGitHub({
        ghToken: auth.ghToken, owner, repo: repoName, filePath: '.github/workflows/build.yml',
        contentBase64: Buffer.from(workflowYml, 'utf8').toString('base64'),
        message: 'Workflow Kotlin', branch: 'main' // Forzamos 'main'
      });

    } else {
      // --- FLUJO WEB / CAPACITOR (TU CÓDIGO ORIGINAL) ---
      const htmlB64 = dataUrlToBase64(htmlFinal, false);
      await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: 'index.html', contentBase64: htmlB64, message: changelog + ' - index.html', branch: defaultBranch });

      if (type === 'apk' || type === 'pwa') {
        await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: 'www/index.html', contentBase64: htmlB64, message: changelog + ' - www/index.html', branch: defaultBranch });
      }

      for (const [assetPath, dataUrl] of Object.entries(assets)) {
        const b64 = dataUrlToBase64(dataUrl, true);
        if (!b64) continue;
        await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: assetPath, contentBase64: b64, message: 'Asset ' + assetPath, branch: defaultBranch });
        if (type === 'apk' || type === 'pwa') {
          await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: 'www/' + assetPath.replace(/^\/+/, ''), contentBase64: b64, message: 'Asset www/' + assetPath, branch: defaultBranch });
        }
      }

      if (body.logo) {
        const logoB64 = dataUrlToBase64(body.logo, true);
        if (logoB64) {
          await subirArchivoGitHub({ ghToken: auth.ghToken, owner, repo: repoName, filePath: 'icon.png', contentBase64: logoB64, message: 'Logo', branch: defaultBranch });
        }
      }

      // Generar Workflow Capacitor
      const workflowYml = generarWorkflowApkCapacitor({ appName, packageId, versionName, versionCode, signing });
      await new Promise(r => setTimeout(r, 2000));
      await subirArchivoGitHub({
        ghToken: auth.ghToken, owner, repo: repoName, filePath: '.github/workflows/build.yml',
        contentBase64: Buffer.from(workflowYml, 'utf8').toString('base64'),
        message: 'Workflow Capacitor', branch: 'main'
      });
    }

    // 5. Configurar GitHub Pages si es Web
    let siteUrl = null;
    if (type === 'web' || type === 'pwa') {
      const pages = await asegurarGitHubPagesMain({ owner, repo: repoName, ghToken: auth.ghToken, branch: defaultBranch });
      if (pages.ok) siteUrl = pages.url;
    }

    res.json({
      ok: true,
      repo: owner + '/' + repoName,
      repoUrl: 'https://github.com/' + owner + '/' + repoName,
      siteUrl: siteUrl,
      buildType: kind
    });

  } catch (e) {
    console.error(e);
    res.status(500).json({ error: e.message || 'Error interno del servidor.' });
  }
});

app.listen(PORT, () => {
  console.log('LaFabricApp Server (Web + Kotlin) corriendo en el puerto ' + PORT);
});