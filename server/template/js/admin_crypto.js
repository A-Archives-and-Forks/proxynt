/* Zero-dependency pure-JS SHA-256, HMAC-SHA256, SHA256-CTR & Axios security interceptor.
 * Works in plain http:// (non-localhost) browsers where window.crypto.subtle is unavailable.
 * Uses same-origin localStorage for cross-tab session key sharing and binds each request/response
 * with a unique 16-byte req_id (rid) to prevent cross-request response substitution.
 */
(function (root) {
  'use strict';

  const SESSION_KEY_STORAGE = 'proxynt_admin_session_key';
  const SESSION_SEQ_STORAGE = 'proxynt_admin_req_seq';

  // --- UTF-8 / Hex / Base64 helpers ---
  function utf8ToBytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str);
    }
    const out = [];
    for (let i = 0; i < str.length; i++) {
      let c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        const c2 = str.charCodeAt(++i);
        const cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  function bytesToUtf8(bytes) {
    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder('utf-8').decode(bytes);
    }
    let out = '';
    for (let i = 0; i < bytes.length; ) {
      const b0 = bytes[i++];
      if (b0 < 0x80) out += String.fromCharCode(b0);
      else if (b0 < 0xe0) out += String.fromCharCode(((b0 & 0x1f) << 6) | (bytes[i++] & 0x3f));
      else if (b0 < 0xf0) out += String.fromCharCode(((b0 & 0x0f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f));
      else {
        const cp = (((b0 & 0x07) << 18) | ((bytes[i++] & 0x3f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f)) - 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      }
    }
    return out;
  }

  function bytesToHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return hex;
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return out;
  }

  function bytesToBase64(bytes) {
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(bytes).toString('base64');
    }
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function base64ToBytes(b64) {
    if (typeof Buffer !== 'undefined') {
      return new Uint8Array(Buffer.from(b64, 'base64'));
    }
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }

  function randomBytes(len) {
    const out = new Uint8Array(len);
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      crypto.getRandomValues(out);
      return out;
    }
    for (let i = 0; i < len; i++) out[i] = Math.floor(Math.random() * 256);
    return out;
  }

  // --- Standard FIPS 180-4 SHA-256 ---
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function sha256(input) {
    const data = input instanceof Uint8Array ? input : utf8ToBytes(String(input));
    const len = data.length;
    const bitLenHi = Math.floor((len * 8) / 0x100000000);
    const bitLenLo = (len * 8) >>> 0;
    const paddedLen = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(paddedLen);
    buf.set(data);
    buf[len] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, bitLenHi, false);
    view.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let offset = 0; offset < paddedLen; offset += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
        const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    outView.setUint32(0, h0, false); outView.setUint32(4, h1, false);
    outView.setUint32(8, h2, false); outView.setUint32(12, h3, false);
    outView.setUint32(16, h4, false); outView.setUint32(20, h5, false);
    outView.setUint32(24, h6, false); outView.setUint32(28, h7, false);
    return out;
  }

  function hmacSha256(keyBytes, msgBytes) {
    const key = keyBytes instanceof Uint8Array ? keyBytes : utf8ToBytes(String(keyBytes));
    const msg = msgBytes instanceof Uint8Array ? msgBytes : utf8ToBytes(String(msgBytes));
    let kBlock = new Uint8Array(64);
    if (key.length > 64) kBlock.set(sha256(key));
    else kBlock.set(key);

    const ipad = new Uint8Array(64 + msg.length);
    const opad = new Uint8Array(64 + 32);
    for (let i = 0; i < 64; i++) {
      ipad[i] = kBlock[i] ^ 0x36;
      opad[i] = kBlock[i] ^ 0x5c;
    }
    ipad.set(msg, 64);
    opad.set(sha256(ipad), 64);
    return sha256(opad);
  }

  function computeLoginProof(password, challenge, captcha) {
    const pwdHash = sha256(utf8ToBytes(password));
    const msg = utf8ToBytes(challenge + ':' + String(captcha || '').toLowerCase());
    return bytesToHex(hmacSha256(pwdHash, msg));
  }

  function deriveAdminSessionKeyHex(password, challenge) {
    const pwdHash = sha256(utf8ToBytes(password));
    const msg = utf8ToBytes('admin-session:' + challenge);
    return bytesToHex(hmacSha256(pwdHash, msg));
  }

  function sha256CtrXor(sessionKeyBytes, nonceBytes, seq, dataBytes) {
    const total = dataBytes.length;
    if (total === 0) return new Uint8Array(0);
    const out = new Uint8Array(total);
    const blockInput = new Uint8Array(sessionKeyBytes.length + nonceBytes.length + 8);
    blockInput.set(sessionKeyBytes, 0);
    blockInput.set(nonceBytes, sessionKeyBytes.length);
    const dv = new DataView(blockInput.buffer);
    dv.setUint32(sessionKeyBytes.length + nonceBytes.length, seq >>> 0, false);

    let offset = 0;
    let counter = 0;
    while (offset < total) {
      dv.setUint32(sessionKeyBytes.length + nonceBytes.length + 4, counter >>> 0, false);
      const block = sha256(blockInput);
      const chunkLen = Math.min(32, total - offset);
      for (let j = 0; j < chunkLen; j++) {
        out[offset + j] = dataBytes[offset + j] ^ block[j];
      }
      offset += chunkLen;
      counter++;
    }
    return out;
  }

  function computeEnvelopeMac(sessionKeyBytes, version, methodOrResp, path, reqId, seq, nonceHex, ctB64) {
    const macMsg = utf8ToBytes(version + ':' + methodOrResp + ':' + path + ':' + reqId + ':' + seq + ':' + nonceHex + ':' + ctB64);
    return bytesToHex(hmacSha256(sessionKeyBytes, macMsg));
  }

  function wrapRequestEnvelope(sessionKeyHex, method, path, payloadObj, seq, nonceHexOpt, reqIdOpt) {
    const keyBytes = hexToBytes(sessionKeyHex);
    const nonceBytes = nonceHexOpt ? hexToBytes(nonceHexOpt) : randomBytes(12);
    const nonceHex = bytesToHex(nonceBytes);
    const reqId = reqIdOpt ? String(reqIdOpt).toLowerCase() : bytesToHex(randomBytes(16));
    const methodUpper = String(method || 'POST').toUpperCase();
    const plaintext = utf8ToBytes(JSON.stringify(payloadObj === undefined ? {} : payloadObj));
    const ctBytes = sha256CtrXor(keyBytes, nonceBytes, seq, plaintext);
    const ctB64 = bytesToBase64(ctBytes);
    const mac = computeEnvelopeMac(keyBytes, 1, methodUpper, path, reqId, seq, nonceHex, ctB64);
    return { v: 1, rid: reqId, seq: seq, nonce: nonceHex, ct: ctB64, mac: mac };
  }

  function buildBodylessHeaders(sessionKeyHex, method, path, seq, nonceHexOpt, reqIdOpt) {
    const keyBytes = hexToBytes(sessionKeyHex);
    const nonceBytes = nonceHexOpt ? hexToBytes(nonceHexOpt) : randomBytes(12);
    const nonceHex = bytesToHex(nonceBytes);
    const reqId = reqIdOpt ? String(reqIdOpt).toLowerCase() : bytesToHex(randomBytes(16));
    const methodUpper = String(method || 'GET').toUpperCase();
    const mac = computeEnvelopeMac(keyBytes, 1, methodUpper, path, reqId, seq, nonceHex, '');
    return {
      'X-Admin-Enc': '1',
      'X-Admin-Req-Id': reqId,
      'X-Admin-Seq': String(seq),
      'X-Admin-Nonce': nonceHex,
      'X-Admin-Mac': mac
    };
  }

  function unwrapResponseEnvelope(sessionKeyHex, path, expectedReqId, envelope) {
    if (!envelope || envelope.v !== 1 || typeof envelope.rid !== 'string' || typeof envelope.ct !== 'string' || typeof envelope.mac !== 'string') {
      throw new Error('Invalid response security envelope');
    }
    const respRid = envelope.rid.toLowerCase();
    if (!expectedReqId || respRid !== String(expectedReqId).toLowerCase()) {
      throw new Error('Response correlation ID mismatch');
    }
    const keyBytes = hexToBytes(sessionKeyHex);
    const expectedMac = computeEnvelopeMac(keyBytes, 1, 'RESP', path, respRid, envelope.seq, String(envelope.nonce).toLowerCase(), envelope.ct);
    if (expectedMac !== String(envelope.mac).toLowerCase()) {
      throw new Error('Response MAC verification failed');
    }
    const nonceBytes = hexToBytes(envelope.nonce);
    const ctBytes = base64ToBytes(envelope.ct);
    const plaintext = sha256CtrXor(keyBytes, nonceBytes, envelope.seq, ctBytes);
    return JSON.parse(bytesToUtf8(plaintext));
  }

  // --- Same-origin localStorage sharing across browser tabs ---
  function getStorage() {
    try { return root.localStorage || root.sessionStorage || null; } catch (_) { return null; }
  }

  function getStoredSessionKey() {
    try {
      const store = getStorage();
      return store ? store.getItem(SESSION_KEY_STORAGE) : null;
    } catch (_) { return null; }
  }

  function setStoredSessionKey(keyHex) {
    try {
      const store = getStorage();
      if (store) {
        store.setItem(SESSION_KEY_STORAGE, keyHex);
        store.setItem(SESSION_SEQ_STORAGE, '0');
      }
      if (root.sessionStorage && root.sessionStorage !== store) {
        root.sessionStorage.removeItem(SESSION_KEY_STORAGE);
        root.sessionStorage.removeItem(SESSION_SEQ_STORAGE);
      }
    } catch (_) {}
  }

  function clearStoredSessionKey() {
    try {
      if (root.localStorage) {
        root.localStorage.removeItem(SESSION_KEY_STORAGE);
        root.localStorage.removeItem(SESSION_SEQ_STORAGE);
      }
      if (root.sessionStorage) {
        root.sessionStorage.removeItem(SESSION_KEY_STORAGE);
        root.sessionStorage.removeItem(SESSION_SEQ_STORAGE);
      }
    } catch (_) {}
  }

  function nextSeq() {
    const store = getStorage();
    let cur = 0;
    try { cur = parseInt((store && store.getItem(SESSION_SEQ_STORAGE)) || '0', 10) || 0; } catch (_) {}
    const next = cur + 1;
    try { if (store) store.setItem(SESSION_SEQ_STORAGE, String(next)); } catch (_) {}
    return next;
  }

  function extractRequestUri(config) {
    try {
      const full = new URL(config.url, root.location ? root.location.origin : 'http://localhost');
      if (config.params) {
        Object.keys(config.params).forEach(k => {
          if (config.params[k] !== undefined && config.params[k] !== null) {
            full.searchParams.set(k, String(config.params[k]));
          }
        });
      }
      return full.pathname + full.search;
    } catch (_) {
      return config.url || '/';
    }
  }

  function logout(basePath) {
    const target = (basePath || (root.location ? root.location.pathname : '/')).replace(/\/+$/, '') + '?logout=1';
    clearStoredSessionKey();
    if (root.axios) {
      return root.axios.post(target, {}, { _skipAdminEncrypt: true })
        .catch(() => {})
        .finally(() => { if (root.location) root.location.reload(); });
    }
    if (root.location) root.location.reload();
    return Promise.resolve();
  }

  function installAxiosSecurity(axiosInstance) {
    if (!axiosInstance || !axiosInstance.interceptors || axiosInstance.__proxyntSecInstalled) return;
    axiosInstance.__proxyntSecInstalled = true;

    axiosInstance.interceptors.request.use(function (config) {
      if (config && config._skipAdminEncrypt) return config;
      const keyHex = getStoredSessionKey();
      if (!keyHex) return config;

      const method = (config.method || 'get').toUpperCase();
      const uri = extractRequestUri(config);
      const reqId = bytesToHex(randomBytes(16));
      config._proxyntUri = uri;
      config._proxyntReqId = reqId;
      config._proxyntSessionKey = keyHex;
      config.headers = config.headers || {};

      const seq = nextSeq();
      if (config.data !== undefined && config.data !== null && method !== 'GET' && method !== 'HEAD') {
        config.data = wrapRequestEnvelope(keyHex, method, uri, config.data, seq, null, reqId);
        config.headers['X-Admin-Enc'] = '1';
      } else {
        Object.assign(config.headers, buildBodylessHeaders(keyHex, method, uri, seq, null, reqId));
      }
      return config;
    });

    axiosInstance.interceptors.response.use(
      function (response) {
        const headers = response && response.headers || {};
        const isEnc = headers['x-admin-enc'] === '1' || headers['X-Admin-Enc'] === '1';
        if (isEnc && response.config && response.config._proxyntSessionKey) {
          response.data = unwrapResponseEnvelope(
            response.config._proxyntSessionKey,
            response.config._proxyntUri || extractRequestUri(response.config),
            response.config._proxyntReqId,
            response.data
          );
        }
        return response;
      },
      function (error) {
        const status = error && error.response && error.response.status;
        if (status === 401 || status === 403) {
          clearStoredSessionKey();
          if (status === 403 && root.location) {
            logout(root.location.pathname);
          }
        }
        return Promise.reject(error);
      }
    );

    if (typeof root.addEventListener === 'function') {
      root.addEventListener('storage', function (ev) {
        if (ev && ev.key === SESSION_KEY_STORAGE && !ev.newValue && root.location) {
          root.location.reload();
        }
      });
    }
  }

  const api = {
    sha256,
    hmacSha256,
    bytesToHex,
    hexToBytes,
    utf8ToBytes,
    bytesToUtf8,
    computeLoginProof,
    deriveAdminSessionKeyHex,
    sha256CtrXor,
    computeEnvelopeMac,
    wrapRequestEnvelope,
    buildBodylessHeaders,
    unwrapResponseEnvelope,
    getStoredSessionKey,
    setStoredSessionKey,
    clearStoredSessionKey,
    logout,
    installAxiosSecurity
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.ProxyntAdminCrypto = api;
    if (root.axios) {
      installAxiosSecurity(root.axios);
    }
  }
})(typeof window !== 'undefined' ? window : globalThis);
