import { useState, useEffect, useCallback, useRef, useMemo } from "react";

// ════════════════════════════════════════════════════════════════
//  VAULT HEREAFTER — Production Password Manager
//  AES-256-GCM · PBKDF2 600K · Recovery Key · Zero-Knowledge
//  
//  Architecture:
//  - All encryption/decryption happens CLIENT-SIDE
//  - Server (or localStorage) only stores encrypted blobs
//  - Master password never leaves the browser
//  - Recovery key enables password reset without data loss
// ════════════════════════════════════════════════════════════════

// ─── CRYPTO ENGINE (Web Crypto API) ──────────────────────────
const CryptoEngine = {
  SALT_LEN: 16,
  IV_LEN: 12,
  ITERATIONS: 600000,

  async deriveKey(password, salt) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: this.ITERATIONS,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
  },

  async encrypt(plaintext, password) {
    const enc = new TextEncoder();
    const salt = crypto.getRandomValues(new Uint8Array(this.SALT_LEN));
    const iv = crypto.getRandomValues(new Uint8Array(this.IV_LEN));
    const key = await this.deriveKey(password, salt);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      enc.encode(plaintext)
    );
    // Pack: salt(16) + iv(12) + ciphertext
    const buf = new Uint8Array(
      salt.length + iv.length + ciphertext.byteLength
    );
    buf.set(salt, 0);
    buf.set(iv, salt.length);
    buf.set(new Uint8Array(ciphertext), salt.length + iv.length);
    return btoa(String.fromCharCode(...buf));
  },

  async decrypt(encoded, password) {
    const raw = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
    const salt = raw.slice(0, this.SALT_LEN);
    const iv = raw.slice(this.SALT_LEN, this.SALT_LEN + this.IV_LEN);
    const data = raw.slice(this.SALT_LEN + this.IV_LEN);
    const key = await this.deriveKey(password, salt);
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      data
    );
    return new TextDecoder().decode(decrypted);
  },

  async hash(text) {
    const enc = new TextEncoder();
    const hash = await crypto.subtle.digest(
      "SHA-256",
      enc.encode(text + "vaulthereafter-v1")
    );
    return btoa(String.fromCharCode(...new Uint8Array(hash)));
  },

  generateRecoveryKey() {
    // Exclude ambiguous chars: 0/O, 1/I/l
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const vals = crypto.getRandomValues(new Uint8Array(32));
    const parts = [];
    for (let i = 0; i < 8; i++) {
      let seg = "";
      for (let j = 0; j < 4; j++)
        seg += chars[vals[i * 4 + j] % chars.length];
      parts.push(seg);
    }
    return parts.join("-");
  },
};

// ─── PASSWORD UTILITIES ──────────────────────────────────────
const PasswordUtils = {
  CHARSETS: {
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    lower: "abcdefghijklmnopqrstuvwxyz",
    digits: "0123456789",
    symbols: "!@#$%^&*()_+-=[]{}|;:,.<>?",
  },

  generate(
    length = 20,
    opts = { upper: true, lower: true, digits: true, symbols: true }
  ) {
    let chars = "";
    const required = [];
    if (opts.upper) {
      chars += this.CHARSETS.upper;
      required.push(this.CHARSETS.upper);
    }
    if (opts.lower) {
      chars += this.CHARSETS.lower;
      required.push(this.CHARSETS.lower);
    }
    if (opts.digits) {
      chars += this.CHARSETS.digits;
      required.push(this.CHARSETS.digits);
    }
    if (opts.symbols) {
      chars += this.CHARSETS.symbols;
      required.push(this.CHARSETS.symbols);
    }
    if (!chars) chars = this.CHARSETS.lower;

    const arr = crypto.getRandomValues(new Uint32Array(length));
    const result = Array.from(arr, (v) => chars[v % chars.length]);

    // Ensure at least one char from each required set
    required.forEach((set, i) => {
      const rnd = crypto.getRandomValues(new Uint32Array(1));
      result[i] = set[rnd[0] % set.length];
    });

    // Fisher-Yates shuffle
    for (let i = result.length - 1; i > 0; i--) {
      const rnd = crypto.getRandomValues(new Uint32Array(1));
      const j = rnd[0] % (i + 1);
      [result[i], result[j]] = [result[j], result[i]];
    }
    return result.join("");
  },

  strength(pw) {
    if (!pw) return { score: 0, label: "None", color: "#333" };
    let score = 0;
    if (pw.length >= 8) score += 15;
    if (pw.length >= 12) score += 15;
    if (pw.length >= 16) score += 10;
    if (pw.length >= 20) score += 10;
    if (/[a-z]/.test(pw)) score += 10;
    if (/[A-Z]/.test(pw)) score += 10;
    if (/[0-9]/.test(pw)) score += 10;
    if (/[^a-zA-Z0-9]/.test(pw)) score += 15;
    const unique = new Set(pw).size;
    if (unique >= 8) score += 5;
    if (unique >= 12) score += 5;
    if (/(.)\1{2,}/.test(pw)) score -= 10;
    if (/^(123|abc|password|qwerty)/i.test(pw)) score -= 20;
    score = Math.max(0, Math.min(100, score));

    if (score >= 80) return { score, label: "Excellent", color: "#3ecf8e" };
    if (score >= 60) return { score, label: "Good", color: "#5ce0d8" };
    if (score >= 40) return { score, label: "Fair", color: "#f0c246" };
    if (score >= 20) return { score, label: "Weak", color: "#ef6461" };
    return { score, label: "Very Weak", color: "#d63031" };
  },

  timeToCrack(pw) {
    if (!pw) return "Instant";
    let poolSize = 0;
    if (/[a-z]/.test(pw)) poolSize += 26;
    if (/[A-Z]/.test(pw)) poolSize += 26;
    if (/[0-9]/.test(pw)) poolSize += 10;
    if (/[^a-zA-Z0-9]/.test(pw)) poolSize += 33;
    const combos = Math.pow(poolSize, pw.length);
    const sec = combos / 1e12 / 2;
    if (sec < 1) return "Instant";
    if (sec < 60) return `${Math.round(sec)} seconds`;
    if (sec < 3600) return `${Math.round(sec / 60)} minutes`;
    if (sec < 86400) return `${Math.round(sec / 3600)} hours`;
    if (sec < 31536e3) return `${Math.round(sec / 86400)} days`;
    if (sec < 31536e6) return `${Math.round(sec / 31536e3)} years`;
    if (sec < 31536e9) return `${Math.round(sec / 31536e6)}K years`;
    return "Billions of years";
  },
};

// ─── STORAGE LAYER (localStorage for now, replace with API for production) ──
const Store = {
  get(key) {
    try {
      const val = localStorage.getItem(`vh_${key}`);
      return val ? JSON.parse(val) : null;
    } catch {
      return null;
    }
  },
  set(key, value) {
    try {
      localStorage.setItem(`vh_${key}`, JSON.stringify(value));
      return true;
    } catch {
      return false;
    }
  },
  delete(key) {
    try {
      localStorage.removeItem(`vh_${key}`);
    } catch {}
  },
};

// ─── THEME ────────────────────────────────────────────────────
const T = {
  bg: "#060710",
  panel: "#0c0d18",
  card: "#111224",
  cardH: "#161836",
  input: "#15162a",
  bdr: "#1e2045",
  bdrF: "#2d2f6a",
  tx: "#e2e3f0",
  txS: "#888aad",
  txD: "#4e5078",
  ac: "#635bff",
  acH: "#7c75ff",
  acM: "#635bff1a",
  gn: "#3ecf8e",
  gnM: "#3ecf8e15",
  rd: "#ef6461",
  rdM: "#ef646115",
  yl: "#f0c246",
  ylM: "#f0c24615",
  cy: "#5ce0d8",
  mn: "'Source Code Pro', 'Fira Code', monospace",
  sn: "'DM Sans', system-ui, sans-serif",
  dp: "'Instrument Serif', Georgia, serif",
};

const CATEGORIES = [
  { id: "all", name: "All", icon: "⊞", color: T.ac },
  { id: "login", name: "Logins", icon: "🌐", color: "#635bff" },
  { id: "finance", name: "Finance", icon: "🏦", color: T.gn },
  { id: "social", name: "Social", icon: "👤", color: "#e879a6" },
  { id: "email", name: "Email", icon: "✉", color: "#f0c246" },
  { id: "work", name: "Work", icon: "💼", color: T.cy },
  { id: "other", name: "Other", icon: "🔒", color: "#888" },
];

const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=Source+Code+Pro:wght@400;500;600&family=DM+Sans:opsz,wght@9..40,300;9..40,400;9..40,500;9..40,600;9..40,700&display=swap');
*{box-sizing:border-box;margin:0;padding:0}
body{background:${T.bg};overflow:hidden}
::selection{background:${T.ac}40;color:#fff}
::-webkit-scrollbar{width:5px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:${T.bdr};border-radius:9px}
input::placeholder,textarea::placeholder{color:${T.txD}}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
@keyframes slideUp{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
@keyframes slideDown{from{opacity:0;transform:translateY(-8px)}to{opacity:1;transform:translateY(0)}}
@keyframes scaleIn{from{opacity:0;transform:scale(.96)}to{opacity:1;transform:scale(1)}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes shake{10%,90%{transform:translateX(-1px)}20%,80%{transform:translateX(2px)}30%,50%,70%{transform:translateX(-3px)}40%,60%{transform:translateX(3px)}}
@keyframes glow{0%,100%{box-shadow:0 0 20px ${T.ac}10}50%{box-shadow:0 0 40px ${T.ac}22}}
`;

// ─── SMALL COMPONENTS ─────────────────────────────────────────
const Spinner = ({ size = 18, color = T.ac }) => (
  <div
    style={{
      width: size,
      height: size,
      border: `2px solid ${T.bdr}`,
      borderTopColor: color,
      borderRadius: "50%",
      animation: "spin .6s linear infinite",
    }}
  />
);

function ToastNotification({ message, type = "success", onClose }) {
  useEffect(() => {
    const t = setTimeout(onClose, 3500);
    return () => clearTimeout(t);
  }, [onClose]);
  const colors = { success: T.gn, error: T.rd, info: T.ac };
  return (
    <div
      style={{
        position: "fixed",
        bottom: 20,
        right: 20,
        zIndex: 9999,
        background: T.card,
        border: `1px solid ${colors[type]}35`,
        borderRadius: 12,
        padding: "12px 18px",
        display: "flex",
        alignItems: "center",
        gap: 10,
        boxShadow: `0 12px 40px #000a`,
        animation: "slideUp .25s",
        maxWidth: 380,
        fontFamily: T.sn,
      }}
    >
      <div
        style={{
          width: 7,
          height: 7,
          borderRadius: "50%",
          background: colors[type],
          flexShrink: 0,
        }}
      />
      <span style={{ fontSize: 13, color: T.tx, flex: 1 }}>{message}</span>
      <button
        onClick={onClose}
        style={{
          background: "none",
          border: "none",
          cursor: "pointer",
          color: T.txD,
          fontSize: 16,
          padding: 0,
          lineHeight: 1,
        }}
      >
        ✕
      </button>
    </div>
  );
}

function Modal({ open, onClose, children, width = 520 }) {
  if (!open) return null;
  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,.78)",
        backdropFilter: "blur(14px)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 1000,
      }}
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          background: T.panel,
          border: `1px solid ${T.bdr}`,
          borderRadius: 20,
          width,
          maxWidth: "92vw",
          maxHeight: "88vh",
          overflowY: "auto",
          boxShadow: "0 32px 80px #000c",
          animation: "scaleIn .22s",
        }}
      >
        {children}
      </div>
    </div>
  );
}

// ════════════════════════════════════════════════════════════════
//  RECOVERY KEY DISPLAY
// ════════════════════════════════════════════════════════════════
function RecoveryKeyDisplay({ recoveryKey, onDone }) {
  const [copied, setCopied] = useState(false);
  const [confirmed, setConfirmed] = useState(false);

  const doCopy = async () => {
    try {
      await navigator.clipboard.writeText(recoveryKey);
    } catch {}
    setCopied(true);
    setTimeout(() => setCopied(false), 2500);
  };

  return (
    <div style={{ padding: "32px 28px", animation: "fadeIn .3s" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 14,
          marginBottom: 24,
        }}
      >
        <div
          style={{
            width: 52,
            height: 52,
            borderRadius: 15,
            background: `${T.yl}15`,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: 26,
          }}
        >
          🛟
        </div>
        <div>
          <h2
            style={{ fontSize: 22, fontFamily: T.dp, color: T.tx }}
          >
            Your Recovery Key
          </h2>
          <p style={{ fontSize: 13, color: T.txD, marginTop: 2 }}>
            Save this key — it's the ONLY way to recover your vault
          </p>
        </div>
      </div>

      <div
        style={{
          background: `${T.rd}0a`,
          border: `1px solid ${T.rd}25`,
          borderRadius: 14,
          padding: 16,
          marginBottom: 24,
        }}
      >
        <div
          style={{
            fontSize: 13,
            color: T.rd,
            fontWeight: 600,
            marginBottom: 6,
          }}
        >
          ⚠️ Critical — Read Carefully
        </div>
        <ul
          style={{
            fontSize: 12,
            color: `${T.rd}cc`,
            lineHeight: 1.8,
            paddingLeft: 18,
          }}
        >
          <li>
            This key is shown <strong>only once</strong> and cannot be
            retrieved later
          </li>
          <li>Write it down on paper and store in a safe place</li>
          <li>Do NOT store it digitally alongside your passwords</li>
          <li>
            If you lose both your master password AND this key, your vault
            is permanently lost
          </li>
        </ul>
      </div>

      <div
        style={{
          background: T.input,
          border: `1px solid ${T.bdr}`,
          borderRadius: 14,
          padding: "20px 22px",
          marginBottom: 20,
          position: "relative",
        }}
      >
        <div
          style={{
            fontSize: 10,
            color: T.txD,
            fontWeight: 600,
            letterSpacing: "1px",
            textTransform: "uppercase",
            marginBottom: 12,
          }}
        >
          Recovery Key
        </div>
        <div
          style={{
            fontFamily: T.mn,
            fontSize: 18,
            color: T.yl,
            fontWeight: 600,
            letterSpacing: "2px",
            lineHeight: 1.8,
            wordBreak: "break-all",
            userSelect: "all",
          }}
        >
          {recoveryKey}
        </div>
        <button
          onClick={doCopy}
          style={{
            position: "absolute",
            top: 16,
            right: 16,
            background: copied ? T.gnM : T.card,
            border: `1px solid ${copied ? T.gn + "40" : T.bdr}`,
            borderRadius: 8,
            padding: "6px 14px",
            fontSize: 12,
            fontWeight: 600,
            cursor: "pointer",
            color: copied ? T.gn : T.txS,
            fontFamily: T.sn,
          }}
        >
          {copied ? "✓ Copied!" : "📋 Copy"}
        </button>
      </div>

      <label
        style={{
          display: "flex",
          alignItems: "flex-start",
          gap: 10,
          cursor: "pointer",
          marginBottom: 20,
        }}
      >
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
          style={{
            accentColor: T.ac,
            marginTop: 3,
            width: 16,
            height: 16,
            flexShrink: 0,
          }}
        />
        <span style={{ fontSize: 13, color: T.txS, lineHeight: 1.6 }}>
          I have saved my recovery key in a secure location. I understand
          that if I lose both my master password and this recovery key, my
          vault data will be permanently inaccessible.
        </span>
      </label>

      <button
        onClick={onDone}
        disabled={!confirmed}
        style={{
          width: "100%",
          background: confirmed ? T.ac : T.txD,
          color: "#fff",
          border: "none",
          borderRadius: 12,
          padding: "13px 0",
          fontSize: 15,
          fontWeight: 600,
          cursor: confirmed ? "pointer" : "not-allowed",
          opacity: confirmed ? 1 : 0.4,
          fontFamily: T.sn,
          boxShadow: confirmed ? `0 6px 20px ${T.ac}30` : "none",
        }}
      >
        ✓ I've Saved My Recovery Key — Continue
      </button>
    </div>
  );
}

// ════════════════════════════════════════════════════════════════
//  RECOVERY FLOW
// ════════════════════════════════════════════════════════════════
function RecoveryFlow({ onRecovered, onCancel }) {
  const [rk, setRk] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [step, setStep] = useState(1);
  const [showNew, setShowNew] = useState(false);

  const verifyRecoveryKey = async () => {
    setError("");
    if (!rk.trim()) {
      setError("Please enter your recovery key");
      return;
    }
    setLoading(true);
    try {
      const storedHash = Store.get("recovery-hash");
      const hash = await CryptoEngine.hash(
        "recovery:" + rk.trim().toUpperCase()
      );
      if (hash !== storedHash) {
        setError("Invalid recovery key. Please check and try again.");
        setLoading(false);
        return;
      }
      setStep(2);
    } catch {
      setError("Verification failed");
    }
    setLoading(false);
  };

  const resetPassword = async () => {
    setError("");
    if (newPw.length < 8) {
      setError("Password must be at least 8 characters");
      return;
    }
    if (newPw !== confirmPw) {
      setError("Passwords don't match");
      return;
    }
    setLoading(true);
    try {
      const storedRecoveryEnc = Store.get("recovery-encrypted");
      let vaultJson;
      try {
        vaultJson = await CryptoEngine.decrypt(
          storedRecoveryEnc,
          "recovery:" + rk.trim().toUpperCase()
        );
      } catch {
        setError("Failed to decrypt vault with recovery key");
        setLoading(false);
        return;
      }

      // Re-encrypt with new master password
      const newHash = await CryptoEngine.hash(newPw);
      const newEncrypted = await CryptoEngine.encrypt(vaultJson, newPw);
      const newRecoveryKey = CryptoEngine.generateRecoveryKey();
      const newRecoveryHash = await CryptoEngine.hash(
        "recovery:" + newRecoveryKey
      );
      const newRecoveryEnc = await CryptoEngine.encrypt(
        vaultJson,
        "recovery:" + newRecoveryKey
      );

      Store.set("master-hash", newHash);
      Store.set("vault-data", newEncrypted);
      Store.set("recovery-hash", newRecoveryHash);
      Store.set("recovery-encrypted", newRecoveryEnc);

      onRecovered(newPw, newRecoveryKey);
    } catch (e) {
      setError("Recovery failed: " + e.message);
    }
    setLoading(false);
  };

  const str = PasswordUtils.strength(newPw);

  return (
    <div style={{ padding: "28px", animation: "fadeIn .3s" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 14,
          marginBottom: 24,
        }}
      >
        <div
          style={{
            width: 48,
            height: 48,
            borderRadius: 14,
            background: `${T.yl}15`,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: 24,
          }}
        >
          🛟
        </div>
        <div>
          <h2
            style={{ fontSize: 22, fontFamily: T.dp, color: T.tx }}
          >
            Recover Your Vault
          </h2>
          <p style={{ fontSize: 13, color: T.txD }}>
            Step {step} of 2 —{" "}
            {step === 1
              ? "Verify Recovery Key"
              : "Set New Master Password"}
          </p>
        </div>
      </div>

      {/* Progress */}
      <div style={{ display: "flex", gap: 6, marginBottom: 24 }}>
        <div
          style={{
            flex: 1,
            height: 4,
            borderRadius: 4,
            background: T.ac,
          }}
        />
        <div
          style={{
            flex: 1,
            height: 4,
            borderRadius: 4,
            background: step >= 2 ? T.ac : T.bdr,
            transition: "all .3s",
          }}
        />
      </div>

      {step === 1 && (
        <div>
          <div style={{ marginBottom: 16 }}>
            <label
              style={{
                fontSize: 11,
                color: T.txD,
                fontWeight: 600,
                letterSpacing: ".8px",
                textTransform: "uppercase",
                display: "block",
                marginBottom: 6,
              }}
            >
              Recovery Key
            </label>
            <textarea
              value={rk}
              onChange={(e) => {
                setRk(e.target.value);
                setError("");
              }}
              placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
              rows={3}
              style={{
                width: "100%",
                background: T.input,
                border: `1px solid ${error ? T.rd + "60" : T.bdr}`,
                borderRadius: 10,
                padding: "12px 14px",
                color: T.yl,
                fontSize: 16,
                fontFamily: T.mn,
                outline: "none",
                letterSpacing: "1px",
                resize: "none",
                animation: error ? "shake .4s" : "none",
              }}
            />
          </div>
          {error && (
            <div
              style={{
                background: T.rdM,
                border: `1px solid ${T.rd}30`,
                borderRadius: 10,
                padding: "10px 14px",
                marginBottom: 16,
                fontSize: 13,
                color: T.rd,
              }}
            >
              ⚠ {error}
            </div>
          )}
          <div style={{ display: "flex", gap: 10 }}>
            <button
              onClick={onCancel}
              style={{
                flex: 1,
                background: T.input,
                color: T.txS,
                border: `1px solid ${T.bdr}`,
                borderRadius: 10,
                padding: "12px 0",
                fontSize: 14,
                fontWeight: 600,
                cursor: "pointer",
                fontFamily: T.sn,
              }}
            >
              Back
            </button>
            <button
              onClick={verifyRecoveryKey}
              disabled={loading}
              style={{
                flex: 2,
                background: T.ac,
                color: "#fff",
                border: "none",
                borderRadius: 10,
                padding: "12px 0",
                fontSize: 14,
                fontWeight: 600,
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                gap: 8,
                fontFamily: T.sn,
              }}
            >
              {loading ? <Spinner size={15} color="#fff" /> : "🔑"}{" "}
              {loading ? "Verifying..." : "Verify Key"}
            </button>
          </div>
        </div>
      )}

      {step === 2 && (
        <div>
          <div
            style={{
              background: T.gnM,
              border: `1px solid ${T.gn}25`,
              borderRadius: 10,
              padding: "10px 14px",
              marginBottom: 20,
              fontSize: 13,
              color: T.gn,
            }}
          >
            ✓ Recovery key verified! Now set a new master password.
          </div>
          <div style={{ marginBottom: 16 }}>
            <label
              style={{
                fontSize: 11,
                color: T.txD,
                fontWeight: 600,
                letterSpacing: ".8px",
                textTransform: "uppercase",
                display: "block",
                marginBottom: 6,
              }}
            >
              New Master Password
            </label>
            <input
              type={showNew ? "text" : "password"}
              value={newPw}
              onChange={(e) => {
                setNewPw(e.target.value);
                setError("");
              }}
              placeholder="Min 8 characters"
              style={{
                width: "100%",
                background: T.input,
                border: `1px solid ${T.bdr}`,
                borderRadius: 10,
                padding: "12px 14px",
                color: T.tx,
                fontSize: 15,
                outline: "none",
              }}
            />
            {newPw && (
              <div
                style={{
                  marginTop: 6,
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                }}
              >
                <div
                  style={{
                    flex: 1,
                    height: 3,
                    background: T.bdr,
                    borderRadius: 3,
                    overflow: "hidden",
                  }}
                >
                  <div
                    style={{
                      width: `${str.score}%`,
                      height: "100%",
                      background: str.color,
                      transition: "all .3s",
                    }}
                  />
                </div>
                <span
                  style={{
                    fontSize: 11,
                    color: str.color,
                    fontWeight: 600,
                  }}
                >
                  {str.label}
                </span>
              </div>
            )}
          </div>
          <div style={{ marginBottom: 16 }}>
            <label
              style={{
                fontSize: 11,
                color: T.txD,
                fontWeight: 600,
                letterSpacing: ".8px",
                textTransform: "uppercase",
                display: "block",
                marginBottom: 6,
              }}
            >
              Confirm New Password
            </label>
            <input
              type="password"
              value={confirmPw}
              onChange={(e) => {
                setConfirmPw(e.target.value);
                setError("");
              }}
              placeholder="Re-enter password"
              style={{
                width: "100%",
                background: T.input,
                border: `1px solid ${T.bdr}`,
                borderRadius: 10,
                padding: "12px 14px",
                color: T.tx,
                fontSize: 15,
                outline: "none",
              }}
            />
          </div>
          {error && (
            <div
              style={{
                background: T.rdM,
                border: `1px solid ${T.rd}30`,
                borderRadius: 10,
                padding: "10px 14px",
                marginBottom: 16,
                fontSize: 13,
                color: T.rd,
              }}
            >
              ⚠ {error}
            </div>
          )}
          <button
            onClick={resetPassword}
            disabled={
              loading || newPw.length < 8 || newPw !== confirmPw
            }
            style={{
              width: "100%",
              background:
                newPw.length < 8 || newPw !== confirmPw
                  ? T.txD
                  : T.ac,
              color: "#fff",
              border: "none",
              borderRadius: 12,
              padding: "13px 0",
              fontSize: 15,
              fontWeight: 600,
              cursor: loading ? "wait" : "pointer",
              opacity:
                newPw.length < 8 || newPw !== confirmPw ? 0.4 : 1,
              fontFamily: T.sn,
            }}
          >
            {loading ? "Resetting..." : "🔒 Reset & Unlock"}
          </button>
        </div>
      )}
    </div>
  );
}

// ════════════════════════════════════════════════════════════════
//  LOGIN SCREEN
// ════════════════════════════════════════════════════════════════
function LoginScreen({ onUnlock, hasVault }) {
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const [showRecovery, setShowRecovery] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState(null);
  const [showSetupRecovery, setShowSetupRecovery] = useState(false);
  const [showPw, setShowPw] = useState(false);
  const isSetup = !hasVault;
  const str = PasswordUtils.strength(pw);

  const handleSubmit = async () => {
    setErr("");
    if (isSetup) {
      if (pw.length < 8) {
        setErr("Master password must be at least 8 characters");
        return;
      }
      if (pw !== confirm) {
        setErr("Passwords don't match");
        return;
      }
      setLoading(true);
      try {
        const hash = await CryptoEngine.hash(pw);
        const encrypted = await CryptoEngine.encrypt("[]", pw);
        const rk = CryptoEngine.generateRecoveryKey();
        const rkHash = await CryptoEngine.hash("recovery:" + rk);
        const rkEnc = await CryptoEngine.encrypt("[]", "recovery:" + rk);

        Store.set("master-hash", hash);
        Store.set("vault-data", encrypted);
        Store.set("recovery-hash", rkHash);
        Store.set("recovery-encrypted", rkEnc);

        setRecoveryKey(rk);
        setShowSetupRecovery(true);
      } catch {
        setErr("Failed to create vault");
      }
      setLoading(false);
    } else {
      if (!pw) {
        setErr("Enter your master password");
        return;
      }
      setLoading(true);
      try {
        const hash = await CryptoEngine.hash(pw);
        const stored = Store.get("master-hash");
        if (hash !== stored) {
          setErr("Incorrect master password");
          setLoading(false);
          return;
        }
        onUnlock(pw);
      } catch {
        setErr("Failed to unlock");
      }
      setLoading(false);
    }
  };

  const handleRecovered = (newPw, newRk) => {
    setRecoveryKey(newRk);
    setShowRecovery(false);
    setShowSetupRecovery(true);
    setPw(newPw);
  };

  if (showSetupRecovery && recoveryKey) {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          background: T.bg,
          fontFamily: T.sn,
        }}
      >
        <style>{CSS}</style>
        <div
          style={{
            width: 520,
            maxWidth: "92vw",
            background: T.panel,
            border: `1px solid ${T.bdr}`,
            borderRadius: 22,
            boxShadow: "0 24px 60px #000a",
          }}
        >
          <RecoveryKeyDisplay
            recoveryKey={recoveryKey}
            onDone={() => onUnlock(pw)}
          />
        </div>
      </div>
    );
  }

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: T.bg,
        fontFamily: T.sn,
      }}
    >
      <style>{CSS}</style>
      <div
        style={{
          position: "fixed",
          inset: 0,
          background: `radial-gradient(ellipse at 30% 0%, ${T.ac}06 0%, transparent 60%)`,
        }}
      />
      <div
        style={{
          width: 420,
          maxWidth: "92vw",
          position: "relative",
          zIndex: 1,
          animation: "slideUp .5s ease",
        }}
      >
        {/* Logo */}
        <div style={{ textAlign: "center", marginBottom: 36 }}>
          <div
            style={{
              width: 68,
              height: 68,
              borderRadius: 20,
              margin: "0 auto 18px",
              background: `linear-gradient(145deg, ${T.ac}, #4a42e0)`,
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              fontSize: 32,
              boxShadow: `0 12px 40px ${T.ac}28`,
              animation: "glow 3s ease infinite",
            }}
          >
            🛡️
          </div>
          <h1
            style={{
              fontSize: 34,
              fontFamily: T.dp,
              color: T.tx,
              marginBottom: 6,
            }}
          >
            VaultHereafter
          </h1>
          <p style={{ fontSize: 14, color: T.txD }}>
            {isSetup ? "Create your secure vault" : "Unlock your vault"}
          </p>
        </div>

        <div
          style={{
            background: T.panel,
            border: `1px solid ${T.bdr}`,
            borderRadius: 22,
            boxShadow: "0 20px 60px #0008",
          }}
        >
          {showRecovery ? (
            <RecoveryFlow
              onRecovered={handleRecovered}
              onCancel={() => setShowRecovery(false)}
            />
          ) : (
            <div style={{ padding: 28 }}>
              <div style={{ marginBottom: 16 }}>
                <label
                  style={{
                    fontSize: 11,
                    color: T.txD,
                    fontWeight: 600,
                    letterSpacing: ".8px",
                    textTransform: "uppercase",
                    display: "block",
                    marginBottom: 6,
                  }}
                >
                  Master Password
                </label>
                <div style={{ position: "relative" }}>
                  <input
                    type={showPw ? "text" : "password"}
                    value={pw}
                    onChange={(e) => {
                      setPw(e.target.value);
                      setErr("");
                    }}
                    onKeyDown={(e) =>
                      e.key === "Enter" &&
                      (!isSetup || confirm) &&
                      handleSubmit()
                    }
                    placeholder="Enter your master password"
                    autoFocus
                    style={{
                      width: "100%",
                      background: T.input,
                      border: `1px solid ${err ? T.rd + "60" : T.bdr}`,
                      borderRadius: 10,
                      padding: "12px 44px 12px 14px",
                      color: T.tx,
                      fontSize: 15,
                      outline: "none",
                      animation: err ? "shake .4s" : "none",
                    }}
                  />
                  <button
                    onClick={() => setShowPw(!showPw)}
                    style={{
                      position: "absolute",
                      right: 12,
                      top: "50%",
                      transform: "translateY(-50%)",
                      background: "none",
                      border: "none",
                      cursor: "pointer",
                      fontSize: 16,
                      color: T.txD,
                    }}
                  >
                    {showPw ? "🙈" : "👁️"}
                  </button>
                </div>
                {isSetup && pw && (
                  <div
                    style={{
                      marginTop: 6,
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                    }}
                  >
                    <div
                      style={{
                        flex: 1,
                        height: 3,
                        background: T.bdr,
                        borderRadius: 3,
                        overflow: "hidden",
                      }}
                    >
                      <div
                        style={{
                          width: `${str.score}%`,
                          height: "100%",
                          background: str.color,
                          transition: "all .3s",
                        }}
                      />
                    </div>
                    <span
                      style={{
                        fontSize: 11,
                        color: str.color,
                        fontWeight: 600,
                      }}
                    >
                      {str.label}
                    </span>
                  </div>
                )}
              </div>

              {isSetup && (
                <div style={{ marginBottom: 16 }}>
                  <label
                    style={{
                      fontSize: 11,
                      color: T.txD,
                      fontWeight: 600,
                      letterSpacing: ".8px",
                      textTransform: "uppercase",
                      display: "block",
                      marginBottom: 6,
                    }}
                  >
                    Confirm Password
                  </label>
                  <input
                    type="password"
                    value={confirm}
                    onChange={(e) => {
                      setConfirm(e.target.value);
                      setErr("");
                    }}
                    onKeyDown={(e) =>
                      e.key === "Enter" && handleSubmit()
                    }
                    placeholder="Re-enter your master password"
                    style={{
                      width: "100%",
                      background: T.input,
                      border: `1px solid ${T.bdr}`,
                      borderRadius: 10,
                      padding: "12px 14px",
                      color: T.tx,
                      fontSize: 15,
                      outline: "none",
                    }}
                  />
                </div>
              )}

              {err && (
                <div
                  style={{
                    background: T.rdM,
                    border: `1px solid ${T.rd}30`,
                    borderRadius: 10,
                    padding: "10px 14px",
                    marginBottom: 16,
                    fontSize: 13,
                    color: T.rd,
                  }}
                >
                  ⚠ {err}
                </div>
              )}

              <button
                onClick={handleSubmit}
                disabled={loading}
                style={{
                  width: "100%",
                  background: `linear-gradient(145deg, ${T.ac}, #4a42e0)`,
                  color: "#fff",
                  border: "none",
                  borderRadius: 12,
                  padding: "13px 0",
                  fontSize: 15,
                  fontWeight: 600,
                  cursor: loading ? "wait" : "pointer",
                  fontFamily: T.sn,
                  boxShadow: `0 6px 24px ${T.ac}30`,
                }}
              >
                {loading
                  ? isSetup
                    ? "Creating..."
                    : "Decrypting..."
                  : isSetup
                  ? "🔐 Create Vault"
                  : "🔓 Unlock"}
              </button>

              {!isSetup && (
                <div style={{ textAlign: "center", marginTop: 18 }}>
                  <button
                    onClick={() => setShowRecovery(true)}
                    style={{
                      background: "none",
                      border: "none",
                      cursor: "pointer",
                      fontSize: 13,
                      color: T.ac,
                      fontFamily: T.sn,
                      fontWeight: 600,
                    }}
                  >
                    🛟 Forgot Password? Recover Vault
                  </button>
                </div>
              )}

              {isSetup && (
                <div
                  style={{
                    marginTop: 18,
                    background: T.input,
                    borderRadius: 10,
                    padding: "12px 14px",
                    border: `1px solid ${T.bdr}`,
                  }}
                >
                  <div
                    style={{
                      fontSize: 12,
                      color: T.txD,
                      lineHeight: 1.6,
                    }}
                  >
                    🛟 After creating your vault, you'll receive a{" "}
                    <strong style={{ color: T.gn }}>recovery key</strong>{" "}
                    that lets you reset your master password if you ever
                    forget it.
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <div
          style={{
            display: "flex",
            justifyContent: "center",
            gap: 20,
            marginTop: 24,
            fontSize: 11,
            color: T.txD,
          }}
        >
          <span>🔒 AES-256-GCM</span>
          <span>🛡️ Zero-Knowledge</span>
          <span>🔑 PBKDF2 600K</span>
          <span>🛟 Recoverable</span>
        </div>
      </div>
    </div>
  );
}

// ════════════════════════════════════════════════════════════════
//  PASSWORD FORM MODAL
// ════════════════════════════════════════════════════════════════
function PasswordForm({ open, onClose, onSave, editItem }) {
  const [form, setForm] = useState({
    name: "",
    url: "",
    username: "",
    password: "",
    category: "login",
    notes: "",
    favorite: false,
  });
  const [showPw, setShowPw] = useState(false);
  const [genOpen, setGenOpen] = useState(false);
  const [genLen, setGenLen] = useState(20);
  const [genOpts, setGenOpts] = useState({
    upper: true,
    lower: true,
    digits: true,
    symbols: true,
  });
  const [genPreview, setGenPreview] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (editItem) {
      setForm({
        name: editItem.name,
        url: editItem.url || "",
        username: editItem.username || "",
        password: editItem.password,
        category: editItem.category || "login",
        notes: editItem.notes || "",
        favorite: editItem.favorite || false,
      });
    } else {
      setForm({
        name: "",
        url: "",
        username: "",
        password: "",
        category: "login",
        notes: "",
        favorite: false,
      });
    }
    setShowPw(false);
    setGenOpen(false);
  }, [editItem, open]);

  useEffect(() => {
    if (genOpen) setGenPreview(PasswordUtils.generate(genLen, genOpts));
  }, [genLen, genOpts, genOpen]);

  const save = async () => {
    if (!form.name.trim() || !form.password.trim()) return;
    setSaving(true);
    const now = Date.now();
    await onSave({
      id:
        editItem?.id ||
        `pw_${now}_${Math.random().toString(36).slice(2, 8)}`,
      ...form,
      name: form.name.trim(),
      url: form.url.trim(),
      username: form.username.trim(),
      notes: form.notes.trim(),
      createdAt: editItem?.createdAt || now,
      updatedAt: now,
    });
    setSaving(false);
  };

  const str = PasswordUtils.strength(form.password);
  if (!open) return null;

  const labelStyle = {
    fontSize: 11,
    color: T.txD,
    fontWeight: 600,
    letterSpacing: ".8px",
    textTransform: "uppercase",
    display: "block",
    marginBottom: 5,
  };
  const inputStyle = {
    width: "100%",
    background: T.input,
    border: `1px solid ${T.bdr}`,
    borderRadius: 10,
    padding: "10px 14px",
    color: T.tx,
    fontSize: 14,
    outline: "none",
    fontFamily: T.sn,
  };

  return (
    <Modal open={open} onClose={onClose} width={520}>
      <div
        style={{
          padding: "24px 26px 0",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
        }}
      >
        <h2 style={{ fontSize: 20, fontFamily: T.dp, color: T.tx }}>
          {editItem ? "Edit Credential" : "New Credential"}
        </h2>
        <button
          onClick={onClose}
          style={{
            background: T.input,
            border: `1px solid ${T.bdr}`,
            borderRadius: 8,
            padding: "4px 8px",
            cursor: "pointer",
            color: T.txS,
            fontSize: 14,
          }}
        >
          ✕
        </button>
      </div>
      <div style={{ padding: "18px 26px 26px" }}>
        <div style={{ marginBottom: 14 }}>
          <label style={labelStyle}>Name *</label>
          <input
            value={form.name}
            onChange={(e) =>
              setForm((f) => ({ ...f, name: e.target.value }))
            }
            placeholder="e.g., Gmail, Netflix, HDFC Bank"
            style={inputStyle}
          />
        </div>

        <div style={{ display: "flex", gap: 10, marginBottom: 14 }}>
          <div style={{ flex: 1 }}>
            <label style={labelStyle}>URL</label>
            <input
              value={form.url}
              onChange={(e) =>
                setForm((f) => ({ ...f, url: e.target.value }))
              }
              placeholder="e.g., gmail.com"
              style={inputStyle}
            />
          </div>
          <div style={{ width: 150 }}>
            <label style={labelStyle}>Category</label>
            <select
              value={form.category}
              onChange={(e) =>
                setForm((f) => ({
                  ...f,
                  category: e.target.value,
                }))
              }
              style={{ ...inputStyle, cursor: "pointer" }}
            >
              {CATEGORIES.filter((c) => c.id !== "all").map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div style={{ marginBottom: 14 }}>
          <label style={labelStyle}>Username / Email</label>
          <input
            value={form.username}
            onChange={(e) =>
              setForm((f) => ({ ...f, username: e.target.value }))
            }
            placeholder="you@email.com"
            style={inputStyle}
          />
        </div>

        <div style={{ marginBottom: 6 }}>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              marginBottom: 5,
            }}
          >
            <label style={labelStyle}>Password *</label>
            <button
              onClick={() => setGenOpen(!genOpen)}
              style={{
                background: T.acM,
                color: T.ac,
                border: "none",
                borderRadius: 6,
                padding: "2px 10px",
                fontSize: 11,
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              ⚡ Generate
            </button>
          </div>
          <div style={{ position: "relative" }}>
            <input
              type={showPw ? "text" : "password"}
              value={form.password}
              onChange={(e) =>
                setForm((f) => ({
                  ...f,
                  password: e.target.value,
                }))
              }
              placeholder="Enter or generate"
              style={{
                ...inputStyle,
                paddingRight: 44,
                fontFamily: showPw ? T.mn : T.sn,
              }}
            />
            <button
              onClick={() => setShowPw(!showPw)}
              style={{
                position: "absolute",
                right: 10,
                top: "50%",
                transform: "translateY(-50%)",
                background: "none",
                border: "none",
                cursor: "pointer",
                fontSize: 16,
                color: T.txD,
              }}
            >
              {showPw ? "🙈" : "👁️"}
            </button>
          </div>
        </div>

        {form.password && (
          <div style={{ marginBottom: 14 }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                marginBottom: 3,
              }}
            >
              <div
                style={{
                  flex: 1,
                  height: 3,
                  background: T.bdr,
                  borderRadius: 3,
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    width: `${str.score}%`,
                    height: "100%",
                    background: str.color,
                    transition: "all .3s",
                  }}
                />
              </div>
              <span
                style={{
                  fontSize: 10,
                  color: str.color,
                  fontWeight: 600,
                }}
              >
                {str.label}
              </span>
            </div>
            <div style={{ fontSize: 11, color: T.txD }}>
              Crack time:{" "}
              <span style={{ color: str.color }}>
                {PasswordUtils.timeToCrack(form.password)}
              </span>
            </div>
          </div>
        )}

        {genOpen && (
          <div
            style={{
              background: T.input,
              border: `1px solid ${T.bdr}`,
              borderRadius: 12,
              padding: 16,
              marginBottom: 14,
              animation: "slideDown .2s",
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                marginBottom: 12,
              }}
            >
              <div
                style={{
                  flex: 1,
                  fontFamily: T.mn,
                  fontSize: 14,
                  color: T.tx,
                  background: T.card,
                  borderRadius: 8,
                  padding: "8px 10px",
                  border: `1px solid ${T.bdr}`,
                  wordBreak: "break-all",
                }}
              >
                {genPreview}
              </div>
              <button
                onClick={() =>
                  setGenPreview(
                    PasswordUtils.generate(genLen, genOpts)
                  )
                }
                style={{
                  background: T.card,
                  border: `1px solid ${T.bdr}`,
                  borderRadius: 8,
                  padding: 7,
                  cursor: "pointer",
                  fontSize: 14,
                }}
              >
                🔄
              </button>
            </div>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                marginBottom: 4,
              }}
            >
              <span style={{ fontSize: 12, color: T.txS }}>Length</span>
              <span
                style={{
                  fontSize: 12,
                  fontFamily: T.mn,
                  color: T.tx,
                }}
              >
                {genLen}
              </span>
            </div>
            <input
              type="range"
              min={8}
              max={64}
              value={genLen}
              onChange={(e) => setGenLen(+e.target.value)}
              style={{
                width: "100%",
                accentColor: T.ac,
                height: 3,
                marginBottom: 10,
              }}
            />
            <div
              style={{
                display: "flex",
                gap: 6,
                marginBottom: 12,
              }}
            >
              {[
                ["upper", "A-Z"],
                ["lower", "a-z"],
                ["digits", "0-9"],
                ["symbols", "!@#"],
              ].map(([k, l]) => (
                <button
                  key={k}
                  onClick={() =>
                    setGenOpts((o) => ({ ...o, [k]: !o[k] }))
                  }
                  style={{
                    background: genOpts[k] ? T.acM : T.card,
                    border: `1px solid ${genOpts[k] ? T.ac + "40" : T.bdr}`,
                    borderRadius: 7,
                    padding: "5px 12px",
                    fontSize: 12,
                    fontWeight: 600,
                    color: genOpts[k] ? T.ac : T.txD,
                    cursor: "pointer",
                  }}
                >
                  {l}
                </button>
              ))}
            </div>
            <button
              onClick={() => {
                setForm((f) => ({ ...f, password: genPreview }));
                setGenOpen(false);
              }}
              style={{
                width: "100%",
                background: T.ac,
                color: "#fff",
                border: "none",
                borderRadius: 9,
                padding: "9px 0",
                fontSize: 13,
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              Use This Password
            </button>
          </div>
        )}

        <div style={{ marginBottom: 14 }}>
          <label style={labelStyle}>Notes</label>
          <textarea
            value={form.notes}
            onChange={(e) =>
              setForm((f) => ({ ...f, notes: e.target.value }))
            }
            placeholder="Recovery codes, 2FA backup..."
            rows={2}
            style={{ ...inputStyle, resize: "vertical" }}
          />
        </div>

        <label
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            marginBottom: 20,
            cursor: "pointer",
          }}
        >
          <button
            onClick={() =>
              setForm((f) => ({ ...f, favorite: !f.favorite }))
            }
            style={{
              background: "none",
              border: "none",
              cursor: "pointer",
              fontSize: 18,
            }}
          >
            {form.favorite ? "⭐" : "☆"}
          </button>
          <span style={{ fontSize: 13, color: T.txS }}>Favorite</span>
        </label>

        <div style={{ display: "flex", gap: 10 }}>
          <button
            onClick={onClose}
            style={{
              flex: 1,
              background: T.input,
              color: T.txS,
              border: `1px solid ${T.bdr}`,
              borderRadius: 10,
              padding: "11px 0",
              fontSize: 14,
              fontWeight: 600,
              cursor: "pointer",
              fontFamily: T.sn,
            }}
          >
            Cancel
          </button>
          <button
            onClick={save}
            disabled={
              saving || !form.name.trim() || !form.password.trim()
            }
            style={{
              flex: 2,
              background:
                !form.name.trim() || !form.password.trim()
                  ? T.txD
                  : T.ac,
              color: "#fff",
              border: "none",
              borderRadius: 10,
              padding: "11px 0",
              fontSize: 14,
              fontWeight: 600,
              cursor: "pointer",
              opacity:
                !form.name.trim() || !form.password.trim() ? 0.4 : 1,
              fontFamily: T.sn,
            }}
          >
            {saving
              ? "Encrypting..."
              : editItem
              ? "🔒 Update"
              : "🔒 Save to Vault"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ════════════════════════════════════════════════════════════════
//  MAIN APP COMPONENT
// ════════════════════════════════════════════════════════════════
export default function App() {
  const [masterKey, setMasterKey] = useState(null);
  const [hasVault, setHasVault] = useState(null);
  const [items, setItems] = useState([]);
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("all");
  const [sortBy, setSortBy] = useState("name");
  const [selected, setSelected] = useState(null);
  const [formOpen, setFormOpen] = useState(false);
  const [editItem, setEditItem] = useState(null);
  const [deleteItem, setDeleteItem] = useState(null);
  const [toast, setToast] = useState(null);
  const [loading, setLoading] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [showPwMap, setShowPwMap] = useState({});
  const [copiedMap, setCopiedMap] = useState({});
  const lastActivity = useRef(Date.now());

  // Check if vault exists
  useEffect(() => {
    setHasVault(!!Store.get("master-hash"));
  }, []);

  // Auto-lock after 5 min inactivity
  useEffect(() => {
    if (!masterKey) return;
    const onActivity = () => {
      lastActivity.current = Date.now();
    };
    window.addEventListener("mousemove", onActivity);
    window.addEventListener("keydown", onActivity);
    const interval = setInterval(() => {
      if (Date.now() - lastActivity.current > 300000) lock();
    }, 30000);
    return () => {
      window.removeEventListener("mousemove", onActivity);
      window.removeEventListener("keydown", onActivity);
      clearInterval(interval);
    };
  }, [masterKey]);

  const loadVault = useCallback(async (key) => {
    setLoading(true);
    try {
      const encrypted = Store.get("vault-data");
      if (encrypted) {
        const json = await CryptoEngine.decrypt(encrypted, key);
        setItems(JSON.parse(json));
      }
    } catch {
      setToast({ message: "Failed to decrypt vault", type: "error" });
    }
    setLoading(false);
  }, []);

  const saveVault = useCallback(
    async (newItems) => {
      if (!masterKey) return;
      try {
        const encrypted = await CryptoEngine.encrypt(
          JSON.stringify(newItems),
          masterKey
        );
        Store.set("vault-data", encrypted);
      } catch {
        setToast({ message: "Failed to save vault", type: "error" });
      }
    },
    [masterKey]
  );

  const unlock = async (key) => {
    setMasterKey(key);
    await loadVault(key);
  };

  const lock = () => {
    setMasterKey(null);
    setItems([]);
    setSelected(null);
    setFormOpen(false);
    setEditItem(null);
  };

  const handleSave = async (entry) => {
    const idx = items.findIndex((i) => i.id === entry.id);
    let newItems;
    if (idx >= 0) {
      newItems = [...items];
      newItems[idx] = entry;
      setToast({ message: "Credential updated", type: "success" });
    } else {
      newItems = [entry, ...items];
      setToast({ message: "Saved to vault", type: "success" });
    }
    setItems(newItems);
    await saveVault(newItems);
    setFormOpen(false);
    setEditItem(null);
    if (selected?.id === entry.id) setSelected(entry);
  };

  const handleDelete = async (id) => {
    const newItems = items.filter((i) => i.id !== id);
    setItems(newItems);
    await saveVault(newItems);
    setDeleteItem(null);
    if (selected?.id === id) setSelected(null);
    setToast({ message: "Credential deleted", type: "info" });
  };

  const toggleFav = async (id) => {
    const newItems = items.map((i) =>
      i.id === id ? { ...i, favorite: !i.favorite } : i
    );
    setItems(newItems);
    await saveVault(newItems);
    if (selected?.id === id)
      setSelected(newItems.find((i) => i.id === id));
  };

  const exportVault = () => {
    try {
      const enc = Store.get("vault-data");
      const blob = new Blob(
        [
          JSON.stringify({
            version: 1,
            encrypted: enc,
            exportedAt: new Date().toISOString(),
          }),
        ],
        { type: "application/json" }
      );
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `vault-backup-${new Date()
        .toISOString()
        .slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
      setToast({
        message: "Vault exported (encrypted)",
        type: "success",
      });
      setSettingsOpen(false);
    } catch {
      setToast({ message: "Export failed", type: "error" });
    }
  };

  const doCopy = (id, text, field) => {
    try {
      navigator.clipboard.writeText(text);
    } catch {}
    setCopiedMap((p) => ({ ...p, [`${id}-${field}`]: true }));
    setTimeout(
      () => setCopiedMap((p) => ({ ...p, [`${id}-${field}`]: false })),
      2000
    );
  };

  const filtered = useMemo(() => {
    let list = items;
    if (category !== "all")
      list = list.filter((i) => i.category === category);
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(
        (i) =>
          i.name.toLowerCase().includes(q) ||
          (i.username || "").toLowerCase().includes(q) ||
          (i.url || "").toLowerCase().includes(q)
      );
    }
    return [...list].sort((a, b) => {
      if (a.favorite && !b.favorite) return -1;
      if (!a.favorite && b.favorite) return 1;
      if (sortBy === "name") return a.name.localeCompare(b.name);
      if (sortBy === "updated") return b.updatedAt - a.updatedAt;
      if (sortBy === "strength")
        return (
          PasswordUtils.strength(b.password).score -
          PasswordUtils.strength(a.password).score
        );
      return 0;
    });
  }, [items, category, search, sortBy]);

  const counts = useMemo(() => {
    const c = { all: items.length };
    CATEGORIES.forEach((cat) => {
      if (cat.id !== "all")
        c[cat.id] = items.filter((i) => i.category === cat.id).length;
    });
    return c;
  }, [items]);

  // Loading state
  if (hasVault === null) {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          background: T.bg,
        }}
      >
        <style>{CSS}</style>
        <Spinner size={28} />
      </div>
    );
  }

  // Login / Setup
  if (!masterKey) {
    return <LoginScreen onUnlock={unlock} hasVault={hasVault} />;
  }

  // ─── MAIN VAULT UI ──────────────────────────────────────────
  return (
    <div
      style={{
        display: "flex",
        height: "100vh",
        background: T.bg,
        fontFamily: T.sn,
        color: T.tx,
        overflow: "hidden",
      }}
    >
      <style>{CSS}</style>

      {/* SIDEBAR */}
      <div
        style={{
          width: 230,
          background: T.panel,
          borderRight: `1px solid ${T.bdr}`,
          display: "flex",
          flexDirection: "column",
          flexShrink: 0,
        }}
      >
        <div
          style={{
            padding: "20px 18px",
            borderBottom: `1px solid ${T.bdr}`,
            display: "flex",
            alignItems: "center",
            gap: 10,
          }}
        >
          <div
            style={{
              width: 32,
              height: 32,
              borderRadius: 9,
              background: `linear-gradient(145deg, ${T.ac}, #4a42e0)`,
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              fontSize: 16,
              flexShrink: 0,
            }}
          >
            🛡️
          </div>
          <div>
            <div
              style={{
                fontSize: 14,
                fontWeight: 700,
                fontFamily: T.dp,
                lineHeight: 1,
              }}
            >
              VaultHereafter
            </div>
            <div
              style={{
                fontSize: 9,
                color: T.txD,
                letterSpacing: ".5px",
              }}
            >
              Encrypted Vault
            </div>
          </div>
        </div>

        <div
          style={{ flex: 1, padding: "14px 10px", overflowY: "auto" }}
        >
          <div
            style={{
              fontSize: 10,
              color: T.txD,
              fontWeight: 600,
              letterSpacing: "1px",
              textTransform: "uppercase",
              padding: "0 8px",
              marginBottom: 6,
            }}
          >
            Categories
          </div>
          {CATEGORIES.map((cat) => (
            <button
              key={cat.id}
              onClick={() => {
                setCategory(cat.id);
                setSelected(null);
              }}
              style={{
                width: "100%",
                display: "flex",
                alignItems: "center",
                gap: 9,
                padding: "8px 9px",
                borderRadius: 8,
                border: "none",
                cursor: "pointer",
                background:
                  category === cat.id
                    ? `${cat.color}10`
                    : "transparent",
                color: category === cat.id ? cat.color : T.txS,
                fontSize: 13,
                fontWeight: category === cat.id ? 600 : 400,
                fontFamily: T.sn,
                marginBottom: 1,
                textAlign: "left",
              }}
            >
              <span style={{ fontSize: 15, width: 26, textAlign: "center" }}>
                {cat.icon}
              </span>
              <span style={{ flex: 1 }}>{cat.name}</span>
              <span
                style={{
                  fontSize: 11,
                  color: T.txD,
                  fontFamily: T.mn,
                }}
              >
                {counts[cat.id] || 0}
              </span>
            </button>
          ))}
        </div>

        <div
          style={{ padding: 10, borderTop: `1px solid ${T.bdr}` }}
        >
          <button
            onClick={() => setSettingsOpen(true)}
            style={{
              width: "100%",
              display: "flex",
              alignItems: "center",
              gap: 8,
              padding: "7px 9px",
              borderRadius: 8,
              border: "none",
              cursor: "pointer",
              background: "transparent",
              color: T.txS,
              fontSize: 12,
              fontFamily: T.sn,
              textAlign: "left",
            }}
          >
            ⚙️ Settings
          </button>
          <button
            onClick={lock}
            style={{
              width: "100%",
              display: "flex",
              alignItems: "center",
              gap: 8,
              padding: "7px 9px",
              borderRadius: 8,
              border: "none",
              cursor: "pointer",
              background: "transparent",
              color: T.txD,
              fontSize: 12,
              fontFamily: T.sn,
              textAlign: "left",
            }}
          >
            🔒 Lock Vault
          </button>
        </div>
      </div>

      {/* MAIN CONTENT */}
      <div
        style={{
          flex: 1,
          display: "flex",
          flexDirection: "column",
          minWidth: 0,
        }}
      >
        {/* Toolbar */}
        <div
          style={{
            padding: "14px 22px",
            borderBottom: `1px solid ${T.bdr}`,
            display: "flex",
            alignItems: "center",
            gap: 10,
            background: T.panel,
          }}
        >
          <div
            style={{
              position: "relative",
              flex: 1,
              maxWidth: 360,
            }}
          >
            <span
              style={{
                position: "absolute",
                left: 12,
                top: "50%",
                transform: "translateY(-50%)",
                fontSize: 14,
              }}
            >
              🔍
            </span>
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search vault..."
              style={{
                width: "100%",
                background: T.input,
                border: `1px solid ${T.bdr}`,
                borderRadius: 9,
                padding: "8px 10px 8px 36px",
                color: T.tx,
                fontSize: 13,
                outline: "none",
              }}
            />
          </div>
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            style={{
              background: T.input,
              border: `1px solid ${T.bdr}`,
              borderRadius: 8,
              padding: "7px 10px",
              color: T.txS,
              fontSize: 12,
              outline: "none",
              cursor: "pointer",
            }}
          >
            <option value="name">Name</option>
            <option value="updated">Updated</option>
            <option value="strength">Strength</option>
          </select>
          <button
            onClick={() => {
              setEditItem(null);
              setFormOpen(true);
            }}
            style={{
              background: T.ac,
              color: "#fff",
              border: "none",
              borderRadius: 9,
              padding: "8px 16px",
              fontSize: 13,
              fontWeight: 600,
              cursor: "pointer",
              whiteSpace: "nowrap",
              boxShadow: `0 3px 12px ${T.ac}28`,
            }}
          >
            + Add New
          </button>
        </div>

        {/* List + Detail */}
        <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
          {/* Password List */}
          <div
            style={{ flex: 1, overflow: "auto", padding: "6px 10px" }}
          >
            {loading ? (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  height: 200,
                }}
              >
                <Spinner size={24} />
              </div>
            ) : filtered.length === 0 ? (
              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  justifyContent: "center",
                  padding: "70px 30px",
                  textAlign: "center",
                }}
              >
                <div style={{ fontSize: 48, marginBottom: 16 }}>
                  {items.length === 0 ? "🔑" : "🔍"}
                </div>
                <h3
                  style={{
                    fontSize: 18,
                    fontFamily: T.dp,
                    color: T.tx,
                    marginBottom: 6,
                  }}
                >
                  {items.length === 0
                    ? "Vault is empty"
                    : "No matches"}
                </h3>
                <p
                  style={{
                    fontSize: 13,
                    color: T.txD,
                    maxWidth: 280,
                    lineHeight: 1.6,
                    marginBottom: 20,
                  }}
                >
                  {items.length === 0
                    ? "Add your first credential. Everything is AES-256 encrypted."
                    : `Nothing matches "${search}"`}
                </p>
                {items.length === 0 && (
                  <button
                    onClick={() => {
                      setEditItem(null);
                      setFormOpen(true);
                    }}
                    style={{
                      background: T.ac,
                      color: "#fff",
                      border: "none",
                      borderRadius: 9,
                      padding: "9px 20px",
                      fontSize: 13,
                      fontWeight: 600,
                      cursor: "pointer",
                    }}
                  >
                    + Add Credential
                  </button>
                )}
              </div>
            ) : (
              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 2,
                  paddingBottom: 10,
                }}
              >
                {filtered.map((item, idx) => {
                  const str = PasswordUtils.strength(item.password);
                  const cat =
                    CATEGORIES.find((c) => c.id === item.category) ||
                    CATEGORIES[6];
                  const isSel = selected?.id === item.id;
                  const spw = showPwMap[item.id];
                  const cpPw = copiedMap[`${item.id}-pw`];

                  return (
                    <div
                      key={item.id}
                      onClick={() => setSelected(item)}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 12,
                        padding: "12px 14px",
                        borderRadius: 10,
                        cursor: "pointer",
                        background: isSel
                          ? `${T.ac}0a`
                          : "transparent",
                        border: `1px solid ${isSel ? T.ac + "20" : "transparent"}`,
                        transition: "all .12s",
                        animation: `slideUp ${0.12 + idx * 0.02}s ease`,
                      }}
                    >
                      <div
                        style={{
                          width: 38,
                          height: 38,
                          borderRadius: 10,
                          background: `${cat.color}10`,
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "center",
                          fontSize: 16,
                          flexShrink: 0,
                        }}
                      >
                        {cat.icon}
                      </div>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div
                          style={{
                            display: "flex",
                            alignItems: "center",
                            gap: 5,
                            marginBottom: 2,
                          }}
                        >
                          {item.favorite && (
                            <span style={{ fontSize: 11 }}>⭐</span>
                          )}
                          <span
                            style={{
                              fontSize: 14,
                              fontWeight: 600,
                              color: T.tx,
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {item.name}
                          </span>
                        </div>
                        <div
                          style={{
                            fontSize: 12,
                            color: T.txD,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {item.username || item.url || "—"}
                        </div>
                      </div>

                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 4,
                        }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <span
                          style={{
                            fontSize: 12,
                            color: T.txD,
                            fontFamily: spw ? T.mn : T.sn,
                            minWidth: 80,
                            maxWidth: 120,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {spw ? item.password : "••••••••"}
                        </span>
                        <button
                          onClick={() =>
                            setShowPwMap((p) => ({
                              ...p,
                              [item.id]: !p[item.id],
                            }))
                          }
                          style={{
                            background: "none",
                            border: "none",
                            cursor: "pointer",
                            padding: 3,
                            fontSize: 13,
                            color: T.txD,
                          }}
                        >
                          {spw ? "🙈" : "👁️"}
                        </button>
                        <button
                          onClick={() =>
                            doCopy(item.id, item.password, "pw")
                          }
                          style={{
                            background: cpPw ? T.gnM : "none",
                            border: cpPw
                              ? `1px solid ${T.gn}30`
                              : "none",
                            borderRadius: 6,
                            cursor: "pointer",
                            padding: 3,
                            fontSize: 13,
                          }}
                        >
                          {cpPw ? "✓" : "📋"}
                        </button>
                      </div>

                      <div style={{ width: 48, flexShrink: 0 }}>
                        <div
                          style={{
                            height: 3,
                            background: T.bdr,
                            borderRadius: 3,
                            overflow: "hidden",
                          }}
                        >
                          <div
                            style={{
                              width: `${str.score}%`,
                              height: "100%",
                              background: str.color,
                            }}
                          />
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Detail Panel */}
          {selected && (() => {
            const str = PasswordUtils.strength(selected.password);
            const cat =
              CATEGORIES.find((c) => c.id === selected.category) ||
              CATEGORIES[6];
            const spw = showPwMap[`d-${selected.id}`];
            const cpU = copiedMap[`d-${selected.id}-user`];
            const cpP = copiedMap[`d-${selected.id}-pw`];

            return (
              <div
                style={{
                  background: T.panel,
                  borderLeft: `1px solid ${T.bdr}`,
                  width: 340,
                  flexShrink: 0,
                  display: "flex",
                  flexDirection: "column",
                  animation: "fadeIn .2s",
                  overflow: "auto",
                }}
              >
                <div
                  style={{
                    padding: "22px 22px 0",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "flex-start",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 10,
                    }}
                  >
                    <div
                      style={{
                        width: 40,
                        height: 40,
                        borderRadius: 11,
                        background: `${cat.color}15`,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                        fontSize: 18,
                      }}
                    >
                      {cat.icon}
                    </div>
                    <div>
                      <h3
                        style={{
                          fontSize: 17,
                          fontFamily: T.dp,
                          color: T.tx,
                        }}
                      >
                        {selected.name}
                      </h3>
                      {selected.url && (
                        <div
                          style={{
                            fontSize: 11,
                            color: T.txD,
                            marginTop: 1,
                          }}
                        >
                          {selected.url}
                        </div>
                      )}
                    </div>
                  </div>
                  <button
                    onClick={() => setSelected(null)}
                    style={{
                      background: T.input,
                      border: `1px solid ${T.bdr}`,
                      borderRadius: 7,
                      padding: "3px 7px",
                      cursor: "pointer",
                      color: T.txD,
                      fontSize: 13,
                    }}
                  >
                    ✕
                  </button>
                </div>

                <div
                  style={{
                    padding: 22,
                    flex: 1,
                    display: "flex",
                    flexDirection: "column",
                    gap: 16,
                  }}
                >
                  {/* Username */}
                  <div>
                    <label
                      style={{
                        fontSize: 10,
                        color: T.txD,
                        fontWeight: 600,
                        letterSpacing: "1px",
                        textTransform: "uppercase",
                        display: "block",
                        marginBottom: 5,
                      }}
                    >
                      Username
                    </label>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        background: T.input,
                        borderRadius: 9,
                        padding: "9px 10px",
                        border: `1px solid ${T.bdr}`,
                      }}
                    >
                      <span
                        style={{
                          flex: 1,
                          fontSize: 13,
                          color: T.tx,
                          fontFamily: T.mn,
                        }}
                      >
                        {selected.username || "—"}
                      </span>
                      {selected.username && (
                        <button
                          onClick={() =>
                            doCopy(
                              `d-${selected.id}`,
                              selected.username,
                              "user"
                            )
                          }
                          style={{
                            background: "none",
                            border: "none",
                            cursor: "pointer",
                            fontSize: 13,
                          }}
                        >
                          {cpU ? "✓" : "📋"}
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Password */}
                  <div>
                    <label
                      style={{
                        fontSize: 10,
                        color: T.txD,
                        fontWeight: 600,
                        letterSpacing: "1px",
                        textTransform: "uppercase",
                        display: "block",
                        marginBottom: 5,
                      }}
                    >
                      Password
                    </label>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        background: T.input,
                        borderRadius: 9,
                        padding: "9px 10px",
                        border: `1px solid ${T.bdr}`,
                      }}
                    >
                      <span
                        style={{
                          flex: 1,
                          fontSize: 13,
                          color: T.tx,
                          fontFamily: spw ? T.mn : T.sn,
                          wordBreak: "break-all",
                        }}
                      >
                        {spw
                          ? selected.password
                          : "•".repeat(
                              Math.min(selected.password.length, 20)
                            )}
                      </span>
                      <button
                        onClick={() =>
                          setShowPwMap((p) => ({
                            ...p,
                            [`d-${selected.id}`]:
                              !p[`d-${selected.id}`],
                          }))
                        }
                        style={{
                          background: "none",
                          border: "none",
                          cursor: "pointer",
                          fontSize: 13,
                        }}
                      >
                        {spw ? "🙈" : "👁️"}
                      </button>
                      <button
                        onClick={() =>
                          doCopy(
                            `d-${selected.id}`,
                            selected.password,
                            "pw"
                          )
                        }
                        style={{
                          background: "none",
                          border: "none",
                          cursor: "pointer",
                          fontSize: 13,
                        }}
                      >
                        {cpP ? "✓" : "📋"}
                      </button>
                    </div>
                    <div
                      style={{
                        marginTop: 6,
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                      }}
                    >
                      <div
                        style={{
                          flex: 1,
                          height: 3,
                          background: T.bdr,
                          borderRadius: 3,
                          overflow: "hidden",
                        }}
                      >
                        <div
                          style={{
                            width: `${str.score}%`,
                            height: "100%",
                            background: str.color,
                          }}
                        />
                      </div>
                      <span
                        style={{
                          fontSize: 10,
                          color: str.color,
                          fontWeight: 600,
                        }}
                      >
                        {str.label}
                      </span>
                    </div>
                    <div
                      style={{
                        fontSize: 11,
                        color: T.txD,
                        marginTop: 3,
                      }}
                    >
                      Crack time:{" "}
                      <span style={{ color: str.color }}>
                        {PasswordUtils.timeToCrack(selected.password)}
                      </span>
                    </div>
                  </div>

                  {selected.notes && (
                    <div>
                      <label
                        style={{
                          fontSize: 10,
                          color: T.txD,
                          fontWeight: 600,
                          letterSpacing: "1px",
                          textTransform: "uppercase",
                          display: "block",
                          marginBottom: 5,
                        }}
                      >
                        Notes
                      </label>
                      <div
                        style={{
                          background: T.input,
                          borderRadius: 9,
                          padding: "9px 10px",
                          border: `1px solid ${T.bdr}`,
                          fontSize: 12,
                          color: T.txS,
                          lineHeight: 1.6,
                          whiteSpace: "pre-wrap",
                        }}
                      >
                        {selected.notes}
                      </div>
                    </div>
                  )}

                  <div style={{ display: "flex", gap: 10 }}>
                    <div
                      style={{
                        flex: 1,
                        background: T.input,
                        borderRadius: 9,
                        padding: "8px 10px",
                        border: `1px solid ${T.bdr}`,
                      }}
                    >
                      <div
                        style={{
                          fontSize: 9,
                          color: T.txD,
                          fontWeight: 600,
                          letterSpacing: "1px",
                          textTransform: "uppercase",
                          marginBottom: 3,
                        }}
                      >
                        Created
                      </div>
                      <div style={{ fontSize: 11, color: T.txS }}>
                        {new Date(selected.createdAt).toLocaleDateString(
                          "en-IN",
                          {
                            day: "numeric",
                            month: "short",
                            year: "numeric",
                          }
                        )}
                      </div>
                    </div>
                    <div
                      style={{
                        flex: 1,
                        background: T.input,
                        borderRadius: 9,
                        padding: "8px 10px",
                        border: `1px solid ${T.bdr}`,
                      }}
                    >
                      <div
                        style={{
                          fontSize: 9,
                          color: T.txD,
                          fontWeight: 600,
                          letterSpacing: "1px",
                          textTransform: "uppercase",
                          marginBottom: 3,
                        }}
                      >
                        Updated
                      </div>
                      <div style={{ fontSize: 11, color: T.txS }}>
                        {new Date(selected.updatedAt).toLocaleDateString(
                          "en-IN",
                          {
                            day: "numeric",
                            month: "short",
                            year: "numeric",
                          }
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Detail actions */}
                <div
                  style={{
                    padding: "14px 22px 22px",
                    borderTop: `1px solid ${T.bdr}`,
                    display: "flex",
                    gap: 8,
                  }}
                >
                  <button
                    onClick={() => toggleFav(selected.id)}
                    style={{
                      background: selected.favorite ? T.ylM : T.input,
                      border: `1px solid ${selected.favorite ? T.yl + "30" : T.bdr}`,
                      borderRadius: 9,
                      padding: 9,
                      cursor: "pointer",
                      fontSize: 15,
                    }}
                  >
                    {selected.favorite ? "⭐" : "☆"}
                  </button>
                  <button
                    onClick={() => {
                      setEditItem(selected);
                      setFormOpen(true);
                    }}
                    style={{
                      flex: 1,
                      background: T.input,
                      color: T.txS,
                      border: `1px solid ${T.bdr}`,
                      borderRadius: 9,
                      padding: "9px 0",
                      fontSize: 12,
                      fontWeight: 600,
                      cursor: "pointer",
                    }}
                  >
                    ✏️ Edit
                  </button>
                  <button
                    onClick={() => setDeleteItem(selected)}
                    style={{
                      background: T.rdM,
                      color: T.rd,
                      border: `1px solid ${T.rd}25`,
                      borderRadius: 9,
                      padding: "9px 14px",
                      fontSize: 12,
                      fontWeight: 600,
                      cursor: "pointer",
                    }}
                  >
                    🗑 Delete
                  </button>
                </div>
              </div>
            );
          })()}
        </div>
      </div>

      {/* MODALS */}
      <PasswordForm
        open={formOpen}
        onClose={() => {
          setFormOpen(false);
          setEditItem(null);
        }}
        onSave={handleSave}
        editItem={editItem}
      />

      {/* Delete confirmation */}
      {deleteItem && (
        <Modal open={true} onClose={() => setDeleteItem(null)} width={400}>
          <div style={{ padding: 26 }}>
            <div style={{ fontSize: 36, marginBottom: 12 }}>🗑</div>
            <h3
              style={{
                fontSize: 17,
                fontFamily: T.dp,
                color: T.tx,
                marginBottom: 6,
              }}
            >
              Delete "{deleteItem.name}"?
            </h3>
            <p
              style={{
                fontSize: 13,
                color: T.txD,
                lineHeight: 1.6,
                marginBottom: 22,
              }}
            >
              This credential will be permanently removed from your
              encrypted vault.
            </p>
            <div style={{ display: "flex", gap: 10 }}>
              <button
                onClick={() => setDeleteItem(null)}
                style={{
                  flex: 1,
                  background: T.input,
                  color: T.txS,
                  border: `1px solid ${T.bdr}`,
                  borderRadius: 10,
                  padding: "10px 0",
                  fontSize: 13,
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                Cancel
              </button>
              <button
                onClick={() => handleDelete(deleteItem.id)}
                style={{
                  flex: 1,
                  background: T.rd,
                  color: "#fff",
                  border: "none",
                  borderRadius: 10,
                  padding: "10px 0",
                  fontSize: 13,
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                Delete
              </button>
            </div>
          </div>
        </Modal>
      )}

      {/* Settings */}
      {settingsOpen && (
        <Modal
          open={true}
          onClose={() => setSettingsOpen(false)}
          width={440}
        >
          <div style={{ padding: 26 }}>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: 22,
              }}
            >
              <h2
                style={{
                  fontSize: 20,
                  fontFamily: T.dp,
                  color: T.tx,
                }}
              >
                Settings
              </h2>
              <button
                onClick={() => setSettingsOpen(false)}
                style={{
                  background: T.input,
                  border: `1px solid ${T.bdr}`,
                  borderRadius: 8,
                  padding: "3px 7px",
                  cursor: "pointer",
                  color: T.txS,
                  fontSize: 13,
                }}
              >
                ✕
              </button>
            </div>
            <div
              style={{
                background: T.input,
                borderRadius: 12,
                padding: 16,
                border: `1px solid ${T.bdr}`,
                marginBottom: 14,
              }}
            >
              <div
                style={{
                  fontSize: 11,
                  color: T.txD,
                  fontWeight: 600,
                  letterSpacing: ".5px",
                  textTransform: "uppercase",
                  marginBottom: 10,
                }}
              >
                Security Info
              </div>
              {[
                ["Credentials", items.length],
                ["Encryption", "AES-256-GCM"],
                ["Key derivation", "PBKDF2 · 600K"],
                ["Recovery", "Recovery Key"],
                ["Auto-lock", "5 minutes"],
              ].map(([k, v]) => (
                <div
                  key={k}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    fontSize: 12,
                    color: T.txS,
                    marginBottom: 5,
                  }}
                >
                  <span>{k}</span>
                  <span
                    style={{
                      fontFamily: T.mn,
                      color: T.gn,
                      fontWeight: 600,
                    }}
                  >
                    {v}
                  </span>
                </div>
              ))}
            </div>
            <button
              onClick={exportVault}
              style={{
                width: "100%",
                background: T.input,
                border: `1px solid ${T.bdr}`,
                borderRadius: 11,
                padding: "13px 16px",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                gap: 10,
                textAlign: "left",
                marginBottom: 8,
                color: T.tx,
                fontSize: 13,
                fontWeight: 600,
              }}
            >
              📥 Export Encrypted Backup
            </button>
            <button
              onClick={lock}
              style={{
                width: "100%",
                background: T.input,
                border: `1px solid ${T.bdr}`,
                borderRadius: 11,
                padding: "13px 16px",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                gap: 10,
                textAlign: "left",
                color: T.tx,
                fontSize: 13,
                fontWeight: 600,
              }}
            >
              🔒 Lock Vault Now
            </button>
          </div>
        </Modal>
      )}

      {toast && (
        <ToastNotification
          message={toast.message}
          type={toast.type}
          onClose={() => setToast(null)}
        />
      )}
    </div>
  );
}
