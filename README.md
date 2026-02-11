# 🛡️ VaultHereafter

**Digital Life Vault — Password Manager with Master Password Recovery**

A zero-knowledge, client-side encrypted password manager built with React. All encryption happens in your browser — the server never sees your data.

![VaultHereafter](https://img.shields.io/badge/Encryption-AES--256--GCM-green) ![PBKDF2](https://img.shields.io/badge/Key_Derivation-PBKDF2_600K-blue) ![Zero Knowledge](https://img.shields.io/badge/Architecture-Zero_Knowledge-purple) ![React](https://img.shields.io/badge/Frontend-React_18-61dafb)

---

## ✨ Features

### 🔐 Real Encryption (Not Simulated)
- **AES-256-GCM** encryption via Web Crypto API
- **PBKDF2** key derivation with 600,000 iterations
- **Zero-knowledge architecture** — master password never stored
- **Cryptographically secure** password generator using `crypto.getRandomValues()`

### 🛟 Master Password Recovery
- **Recovery Key** generated during vault setup (32-char, shown once)
- **2-step recovery flow**: verify recovery key → set new master password
- Vault is dual-encrypted: once with master password, once with recovery key
- New recovery key auto-generated after each recovery

### 🔑 Password Management
- Full **CRUD** — Create, Read, Update, Delete credentials
- **Password Generator** — configurable length (8–64), character sets
- **Strength Meter** — real scoring algorithm with crack time estimation
- **7 Categories** — Logins, Finance, Social, Email, Work, Other
- **Search** across names, usernames, URLs
- **Sort** by name, recently updated, or strength
- **Favorites** system
- **Copy to clipboard** for usernames and passwords
- **Show/Hide** password toggle
- **Export** vault as encrypted JSON backup

### 🔒 Security Features
- **Auto-lock** after 5 minutes of inactivity
- **No plain-text storage** — everything encrypted before saving
- **Client-side only** — no data sent to any server
- **Brute-force resistant** — 600K PBKDF2 iterations

---

## 🚀 Quick Start

```bash
# Clone the repo
git clone https://github.com/raquare22/vault-hereafter.git
cd vault-hereafter

# Install dependencies
npm install

# Start dev server
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser.

---

## 🏗️ Build for Production

```bash
npm run build
```

Output will be in the `dist/` folder. Deploy to any static hosting (Vercel, Netlify, GitHub Pages).

---

## 📁 Project Structure

```
vault-hereafter/
├── index.html          # Entry HTML
├── package.json        # Dependencies & scripts
├── vite.config.js      # Vite configuration
├── src/
│   ├── main.jsx        # React entry point
│   └── App.jsx         # Complete application
├── .gitignore
├── LICENSE
└── README.md
```

---

## 🔐 How Encryption Works

```
SETUP:
  Master Password → PBKDF2 (600K iterations) → AES-256-GCM Key
  Vault Data → Encrypt with Key → Store encrypted blob
  Recovery Key (generated) → Hash → Store hash for verification
  Vault Data → Encrypt with Recovery Key → Store as backup

UNLOCK:
  Master Password → Hash → Compare with stored hash → Match?
  → Derive key → Decrypt vault → Show passwords

RECOVERY:
  Recovery Key → Hash → Compare → Match?
  → Decrypt backup vault → Re-encrypt with new master password
  → Generate new recovery key
```

---

## 🛣️ Roadmap

- [ ] Backend API (Node.js + PostgreSQL)
- [ ] Multi-device sync
- [ ] Chrome browser extension (auto-fill)
- [ ] Mobile app (React Native)
- [ ] Biometric unlock
- [ ] Import from Chrome/1Password/Bitwarden
- [ ] Nominee system (Shamir's Secret Sharing)
- [ ] Dead man's switch
- [ ] Crypto wallet inheritance
- [ ] HaveIBeenPwned breach checking

---

## 🧰 Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | React 18 + Vite |
| Encryption | Web Crypto API (AES-256-GCM) |
| Key Derivation | PBKDF2 (SHA-256, 600K iterations) |
| Storage | localStorage (upgrade to API for production) |
| Fonts | Instrument Serif, DM Sans, Source Code Pro |

---

## ⚠️ Disclaimer

This is currently a **frontend-only prototype**. For production deployment with real users, you will need:
- A backend server with user authentication
- Database for encrypted vault storage
- Security audit by a professional firm
- Browser extension for auto-fill
- Terms of Service & Privacy Policy

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

Built with 🔐 by [@raquare22](https://github.com/raquare22)
