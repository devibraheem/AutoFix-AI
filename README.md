# AutoFix AI

Websites aur Android apps ke liye multi-agent QA platform. Ye defects dhoondta, verify karta, samjhata aur repair karta hai.
**GitHub:** https://github.com/devibraheem/AutoFix-AI

**Deep Scan aur Repair sirf un targets par chalayen jin ki aap ko ijazat ho.**

Yeh guide **Windows 10/11 (PowerShell)** ke liye hai.

---

## 1. Pehle ye cheezain install karen

| Software | Version | Download link |
|---|---|---|
| Python | 3.11 ya us se naya (install karte waqt **"Add python.exe to PATH"** tick karen) | https://www.python.org/downloads/ |
| Node.js (npm saath aata hai) | 22.19 ya us se naya (24 par test hua) | https://nodejs.org/ |
| Git (sirf Repair feature ke liye) | latest | https://git-scm.com/download/win |
| VS Code (optional) | latest | https://code.visualstudio.com/ |
| Docker Desktop (optional, Repair sandbox) | latest | https://www.docker.com/products/docker-desktop/ |

Check karne ke liye naya PowerShell kholen:

```powershell
python --version
node -v
npm -v
```

### Ye cheezain GitHub se aati hain (scripts khud download karti hain, step 5 aur 7)

| Tool | GitHub link |
|---|---|
| Redis for Windows (**zaroori**) | https://github.com/tporadowski/redis/releases |
| OWASP ZAP (security scan) | https://github.com/zaproxy/zaproxy/releases |
| Java / Temurin 17 (ZAP aur Android ke liye) | https://github.com/adoptium/temurin17-binaries/releases |
| Lighthouse (performance scan) | https://github.com/GoogleChrome/lighthouse |

---

## 2. Free accounts / keys

1. **Supabase (zaroori)** - login aur database: https://supabase.com/
2. **Gemini API key (optional)** - AI explanation aur auto-repair: https://aistudio.google.com/apikey

### Supabase project banayen

1. supabase.com par sign up karen, **New project** banayen.
2. In cheezon ko note karen:
   - **Project Settings > API (ya API Keys):** Project URL, `anon` key, `service_role` key
   - **Project Settings > General:** Reference ID (project ref)
   - https://supabase.com/dashboard/account/tokens se ek **Access Token** banayen
3. **Authentication > Sign In / Providers > Email** mein "Confirm email" ON ho to sign-up ke baad email confirm karni hogi. Local testing ke liye OFF kar sakte hain.

`service_role` key aur access token **kisi ko na den**.

---

## 3. Code hasil karen

Zip extract karen, **ya** GitHub se clone karen:

```powershell
git clone https://github.com/devibraheem/AutoFix-AI.git
```

Zip ko kisi simple path par extract karen, masalan `C:\AutoFix-AI` (path chhota rakhen). Phir us folder mein PowerShell kholen.
Neeche ki tamam commands **isi main folder** se shuru hoti hain.

## 4. `.env` files banayen

```powershell
copy .env.example .env
copy frontend\.env.example frontend\.env.local
notepad .env
notepad frontend\.env.local
```

**`.env`** mein ye bharen (baqi lines waise hi rehne den):

```
SUPABASE_URL=https://<project-ref>.supabase.co
SUPABASE_ANON_KEY=<anon key>
SUPABASE_SERVICE_ROLE_KEY=<service_role key>
SUPABASE_ACCESS_TOKEN=<access token>
SUPABASE_PROJECT_REF=<project ref>
GEMINI_API_KEY=<optional>
LLM_PROVIDER=gemini          # Gemini key na ho to: none
```

**`frontend\.env.local`**:

```
VITE_SUPABASE_URL=https://<project-ref>.supabase.co
VITE_SUPABASE_ANON_KEY=<anon key>
VITE_API_URL=http://localhost:8000
```

## 5. Backend install karen (pehli dafa)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
.\.venv\Scripts\python -m playwright install chromium
.\.venv\Scripts\python scripts\install_redis.py
.\.venv\Scripts\python scripts\apply_migrations.py
cd ..
```

Aakhri command aap ke Supabase project mein tables aur storage banati hai.

## 6. Frontend install karen (pehli dafa)

```powershell
cd frontend
npm ci
cd ..
```

## 7. Extra scanners (optional)

```powershell
cd backend
.\.venv\Scripts\python scripts\install_zap.py          # security (ZAP + Java)
.\.venv\Scripts\python scripts\install_lighthouse.py   # performance
cd ..
```

## 8. Project chalayen

Main folder se:

```powershell
npm run dev
```

Browser mein kholen: **http://localhost:5173** , account banayen aur login karen.

- Backend: http://127.0.0.1:8000
- Demo website (test scan ke liye): http://127.0.0.1:8801
- Band karne ke liye: `Ctrl+C`

Agli dafa sirf `npm run dev` chalana hai.

---

## Masail aur hal

| Masla | Hal |
|---|---|
| `python` / `node` not recognized | Install ke baad PowerShell band karke dobara kholen; Python mein "Add to PATH" tick hona chahiye |
| `portable Redis missing` | `backend\.venv\Scripts\python backend\scripts\install_redis.py` |
| Login / sign-up fail | `.env` aur `frontend\.env.local` ke URL aur keys check karen; email confirm karen |
| `relation ... does not exist` | `apply_migrations.py` dobara chalayen |
| Port 8000 / 5173 busy | Purana server band karen |
| Public website Deep Scan allow nahi | `.env` mein `AUTHORIZED_TARGET_HOSTS=example.com` (sirf apni / ijazat wali site) |

## Advanced

- Android testing (asli phone chahiye): [docs/android-worker.md](docs/android-worker.md)
- Repair Center: [docs/phase9-repair-center.md](docs/phase9-repair-center.md)
- Architecture: [docs/architecture.md](docs/architecture.md)
